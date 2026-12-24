"""Real forked transport and generated-TCG regressions for symbolic arena reuse."""

import json
import os
from pathlib import Path
import subprocess

import pytest

from binradar import binradar_runtime, paths


SYMBOLIC = Path(__file__).resolve().parents[1] / "tracer" / "tcg" / "symbolic"


@pytest.fixture(scope="module")
def arena_driver(tmp_path_factory):
    work = tmp_path_factory.mktemp("symbolic-arenas")
    source = work / "arenas.c"
    source.write_text(r'''
#include "symbolic-transport.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static void reap(pid_t pid, int expected)
{
    int status;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == expected);
}

static void trace(char **argv, const char *other, int expected)
{
    pid_t child = fork();
    if (!child) {
        alarm(8);
        execl(argv[1], argv[1], "-symbolic", "-d", "page", argv[2],
              getenv("SYMBOLIC_TESTCASE_NAME"), other, NULL);
        _exit(127);
    }
    reap(child, expected);
}

static void local(bool forkserver)
{
    SymbolicTransport t;
    SymbolicConfig config = {.no_external_solver = 1};
    CHECK(symbolic_transport_open(&t, &config, forkserver));
    CHECK(symbolic_transport_wait_ready(&t, 0));
    Expr *e = &t.expression_pool[27];
    Query *q = &t.query_queue[11];
    uint8_t *edge = &t.branch_bitmap[37];
    *edge = 3;
    if (forkserver) {
        pid_t pid = fork();
        if (!pid) {
            *e = (Expr){.opkind = EQ, .op2 = EXPR_CONST_OP(42), .op2_is_const = 1};
            *q = (Query){.query = e, .address = 0x401020};
            *edge = 12;
            _exit(0);
        }
        reap(pid, 0);
        /* Analysis must see the child's actual query and referenced Expr,
         * but the baseline cannot advance the parent's branch filters. */
        CHECK(q->address == 0x401020 && q->query == e && e->opkind == EQ);
        CHECK(q->query->op2_is_const && q->query->op2 == EXPR_CONST_OP(42));
        CHECK(*edge == 3);
        CHECK(symbolic_transport_retire_baseline(&t));
    }
    for (int i = 0; i < 2; ++i) {
        pid_t pid = fork();
        if (!pid) {
            if (e->op2_is_const || q->query || *edge != 3) _exit(2);
            e->op2_is_const = 1;
            q->query = e;
            ++*edge;
            _exit(0);
        }
        reap(pid, 0);
        CHECK(!e->op2_is_const && !q->query && *edge == 3);
    }
}

static uint64_t input_mask(const Expr *remote, const Expr *pool, size_t bytes)
{
    /* The tracer attaches at its fixed arena address; this consumer's shmat
     * view is elsewhere. Rebase every DAG edge, not only the query root.
     * Out-of-arena operands include immediate metadata such as branch widths. */
    uintptr_t p = (uintptr_t)remote, start = (uintptr_t)EXPR_POOL_ADDR;
    if (p < start || p - start >= bytes || (p - start) % sizeof(*remote)) return 0;
    const Expr *e = pool + (p - start) / sizeof(*e);
    if (e->opkind == IS_SYMBOLIC) {
        CHECK(CONST(e->op1) < 64);
        return UINT64_C(1) << CONST(e->op1);
    }
    if (e->opkind == IS_CONST) return 0;
    return (e->op1_is_const ? 0 : input_mask(e->op1, pool, bytes)) |
           (e->op2_is_const ? 0 : input_mask(e->op2, pool, bytes)) |
           (e->op3_is_const ? 0 : input_mask(e->op3, pool, bytes));
}

static int ids[3] = {-1, -1, -1};
static void cleanup(void)
{
    for (int i = 0; i < 3; ++i)
        if (ids[i] != -1) shmctl(ids[i], IPC_RMID, NULL);
}

static void *segment(int index, const char *name, size_t size)
{
    key_t key = strtoul(getenv(name), NULL, 16);
    ids[index] = shmget(key, size, IPC_CREAT | IPC_EXCL | 0600);
    CHECK(ids[index] >= 0);
    void *mapping = shmat(ids[index], NULL, 0);
    CHECK(mapping != (void *)-1);
    return mapping;
}

int main(int argc, char **argv)
{
    if (argc == 1) {
        local(true);
        local(false);
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "startup")) {
        Query *queue = mmap(NULL, sizeof(*queue), PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        CHECK(queue != MAP_FAILED);
        SymbolicTransport t = {.external_solver = true, .query_queue = queue};
        CHECK(!symbolic_transport_wait_ready(&t, 0) && errno == ETIMEDOUT);
        CHECK(!symbolic_transport_wait_ready(&t, 5) && errno == ETIMEDOUT);
        queue[0].query = (void *)SHM_READY;
        CHECK(symbolic_transport_wait_ready(&t, 0));
        queue[0].query = NULL;
        pid_t peer = fork();
        CHECK(peer >= 0);
        if (!peer) {
            const struct timespec pause = {.tv_nsec = 20000000};
            nanosleep(&pause, NULL);
            __atomic_store_n(&queue[0].query, (void *)SHM_READY, __ATOMIC_RELEASE);
            _exit(0);
        }
        CHECK(symbolic_transport_wait_ready(&t, 2000));
        reap(peer, 0);
        CHECK(munmap(queue, sizeof(*queue)) == 0);
        atexit(cleanup);
        const char *names[] = {"EXPR_POOL_SHM_KEY", "QUERY_SHM_KEY", "BITMAP_SHM_KEY"};
        const size_t sizes[] = {EXPR_POOL_CAPACITY * sizeof(Expr),
                               EXPR_QUERY_CAPACITY * sizeof(Query), BRANCH_BITMAP_SIZE};
        unsigned stage = strtoul(argv[2], NULL, 10);
        CHECK(stage < 3);
        for (unsigned i = 0; i <= stage; ++i)
            segment(i, names[i], i == stage ? 1 : sizes[i]);
        SymbolicConfig config = {
            .expr_pool_shm_key = strtoul(getenv(names[0]), NULL, 16),
            .query_shm_key = strtoul(getenv(names[1]), NULL, 16),
            .bitmap_shm_key = strtoul(getenv(names[2]), NULL, 16),
        };
        CHECK(!symbolic_transport_open(&t, &config, false) && errno == EINVAL);
        for (unsigned i = 0; i <= stage; ++i) {
            struct shmid_ds status;
            CHECK(shmctl(ids[i], IPC_STAT, &status) == 0 && status.shm_nattch == 1);
        }
        return 0;
    }
    bool bounds = argc == 5 && !strcmp(argv[3], "bounds");
    CHECK(bounds || argc == 4);
    size_t excess = 0;
    if (bounds) {
        excess = strtoul(argv[4], NULL, 10);
        int fd = open(getenv("SYMBOLIC_TESTCASE_NAME"), O_CREAT | O_TRUNC | O_WRONLY, 0600);
        CHECK(fd >= 0 && pwrite(fd, "AB", 2, MAX_INPUT_SIZE - 2 + excess) == 2);
        CHECK(close(fd) == 0);
        if (getenv("NO_EXTERNAL_SOLVER")) {
            trace(argv, NULL, 0);
            return 0;
        }
    }
    atexit(cleanup);
    Expr *pool = segment(0, "EXPR_POOL_SHM_KEY", EXPR_POOL_CAPACITY * sizeof(Expr));
    Query *queue = segment(1, "QUERY_SHM_KEY", EXPR_QUERY_CAPACITY * sizeof(Query));
    if (bounds) {
        __atomic_store_n(&queue[0].query, (void *)SHM_READY, __ATOMIC_RELEASE);
        trace(argv, NULL, excess ? EXIT_FAILURE : 0);
        if (excess) {
            /* No prefix, terminal, or completed handshake on rejection. */
            static const Expr empty[2];
            CHECK(!memcmp(pool, empty, sizeof(empty)));
            CHECK(queue[0].query == (void *)SHM_READY && !queue[1].query);
        } else {
            CHECK(queue[0].query == SHM_DONE);
            for (int i = 0; i < 2; ++i) {
                CHECK(pool[i].opkind == IS_SYMBOLIC);
                CHECK(CONST(pool[i].op1) == MAX_INPUT_SIZE - 2 + i);
            }
        }
        return 0;
    }
    const char *identities = getenv("EXPECTED_INPUT_IDS");
    if (identities) {
        __atomic_store_n(&queue[0].query, (void *)SHM_READY, __ATOMIC_RELEASE);
        trace(argv, argv[3], 0);
        CHECK(queue[0].query == SHM_DONE);
        size_t end = 1;
        while (end < 128 && queue[end].query != FINAL_QUERY) ++end;
        CHECK(end < 128 && queue[end].args64 == 0);
        CHECK(queue[end].address <= EXPR_POOL_CAPACITY * sizeof(*pool));
        for (size_t i = 1; i < end; ++i) {
            if (!*identities) {
                fprintf(stderr, "Unexpected query: slot=%zu pc=0x%lx root=%p\n",
                        i, (unsigned long)queue[i].address, (void *)queue[i].query);
                exit(1);
            }
            char *next;
            unsigned id = strtoul(identities, &next, 10);
            CHECK(next != identities && id < 64);
            uint64_t actual = input_mask(queue[i].query, pool, queue[end].address);
            uint64_t expected = UINT64_C(1) << id;
            if (actual != expected) {
                fprintf(stderr, "Input identity mismatch: slot=%zu pc=0x%lx root=%p "
                        "expected-id=%u expected-mask=0x%016llx actual-mask=0x%016llx "
                        "tracer-arena=%p consumer-arena=%p expr-bytes=%zu\n",
                        i, (unsigned long)queue[i].address, (void *)queue[i].query,
                        id, (unsigned long long)expected, (unsigned long long)actual,
                        EXPR_POOL_ADDR, (void *)pool, (size_t)queue[end].address);
                exit(1);
            }
            identities = *next == ',' ? next + 1 : next;
        }
        if (*identities) {
            fprintf(stderr, "Missing queries after slot=%zu: expected-ids=%s\n",
                    end - 1, identities);
            exit(1);
        }
        return 0;
    }
    Expr expected[512];
    Query queries[128];
    size_t expr_bytes = 0, query_bytes = 0;
    for (int fill = 0; fill <= 0xaa; fill += 0x55) {
        /* Same SysV segments and cursor on every exec, including poisoned
         * flags, pointers, reserved bytes and uncommitted query records. */
        memset(pool, fill, sizeof(expected));
        memset(queue, fill, sizeof(queries));
        __atomic_store_n(&queue[0].query, (void *)SHM_READY, __ATOMIC_RELEASE);
        trace(argv, argv[3], 0);
        CHECK(__atomic_load_n(&queue[0].query, __ATOMIC_ACQUIRE) == SHM_DONE);
        size_t end = 1;
        while (end < 128 && queue[end].query != FINAL_QUERY) ++end;
        CHECK(end > 1 && end < 128 && queue[end].args64 == 0);
        CHECK(queue[end].address <= sizeof(expected));
        if (!fill) {
            expr_bytes = queue[end].address;
            query_bytes = end * sizeof(Query);
            memcpy(expected, pool, expr_bytes);
            memcpy(queries, queue + 1, query_bytes);
        } else {
            CHECK(expr_bytes == queue[end].address && query_bytes == end * sizeof(Query));
            CHECK(memcmp(expected, pool, expr_bytes) == 0);
            CHECK(memcmp(queries, queue + 1, query_bytes) == 0);
        }
        int inputs = 0, inverted = 0;
        for (size_t i = 0; i < expr_bytes / sizeof(Expr); ++i) {
            Expr *e = pool + i;
            if (e->opkind == IS_SYMBOLIC) { /* C input allocator */
                CHECK(!e->op1 && !e->op3 && !e->op1_is_const && !e->op3_is_const);
                ++inputs;
            } else if (e->opkind == NOT) { /* generated unary operation */
                CHECK(e->op1 && !e->op1_is_const && !e->op3 && !e->op3_is_const);
                ++inverted;
            }
        }
        CHECK(inputs == 1 && inverted > 0);
    }
    return 0;
}
''', encoding="ascii")
    driver = work / "arenas"
    # Exercise the optional local bitmap even though the default tracer uses QSYM.
    subprocess.run(["cc", "-std=gnu11", "-O2", "-DBRANCH_COVERAGE=FUZZOLIC",
                    "-I", SYMBOLIC, source, SYMBOLIC / "symbolic-transport.c",
                    "-o", driver], check=True, timeout=15)
    return driver


@pytest.mark.parametrize("stage", [0, 1, 2], ids=["expressions", "queries", "bitmap"])
def test_external_transport_missing_peer_and_wrong_size(arena_driver, stage):
    env = os.environ.copy()
    manager = binradar_runtime.SharedMemoryManager(env)
    manager.assign_random_keys()
    subprocess.run([arena_driver, "startup", str(stage)], check=True, env=env, timeout=5)


def test_local_baseline_publication_and_sibling_isolation(arena_driver):
    subprocess.run([arena_driver], check=True, timeout=5)


@pytest.fixture(scope="module")
def symbolic_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required for dirty-slot integration")
    work = tmp_path_factory.mktemp("arena-guest")
    source = work / "guest.S"
    source.write_text(r'''
.text
.globl _start
_start:
    mov 16(%rsp), %rdi
    xor %esi, %esi
    mov $2, %eax
    syscall
    mov %eax, %edi
    cmpq $2, (%rsp)
    je bounds
    mov $1030, %esi             /* F_DUPFD_CLOEXEC above the former 128 limit */
    mov $200, %edx
    mov $72, %eax
    syscall
    cmp $200, %eax
    jl fail
    mov %eax, %r15d
    mov %eax, %edi
    mov %eax, %esi
    mov $33, %eax              /* dup2(fd,fd) preserves the symbolic alias */
    syscall
    xor %edi, %edi
    mov $1, %esi
    mov $1, %edx
    mov $2, %r10d
    mov %r15d, %r8d
    mov $1, %r9d               /* unaligned mmap offset: -EINVAL is not an address */
    mov $9, %eax
    syscall
    cmp $-22, %rax
    jne fail
    mov %r15d, %edi
    lea input(%rip), %rsi
    mov $1, %edx
    xor %eax, %eax
    syscall
    cmp $1, %eax
    jne fail
    movzbl input(%rip), %eax
    not %rax
    cmp $-66, %rax
    jne fail
    mov 24(%rsp), %rdi
    xor %esi, %esi
    mov $2, %eax
    syscall
    mov %eax, %edi
    mov %r15d, %esi
    mov $33, %eax              /* replace symbolized alias with ordinary fd */
    syscall
    mov %r15d, %edi
    lea input(%rip), %rsi
    mov $1, %edx
    xor %eax, %eax
    syscall
    cmpb $66, input(%rip)
    jne fail
    jmp success
bounds:
    mov %edi, %r15d
    mov $-2, %rsi
    mov $2, %edx               /* SEEK_END, read only the last two bytes */
    mov $8, %eax
    syscall
    test %rax, %rax
    js fail
    mov $0xfffff000, %edi
    mov $8192, %esi
    mov $3, %edx
    mov $0x32, %r10d           /* MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS */
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp %rdi, %rax
    jne fail
    mov %r15d, %edi
    mov $0xffffffff, %esi
    mov $2, %edx
    xor %eax, %eax
    syscall
    cmp $2, %eax
    jne fail
    /* Each byte must feed its own symbolic branch, on opposite leaves. */
    cmpb $65, (%rsi)
    jne fail
    cmpb $66, 1(%rsi)
    jne fail
success:
    xor %edi, %edi
    jmp done
fail:
    mov $1, %edi
done:
    mov $60, %eax
    syscall
.data
input: .quad 0
.section .note.GNU-stack,"",@progbits
''', encoding="ascii")
    guest = work / "guest"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", source, "-o", guest],
                   check=True, timeout=15)
    return guest


def _symbolic_env(tmp_path):
    return {
        "PATH": os.environ["PATH"],
        "BINRADAR_FORKSERVER_ENABLE": "0",
        "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_MEMCHECK_ENABLE": "0",
        "BINRADAR_TRACE_FILE": "none",
        "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "SYMBOLIC_TESTCASE_NAME": str(tmp_path / "input"),
    }


@pytest.mark.parametrize("excess,local", [
    pytest.param(0, False, id="external-exact-end-cross-4gib"),
    pytest.param(1, False, id="external-straddles-limit"),
    pytest.param(3, False, id="external-starts-past-limit"),
    pytest.param(3, True, id="local-large-offset-cross-4gib"),
])
def test_real_symbolic_input_bounds(tmp_path, arena_driver, symbolic_guest, excess, local):
    env = _symbolic_env(tmp_path)
    status = tmp_path / "collection.json"
    env["SYMBOLIC_COLLECTION_STATUS_FILE"] = str(status)
    if local:
        env["NO_EXTERNAL_SOLVER"] = "1"
    else:
        binradar_runtime.SharedMemoryManager(env).assign_random_keys()
    result = subprocess.run([arena_driver, paths.TRACER_BIN, symbolic_guest, "bounds", str(excess)],
                            env=env, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr
    if excess and not local:
        assert b"[input-range-error]" in result.stderr
        assert not status.exists()
    else:
        collection = json.loads(status.read_text())
        assert collection["complete"] and collection["queries"] == 2, collection


def test_file_mapping_shadow_excludes_padding_and_fixed_replacement(tmp_path):
    guest = tmp_path / "mapped-input"
    source = tmp_path / "mapped-input.S"
    source.write_text(r'''
.globl _start
_start:
    mov 16(%rsp), %rdi
    xor %esi, %esi
    mov $2, %eax
    syscall
    mov %rax, %r8
    xor %edi, %edi
    mov $4096, %esi
    mov $1, %edx
    mov $2, %r10d
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail
    mov %rax, %rdi
    cmpb $65, (%rdi)           /* only this comparison uses a file byte */
    jne fail
    cmpb $0, 1(%rdi)
    jne fail
    mov $0x32, %r10d
    mov $-1, %r8
    mov $9, %eax
    syscall
    cmp %rdi, %rax
    jne fail
    cmpb $0, (%rdi)
    jne fail
    xor %edi, %edi
    jmp done
fail:
    mov $1, %edi
 done:
    mov $60, %eax
    syscall
.section .note.GNU-stack,"",@progbits
''', encoding="ascii")
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", source, "-o", guest],
                   check=True, timeout=15)
    testcase = tmp_path / "input"
    testcase.write_bytes(b"A")
    status = tmp_path / "collection.json"
    env = _symbolic_env(tmp_path)
    env.update(NO_EXTERNAL_SOLVER="1", SYMBOLIC_COLLECTION_STATUS_FILE=str(status))
    subprocess.run([paths.TRACER_BIN, "-symbolic", guest, testcase], env=env,
                   check=True, capture_output=True, timeout=15)
    collection = json.loads(status.read_text())
    assert collection["complete"] and collection["queries"] == 1, collection


@pytest.mark.parametrize("debug", [False, True])
def test_real_dirty_expr_slots_and_query_queue(tmp_path, arena_driver, symbolic_guest, debug):
    (tmp_path / "input").write_bytes(b"A")
    other = tmp_path / "other"
    other.write_bytes(b"B")
    env = _symbolic_env(tmp_path)
    if debug:
        env["BINRADAR_TRACER_DEBUG"] = "1"
    # The native driver owns and removes only successfully created IPC_EXCL segments.
    binradar_runtime.SharedMemoryManager(env).assign_random_keys()
    result = subprocess.run([arena_driver, paths.TRACER_BIN, symbolic_guest, other],
                            env=env, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    for message in (b"[run] [pc ", b"[query]", b"Not registered file"):
        assert (message in result.stderr) is debug, result.stderr


@pytest.mark.parametrize("kind,identities,operation", [
    ("dup-partial-positional", "0,1,2,3,9,6,7,4,18,19,2,19,19,19", r'''
    lea a(%rip), %rax; mov %rax, vec(%rip); movq $2, vec+8(%rip)
    lea b(%rip), %rax; mov %rax, vec+16(%rip); movq $1, vec+24(%rip)
    mov %r13d, %edi; lea vec(%rip), %rsi; mov $2, %edx; mov $19, %eax; syscall
    EXPECT 3
    BYTE a, 65; BYTE a+1, 66; BYTE b, 67
    mov %r12d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 68
    mov %r13d, %edi; mov $9, %r10d; mov $17, %eax; syscall
    EXPECT 1
    BYTE a, 74
    movq $1, vec+8(%rip)
    mov %r13d, %edi; lea vec(%rip), %rsi; mov $2, %edx
    mov $6, %r10d; xor %r8d, %r8d; mov $295, %eax; syscall
    EXPECT 2
    BYTE a, 71; BYTE b, 72
    mov %r12d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 69
    /* Seed the second vector's unread tail with an existing input identity. */
    mov %r12d, %edi; lea b(%rip), %rsi; mov $4, %edx; xor %r10d, %r10d
    mov $17, %eax; syscall
    EXPECT 4
    mov %r13d, %edi; mov $18, %esi; xor %edx, %edx; mov $8, %eax; syscall
    EXPECT 18
    movq $4, vec+24(%rip)
    mov %r12d, %edi; lea vec(%rip), %rsi; mov $2, %edx; mov $19, %eax; syscall
    EXPECT 2
    BYTE a, 83; BYTE b, 84; BYTE b+2, 67
    /* EOF, EBADF, and EFAULT must preserve the existing destination shadow. */
    mov %r13d, %edi; mov $19, %eax; syscall
    EXPECT 0
    BYTE b, 84
    mov $-1, %edi; mov $19, %eax; syscall
    EXPECT -9
    BYTE b, 84
    mov %r12d, %edi; xor %esi, %esi; mov $19, %eax; syscall
    EXPECT -14
    BYTE b, 84
'''),
    ("independent-open-and-replaced-alias", "0,1,0,2,3,4,5", r'''
    mov %r12d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 65
    lea a(%rip), %rax; mov %rax, vec(%rip); movq $1, vec+8(%rip)
    mov %r13d, %edi; lea vec(%rip), %rsi; mov $1, %edx; mov $19, %eax; syscall
    EXPECT 1
    BYTE a, 66
    mov 16(%rsp), %rdi; xor %esi, %esi; mov $2, %eax; syscall
    test %eax, %eax; js fail; mov %eax, %r14d
    mov %r14d, %edi; lea vec(%rip), %rsi; mov $1, %edx; mov $19, %eax; syscall
    EXPECT 1
    BYTE a, 65
    mov %r12d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 67
    mov %r12d, %edi; mov $3, %eax; syscall
    EXPECT 0
    mov %r13d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 68
    mov %r13d, %edi; mov %r14d, %esi; mov $33, %eax; syscall
    cmp %r14d, %eax; jne fail
    mov %r14d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 69
    mov %r13d, %edi; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 70
'''),
    ("ordinary-partial-error-zero", "2,3,2,2,0", r'''
    mov %r12d, %edi; lea b(%rip), %rsi; mov $4, %edx; xor %r10d, %r10d
    mov $17, %eax; syscall
    EXPECT 4
    mov 24(%rsp), %rdi; xor %esi, %esi; mov $2, %eax; syscall
    test %eax, %eax; js fail; mov %eax, %r14d
    lea b(%rip), %rax; mov %rax, vec(%rip); movq $1, vec+8(%rip)
    lea b+1(%rip), %rax; mov %rax, vec+16(%rip); movq $3, vec+24(%rip)
    mov %r14d, %edi; lea vec(%rip), %rsi; mov $2, %edx; mov $19, %eax; syscall
    EXPECT 2
    BYTE b, 120; BYTE b+1, 121; BYTE b+2, 67; BYTE b+3, 68
    mov $-1, %edi; mov $295, %eax; xor %r10d, %r10d; xor %r8d, %r8d; syscall
    EXPECT -9
    BYTE b+2, 67
    mov %r14d, %edi; xor %edx, %edx; mov $19, %eax; syscall
    EXPECT 0
    BYTE b+2, 67
    mov %r13d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 65
'''),
    ("ordinary-positional-prefix", "2,3,2,2,0", r'''
    mov %r12d, %edi; lea b(%rip), %rsi; mov $4, %edx; xor %r10d, %r10d
    mov $17, %eax; syscall
    EXPECT 4
    mov 24(%rsp), %rdi; xor %esi, %esi; mov $2, %eax; syscall
    test %eax, %eax; js fail; mov %eax, %r14d
    lea b(%rip), %rax; mov %rax, vec(%rip); movq $1, vec+8(%rip)
    lea b+1(%rip), %rax; mov %rax, vec+16(%rip); movq $3, vec+24(%rip)
    mov %r14d, %edi; lea vec(%rip), %rsi; mov $2, %edx
    xor %r10d, %r10d; xor %r8d, %r8d; mov $295, %eax; syscall
    EXPECT 2
    BYTE b, 120; BYTE b+1, 121; BYTE b+2, 67; BYTE b+3, 68
    mov $2, %r10d; mov $295, %eax; syscall
    EXPECT 0
    BYTE b+2, 67
    mov $-1, %edi; mov $295, %eax; syscall
    EXPECT -9
    BYTE b+2, 67
    mov %r14d, %edi; lea b+2(%rip), %rsi; mov $4, %edx
    xor %r10d, %r10d; mov $17, %eax; syscall
    EXPECT 2
    BYTE b+2, 120; BYTE b+3, 121
    mov %r13d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 65
'''),
    ("symbolic-positional-eof-error", "2,2,2,2,2,2,0", r'''
    mov %r12d, %edi; lea b(%rip), %rsi; mov $4, %edx; xor %r10d, %r10d
    mov $17, %eax; syscall
    EXPECT 4
    BYTE b+2, 67
    mov $20, %r10d; mov $17, %eax; syscall
    EXPECT 0
    BYTE b+2, 67
    mov $-1, %edi; mov $17, %eax; syscall
    EXPECT -9
    BYTE b+2, 67
    mov %r12d, %edi; mov $-1, %r10; mov $17, %eax; syscall
    EXPECT -22
    BYTE b+2, 67
    lea b(%rip), %rax; mov %rax, vec(%rip); movq $4, vec+8(%rip)
    mov %r12d, %edi; lea vec(%rip), %rsi; mov $1, %edx
    mov $20, %r10d; xor %r8d, %r8d; mov $295, %eax; syscall
    EXPECT 0
    BYTE b+2, 67
    xor %esi, %esi; mov $295, %eax; syscall
    EXPECT -14
    BYTE b+2, 67
    mov %r13d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 65
'''),
    ("readv-overwrites-vector", "0,16,19,4", r'''
    mov %r12d, %edi; lea b(%rip), %rsi; mov $8, %edx; xor %r10d, %r10d
    mov $17, %eax; syscall
    EXPECT 8
    lea vec(%rip), %rax; mov %rax, vec(%rip); movq $16, vec+8(%rip)
    lea b(%rip), %rax; mov %rax, vec+16(%rip); movq $8, vec+24(%rip)
    mov %r13d, %edi; lea vec(%rip), %rsi; mov $2, %edx; mov $19, %eax; syscall
    EXPECT 20
    BYTE vec, 65; BYTE b, 81; BYTE b+3, 84; BYTE b+4, 69
'''),
    ("preadv-overwrites-vector", "0,16,19,4,0", r'''
    mov %r12d, %edi; lea b(%rip), %rsi; mov $8, %edx; xor %r10d, %r10d
    mov $17, %eax; syscall
    EXPECT 8
    lea vec(%rip), %rax; mov %rax, vec(%rip); movq $16, vec+8(%rip)
    lea b(%rip), %rax; mov %rax, vec+16(%rip); movq $8, vec+24(%rip)
    mov %r13d, %edi; lea vec(%rip), %rsi; mov $2, %edx
    xor %r10d, %r10d; xor %r8d, %r8d; mov $295, %eax; syscall
    EXPECT 20
    BYTE vec, 65; BYTE b, 81; BYTE b+3, 84; BYTE b+4, 69
    mov %r12d, %edi; lea a(%rip), %rsi; mov $1, %edx; xor %eax, %eax; syscall
    EXPECT 1
    BYTE a, 65
'''),
])
def test_real_vectored_input_identities(tmp_path, arena_driver, kind, identities, operation):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    source = tmp_path / "vector.S"
    source.write_text(r'''
.macro EXPECT value
    cmp $\value, %rax
    jne fail
.endm
.macro BYTE addr, value
    cmpb $\value, \addr(%rip)
    jne fail
.endm
.globl _start
_start:
    mov 16(%rsp), %rdi; xor %esi, %esi; mov $2, %eax; syscall
    test %eax, %eax; js fail; mov %eax, %r12d
    mov %eax, %edi; mov $32, %eax; syscall
    test %eax, %eax; js fail; mov %eax, %r13d
''' + operation + r'''
    xor %edi, %edi; jmp done
fail:
    mov $1, %edi
done:
    mov $60, %eax; syscall
.bss
.balign 16
vec: .skip 32
a: .skip 16
b: .skip 16
.section .note.GNU-stack,"",@progbits
''', encoding="ascii")
    guest = tmp_path / kind
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", source, "-o", guest],
                   check=True, capture_output=True, timeout=15)
    (tmp_path / "input").write_bytes(b"ABCDEFGHIJKLMNOPQRST")
    other = tmp_path / "other"
    other.write_bytes(b"xy")
    env = _symbolic_env(tmp_path)
    env["EXPECTED_INPUT_IDS"] = identities
    binradar_runtime.SharedMemoryManager(env).assign_random_keys()
    result = subprocess.run([arena_driver, paths.TRACER_BIN, guest, other],
                            env=env, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("read_kind", ["readv", "preadv", "pread64"])
@pytest.mark.parametrize("excess,local", [
    pytest.param(0, False, id="partial-exact-cap"),
    pytest.param(1, False, id="reject-whole-result"),
    pytest.param(1, True, id="local-large-offset"),
])
def test_real_vectored_input_bounds(tmp_path, arena_driver, read_kind, excess, local):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    source = tmp_path / "vector-bounds.S"
    operation = {
        "readv": r'''
    mov %r12d, %edi; lea vec(%rip), %rsi; mov $2, %edx; mov $19, %eax; syscall
''',
        "preadv": r'''
    mov %rax, %r10; xor %r8d, %r8d
    mov %r12d, %edi; lea vec(%rip), %rsi; mov $2, %edx; mov $295, %eax; syscall
''',
        "pread64": r'''
    mov %rax, %r10
    mov %r12d, %edi; lea data(%rip), %rsi; mov $8193, %edx; mov $17, %eax; syscall
''',
    }[read_kind]
    source.write_text(r'''
.globl _start
_start:
    mov 16(%rsp), %rdi; xor %esi, %esi; mov $2, %eax; syscall
    test %eax, %eax; js fail; mov %eax, %r12d
    mov %eax, %edi; mov $-2, %rsi; mov $2, %edx; mov $8, %eax; syscall
    test %rax, %rax; js fail
''' + operation + r'''
    cmp $2, %rax; jne fail
    cmpb $65, data(%rip); jne fail
    cmpb $66, data+1(%rip); jne fail
    xor %edi, %edi; jmp done
fail:
    mov $1, %edi
done:
    mov $60, %eax; syscall
.data
vec: .quad data, 1, data+1, 8192
.bss
data: .skip 8193
.section .note.GNU-stack,"",@progbits
''', encoding="ascii")
    guest = tmp_path / "vector-bounds"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", source, "-o", guest],
                   check=True, capture_output=True, timeout=15)
    env = _symbolic_env(tmp_path)
    status = tmp_path / "collection.json"
    env["SYMBOLIC_COLLECTION_STATUS_FILE"] = str(status)
    if local:
        env["NO_EXTERNAL_SOLVER"] = "1"
    else:
        binradar_runtime.SharedMemoryManager(env).assign_random_keys()
    result = subprocess.run([arena_driver, paths.TRACER_BIN, guest, "bounds", str(excess)],
                            env=env, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr
    if excess and not local:
        assert b"[input-range-error]" in result.stderr
        assert not status.exists()
    else:
        collection = json.loads(status.read_text())
        assert collection["complete"] and collection["queries"] == 2, collection


@pytest.mark.parametrize("backward", [False, True], ids=["forward", "backward"])
@pytest.mark.parametrize("distance,trace", [
    pytest.param(1, False, id="near-shadow-only"),
    pytest.param(65539, False, id="far-shadow-only"),
    pytest.param(65539, True, id="far-byte-observations"),
])
def test_real_sparse_overlap_shadow_dependencies(tmp_path, arena_driver, backward, distance, trace):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    source = tmp_path / "overlap.c"
    source.write_text(r'''
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    const size_t n = 130059;
    unsigned char *mapping = mmap((void *)UINT64_C(0xfffd0000), 0x90000,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (mapping == MAP_FAILED) return 10;
    unsigned char *src = (unsigned char *)UINT64_C(0xfffffffd);
    unsigned char *dst = BACKWARD ? src + DISTANCE : src - DISTANCE;
    unsigned char *stale = BACKWARD ? dst + n - 1 : dst;
    unsigned char *guard = mapping + 0x80000;
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) return 11;
    /* Only four source bytes have shadow. Different source/destination leaf
     * offsets force splits on both sides of the 4-GiB and 64-KiB edges. */
    if (pread(fd, stale, 1, 8) != 1) return 12;
    if (pread(fd, guard, 1, 9) != 1) return 13;
    if (pread(fd, src + 3, 1, 0) != 1) return 14;
    if (pread(fd, src + 65535, 1, 1) != 1) return 15;
    if (pread(fd, src + 65539, 1, 2) != 1) return 16;
    if (pread(fd, src + n - 3, 1, 3) != 1) return 17;
    memmove(dst, src, n);
    if (dst[3] != 'A') return 20;
    if (dst[65535] != 'B') return 21;
    if (dst[65539] != 'C') return 22;
    if (dst[n - 3] != 'D') return 23;
    /* A sparse source byte must clear a pre-existing destination tag. */
    if (*stale != 0) return 24;
    if (*guard != 'J') return 25;
    return 0;
}
''', encoding="ascii")
    guest = tmp_path / "overlap"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin",
                    f"-DBACKWARD={int(backward)}", f"-DDISTANCE={distance}",
                    source, "-o", guest], check=True, capture_output=True, timeout=15)
    table = tmp_path / "overlap.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=15)
    (tmp_path / "input").write_bytes(b"ABCDEFGHIJKLMNOPQRST")
    env = _symbolic_env(tmp_path)
    env.update(EXPECTED_INPUT_IDS="0,1,2,3,9", PLT_INFO_FILE=str(table))
    if trace:
        env["BINRADAR_TRACE_FILE"] = str(tmp_path / "memory.log")
    binradar_runtime.SharedMemoryManager(env).assign_random_keys()
    result = subprocess.run([arena_driver, paths.TRACER_BIN, guest, "unused"],
                            env=env, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr
