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
#include <fcntl.h>
#include <sys/shm.h>
#include <sys/wait.h>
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
    CHECK(symbolic_transport_wait_ready(&t));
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

static int ids[2] = {-1, -1};
static void cleanup(void)
{
    for (int i = 0; i < 2; ++i)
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
