"""Atomic hooks: real parallel TCG lowering and bounded production-function cases."""

from pathlib import Path
import re
import shlex
import subprocess

import pytest

from binradar import binradar_runtime, paths
from test_symbolic_isolation import arena_driver, _symbolic_env


SYMBOLIC = Path(__file__).resolve().parents[1] / "tracer" / "tcg" / "symbolic"


def _production_function(source, name):
    """Compile the implementation, not a transcription or a source-text assertion."""
    match = re.search(r"(?m)^static[^;\n]*\b" + re.escape(name)
                      + r"\s*\([^;]*?\)\s*\{", source)
    if match is None:
        raise ValueError(f"missing production function {name}")
    start = match.start()
    end = match.end()
    depth = 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end] + "\n"


@pytest.fixture(scope="module")
def atomic_harness(tmp_path_factory):
    work = tmp_path_factory.mktemp("atomic-functions")
    scalar = (SYMBOLIC / "symbolic.c").read_text()
    x86 = (SYMBOLIC / "symbolic-i386.c").read_text()
    # The arena is intentionally bounded; use the production allocator and its
    # capacity check, with the normal collection-stop transition at exhaustion.
    prefix = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <signal.h>
#include <unistd.h>
#include "symbolic-struct.h"
#undef EXPR_POOL_CAPACITY
#define EXPR_POOL_CAPACITY 512
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
#define tcg_abort() abort()
#define MIN(a,b) ((a) < (b) ? (a) : (b))
#define DEBUG_EXPR_CONSISTENCY 0
#define L1_PAGE_BITS 16
#define L2_PAGE_BITS 16
#define L3_PAGE_BITS 16
#define SHADOW_ADDRESS_LIMIT (UINT64_C(1) << 48)
typedef unsigned TCGMemOp;
enum { MO_8, MO_16, MO_32, MO_64, MO_BE = 8 };
enum { TCG_COND_EQ = 8 };
typedef struct { Expr *entries[1 << 16]; } l3_page_t;
typedef struct { l3_page_t *entries[1 << 16]; } l2_page_t;
typedef struct { l2_page_t *entries[1 << 16]; } l1_page_t;
static struct { l1_page_t table; } s_memory;
static Expr storage[EXPR_POOL_CAPACITY];
Expr *pool = storage, *next_free_expr;
static Expr *last_expr, *s_temps[16];
static bool collecting;
static unsigned concretizations, branches, host_translations;
static Expr *branch_a, *branch_b;
static uintptr_t branch_value_a, branch_value_b;
static void *allocations[32];
static size_t allocation_count;
static uintptr_t guest_base = UINT64_C(0x10000000000);
bool symbolic_collection_active(void) { return collecting; }
static void stop_expression_collection(void)
{
    collecting = false;
    memset(s_temps, 0, sizeof(s_temps));
    last_expr = NULL;
}
static void *g_malloc0(size_t n)
{
    CHECK(allocation_count < 32);
    void *p = calloc(1, n);
    CHECK(p);
    allocations[allocation_count++] = p;
    return p;
}
static void *g2h(uintptr_t addr)
{
    ++host_translations;
    return (void *)(addr + guest_base);
}
/* Intercept only the external observation sinks. Expression creation, range
 * validation, sparse shadow traversal and writes below are production C. */
static void load_concretization(Expr *expr, uintptr_t addr)
{
    CHECK(expr && addr < SHADOW_ADDRESS_LIMIT);
    ++concretizations;
}
static void branch_helper_internal(uintptr_t a, uintptr_t b, unsigned cond,
                                    Expr *ea, Expr *eb, unsigned width,
                                    uintptr_t pc, uintptr_t target)
{
    CHECK(cond == TCG_COND_EQ && (width == 0 || width == 4));
    CHECK(pc == 0x401000 && target == 0x401002);
    ++branches;
    branch_a = ea; branch_b = eb;
    branch_value_a = a; branch_value_b = b;
}
'''
    functions = "\n".join(_production_function(scalar, name) for name in [
        "shadow_range_valid", "check_pool_expr_capacity", "new_expr",
        "get_expr_addr", "symbolic_read_exprs", "normalize_store_expr",
        "symbolic_store_expr",
    ])
    functions += "\n".join(_production_function(x86, name) for name in [
        "build_concat_expr", "atomic_fetch_op", "cmpxchg_handler", "xchg_handler",
    ])
    cases = r'''
static void reset(void)
{
    for (size_t i = 0; i < allocation_count; ++i) free(allocations[i]);
    allocation_count = 0;
    memset(&s_memory, 0, sizeof(s_memory));
    memset(storage, 0, sizeof(storage));
    memset(s_temps, 0, sizeof(s_temps));
    next_free_expr = pool; last_expr = NULL; collecting = true;
    concretizations = branches = host_translations = 0;
    branch_a = branch_b = NULL;
}
static Expr *input(unsigned id)
{
    Expr *e = new_expr(); CHECK(e);
    e->opkind = IS_SYMBOLIC; e->op1 = EXPR_CONST_OP(id);
    return e;
}
static Expr *tag(uintptr_t addr)
{
    Expr **p = get_expr_addr(addr, 1, 0, NULL);
    return p ? *p : NULL;
}
static void set_tag(uintptr_t addr, Expr *expr)
{
    *get_expr_addr(addr, 1, 1, NULL) = expr;
}
static uint64_t mask(unsigned bits)
{
    CHECK(bits && bits <= 64);
    return bits == 64 ? UINT64_MAX : (UINT64_C(1) << bits) - 1;
}
typedef struct { uint64_t value; unsigned bits; } Value;
static Value evaluate(Expr *e, bool constant, const uint8_t values[64], unsigned depth)
{
    if (constant) return (Value){ CONST(e), 8 };
    CHECK(e >= pool && e < next_free_expr && depth < 128);
    if (e->opkind == IS_SYMBOLIC) {
        CHECK(CONST(e->op1) < 64);
        return (Value){ values[CONST(e->op1)], 8 };
    }
    if (e->opkind == IS_CONST) return (Value){ CONST(e->op1), 8 };
    Value a = evaluate(e->op1, e->op1_is_const, values, depth + 1);
    switch (e->opkind) {
    case EXTRACT8:
        return (Value){ (a.value >> (8 * CONST(e->op2))) & 255, 8 };
    case ZEXT:
        return (Value){ a.value & mask(CONST(e->op2)), 64 };
    case CONCAT8L: {
        Value b = evaluate(e->op2, e->op2_is_const, values, depth + 1);
        CHECK(b.bits < 64);
        return (Value){ ((a.value & 255) << b.bits) | b.value, b.bits + 8 };
    }
    case CONCAT8R: {
        Value b = evaluate(e->op2, e->op2_is_const, values, depth + 1);
        CHECK(a.bits < 64);
        return (Value){ (a.value << 8) | (b.value & 255), a.bits + 8 };
    }
    case ADD: {
        Value b = evaluate(e->op2, e->op2_is_const, values, depth + 1);
        unsigned bits = 8 * CONST(e->op3);
        return (Value){ (a.value + b.value) & mask(bits), bits };
    }
    default:
        fprintf(stderr, "unsupported harness expression: %u\n", e->opkind);
        exit(1);
    }
}
static uint64_t packed(unsigned op, unsigned width, unsigned out)
{
    uint64_t info = width;
    if (op == 1 || op == 2) info = ADD | ((op == 2) << 8) | (width << 12);
    if (op >= 3) info = width | (3 << 4);
    return PACK_3(PACK_2(PACK_1(PACK_0(0, out), 1), 2), info);
}
static void invoke(unsigned op, unsigned width, unsigned out, uintptr_t addr,
                    uint64_t expected)
{
    uint64_t p = packed(op, width, out);
    if (op == 0) xchg_handler(p, addr);
    else if (op <= 2) atomic_fetch_op(p, addr, expected);
    else cmpxchg_handler(p, addr, expected, 0x401000, 0x401002);
}
static uint64_t old_value(unsigned width, unsigned tags, const uint8_t values[64])
{
    uint64_t result = 0;
    for (unsigned i = 0; i < width; ++i) {
        bool symbolic = tags == 3 || tags == (i < width / 2 ? 1 : 2);
        result |= (uint64_t)(symbolic ? values[i] : (i == 0 ? 0x51 : 0)) << (8 * i);
    }
    return result;
}
/* op: xchg, fetch-old, fetch-new, cmp-equal, cmp-unequal.
 * tags: absent, head-only, tail-only (absent first subtree), both. */
static void crossing(uintptr_t edge, unsigned width, unsigned op, unsigned tags,
                       unsigned out, bool clear, bool deposit)
{
    reset();
    uintptr_t addr = edge - width / 2;
    uint64_t concrete = 0x51;
    memcpy((void *)(addr + guest_base), &concrete, width);
    uint8_t values[64] = {0}; values[0] = 0x51; values[16] = 0xa3;
    values[40] = op == 4 ? 0x52 : 0x51;
    for (unsigned i = 0; i < width; ++i)
        if (tags == 3 || tags == (i < width / 2 ? 1 : 2))
            set_tag(addr + i, input(i));
    Expr *left = NULL, *right = NULL;
    if (tags & 1) { left = input(32); set_tag(addr - 1, left); }
    if (tags & 2) { right = input(33); set_tag(addr + width, right); }
    Expr *replacement = clear ? NULL : input(16);
    /* A concrete low-field replacement must not retain its symbolic upper
     * register, and matching symbolic deposits must unwrap on both leaves. */
    if (deposit) {
        Expr *e = new_expr(); CHECK(e);
        e->opkind = DEPOSIT; e->op1 = input(34);
        SET_EXPR_OP(e->op2, e->op2_is_const, replacement, 0xa3);
        SET_EXPR_CONST_OP(e->op3, e->op3_is_const, (width * 8) << 16);
        replacement = e;
    }
    s_temps[1] = input(41);
    s_temps[2] = op >= 3 ? input(40) : replacement;
    s_temps[3] = replacement;
    Expr *expected_b = s_temps[2], *expected_c = s_temps[3];
    Expr *before[8];
    size_t allocations_before = allocation_count;
    symbolic_read_exprs(addr, width, before);
    CHECK(allocation_count == allocations_before);
    uint64_t operand = op >= 3 ? values[40] : 0xa3;
    invoke(op, width, out, addr, operand);
    CHECK(collecting && concretizations == 1 && host_translations == 1);
    CHECK(branches == (op >= 3));
    if (op >= 3) {
        CHECK(branch_b == expected_b && branch_value_a == 0x51);
        CHECK(branch_value_b == operand);
    }
    if (out != 2) CHECK(s_temps[2] == expected_b);
    if (out != 3) CHECK(s_temps[3] == expected_c);
    CHECK(tag(addr - 1) == left && tag(addr + width) == right);
    if (clear || op == 4) CHECK(allocation_count == allocations_before);
    if (clear && op != 4 && op != 1 && op != 2)
        for (unsigned i = 0; i < width; ++i) CHECK(tag(addr + i) == NULL);
    if (op == 4)
        for (unsigned i = 0; i < width; ++i) CHECK(tag(addr + i) == before[i]);

    const uint8_t probes[] = {0, 0x7f, 0x80, 0xff};
    for (unsigned id = 0; id < 64; ++id) {
        uint8_t original = values[id];
        for (unsigned probe = 0; probe < sizeof(probes); ++probe) {
            values[id] = probes[probe];
            uint64_t old = old_value(width, tags, values);
            uint64_t replacement_value = clear ? 0xa3 : values[16];
            uint64_t updated = op == 4 ? old : op == 1 || op == 2
                ? (old + replacement_value) & mask(width * 8) : replacement_value;
            uint64_t result = op == 2 ? updated : old;
            if (s_temps[out])
                CHECK(evaluate(s_temps[out], false, values, 0).value == result);
            else CHECK(tags == 0 && op != 2);
            uint64_t stored = 0;
            for (unsigned i = 0; i < width; ++i) {
                Expr *e = tag(addr + i);
                uint64_t byte = e ? evaluate(e, false, values, 0).value :
                    ((op == 4 ? concrete : op == 1 || op == 2
                        ? concrete + 0xa3 : 0xa3) >> (8 * i)) & 255;
                stored |= (byte & 255) << (8 * i);
            }
            CHECK(stored == updated);
        }
        values[id] = original;
    }
}
static void run_crossing(void)
{
    const uintptr_t edges[] = { UINT64_C(0x2000010000), UINT64_C(0x2100000000) };
    for (unsigned b = 0; b < 2; ++b) {
        void *mapping = mmap((void *)(edges[b] - 4096 + guest_base), 8192,
            PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        CHECK(mapping == (void *)(edges[b] - 4096 + guest_base));
        for (unsigned width = 4; width <= 8; width += 4)
            for (unsigned op = 0; op < 5; ++op)
                for (unsigned tags = 0; tags < 4; ++tags)
                    for (unsigned out = 0; out < 4; ++out) {
                        crossing(edges[b], width, op, tags, out, false, false);
                        if (op == 0 || op >= 3) {
                            crossing(edges[b], width, op, tags, out, true, false);
                            crossing(edges[b], width, op, tags, out, true, true);
                            crossing(edges[b], width, op, tags, out, false, true);
                        }
                    }
        CHECK(munmap(mapping, 8192) == 0);
    }
}
static void native_fault(unsigned op, unsigned width, uintptr_t addr)
{
    pid_t pid = fork(); CHECK(pid >= 0);
    if (!pid) {
        void *p = (void *)(addr + guest_base);
        uint64_t value = 0xa3, expected = 0x51;
        if (width == 8) {
            if (op == 0) __asm__ volatile("xchgq %0,(%1)" : "+r"(value) : "r"(p) : "memory");
            else if (op <= 2) __asm__ volatile("lock xaddq %0,(%1)" : "+r"(value) : "r"(p) : "memory", "cc");
            else __asm__ volatile("lock cmpxchgq %2,(%1)" : "+a"(expected) : "r"(p), "r"(value) : "memory", "cc");
        } else {
            uint32_t v = value, e = expected;
            if (op == 0) __asm__ volatile("xchgl %0,(%1)" : "+r"(v) : "r"(p) : "memory");
            else if (op <= 2) __asm__ volatile("lock xaddl %0,(%1)" : "+r"(v) : "r"(p) : "memory", "cc");
            else __asm__ volatile("lock cmpxchgl %2,(%1)" : "+a"(e) : "r"(p), "r"(v) : "memory", "cc");
        }
        _exit(9);
    }
    int status; CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && (WTERMSIG(status) == SIGSEGV || WTERMSIG(status) == SIGBUS));
}
static void rejected(unsigned op, unsigned width, uintptr_t addr, bool outside)
{
    reset();
    Expr *sentinel = input(0);
    uintptr_t low = addr & (SHADOW_ADDRESS_LIMIT - 1);
    set_tag(low, sentinel);
    s_temps[0] = input(1); s_temps[1] = input(2);
    s_temps[2] = input(3); s_temps[3] = input(4);
    size_t used = next_free_expr - pool, allocated = allocation_count;
    invoke(op, width, 0, addr, 0x51);
    CHECK(!s_temps[0] && tag(low) == sentinel);
    CHECK(next_free_expr == pool + used && allocation_count == allocated);
    CHECK(!branches && !concretizations);
    CHECK(host_translations == (outside ? 0 : 1));
    if (outside) {
        size_t overflow = 123;
        CHECK(get_expr_addr(addr, width, 0, &overflow) == NULL && overflow == 0);
    }
    native_fault(op, width, addr);
}
static void run_faults(void)
{
    const uintptr_t bad[] = { UINT64_C(0x1000000000000),
        UINT64_C(0x3ff00348000225e), UINT64_C(0xffff800000000000) };
    for (unsigned width = 4; width <= 8; width += 4)
        for (unsigned op = 0; op < 5; ++op)
            for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
                rejected(op, width, bad[i], true);
    uintptr_t edge = UINT64_C(0x2200010000);
    void *mapping = mmap((void *)(edge - 4096 + guest_base), 8192,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    CHECK(mapping == (void *)(edge - 4096 + guest_base));
    CHECK(mprotect((void *)(edge + guest_base), 4096, PROT_NONE) == 0);
    for (unsigned width = 4; width <= 8; width += 4)
        for (unsigned op = 0; op < 5; ++op)
            rejected(op, width, edge - width / 2, false);
    CHECK(munmap((void *)(edge + guest_base), 4096) == 0);
    for (unsigned width = 4; width <= 8; width += 4)
        for (unsigned op = 0; op < 5; ++op)
            rejected(op, width, edge - width / 2, false);
    CHECK(munmap(mapping, 4096) == 0);
}
static void run_capacity(void)
{
    uintptr_t edge = UINT64_C(0x2300000000), addr = edge - 4;
    void *mapping = mmap((void *)(edge - 4096 + guest_base), 8192,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    CHECK(mapping == (void *)(edge - 4096 + guest_base));
    for (unsigned op = 0; op < 5; ++op)
        for (unsigned extra = 0; extra < 24; ++extra) {
            reset();
            uint64_t concrete = 0x51;
            memcpy((void *)(addr + guest_base), &concrete, 8);
            for (unsigned i = 0; i < 8; ++i) set_tag(addr + i, input(i));
            s_temps[1] = input(41); s_temps[2] = input(16); s_temps[3] = input(17);
            /* Leave exactly extra real arena slots, without changing the
             * production capacity check or fabricating a successful allocation. */
            next_free_expr = pool + EXPR_POOL_CAPACITY - extra;
            invoke(op, 8, 2, addr, op == 4 ? 0x52 : 0x51);
            CHECK(next_free_expr <= pool + EXPR_POOL_CAPACITY);
            if (extra == 0) CHECK(!collecting && !s_temps[2]);
            uint8_t values[64] = {0};
            if (s_temps[2]) (void)evaluate(s_temps[2], false, values, 0);
            for (unsigned i = 0; i < 8; ++i)
                if (tag(addr + i)) (void)evaluate(tag(addr + i), false, values, 0);
        }
    CHECK(munmap(mapping, 8192) == 0);
}
int main(int argc, char **argv)
{
    const struct rlimit no_core = {0, 0};
    CHECK(setrlimit(RLIMIT_CORE, &no_core) == 0);
    CHECK(argc == 2);
    if (!strcmp(argv[1], "crossing")) run_crossing();
    else if (!strcmp(argv[1], "faults")) run_faults();
    else { CHECK(!strcmp(argv[1], "capacity")); run_capacity(); }
    reset();
    return 0;
}
'''
    source = work / "atomic.c"
    source.write_text(prefix + functions + cases, encoding="ascii")
    binary = work / "atomic"
    compiled = subprocess.run(["cc", "-std=gnu11", "-O1", "-g", "-I", SYMBOLIC,
                               source, "-o", binary], capture_output=True, timeout=15)
    assert compiled.returncode == 0, compiled.stderr.decode()
    return binary


@pytest.mark.parametrize("case", ["crossing", "faults", "capacity"])
def test_production_atomic_functions(atomic_harness, case):
    result = subprocess.run([atomic_harness, case], capture_output=True, timeout=8)
    assert result.returncode == 0, result.stderr


_PARALLEL_START = r'''
.text
.globl _start
_start:
    mov %rsp, %r14
    /* CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|PARENT_SETTID|CHILD_CLEARTID */
    mov $0x350f00, %edi
    lea child_stack_end(%rip), %rsi
    lea child_tid(%rip), %rdx; mov %rdx, %r10; xor %r8d, %r8d
    mov $56, %eax; syscall
    test %rax, %rax; js fail; jz child
    /* CLONE_VM enables parallel helpers. Join the child before opening input
     * so this tests that lowering, not concurrent symbolic-state mutation. */
join_child:
    mov child_tid(%rip), %edx; test %edx, %edx; jz child_done
    lea child_tid(%rip), %rdi; xor %esi, %esi; xor %r10d, %r10d
    mov $202, %eax; syscall
    jmp join_child
child_done:
    mov 16(%r14), %rdi; xor %esi, %esi; mov $2, %eax; syscall
    test %eax, %eax; js fail; mov %eax, %r12d
    mov %eax, %edi; lea data(%rip), %rsi; mov $64, %edx
    xor %eax, %eax; syscall
    cmp $64, %eax; jne fail
'''
_PARALLEL_END = r'''
    xor %edi, %edi; jmp done
fail:
    mov $1, %edi
done:
    mov $231, %eax; syscall
child:
    xor %edi, %edi; mov $60, %eax; syscall
.bss
.balign 16
data: .skip 64
child_tid: .skip 4
.balign 16
child_stack: .skip 65536
child_stack_end:
.section .note.GNU-stack,"",@progbits
'''


def _compile_guest(tmp_path, code):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    source = tmp_path / "atomic.S"
    source.write_text(_PARALLEL_START + code + _PARALLEL_END, encoding="ascii")
    guest = tmp_path / "atomic-guest"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", source, "-o", guest],
                   check=True, capture_output=True, timeout=15)
    (tmp_path / "input").write_bytes(bytes([0x51, 0xa3, 0x7b, 0x66]) + bytes(60))
    return guest


def _trace_ir(tmp_path, guest, arena_driver, identities=None):
    ir = tmp_path / "atomic.ir"
    env = _symbolic_env(tmp_path)
    if identities is None:
        env["NO_EXTERNAL_SOLVER"] = "1"
        command = [paths.TRACER_BIN, "-symbolic", "-d", "page,op", "-D", ir,
                   guest, tmp_path / "input"]
    else:
        env["EXPECTED_INPUT_IDS"] = ",".join(map(str, identities))
        binradar_runtime.SharedMemoryManager(env).assign_random_keys()
        # arena_driver fixes -d page. Preserve its actual shared-arena query
        # checks, adding op logging rather than replacing the consumer.
        wrapper = tmp_path / "tracer-with-ir"
        wrapper.write_text("#!/bin/sh\nshift 3\nexec " + shlex.quote(str(paths.TRACER_BIN))
                           + " -symbolic -d page,op -D " + shlex.quote(str(ir))
                           + ' "$@"\n', encoding="ascii")
        wrapper.chmod(0o700)
        command = [arena_driver, wrapper, guest, "unused"]
    result = subprocess.run(command, env=env, capture_output=True, timeout=12)
    (tmp_path / "tracer.stderr").write_bytes(result.stderr)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    return ir.read_text()


@pytest.mark.parametrize("width", [4, 8])
@pytest.mark.parametrize("boundary", ["aligned", "64kib", "4gib"])
@pytest.mark.parametrize("tags", ["head", "tail"])
def test_real_parallel_atomic_helpers(tmp_path, arena_driver, width, boundary, tags):
    """IR proves helper entry; crossing shadow/DAG semantics also run natively.

    An unaligned parallel helper exits to exclusive scalar lowering after our
    hook. Do not mistake that fallback for standalone atomic-hook coverage.
    """
    edge = {"aligned": 0x2000001000, "64kib": 0x2000010000,
            "4gib": 0x2100000000}[boundary]
    address = edge if boundary == "aligned" else edge - width // 2
    lane = 0 if tags == "head" else width - 1
    old = 0x51 << (8 * lane)
    suffix, reg, load = ("l", "%r8d", "%eax") if width == 4 else ("q", "%r8", "%rax")
    identities = []
    code = [f'''
    movabs ${edge - 4096}, %rdi
    mov $8192, %esi; mov $3, %edx; mov $0x32, %r10d
    mov $-1, %r8; xor %r9d, %r9d; mov $9, %eax; syscall
    cmp %rdi, %rax; jne fail
    movabs ${address}, %rbx
''']
    for kind in ["xchg", "xchg-clear", "fetch-old", "fetch-new",
                 "cmp-equal", "cmp-unequal", "cmp-clear"]:
        # pread tags only one side. The first tail-only case starts with an
        # absent head leaf/subtree; reads must not allocate that missing side.
        code.append(f'''
    mov{suffix} $0, (%rbx)
    mov %r12d, %edi; lea {lane}(%rbx), %rsi; mov $1, %edx
    xor %r10d, %r10d; mov $17, %eax; syscall
    cmp $1, %eax; jne fail
''')
        neighbor, neighbor_id = (-1, 2) if tags == "head" else (width, 3)
        code.append(f'''
    movzbl data+{neighbor_id}(%rip), %eax
    movb %al, {neighbor}(%rbx)
''')
        if kind.startswith("fetch"):
            code.append(f"    mov $7, {reg}; lock xadd{suffix} {reg}, (%rbx)\n")
            if kind == "fetch-new":
                code.append(f"    add $7, {reg}\n")
            expected_result = old + (7 if kind == "fetch-new" else 0)
            expected_memory = old + 7
            result_id, memory_id = 0, 0
        else:
            clear = kind.endswith("clear")
            code.append("    mov $163, %r8d\n" if clear else
                        "    movzbl data+1(%rip), %r8d\n")
            if kind.startswith("cmp"):
                code.append(f"    movabs ${old ^ (kind == 'cmp-unequal')}, %rax\n")
                code.append(f"    lock cmpxchg{suffix} {reg}, (%rbx)\n")
                identities.append(0)  # the atomic's equality observation
                code.append("    mov %rax, %r8\n")
            else:
                code.append(f"    xchg{suffix} {reg}, (%rbx)\n")
            expected_result = old
            expected_memory = old if kind == "cmp-unequal" else 0xa3
            result_id = 0
            memory_id = 0 if kind == "cmp-unequal" else None if clear else 1
        code.append(f'''
    mov %r8, %rax; movabs ${expected_result}, %r11
    cmp %r11, %rax; jne fail
    mov{suffix} (%rbx), {load}; movabs ${expected_memory}, %r11
    cmp %r11, %rax; jne fail
    cmpb ${0x7b if neighbor_id == 2 else 0x66}, {neighbor}(%rbx); jne fail
''')
        identities.append(result_id)
        if memory_id is not None:
            identities.append(memory_id)
        identities.append(neighbor_id)
    guest = _compile_guest(tmp_path, "".join(code))
    # Exclusive scalar retry can produce another observation for the same
    # instruction. Exact hook-only DAG dependencies are checked by the native
    # harness; the aligned path has no retry and consumes exact input identities.
    ir = _trace_ir(tmp_path, guest, arena_driver,
                   identities if boundary == "aligned" else None)
    for name in [f"atomic_xchg{suffix}_le", f"atomic_fetch_add{suffix}_le",
                 f"atomic_cmpxchg{suffix}_le"]:
        assert re.search(r"\bcall\b[^\n]*\b" + name + r"\b", ir), name


@pytest.mark.parametrize("width", [4, 8])
@pytest.mark.parametrize("kind", ["xchg", "fetch", "cmp"])
def test_real_parallel_atomic_faults(tmp_path, arena_driver, width, kind):
    """Guest SIGSEGV handling must survive every rejected/sampling-failed hook."""
    suffix, reg = ("l", "%r8d") if width == 4 else ("q", "%r8")
    edge = 0x2200010000
    low = 0x348000225e
    code = [f'''
    /* Install a guest SA_SIGINFO handler and restorer. */
    sub $32, %rsp
    lea handler(%rip), %rax; mov %rax, (%rsp)
    movq $0x04000004, 8(%rsp)
    lea restorer(%rip), %rax; mov %rax, 16(%rsp)
    movq $0, 24(%rsp)
    mov $11, %edi; mov %rsp, %rsi; xor %edx, %edx
    mov $8, %r10d; mov $13, %eax; syscall
    test %rax, %rax; jne fail
    movabs ${low & -4096}, %rdi
    mov $4096, %esi; mov $3, %edx; mov $0x32, %r10d
    mov $-1, %r8; xor %r9d, %r9d; mov $9, %eax; syscall
    cmp %rdi, %rax; jne fail
    movabs ${low}, %rbx
    movzbl data(%rip), %eax; movb %al, (%rbx)
    movabs ${edge - 4096}, %rdi
    mov $8192, %esi; mov $3, %edx; mov $0x32, %r10d
    mov $-1, %r8; xor %r9d, %r9d; mov $9, %eax; syscall
    cmp %rdi, %rax; jne fail
    movabs ${edge}, %rdi; mov $4096, %esi; xor %edx, %edx
    mov $10, %eax; syscall; test %rax, %rax; jne fail
''']
    addresses = [0x1000000000000, 0x3ff00348000225e, 0xffff800000000000,
                 edge - width // 2]
    for index, address in enumerate(addresses + [edge - width // 2]):
        if index == len(addresses):
            code.append(f'''
    movabs ${edge}, %rdi; mov $4096, %esi; mov $11, %eax
    syscall; test %rax, %rax; jne fail
''')
        code.append(f'''
    lea resume{index}(%rip), %rax; mov %rax, recovery(%rip)
    movabs ${address}, %rbx
    movzbl data+1(%rip), %r8d
    mov $81, %eax
''')
        instruction = {"xchg": f"xchg{suffix} {reg}, (%rbx)",
                       "fetch": f"lock xadd{suffix} {reg}, (%rbx)",
                       "cmp": f"lock cmpxchg{suffix} {reg}, (%rbx)"}[kind]
        code.append(f"    {instruction}\n    jmp fail\nresume{index}:\n")
        code.append(f'''
    movabs ${low}, %rbx
    cmpb $81, (%rbx); jne fail
''')
    code.append(r'''
    jmp fault_tests_done
handler:
    mov recovery(%rip), %rax
    mov %rax, 168(%rdx)        /* x86-64 ucontext REG_RIP */
    ret
restorer:
    mov $15, %eax; syscall
.bss
.balign 8
recovery: .skip 8
.text
fault_tests_done:
''')
    guest = _compile_guest(tmp_path, "".join(code))
    # Exact identity checks ensure neither excluded high address aliases the
    # mapped low shadow nor a failed partial sample fabricates branch evidence.
    ir = _trace_ir(tmp_path, guest, arena_driver, [0] * 5)
    name = {"xchg": "xchg", "fetch": "fetch_add", "cmp": "cmpxchg"}[kind]
    assert re.search(r"\bcall\b[^\n]*\batomic_" + name + suffix + r"_le\b", ir)
