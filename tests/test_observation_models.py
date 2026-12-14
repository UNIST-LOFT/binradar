"""Harmless native libc calls, their real returns, and consumer slices."""

import os
from pathlib import Path
import subprocess

import pytest

from binradar import paths
from binradar.observation_analysis import plan_observations
from binradar.plan_observations import _read_trace


@pytest.fixture(scope="module")
def model_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-models")
    # A real interposer deliberately performs nested calls with different
    # counts/addresses.  The outer memcpy must retain its own saved arguments.
    interposer = work / "nested.c"
    interposer.write_text(r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>
void *memcpy(void *dst, const void *src, size_t n) {
    if (n) {
        memmove(dst, src, 1);
        if (n > 1) memmove((char *)dst + 1, (const char *)src + 1, n - 1);
    }
    return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d = dst;
    const unsigned char *s = src;
    if (n == 16 && (uintptr_t)d == (uintptr_t)s + 8) {
        /* Each inner copy is nonoverlapping, but the first changes bytes
         * in the outer source.  Reapplying its shadow after these nested
         * summaries would incorrectly initialize the uninitialized tail. */
        memcpy(d + 8, s + 8, 8);
        memcpy(d, s, 8);
    } else if ((uintptr_t)d > (uintptr_t)s) {
        for (size_t i = n; i; --i) d[i - 1] = s[i - 1];
    } else {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    }
    return dst;
}
''', encoding="ascii")
    subprocess.run(["cc", "-O0", "-fPIC", "-shared", "-fno-builtin",
                    str(interposer), "-o", str(work / "libnested.so")],
                   check=True, capture_output=True, timeout=20)
    source = work / "models.c"
    source.write_text(r'''
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
extern void capture(unsigned char *, unsigned char *, unsigned char *, int, size_t);
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int op = 0;
    for (const char *p = argv[1]; *p; ++p) op = op * 10 + *p - '0';
    int normal = argc > 2;
    unsigned char *a = malloc(64), *b = malloc(64), *d = malloc(64);
    if (!a || !b || !d) return 2;
    for (int i = 0; i < 8; ++i) a[i] = 0;
    for (int i = 0; i < 64; ++i) b[i] = d[i] = 0;
    a[0] = normal;
    size_t n = 4;
    if (op == 15 || op == 39) {
        a = calloc(1, (1u << 20) + 2);
        if (!a) return 2;
        memset(a, 'a', (1u << 20) + 1);
    }
    if (op == 16 || (op >= 24 && op <= 30)) a[0] += '0';
    if (op == 31) {
        printf("warmup%n", (int *)b);
        a[0] = '0' + atoi(normal ? "1" : "0");
    }
    if (op == 32) {
        a = calloc(1, (1u << 20) + 2);
        if (!a) return 2;
        memset(a, '0', (1u << 20) + 1);
    }
    if (op == 33) { a[0] = '1'; a[1] = 'x'; }
    if (op == 34) { a[0] = '0'; a[1] = 'x'; a[2] = '1'; a[3] = 'q'; }
    if (op == 35) a[0] = '1';
    if (op == 36) { a[0] = ' '; a[1] = '+'; a[2] = '1'; a[3] = 'q'; }
    if (op == 18) b[8] = normal ? 4 : 1;
    /* Resolve both real interposer targets before capture: their nested
     * calls use PLT stubs belonging to a different ELF image. */
    memmove(d + 8, b, 4);
    memcpy(d + 8, b, 4);
    capture(a, b, d, op, n);
    return 3;
}
__asm__(
".text\n"
".globl capture, patch_site, fault_site\n"
"capture: push %rbx\n"
"push %r12\n"
"push %r13\n"
"push %r14\n"
"push %r15\n"
"mov %rdi,%r12\n"
"mov %rsi,%r13\n"
"mov %rdx,%r14\n"
"mov %ecx,%ebx\n"
"mov %r8,%r15\n"
"patch_site: nop\n"
"mov %r12,%rdi\n"
"cmp $0,%ebx; je 10f\n"
"cmp $1,%ebx; je 11f\n"
"cmp $2,%ebx; je 12f\n"
"cmp $3,%ebx; je 13f\n"
"cmp $4,%ebx; je 14f\n"
"cmp $5,%ebx; je 15f\n"
"cmp $6,%ebx; je 16f\n"
"cmp $7,%ebx; je 17f\n"
"cmp $8,%ebx; je 18f\n"
"cmp $9,%ebx; je 19f\n"
"cmp $10,%ebx; je 20f\n"
"cmp $11,%ebx; je 21f\n"
"cmp $12,%ebx; je 22f\n"
"cmp $13,%ebx; je 40f\n"
"cmp $14,%ebx; je 24f\n"
"cmp $15,%ebx; je 10f\n"
"cmp $16,%ebx; je 26f\n"
"cmp $18,%ebx; je 28f\n"
"cmp $19,%ebx; je 27f\n"
"cmp $20,%ebx; je 31f\n"
"cmp $21,%ebx; je 32f\n"
"cmp $22,%ebx; je 33f\n"
"cmp $23,%ebx; je 34f\n"
"cmp $24,%ebx; je 41f\n"
"cmp $25,%ebx; je 42f\n"
"cmp $26,%ebx; je 43f\n"
"cmp $27,%ebx; je 44f\n"
"cmp $28,%ebx; je 45f\n"
"cmp $29,%ebx; je 46f\n"
"cmp $30,%ebx; je 47f\n"
"cmp $31,%ebx; je 48f\n"
"cmp $32,%ebx; je 41f\n"
"cmp $33,%ebx; je 26f\n"
"cmp $34,%ebx; je 49f\n"
"cmp $35,%ebx; je 50f\n"
"cmp $36,%ebx; je 26f\n"
"cmp $37,%ebx; je 51f\n"
"cmp $38,%ebx; je 52f\n"
"cmp $39,%ebx; je 10f\n"
"cmp $40,%ebx; je 53f\n"
"ud2\n"
"10: call strlen@PLT; jmp 30f\n"
"11: mov %r15,%rsi; call strnlen@PLT; jmp 30f\n"
"12: mov %r13,%rsi; call strcmp@PLT; jmp 30f\n"
"13: mov %r13,%rsi; mov %r15,%rdx; call strncmp@PLT; jmp 30f\n"
"14: mov %r13,%rsi; mov %r15,%rdx; call memcmp@PLT; jmp 30f\n"
"15: mov $1,%esi; mov %r15,%rdx; call memchr@PLT; jmp 30f\n"
"16: mov %r14,%rdi; mov %r12,%rsi; mov %r15,%rdx; call memcpy@PLT; jmp 29f\n"
"17: lea 1(%r12),%rdi; mov %r12,%rsi; mov %r15,%rdx; call memmove@PLT; jmp 29f\n"
"18: movzbl (%r12),%esi; mov %r14,%rdi; mov %r15,%rdx; call memset@PLT; jmp 29f\n"
"19: mov %r14,%rdi; mov %r12,%rsi; call strcpy@PLT; jmp 29f\n"
"20: mov %r14,%rdi; mov %r12,%rsi; mov %r15,%rdx; call strncpy@PLT; jmp 29f\n"
"21: mov $128,%esi; call realloc@PLT; jmp 29f\n"
"22: lea 16(%r14),%rdi; lea 16(%r12),%rsi; mov $4,%edx; call memcpy@PLT\n"
"mov $13,%ebx; jmp patch_site\n"
"24: mov $32,%esi; call realloc@PLT; jmp 29f\n"
"26: mov %r13,%rsi; mov $10,%edx; call strtol@PLT; jmp 30f\n"
"27: lea 8(%r12),%rdi; mov %r12,%rsi; mov $16,%edx; call memmove@PLT\n"
"mov $13,%ebx; jmp patch_site\n"
"28: movzbl 8(%r13),%r15d; jmp 16b\n"
"29: movzbl (%rax),%eax\n"
"30: cmp $39,%ebx; je 56f\n"
"cmp $40,%ebx; je 57f\n"
"mov %eax,%ecx\n"
"mov $42,%eax\n"
"xor %edx,%edx\n"
"fault_site: div %ecx\n"
"40: xor %edi,%edi; mov $60,%eax; syscall\n"
"31: mov $1,%edi; xor %esi,%esi; call strnlen@PLT; jmp 30b\n"
"32: mov $1,%edi; mov $2,%esi; xor %edx,%edx; call memcmp@PLT; jmp 30b\n"
"33: mov $1,%edi; xor %esi,%esi; xor %edx,%edx; call memchr@PLT; jmp 30b\n"
"34: mov %r14,%rdi; mov $1,%esi; xor %edx,%edx; call strncpy@PLT; jmp 29b\n"
"41: call atoi@PLT; jmp 30b\n"
"42: call atol@PLT; jmp 30b\n"
"43: call atoll@PLT; jmp 30b\n"
"44: mov %r13,%rsi; mov $10,%edx; call strtoll@PLT; jmp 30b\n"
"45: mov %r13,%rsi; mov $10,%edx; call strtoul@PLT; jmp 30b\n"
"46: mov %r13,%rsi; mov $10,%edx; call strtoull@PLT; jmp 30b\n"
"47: mov %r12,%rsi; mov $10,%edx; call strtol@PLT; jmp 30b\n"
"48: lea output_format(%rip),%rdi; lea 4(%r13),%rsi; xor %eax,%eax\n"
"call printf@PLT; mov %r12,%rdi; call atoi@PLT; jmp 30b\n"
"49: mov %r13,%rsi; xor %edx,%edx; call strtol@PLT; jmp 30b\n"
"50: mov %r13,%rsi; mov $1,%edx; call strtol@PLT; jmp 30b\n"
"51: mov $1,%edi; mov $2,%esi; xor %edx,%edx; call strncmp@PLT; jmp 30b\n"
"52: mov $1,%edi; call strlen@PLT; jmp 30b\n"
"53: mov $1,%edi; mov $2,%esi; xor %edx,%edx; call strncmp@PLT; jmp 30b\n"
"56: cmp $1048577,%eax; jne 55f; jmp 54f\n"
"57: test %eax,%eax; jne 55f\n"
".globl post_scan_scalar\n"
"54: post_scan_scalar: mov 64(%r13),%eax\n"
"xor %edi,%edi; mov $60,%eax; syscall\n"
"55: mov $77,%edi; mov $60,%eax; syscall\n"
".section .rodata\n"
"output_format: .asciz \"abc%n\"\n"
".text\n"
);
''', encoding="ascii")
    guest = work / "models"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin",
                    str(source), "-L", str(work), "-lnested", "-Wl,-rpath,$ORIGIN",
                    "-o", str(guest)], check=True, capture_output=True, timeout=20)
    table = work / "models.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.run(["nm", "-n", str(guest)], check=True,
                            capture_output=True, text=True, timeout=5).stdout
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


@pytest.fixture(scope="module")
def stdio_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-stdio")
    source = work / "stdio.c"
    source.write_text(r'''
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
extern void capture(FILE *, unsigned char *, unsigned char *, int);
int main(int argc, char **argv) {
    int op = atoi(argv[1]), normal = argc > 2;
    FILE *f = tmpfile();
    unsigned char *dst = malloc(64), *buffer = malloc(64);
    if (!f || !dst || !buffer) return 2;
    for (int i = 0; i < 64; ++i) dst[i] = buffer[i] = 0;
    int buffered = op < 10 && !(op & 1);
    if (op < 11) {
        if (buffered) fputc('x', f);
        fputc(normal ? '1' : '0', f);
        fputc('\n', f);
    }
    fflush(f);
    rewind(f);
    if (op == 8 || op == 9) {
        if (dup2(fileno(f), STDIN_FILENO) < 0) return 2;
        f = stdin;
    }
    if (setvbuf(f, (char *)buffer, _IOFBF, 64)) return 2;
    if (buffered && fgetc(f) != 'x') return 2;
    if (op == 12) close(fileno(f));
    dst[32] = normal ? '1' : '0';
    capture(f, dst, buffer, op);
    return 3;
}
__asm__(
".text\n"
".globl capture, patch_site, fault_site\n"
"capture: mov %rdi,%r12; mov %rsi,%r13; mov %rdx,%r14; mov %ecx,%ebx\n"
/* P2 pairing is unchanged: fixture contrast lives in memory, not argc's
 * stack placement or a deliberately different register argument. */
"lea stdio_stack_end(%rip),%rsp; xor %ebp,%ebp\n"
"xor %eax,%eax; xor %ecx,%ecx; xor %edx,%edx; xor %esi,%esi; xor %edi,%edi\n"
"xor %r8d,%r8d; xor %r9d,%r9d; xor %r10d,%r10d; xor %r11d,%r11d; xor %r15d,%r15d\n"
"patch_site: nop\n"
"mov %r12,%rdi\n"
"cmp $2,%ebx; jb 10f\n"
"cmp $4,%ebx; jb 11f\n"
"cmp $6,%ebx; jb 12f\n"
"cmp $8,%ebx; jb 13f\n"
"cmp $10,%ebx; jb 14f\n"
"je 15f\n"
"cmp $13,%ebx; je 11f\n"
"cmp $14,%ebx; je 12f\n"
"10: call fgetc@PLT; jmp 19f\n"
"11: mov %r12,%rcx; mov %r13,%rdi; mov $1,%esi; mov $1,%edx\n"
"call fread@PLT; movzbl (%r13),%eax; jmp 19f\n"
"12: mov %r12,%rdx; mov %r13,%rdi; mov $2,%esi\n"
"call fgets@PLT; movzbl (%r13),%eax; jmp 19f\n"
"13: call getc@PLT; jmp 19f\n"
"14: call getchar@PLT; jmp 19f\n"
"15: mov %r12,%rsi; movzbl 32(%r13),%edi; call ungetc@PLT\n"
"mov %r12,%rdi; call fgetc@PLT\n"
"19: cmp $11,%ebx; jae 20f\n"
"sub $48,%eax; mov %eax,%ecx; jmp 21f\n"
"20: mov $1,%ecx\n"
"21: mov $42,%eax; xor %edx,%edx\n"
"fault_site: div %ecx\n"
"xor %edi,%edi; mov $60,%eax; syscall\n"
".bss\n.balign 16\nstdio_stack: .skip 16384\nstdio_stack_end:\n"
);
''', encoding="ascii")
    guest = work / "stdio"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin",
                    str(source), "-o", str(guest)], check=True,
                   capture_output=True, timeout=20)
    table = work / "stdio.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.run(["nm", "-n", str(guest)], check=True,
                            capture_output=True, text=True, timeout=5).stdout
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


def _capture(work, fixture, op, normal=False, perturb=85):
    work.mkdir(parents=True, exist_ok=True)
    guest, table, symbols = fixture
    target = work / "trace.jsonl"
    env = {"PATH": os.environ["PATH"], "BINRADAR_FORKSERVER_ENABLE": "0",
           "BINRADAR_OSPREY_ENABLE": "0", "BINRADAR_TRACE_FILE": "none",
           "BINRADAR_TRACER_LOG_FILE": str(work / "tracer.log"),
           "PLT_INFO_FILE": str(table), "MALLOC_PERTURB_": str(perturb),
           "BINRADAR_OBS_PATCH_LOC": hex(symbols["patch_site"]),
           "BINRADAR_OBS_TRACE_FILE": str(target), "BINRADAR_OBS_ANALYSIS": "1"}
    args = [str(op), *(["normal"] if normal else [])]
    result = subprocess.run([paths.TRACER_BIN, "-d", "page", str(guest), *args],
                            env=env, capture_output=True, timeout=15, check=False)
    assert b"[run] [pc " not in result.stderr, result.stderr
    records = _read_trace(target, 256 * 1024 * 1024)[0]
    assert records[0]["kind"] == "header" and records[0]["schema_version"] == 2
    assert records[-1] == {"kind": "end", "status": "ok"}, records[-5:]
    return result, records


def _assert_complete_model_effects(records, consumed=()):
    for record in records:
        if record["kind"] != "unknown":
            continue
        # Caller-saved clobbers and dead resolver stack/scratch definitions
        # remain explicit unknowns.  They are not missing libc model effects.
        assert not (record["all_regs"] or record["all_mem"] or record["lifetime"]), record
        assert record["reason"] not in (
            "libc-scan-incomplete", "libc-preflight-incomplete",
            "unsupported-libc-model-dependencies"), record
        assert not any(write["addr"] < read["addr"] + read["size"] and
                       read["addr"] < write["addr"] + write["size"]
                       for write in record["mem"] for read in consumed), record


def _paired_plan(tmp_path, fixture, op):
    runs = []
    traces = []
    for normal in (False, True):
        for perturb in (85, 170):
            result, records = _capture(tmp_path / f"{normal}-{perturb}", fixture,
                                       op, normal, perturb)
            assert (result.returncode == 0) == normal, result.stderr
            runs.append({"case_id": "normal" if normal else "crash",
                         "outcome": "normal" if normal else "target_crash",
                         "perturb": perturb, "records": records})
            traces.append(records)
    plan = plan_observations(runs, artifact_orig_sha256="12" * 32,
                             patch_location=fixture[2]["patch_site"],
                             fault_reference=fixture[2]["fault_site"])
    assert plan["analysis_status"] == "ok", plan
    assert any(s["kind"] != "heap_meta" and s["evidence_complete"]
               for s in plan["slots"]), plan
    return plan, traces


@pytest.mark.parametrize("op", range(6),
                         ids=["strlen", "strnlen", "strcmp", "strncmp", "memcmp", "memchr"])
def test_real_consumed_string_returns_reach_fault_slice(tmp_path, model_guest, op):
    plan, traces = _paired_plan(tmp_path, model_guest, op)
    # Lazy PLT resolution can retain unrelated indirect-control unknowns.
    # The modeled return must still produce complete direct-fault evidence.
    assert any(slot["slice_role"] == "direct_fault" and slot["evidence_complete"]
               for slot in plan["slots"]), plan
    assert not any(origin["origin"].startswith("fault:")
                   for origin in plan["unresolved_origins"]), plan
    for index, records in enumerate(traces):
        patch = next(r for r in records if r["kind"] == "patch")
        summary = next(r for r in records if r["kind"] == "summary" and r["dst"] == 0)
        normal = index >= 2
        width = (2 if normal else 1) if op in (0, 1) else (
            4 if not normal and op in (4, 5) else 1)
        assert summary["mem"][0] == {"addr": patch["regs"][7], "size": width}
        assert len(summary["mem"]) == (2 if op in (2, 3, 4) else 1)
        _assert_complete_model_effects(records, summary["mem"])


@pytest.mark.parametrize("op", [6, 7, 8, 9, 10, 11, 14],
                         ids=["nested-memcpy", "overlap-memmove", "memset", "strcpy",
                              "strncpy-padding", "realloc-move", "realloc-in-place"])
def test_real_copy_fill_allocator_return_paths(tmp_path, model_guest, op):
    _, traces = _paired_plan(tmp_path, model_guest, op)
    for records in traces:
        patch = next(r for r in records if r["kind"] == "patch")
        if op in (11, 14):
            alloc = next(r for r in records if r["kind"] == "alloc")
            assert alloc["old_addr"] == patch["regs"][7]
            assert alloc["preserved_size"] == (32 if op == 14 else 64)
            if op == 14:
                assert alloc["addr"] == alloc["old_addr"]
        if op == 10:
            padding = next(r for r in records if r["kind"] == "overwrite")
            assert padding["src"] == []
            assert padding["size"] in (2, 3)
            assert padding["addr_regs"] and padding["size_regs"]
        if op == 6:
            copies = [r for r in records if r["kind"] == "copy"]
            outer = copies[-1]
            assert outer["size"] == 4
            assert outer["src_addr"] == patch["regs"][7]
            assert outer["dst_addr"] == patch["regs"][2]
            # Inner byte summaries cannot mutate the entry source shadow
            # before the complete outer copy.  Their ABI returns still own
            # distinct saved dependency IDs and cannot replace the outer's.
            assert len(copies) == 1
            returns = [r for r in records if r["kind"] == "summary" and not r["mem"]]
            assert len(returns) >= 3
            assert all(r["src"] != returns[-1]["src"] for r in returns[:-1])


def test_real_copy_count_remains_a_consumer_dependency(tmp_path, model_guest):
    _, traces = _paired_plan(tmp_path, model_guest, 18)
    for records in traces:
        outer = [r for r in records if r["kind"] == "copy"][-1]
        patch = next(r for r in records if r["kind"] == "patch")
        needed = set(outer["size_regs"])
        consumed = []
        for record in reversed(records[:records.index(outer)]):
            if record["kind"] == "def" and record["dst"] in needed:
                needed.remove(record["dst"])
                needed.update(record["src"])
            elif record["kind"] == "load" and record["dst"] in needed:
                needed.remove(record["dst"])
                needed.update(record["addr_regs"])
                consumed.append((record["addr"], record["size"]))
        assert (patch["regs"][13] + 8, 1) in consumed, consumed


def test_real_uninitialized_copy_does_not_initialize_destination(tmp_path, model_guest):
    result, records = _capture(tmp_path, model_guest, 12)
    assert result.returncode == 0, result.stderr
    patches = [r for r in records if r["kind"] == "patch"]
    assert len(patches) == 2
    for index, patch in enumerate(patches):
        dest = next(r for r in patch["regions"] if r["base"] == patch["regs"][14])
        initialized = int.from_bytes(bytes.fromhex(dest["init"]), "little")
        assert ((initialized >> 16) & 15) == (15 if index == 0 else 0)


def test_real_overlap_preserves_pre_call_source_initialization(tmp_path, model_guest):
    result, records = _capture(tmp_path, model_guest, 19)
    assert result.returncode == 0, result.stderr
    patches = [r for r in records if r["kind"] == "patch"]
    assert len(patches) == 2
    source = next(r for r in patches[-1]["regions"]
                  if r["base"] == patches[-1]["regs"][12])
    initialized = int.from_bytes(bytes.fromhex(source["init"]), "little")
    assert ((initialized >> 8) & 0xffff) == 0xff


def test_real_scan_budget_keeps_unknown_and_actual_guest_return(tmp_path, model_guest):
    result, records = _capture(tmp_path, model_guest, 15)
    assert result.returncode == 0, result.stderr
    assert any(r["kind"] == "unknown" and r["reason"] == "libc-scan-incomplete"
               for r in records)
    assert not any(r["kind"] == "summary" for r in records)


@pytest.mark.parametrize("op", [20, 21, 22, 23, 37],
                         ids=["strnlen", "memcmp", "memchr", "strncpy", "strncmp"])
def test_real_zero_bound_never_probes_source(tmp_path, model_guest, op):
    result, records = _capture(tmp_path, model_guest, op)
    assert result.returncode != 0, result.stderr
    fault = next(r for r in records if r["kind"] == "fault")
    assert fault["fault_kind"] in ("signal-8", "div-by-zero"), fault
    _assert_complete_model_effects(records)
    summaries = [r for r in records if r["kind"] == "summary"]
    assert summaries and all(r["mem"] == [] for r in summaries)
    assert not any(r["kind"] in ("copy", "overwrite") for r in records)


@pytest.mark.parametrize("op", [16, 24, 25, 26, 27, 28, 29, 30],
                         ids=["strtol", "atoi", "atol", "atoll", "strtoll",
                              "strtoul", "strtoull", "endptr-alias"])
def test_real_numeric_returns_consume_entry_bytes(tmp_path, model_guest, op):
    plan, traces = _paired_plan(tmp_path, model_guest, op)
    assert any(s["slice_role"] == "direct_fault" and s["evidence_complete"]
               for s in plan["slots"]), plan
    for records in traces:
        patch = next(r for r in records if r["kind"] == "patch")
        consumed = {"addr": patch["regs"][12], "size": 2}
        summaries = [r for r in records if r["kind"] == "summary"]
        entry = next(r for r in summaries if consumed in r["mem"])
        assert entry["dst"] != 0  # endptr may overwrite these bytes before return
        result = [r for r in summaries if r["dst"] == 0][-1]
        assert result["mem"] == [] and result["src"] == [entry["dst"]]
        _assert_complete_model_effects(records)
        if op in (16, 27, 28, 29, 30):
            endptr = patch["regs"][12 if op == 30 else 13]
            store = next(r for r in records if r["kind"] == "store" and
                         r["addr"] == endptr and r["size"] == 8)
            assert store["src"], store
            assert records.index(entry) < records.index(store)
        for register in (12, 13, 14):
            region = next(r for r in patch["regions"] if r["base"] == patch["regs"][register])
            assert int.from_bytes(bytes.fromhex(region["init"]), "little") & 255 == 255


@pytest.mark.parametrize("op,width", [(33, 2), (34, 4), (36, 4)],
                         ids=["rejected-digit", "hex-prefix", "space-sign"])
def test_numeric_summary_stops_at_actual_rejected_byte(tmp_path, model_guest, op, width):
    result, records = _capture(tmp_path, model_guest, op)
    assert result.returncode == 0, result.stderr
    patch = next(r for r in records if r["kind"] == "patch")
    assert any(r["kind"] == "summary" and
               r["mem"] == [{"addr": patch["regs"][12], "size": width}]
               for r in records)
    _assert_complete_model_effects(records)


def test_invalid_numeric_base_does_not_invent_endptr_write(tmp_path, model_guest):
    result, records = _capture(tmp_path, model_guest, 35)
    assert result.returncode != 0, result.stderr
    patch = next(r for r in records if r["kind"] == "patch")
    endptr = patch["regs"][13]
    assert not any(r["kind"] == "store" and r["addr"] == endptr for r in records)
    assert not any(r["kind"] == "summary" and r["mem"] for r in records)
    _assert_complete_model_effects(records)


def test_numeric_scan_budget_keeps_real_guest_and_scoped_unknown(tmp_path, model_guest):
    result, records = _capture(tmp_path, model_guest, 32)
    assert result.returncode != 0, result.stderr
    assert any(r["kind"] == "unknown" and r["reason"] == "libc-scan-incomplete"
               for r in records)
    assert all(not (r["all_regs"] or r["all_mem"] or r["lifetime"])
               for r in records if r["kind"] == "unknown")
    assert any(r["kind"] == "fault" for r in records)


def test_printf_percent_n_and_numeric_preserve_unrelated_heap(tmp_path, model_guest):
    _, traces = _paired_plan(tmp_path, model_guest, 31)
    for records in traces:
        patch = next(r for r in records if r["kind"] == "patch")
        unrelated = next(r for r in patch["regions"] if r["base"] == patch["regs"][14])
        assert int.from_bytes(bytes.fromhex(unrelated["init"]), "little") == (1 << 64) - 1
        _assert_complete_model_effects(records)
        target = patch["regs"][13] + 4
        writes = [m for r in records if r["kind"] == "unknown" for m in r["mem"]
                  if m["addr"] <= target < m["addr"] + m["size"]]
        assert any(m["addr"] == target and m["size"] == 4 for m in writes), writes
        assert not any(r["kind"] == "free" and r["addr"] in patch["regs"][12:15]
                       for r in records)


@pytest.mark.parametrize("op", [0, 2, 4, 6, 8],
                         ids=["fgetc", "fread", "fgets", "getc", "getchar"])
def test_stdio_buffered_before_patch_keeps_patch_origin(tmp_path, stdio_guest, op):
    _, traces = _paired_plan(tmp_path, stdio_guest, op)
    for records in traces:
        patch = next(r for r in records if r["kind"] == "patch")
        assert not any(r["kind"] == "sys_read" for r in records)
        buffer = patch["regs"][14]
        assert any(r["kind"] == "summary" and any(
            buffer <= m["addr"] < buffer + 64 for m in r["mem"])
                   for r in records)
        _assert_complete_model_effects(records)


@pytest.mark.parametrize("op", [1, 3, 5, 7, 9],
                         ids=["fgetc", "fread", "fgets", "getc", "getchar"])
def test_stdio_real_refill_keeps_postpatch_syscall_origin(tmp_path, stdio_guest, op):
    runs = []
    for normal in (False, True):
        for perturb in (85, 170):
            result, records = _capture(tmp_path / f"{normal}-{perturb}", stdio_guest,
                                       op, normal, perturb)
            assert (result.returncode == 0) == normal, result.stderr
            assert any(r["kind"] == "sys_read" for r in records)
            _assert_complete_model_effects(records)
            runs.append({"case_id": "normal" if normal else "crash",
                         "outcome": "normal" if normal else "target_crash",
                         "perturb": perturb, "records": records})
    plan = plan_observations(runs, artifact_orig_sha256="12" * 32,
                             patch_location=stdio_guest[2]["patch_site"],
                             fault_reference=stdio_guest[2]["fault_site"])
    # Operation selection and true conditional predicates can retain
    # independent pre-patch live-ins, so not every origin need be input. The
    # consumed byte must still retain its kernel origin, with no usable
    # pre-patch byte slot or unresolved dependency masquerading as evidence.
    assert {"code": "ORIGIN_POST_PATCH_SYSCALL"} in plan["diagnostics"], plan
    assert all(slot["kind"] == "heap_meta" and slot["ranking_tier"] == 3
               and slot["population_score"] == 0 and not slot["availability_discriminating"]
               for slot in plan["slots"]), plan
    assert plan["analysis_completeness"] == "complete", plan
    assert plan["unresolved_origins"] == [], plan


@pytest.mark.parametrize("op", [11, 12, 13, 14],
                         ids=["fgetc-eof", "fgetc-error", "fread-eof", "fgets-eof"])
def test_stdio_eof_error_invents_no_input_or_destination_write(tmp_path, stdio_guest, op):
    result, records = _capture(tmp_path, stdio_guest, op)
    assert result.returncode == 0, result.stderr
    patch = next(r for r in records if r["kind"] == "patch")
    dst = patch["regs"][13]
    assert not any(r["kind"] == "sys_read" for r in records)
    assert not any(r["kind"] == "store" and dst <= r["addr"] < dst + 64
                   for r in records)
    assert not any(dst <= m["addr"] < dst + 64 for r in records
                   if r["kind"] == "unknown" for m in r["mem"])
    _assert_complete_model_effects(records)


@pytest.fixture(scope="module")
def position_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-position")
    source = work / "position.c"
    source.write_text(r'''
#define _LARGEFILE64_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
extern void consume(unsigned);
unsigned long position_guard = 0x12345678;
__attribute__((noinline)) long position_raw(FILE *stream, unsigned op) {
    switch (op) {
    case 0: return ftell(stream);
    case 1: return ftello(stream);
    case 2: return ftello64(stream);
    case 3: return fseek(stream, 0, SEEK_END);
    case 4: return fseeko(stream, 0, SEEK_END);
    default: return fseeko64(stream, 0, SEEK_END);
    }
}
__attribute__((noinline)) long position_call(FILE *stream, unsigned op) {
    __asm__ volatile(".globl patch_site\npatch_site: nop" ::: "memory");
    return position_raw(stream, op);
}
int main(int argc, char **argv) {
    unsigned selected = atoi(argv[1]), op = selected % 6;
    FILE *stream = tmpfile();
    if (!stream || fwrite("data", 1, 4, stream) != 4 || fflush(stream)) return 2;
    for (unsigned i = 0; i < 6; ++i) {
        if (fseek(stream, 0, SEEK_END)) return 2;
        long value = position_raw(stream, i);
        if (value != (i < 3 ? 4 : 0)) return 3;
    }
    int error = selected >= 6;
    if (error) {
        int descriptors[2];
        if (pipe(descriptors)) return 2;
        close(descriptors[1]);
        stream = fdopen(descriptors[0], "r");
        if (!stream) return 2;
    }
    long value = position_call(stream, op);
    long expected = error ? -1 : op < 3 ? 4 : 0;
    if (value != expected || position_guard != 0x12345678) return 77;
    consume(value - expected);
    return 3;
}
__asm__(".text\n.globl consume,fault_site\nconsume: mov %edi,%ecx\n"
        "mov $42,%eax; xor %edx,%edx\nfault_site: div %ecx\n"
        "xor %edi,%edi; mov $60,%eax; syscall\n");
''', encoding="ascii")
    guest = work / "position"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin",
                    str(source), "-o", str(guest)], check=True, capture_output=True, timeout=20)
    table = work / "position.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.check_output(["nm", "-n", str(guest)], text=True, timeout=5)
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


@pytest.mark.parametrize("op", range(6),
                         ids=["ftell", "ftello", "ftello64", "fseek", "fseeko", "fseeko64"])
def test_file_position_returns_are_external_state_not_fabricated_reads(tmp_path, position_guest, op):
    runs = []
    for perturb in (85, 170):
        result, records = _capture(tmp_path / str(perturb), position_guest, op, perturb=perturb)
        assert result.returncode == 136, result.stderr
        inputs = [r for r in records if r["kind"] == "external_input"]
        assert inputs and all(r["dst"] == 0 and r["source"] == "post_patch_io_state" and
                              "mem" not in r for r in inputs)
        # Seeking can really stat/refill the FILE buffer; those bounded kernel
        # effects remain visible but must not become the scalar return's origin.
        if op < 3:
            assert not any(r["kind"] == "sys_read" for r in records)
        guard = position_guest[2]["position_guard"]
        assert not any(r["kind"] == "unknown" and any(
            m["addr"] <= guard < m["addr"] + m["size"] for m in r["mem"]) for r in records)
        runs.append({"case_id": "position", "outcome": "target_crash",
                     "perturb": perturb, "records": records})
    plan = plan_observations(runs, artifact_orig_sha256="12" * 32,
                             patch_location=position_guest[2]["patch_site"],
                             fault_reference=position_guest[2]["fault_site"])
    assert {"code": "ORIGIN_POST_PATCH_IO_STATE"} in plan["diagnostics"], plan
    assert {"code": "ORIGIN_POST_PATCH_SYSCALL"} not in plan["diagnostics"], plan


@pytest.mark.parametrize("op", range(6, 12),
                         ids=["ftell", "ftello", "ftello64", "fseek", "fseeko", "fseeko64"])
def test_file_position_errors_remain_scoped_unknown_returns(tmp_path, position_guest, op):
    result, records = _capture(tmp_path, position_guest, op)
    assert result.returncode == 136, result.stderr
    assert not any(r["kind"] == "external_input" for r in records)
    if op < 9:
        assert not any(r["kind"] == "sys_read" for r in records)
    errors = [r for r in records if r["kind"] == "unknown" and
              r["reason"] == "stdio-position-error-return"]
    assert errors and all(r["regs"] == [0] and not r["mem"] and
                          not (r["all_regs"] or r["all_mem"] or r["lifetime"]) for r in errors)


def test_ungetc_reuses_argument_without_inventing_kernel_input(tmp_path, stdio_guest):
    _, traces = _paired_plan(tmp_path, stdio_guest, 10)
    for records in traces:
        assert not any(r["kind"] == "sys_read" for r in records)
        assert any(r["kind"] == "store" and r["size"] == 1 and r["src"]
                   for r in records)
        _assert_complete_model_effects(records)


@pytest.fixture(scope="module")
def model_access_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-model-access")
    source = work / "access.c"
    source.write_text(r'''
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
/* Read captured memory after the patch: literal counts are legitimately
 * dependency-free kills and cannot test saved count-register dependencies. */
volatile size_t scan_limit = 32, fill_limit = 16;
__attribute__((noinline)) uintptr_t model_call(unsigned char *a, unsigned char *b,
                                              unsigned char *d, unsigned op) {
    switch (op) {
    case 0: return strlen((char *)a);
    case 1: return strnlen((char *)a, scan_limit);
    case 2: return strcmp((char *)a, (char *)b);
    case 3: return strncmp((char *)a, (char *)b, scan_limit);
    case 4: return memcmp(a, b, scan_limit);
    case 5: return (uintptr_t)memchr(a, 1, scan_limit);
    case 6: return (uintptr_t)strcpy((char *)d, (char *)a);
    case 7: return (uintptr_t)strncpy((char *)d, (char *)a, scan_limit);
    default: return (uintptr_t)memset(a, 1, fill_limit);
    }
}
__attribute__((noinline)) uintptr_t capture(unsigned char *a, unsigned char *b,
                                           unsigned char *d, unsigned op) {
    __asm__ volatile(".globl patch_site\npatch_site: nop" ::: "memory");
    return model_call(a, b, d, op);
}
extern unsigned post_scalar(void *);
__asm__(".text\n.globl post_scalar,scalar_fault\npost_scalar:\n"
        "scalar_fault: mov 64(%rdi),%eax; ret\n");
static long raw_write(long fd, const char *s, long size) {
    long result;
    __asm__ volatile("syscall" : "=a"(result) : "a"(1L), "D"(fd),
                     "S"(s), "d"(size) : "rcx", "r11", "memory");
    return result;
}
int main(int argc, char **argv) {
    unsigned op = atoi(argv[1]);
    unsigned char *a = malloc(64), *b = malloc(64), *d = malloc(64);
    if (!a || !b || !d) return 2;
    for (unsigned i = 0; i < 64; ++i) a[i] = b[i] = d[i] = 0;
    for (unsigned i = 0; i < 15; ++i) a[16 + i] = b[i] = 'a';
    /* Resolve every real libc target before freeing the local synthetic
     * object.  Only the allocator's untouched tail is read afterwards;
     * perturb=0 keeps this harmless metadata fixture deterministic. */
    for (unsigned i = 0; i < 8; ++i) model_call(a + 16, b, d, i);
    model_call(a + 32, b, d, 8);
    if (op == 4) b[15] = 1; /* first mismatch, after fifteen equal bytes */
    if (op == 5) a[31] = 1; /* first match, before the requested bound */
    uintptr_t expected = op < 2 ? 15 : op == 4 ? (uintptr_t)-1 :
                         op == 5 ? (uintptr_t)(a + 31) :
                         op == 8 ? (uintptr_t)(a + 16) : op >= 6 ? (uintptr_t)d : 0;
    if (argc == 2) free(a);
    uintptr_t value = capture(a + 16, b, d, op);
    if (op == 4 ? (intptr_t)value >= 0 : value != expected) return 77;
    if ((op == 6 || op == 7) && (d[0] != 'a' || d[15] != 0)) return 78;
    if (op == 7 && (d[16] != 0 || d[31] != 0)) return 79;
    if (op == 8 && (a[16] != 1 || a[31] != 1)) return 81;
    if (argc > 2) post_scalar(a);
    /* Both writes execute after the finding.  A genuine stderr write and
     * a real EBADF result must survive observer log suppression. */
    if (raw_write(2, "guest-stderr\n", 13) != 13 ||
        raw_write(-1, "x", 1) != -9) return 80;
    return 0;
}
''', encoding="ascii")
    guest = work / "access"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin",
                    str(source), "-o", str(guest)], check=True, capture_output=True, timeout=20)
    table = work / "access.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.check_output(["nm", "-n", str(guest)], text=True, timeout=5)
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


_MODEL_ACCESS_CASES = [
    (0, [7], []), (1, [7], [6]), (2, [7, 6], []), (3, [7, 6], [2]),
    (4, [7, 6], [2]), (5, [7], [2]), (6, [6], []), (7, [6], [2]),
    (8, [7], [2]),
]
_MODEL_ACCESS_NAMES = ["strlen", "strnlen", "strcmp", "strncmp", "memcmp", "memchr",
                       "strcpy-source", "strncpy-source", "memset"]


@pytest.mark.parametrize("op,address_sources,count_sources", _MODEL_ACCESS_CASES,
                         ids=_MODEL_ACCESS_NAMES)
def test_real_model_bulk_reads_keep_saved_address_and_count(
        tmp_path, model_access_guest, op, address_sources, count_sources):
    result, records = _capture(tmp_path, model_access_guest, op, perturb=0)
    assert result.returncode == 0, result.stderr
    assert b"guest-stderr\n" in result.stderr
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["fault_kind"] == "heap-use-after-free", fault
    assert fault["access_width"] == 16 and fault["requested_size"] == 64
    assert fault["access_addr"] == fault["object_base"] + 16 and fault["mem"] == []
    assert fault["object_id"] > 0 and fault["generation"] > 0
    definitions = {r["dst"]: r for r in records[:records.index(fault)] if r["kind"] == "def"}
    assert [definitions[reg]["src"] for reg in fault["addr_regs"]] == [
        [reg] for reg in address_sources]
    assert [definitions[reg]["src"] for reg in fault["size_regs"]] == [
        [reg] for reg in count_sources]
    architecture = records[0]["architecture"]
    assert all(architecture["saved_base"] <= reg < architecture["saved_limit"]
               for reg in fault["addr_regs"] + fault["size_regs"])
    unknown_counts = [r for r in records if r["kind"] == "unknown" and
                      r["reason"] == "unsupported-bulk-count-fault-seed"]
    if count_sources:
        assert unknown_counts == []
    else:
        unknown, = unknown_counts
        assert unknown["regs"] == fault["regs"] and unknown["regs"]
        assert not (unknown["all_regs"] or unknown["all_mem"] or unknown["lifetime"])


@pytest.mark.parametrize("op", range(9), ids=_MODEL_ACCESS_NAMES)
def test_real_scan_return_clears_guard_before_scalar_finding(tmp_path, model_access_guest, op):
    result, records = _capture(tmp_path, model_access_guest, op, normal=True, perturb=0)
    assert result.returncode == 0, result.stderr
    assert b"guest-stderr\n" in result.stderr
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["pc"] == model_access_guest[2]["scalar_fault"]
    assert fault["access_width"] == 4
    assert fault["mem"] == [{"addr": fault["access_addr"], "size": 4}]
    assert fault["addr_regs"] == fault["size_regs"] == []
    assert fault["regs"] and all(reg < records[0]["architecture"]["saved_base"]
                                 for reg in fault["regs"])
    assert not any(r["kind"] == "unknown" and
                   r["reason"] == "unsupported-bulk-count-fault-seed" for r in records)
    _assert_complete_model_effects(records)


def test_real_failed_scan_preserves_guest_fault_without_bulk_guard(tmp_path, model_guest):
    result, records = _capture(tmp_path, model_guest, 38)
    assert result.returncode != 0, result.stderr
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["fault_kind"] == "signal-11"
    assert any(r["kind"] == "unknown" and r["reason"] == "libc-scan-incomplete"
               for r in records)
    assert not any(r["kind"] == "summary" or
                   (r["kind"] == "unknown" and
                    r["reason"] == "unsupported-bulk-count-fault-seed") for r in records)


@pytest.mark.parametrize("op", [39, 40], ids=["scan-budget", "zero-bound"])
def test_declined_or_zero_scan_keeps_subsequent_scalar_fault_seed(tmp_path, model_guest, op):
    result, records = _capture(tmp_path, model_guest, op)
    assert result.returncode == 0, result.stderr
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["pc"] == model_guest[2]["post_scan_scalar"]
    assert fault["access_width"] == 4
    assert fault["addr_regs"] == fault["size_regs"] == []
    assert fault["mem"] == [{"addr": fault["access_addr"], "size": 4}]
    assert fault["regs"] and all(reg < records[0]["architecture"]["saved_base"]
                                 for reg in fault["regs"])
    assert any(r["kind"] == "unknown" and r["reason"] == "libc-scan-incomplete"
               for r in records) == (op == 39)
    assert not any(r["kind"] == "unknown" and
                   r["reason"] == "unsupported-bulk-count-fault-seed" for r in records)


@pytest.mark.parametrize("debug", [False, True])
def test_ordinary_dispatch_logging_preserves_real_stderr_and_syscall_results(tmp_path, model_access_guest, debug):
    guest, table, _ = model_access_guest
    env = {"PATH": os.environ["PATH"], "BINRADAR_FORKSERVER_ENABLE": "0",
           "BINRADAR_OSPREY_ENABLE": "0", "BINRADAR_MEMCHECK_ENABLE": "0",
           "BINRADAR_TRACE_FILE": "none", "PLT_INFO_FILE": str(table),
           "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"), "MALLOC_PERTURB_": "0"}
    if debug:
        env["BINRADAR_TRACER_DEBUG"] = "1"
    result = subprocess.run([paths.TRACER_BIN, "-d", "page", str(guest), "0", "normal"],
                            env=env, capture_output=True, timeout=15, check=False)
    assert result.returncode == 0, result.stderr
    assert (b"[run] [pc " in result.stderr) is debug
    assert b"guest-stderr\n" in result.stderr
