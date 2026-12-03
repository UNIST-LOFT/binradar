"""Harmless native libc calls, their real returns, and consumer slices."""

import json
import os
from pathlib import Path
import subprocess

import pytest

from binradar import paths
from binradar.observation_analysis import plan_observations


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
    if (op == 15) {
        a = calloc(1, (1u << 20) + 2);
        if (!a) return 2;
        memset(a, 'a', (1u << 20) + 1);
    }
    if (op == 16) a[0] += '0';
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
"30: mov %eax,%ecx\n"
"mov $42,%eax\n"
"xor %edx,%edx\n"
"fault_site: div %ecx\n"
"40: xor %edi,%edi; mov $60,%eax; syscall\n"
"31: mov $1,%edi; xor %esi,%esi; call strnlen@PLT; jmp 30b\n"
"32: mov $1,%edi; mov $2,%esi; xor %edx,%edx; call memcmp@PLT; jmp 30b\n"
"33: mov $1,%edi; xor %esi,%esi; xor %edx,%edx; call memchr@PLT; jmp 30b\n"
"34: mov %r14,%rdi; mov $1,%esi; xor %edx,%edx; call strncpy@PLT; jmp 29b\n"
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
    records = [json.loads(line) for line in target.read_text().splitlines()]
    assert records[0] == {"kind": "header", "schema_version": 2}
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


@pytest.mark.parametrize("op", [20, 21, 22, 23],
                         ids=["strnlen", "memcmp", "memchr", "strncpy"])
def test_real_zero_bound_never_probes_source(tmp_path, model_guest, op):
    result, records = _capture(tmp_path, model_guest, op)
    assert result.returncode != 0, result.stderr
    fault = next(r for r in records if r["kind"] == "fault")
    assert fault["fault_kind"] in ("signal-8", "div-by-zero"), fault
    _assert_complete_model_effects(records)
    summaries = [r for r in records if r["kind"] == "summary"]
    assert summaries and all(r["mem"] == [] for r in summaries)
    assert not any(r["kind"] in ("copy", "overwrite") for r in records)


def test_real_numeric_model_retains_unknown_effects(tmp_path, model_guest):
    result, records = _capture(tmp_path, model_guest, 16, normal=True)
    assert result.returncode == 0, result.stderr
    unknown = [r for r in records if r["kind"] == "unknown"]
    assert any(r["all_mem"] and r["all_regs"] for r in unknown)
    assert not any(r["kind"] == "summary" for r in records)
