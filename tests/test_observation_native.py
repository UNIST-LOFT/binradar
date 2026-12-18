"""Real opt-in native capture; fixtures contain only local allocation/syscalls."""

import gzip
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess

import pytest

from binradar import paths
from binradar.plan_observations import _read_trace


@pytest.fixture(scope="module")
def observation_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-native")
    source = work / "observation.c"
    source.write_text(r'''
#include <stdlib.h>
struct Leaf { void *reserved; unsigned value; unsigned uninitialized; };
struct Root { struct Leaf *next; unsigned long uninitialized; };
unsigned global_value = 0;
void *calloc_block;
extern void capture(struct Root *, unsigned);
int main(int argc, char **argv) {
    struct Root *r = malloc(sizeof(*r));
    struct Leaf *leaf = malloc(sizeof(*leaf));
    if (!r || !leaf) return 2;
    r->next = leaf;
    leaf->value = argc > 1;
    r = realloc(r, 32);
    calloc_block = calloc(3, 8);
    if (!r || !calloc_block) return 2;
    global_value = argc > 1;
    capture(r, argc > 5 ? 4 : argc > 4 ? 3 : argc > 3 ? 2 : argc > 2);
    return 3;
}
__asm__(
".text\n"
".globl capture, patch_site, fault_site\n"
"capture: mov $2,%r13d\n"
"patch_site: nop\n"
"cmp $3,%esi\n"
"jl 4f\n"
".globl deferred_site, after_deferred_site\n"
"deferred_site: mov 32(%rdi),%ecx\n"
"after_deferred_site: cmp $4,%esi; jne 7f\n"
/* The collector refuses this before executing any process transition. */
"mov $57,%eax; syscall\n"
"7: mov $4096,%ecx\n"
"8: add $1,%r10; dec %ecx; jnz 8b\n"
"mov $1,%eax; mov $1,%edi; lea deferred_done(%rip),%rsi; mov $1,%edx; syscall\n"
"xor %edi,%edi\n"
"mov $60,%eax\n"
"syscall\n"
"4: cmp $2,%esi\n"
"jne 2f\n"
"dec %r13d\n"
"jz 3f\n"
"movq $0,8(%rdi)\n"
"jmp patch_site\n"
"3: xor %esi,%esi\n"
"2:\n"
"mov (%rdi),%r12\n"
"test %esi,%esi\n"
"jz 1f\n"
"xor %eax,%eax\n"
"xor %edi,%edi\n"
"lea 8(%r12),%rsi\n"
"mov $1,%edx\n"
"syscall\n"
"1: mov 8(%r12),%ecx\n"
"mov global_value(%rip),%r10d\n"
"add %r10d,%ecx\n"
"mov $42,%eax\n"
"xor %edx,%edx\n"
"fault_site: div %ecx\n"
"xor %edi,%edi\n"
"mov $60,%eax\n"
"syscall\n"
".section .rodata\ndeferred_done: .byte 120\n"
);
''', encoding="ascii")
    guest = work / "observation"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin",
                    str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=20)
    table = work / "models.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.run(["nm", "-n", str(guest)], check=True,
                            capture_output=True, text=True, timeout=5).stdout
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


def run_capture(tmp_path, fixture, args=(), *, enabled=True, input_bytes=b"", cap=None,
                patch_symbol="patch_site", mode=None, fault_symbol=None, byte_cap=None,
                perturb=85, stop_at_finding=None, required_hit=None,
                object_cap=None, shadow_cap=None):
    guest, table, symbols = fixture
    target = tmp_path / "observation.jsonl"
    env = {"PATH": os.environ["PATH"], "BINRADAR_FORKSERVER_ENABLE": "0",
           "BINRADAR_OSPREY_ENABLE": "0", "BINRADAR_TRACE_FILE": "none",
           "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
           "PLT_INFO_FILE": str(table), "MALLOC_PERTURB_": str(perturb),
           "BINRADAR_OBS_PATCH_LOC": hex(symbols[patch_symbol]),
           "BINRADAR_OBS_TRACE_FILE": str(target),
           "BINRADAR_OBS_DIAGNOSTICS_FILE": str(tmp_path / "diagnostics.jsonl")}
    if enabled:
        env["BINRADAR_OBS_ANALYSIS"] = "1"
    if cap is not None:
        env["BINRADAR_OBS_MAX_EVENTS"] = str(cap)
    if object_cap is not None:
        env["BINRADAR_OBS_MAX_OBJECTS"] = str(object_cap)
    if shadow_cap is not None:
        env["BINRADAR_OBS_MAX_SHADOW_BYTES"] = str(shadow_cap)
    if byte_cap is not None:
        env["BINRADAR_OBS_MAX_TRACE_BYTES"] = str(byte_cap)
    if mode is not None:
        env["BINRADAR_OBS_MODE"] = mode
    if fault_symbol is not None:
        env["BINRADAR_OBS_FAULT_PC"] = hex(symbols[fault_symbol])
    if stop_at_finding is not None:
        env["BINRADAR_OBS_STOP_AT_FINDING"] = str(int(stop_at_finding))
    if required_hit is not None:
        env["BINRADAR_OBS_REQUIRED_HIT"] = f"{required_hit:020d}"
    result = subprocess.run([paths.TRACER_BIN, "-d", "page", str(guest), *args],
                            env=env, input=input_bytes, capture_output=True,
                            timeout=10, check=False)
    records = _read_trace(target, 256 * 1024 * 1024)[0] if target.exists() else []
    return result, records, target


@pytest.mark.parametrize("normal", [False, True])
def test_real_heap_two_hop_global_and_initialization(tmp_path, observation_guest, normal):
    result, records, _ = run_capture(tmp_path, observation_guest, ("normal",) if normal else ())
    assert bool(result.returncode == 0) == normal, (result.stdout, result.stderr)
    assert records[0]["kind"] == "header" and records[0]["schema_version"] == 2
    assert records[-1] == {"kind": "end", "status": "ok"}, records[-5:]
    patch = next(r for r in records if r["kind"] == "patch")
    heaps = {r["base"]: r for r in patch["regions"] if r["kind"] == "heap" and r["state"] == "live"}
    root = heaps[patch["regs"][7]]
    leaf_base = int.from_bytes(bytes.fromhex(root["data"])[:8], "little")
    leaf = heaps[leaf_base]
    root_init = int.from_bytes(bytes.fromhex(root["init"]), "little")
    leaf_init = int.from_bytes(bytes.fromhex(leaf["init"]), "little")
    assert root_init & 0xFF == 0xFF
    assert root["size"] == 32
    assert root_init >> 8 == 0
    zeroed = next(r for r in heaps.values() if r["size"] == 24)
    assert int.from_bytes(bytes.fromhex(zeroed["init"]), "little") == (1 << 24) - 1
    assert bytes.fromhex(zeroed["data"]) == bytes(24)
    assert any(r["state"] == "freed" for r in patch["regions"] if r["kind"] == "heap")
    assert leaf_init & 0xF00 == 0xF00
    assert leaf_init & 0xF000 == 0
    global_addr = observation_guest[2]["global_value"]
    glob = next(r for r in patch["regions"] if r["kind"] == "global"
                and r["base"] <= global_addr < r["base"] + r["size"])
    global_init = int.from_bytes(bytes.fromhex(glob["init"]), "little")
    assert (global_init >> (global_addr - glob["base"])) & 15 == 15
    loads = [r for r in records if r["kind"] == "load"]
    assert any(r["addr"] == root["base"] and r["size"] == 8 for r in loads)
    assert any(r["addr"] == leaf_base + 8 and r["size"] == 4 for r in loads)
    assert any(r["addr"] == observation_guest[2]["global_value"] for r in loads)
    faults = [r for r in records if r["kind"] == "fault"]
    assert bool(faults) != normal
    if faults:
        assert faults[0]["pc"] == observation_guest[2]["fault_site"]
        assert faults[0]["regs"], "divisor dependency must be captured"
        assert faults[0]["mem"] == [], "register division must not invent a memory sink"
    assert any(r["kind"] == "branch" for r in records)


def test_real_postpatch_read_is_actual_positive_interval(tmp_path, observation_guest):
    result, records, _ = run_capture(tmp_path, observation_guest, ("normal", "postread"), input_bytes=b"\x02")
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}, records[-5:]
    reads = [r for r in records if r["kind"] == "sys_read"]
    assert len(reads) == 1 and reads[0]["size"] == 1
    assert reads[0]["src"] == []


def test_real_deferred_finding_freezes_before_continuation(tmp_path, observation_guest):
    _, records, _ = run_capture(tmp_path, observation_guest, ("normal", "deferred", "continue", "exit"))
    assert records[-1] == {"kind": "end", "status": "ok"}, records[-5:]
    faults = [row for row in records if row["kind"] == "fault"]
    assert len(faults) == 1
    fault = faults[0]
    assert records[-2] == fault, "no event may follow the admitted fault boundary"
    assert fault["pc"] == observation_guest[2]["deferred_site"]
    assert fault["quality"] == "tagged", "same-access promotion must retain object identity"
    assert fault["object_id"] > 0
    assert fault["requested_size"] == 32
    assert not any(row.get("pc") == observation_guest[2]["after_deferred_site"] for row in records)


@pytest.mark.parametrize('mode', ['full', 'oracle'])
def test_exact_finding_stop_publishes_trace_without_guest_completion(tmp_path, observation_guest, mode):
    result, records, _ = run_capture(tmp_path, observation_guest,
        ('normal', 'deferred', 'continue', 'exit'), mode=mode,
        fault_symbol='deferred_site', stop_at_finding=2)
    assert result.returncode == 0 and result.stdout == b''
    assert records[-1] == {'kind': 'end', 'status': 'ok', 'stopped_at_finding': True}
    assert records[-2]['kind'] == 'fault'
    assert records[-2]['pc'] == observation_guest[2]['deferred_site']
    assert not any(row['kind'] == 'terminal_signal' for row in records)
    from binradar.plan_observations import _replay_fault
    finding = _replay_fault(records, None, observation_guest[2]['patch_site'],
                            observation_guest[2]['deferred_site'])
    assert finding['hit_id'] == 0


def test_real_disabled_mode_has_no_analysis_file(tmp_path, observation_guest):
    result, records, target = run_capture(tmp_path, observation_guest, ("normal",), enabled=False)
    assert result.returncode == 0, result.stderr
    assert not records and not target.exists()
    assert not (tmp_path / "diagnostics.jsonl").exists()


def _native_diagnostics(tmp_path):
    encoded = (tmp_path / "diagnostics.jsonl").read_bytes()
    assert 0 < len(encoded) <= 8192
    assert encoded.endswith(b"\n"), "every flushed native record must be complete"
    lines = encoded.splitlines(keepends=True)
    assert len(lines) <= 7 and all(len(line) <= 2048 for line in lines)
    rows = [json.loads(line) for line in lines]
    for row in rows:
        assert isinstance(row, dict)
        assert row["schema_version"] == 1
        assert type(row["elapsed_us"]) is int and row["elapsed_us"] >= 0
        for value in row.values():
            assert type(value) in (type(None), bool, int, str)
            if isinstance(value, str):
                assert len(value) <= 128
    kinds = [row["kind"] for row in rows]
    assert len(kinds) == len(set(kinds)), "phase timestamps must never reset"
    assert set(kinds) <= {"start", "patch", "finding_candidate", "finding_admitted",
                          "refusal", "finish", "published"}
    assert kinds[0] == "start"
    assert rows[0]["clock"] == "monotonic"
    assert type(rows[0]["monotonic_start_us"]) is int
    assert rows[0]["monotonic_start_us"] > 0
    assert [row["elapsed_us"] for row in rows] == sorted(row["elapsed_us"] for row in rows)
    if "published" in kinds:
        assert kinds[-1] == "published"
        assert "finish" in kinds and kinds.index("finish") < kinds.index("published")
    return {row["kind"]: row for row in rows}


def test_real_capacity_is_explicit_not_complete(tmp_path, observation_guest):
    result, records, _ = run_capture(tmp_path, observation_guest, ("normal",), cap=1)
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "window_overflow"}
    phases = _native_diagnostics(tmp_path)
    refusal = phases["refusal"]
    assert refusal["reason"] == "window_overflow"
    assert refusal["resource"] == "event" and refusal["detail"] == "event-limit"
    assert refusal["event_count"] == 2 and refusal["event_limit"] == 1
    assert phases["start"]["event_limit"] == 1
    assert refusal["finding_admitted"] is False
    assert refusal["finding_end_bytes"] == 0
    assert refusal["visits"] == refusal["retained_snapshots"] == 1
    assert refusal["snapshot_bytes"] > 0
    assert 0 <= refusal["event_bytes"] <= refusal["trace_limit_bytes"]
    assert phases["patch"]["pc"] == observation_guest[2]["patch_site"]
    assert phases["finish"]["status"] == phases["published"]["status"] == "window_overflow"


@pytest.mark.parametrize("cap", [None, 1], ids=["admitted", "candidate-only"])
def test_native_finding_candidate_precedes_admission_and_finish(tmp_path, observation_guest, cap):
    result, records, _ = run_capture(tmp_path, observation_guest,
                                     ("normal", "deferred", "continue", "exit"), cap=cap)
    assert result.returncode == 0, result.stderr
    phases = _native_diagnostics(tmp_path)
    assert phases["finding_candidate"]["pc"] == observation_guest[2]["deferred_site"]
    assert phases["patch"]["elapsed_us"] <= phases["finding_candidate"]["elapsed_us"]
    assert phases["finding_candidate"]["elapsed_us"] <= phases["finish"]["elapsed_us"]
    if cap is None:
        admitted = phases["finding_admitted"]
        assert admitted["pc"] == phases["finding_candidate"]["pc"]
        assert admitted["event_count"] > 0 and admitted["finding_end_bytes"] > 0
        assert phases["finding_candidate"]["elapsed_us"] <= admitted["elapsed_us"]
        assert admitted["elapsed_us"] <= phases["finish"]["elapsed_us"]
        assert "refusal" not in phases
        assert phases["finish"]["finding_admitted"] is True
        assert records[-2]["kind"] == "fault" and records[-2]["pc"] == admitted["pc"]
        status = "ok"
    else:
        assert "finding_admitted" not in phases
        assert phases["finish"]["finding_admitted"] is False
        assert not any(row["kind"] == "fault" for row in records)
        status = "window_overflow"
    assert records[-1] == {"kind": "end", "status": status}
    assert phases["finish"]["status"] == phases["published"]["status"] == status


def test_native_first_refusal_survives_admitted_cutoff(tmp_path, observation_guest):
    baseline = tmp_path / "baseline"
    limited = tmp_path / "limited"
    baseline.mkdir()
    limited.mkdir()
    args = ("normal", "deferred", "continue", "exit")
    original, original_records, _ = run_capture(baseline, observation_guest, args)
    admitted = _native_diagnostics(baseline)["finding_admitted"]
    cap = admitted["event_count"]
    result, records, _ = run_capture(limited, observation_guest, args, cap=cap)
    assert original.returncode == result.returncode == 0, (original.stderr, result.stderr)
    assert original.stdout == result.stdout == b"x", "the actual guest must finish its continuation"
    assert original_records[-1] == records[-1] == {"kind": "end", "status": "ok"}
    original_fault, = [row for row in original_records if row["kind"] == "fault"]
    fault, = [row for row in records if row["kind"] == "fault"]
    assert fault["pc"] == original_fault["pc"] == observation_guest[2]["deferred_site"]
    assert fault["fault_kind"] == original_fault["fault_kind"] == "heap-buffer-overflow"
    assert not any(row.get("pc") == observation_guest[2]["after_deferred_site"] for row in records)
    phases = _native_diagnostics(limited)
    refusal = phases["refusal"]
    assert refusal["reason"] == "window_overflow" and refusal["detail"] == "event-limit"
    assert refusal["resource"] == "event"
    assert refusal["event_count"] == cap + 1 and refusal["event_limit"] == cap
    assert refusal["finding_admitted"] is True
    assert refusal["finding_end_bytes"] == phases["finding_admitted"]["finding_end_bytes"] > 0
    assert phases["finding_admitted"]["elapsed_us"] <= refusal["elapsed_us"]
    assert phases["finish"]["finding_admitted"] is True
    assert phases["finish"]["event_count"] == cap + 1
    assert phases["finish"]["instrumentation_retired"] is True
    assert phases["finish"]["status"] == phases["published"]["status"] == "ok"


@pytest.mark.parametrize("mode", ["full", "snapshot", "oracle"])
@pytest.mark.parametrize("stop_at_finding", [False, True])
def test_native_process_transition_after_finding_stays_refused(
        tmp_path, observation_guest, mode, stop_at_finding):
    result, records, _ = run_capture(tmp_path, observation_guest,
                                     ("normal", "deferred", "continue", "exit", "transition"),
                                     mode=mode, fault_symbol="deferred_site", stop_at_finding=stop_at_finding)
    assert result.returncode == 1, result.stderr
    assert result.stdout == b"", "no fork or continuation may execute after the hard refusal"
    assert records[-1] == {"kind": "end", "status": "unsupported-process-or-thread-transition"}
    assert [r["kind"] for r in records] == ["header", "end"]
    phases = _native_diagnostics(tmp_path)
    assert phases["finding_admitted"]["pc"] == observation_guest[2]["deferred_site"]
    assert phases["finish"]["status"] == phases["published"]["status"] == records[-1]["status"]


@pytest.mark.parametrize("mode", ["snapshot", "oracle"])
def test_native_lightweight_finding_keeps_real_terminal_effects(tmp_path, observation_guest, mode):
    result, records, _ = run_capture(tmp_path, observation_guest,
                                     ("normal", "deferred", "continue", "exit"),
                                     mode=mode, cap=1, fault_symbol="deferred_site")
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["pc"] == observation_guest[2]["deferred_site"]
    phases = _native_diagnostics(tmp_path)
    assert "refusal" not in phases
    assert phases["finish"]["event_count"] == phases["finding_admitted"]["event_count"]


def test_real_prior_snapshots_preserve_uninitialized_visit(tmp_path, observation_guest):
    result, records, _ = run_capture(tmp_path, observation_guest, ("normal", "repeat", "again"))
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}, records[-5:]
    patches = [r for r in records if r["kind"] == "patch"]
    assert [p["hit_id"] for p in patches] == [0, 1]
    assert records[1:3] == patches, "old events must be replaced without dropping snapshots"
    init = []
    for patch in patches:
        root = next(r for r in patch["regions"]
                    if r["kind"] == "heap" and r["state"] == "live"
                    and r["base"] == patch["regs"][7])
        init.append(int.from_bytes(bytes.fromhex(root["init"]), "little"))
    assert init[0] & 0xFF00 == 0
    assert init[1] & 0xFF00 == 0xFF00


@pytest.fixture(scope="module")
def observation_edges(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-native-edges")
    # Every function exits directly, so a signal is the guest's real fault,
    # never a C assertion or an intentionally raised substitute signal.
    cases = {
        "dead": ("", "rdtsc; mov $42,%eax; xor %edx,%edx; xor %ecx,%ecx; fault_dead: div %ecx"),
        "consumed": ("", "rdtsc; and $4095,%eax; fault_consumed: mov (%rax),%ecx"),
        "multiply": ("mov $11,%eax", "op_multiply: mul %rax; cmp $121,%rax; jne edge_bad; test %rdx,%rdx; jne edge_bad"),
        "stack": ("mov %rdi,%rsp; movq $42,(%rsp)", ""),
        "lifetime": ("", ""),
        "scalarcopy": ("mov (%rdi),%rax; mov %rax,8(%rdi)", ""),
        "returnstore": ("mov $39,%eax; syscall; mov %rax,(%rdi)", ""),
        "timestampstore": ("rdtsc; mov %rax,(%rdi)", ""),
        "partialbyte": ("mov (%rdi),%rax; test %rdi,%rdi; setz %al; mov %rax,8(%rdi)", ""),
        "partialextend": ("mov (%rdi),%rax; test %rdi,%rdi; setz %al; movzbl %al,%eax; mov %rax,8(%rdi)", ""),
    }
    for width, suffix in ((8, "b"), (16, "w"), (32, "l"), (64, "q")):
        divisor = {8: "%cl", 16: "%cx", 32: "%ecx", 64: "%rcx"}[width]
        for signed in (False, True):
            name = f"{'i' if signed else 'u'}overflow{width}"
            if width == 8:
                pre = f"mov ${0x80 if signed else 0x100},%eax; mov $1,%ecx"
            elif signed:
                pre = f"movabs ${1 << (width - 1)},%rax; xor %edx,%edx; mov $1,%ecx"
            else:
                pre = "xor %eax,%eax; mov $1,%edx; mov $1,%ecx"
            cases[name] = (pre, f"fault_{name}: {'i' if signed else ''}div{suffix} {divisor}")
        name = f"success{width}"
        low = 100 if width == 64 else 0x1122334400000064
        high = 0 if width == 64 else 0x5566778800000000
        expected_low = {8: 0x112233440000020E, 16: 0x112233440000000E, 32: 14, 64: 14}[width]
        expected_high = {8: high, 16: high + 2, 32: 2, 64: 2}[width]
        pre = f"movabs ${low},%rax; movabs ${high},%rdx; mov $7,%ecx"
        code = (f"op_{name}: div{suffix} {divisor}; movabs ${expected_low},%r8; "
                f"cmp %r8,%rax; jne edge_bad; movabs ${expected_high},%r8; "
                "cmp %r8,%rdx; jne edge_bad")
        cases[name] = (pre, code)
    assembly = []
    for name, (pre, body) in cases.items():
        exported = [f"edge_{name}", f"patch_{name}"]
        exported += [label for label in (f"fault_{name}", f"op_{name}") if f"{label}:" in body]
        assembly.append(f".globl {', '.join(exported)}\n"
                        f"edge_{name}: {pre or 'nop'}\npatch_{name}: nop\n{body or 'nop'}\n"
                        "xor %edi,%edi; mov $60,%eax; syscall\n")
    assembly.append("edge_bad: mov $77,%edi; mov $60,%eax; syscall\n")
    declarations = "\n".join(f"extern void edge_{name}(void *);" for name in cases)
    dispatch = "\n".join(f'if (!strcmp(argv[1], "{name}")) edge_{name}(stack);' for name in cases)
    source = work / "edges.c"
    source.write_text("#include <string.h>\n#include <stdlib.h>\n#include <sys/mman.h>\n" + declarations +
                      "\nunsigned edge_global;\nint main(int argc,char **argv) {\n"
                      "if (argc != 2) return 2; void *stack=0;\n"
                      'if (!strcmp(argv[1], "stack")) { stack=mmap(0,4096,3,0x22,-1,0); if(stack==MAP_FAILED)return 2; }\n'
                      'if (!strcmp(argv[1], "lifetime")) { void *mapping=mmap(0,4096,3,0x22,-1,0); '
                      'if(mapping==MAP_FAILED)return 2; stack=malloc(32); if(!stack)return 2; *(unsigned long *)stack=42; '
                      'long nr=10; __asm__ volatile("syscall":"+a"(nr):"D"(mapping),"S"(4096L),"d"(3L):"rcx","r11","memory"); '
                      'edge_global=42; }\n'
                      'if (!strcmp(argv[1], "scalarcopy") || !strcmp(argv[1], "returnstore") || '
                      '!strcmp(argv[1], "timestampstore") || !strcmp(argv[1], "partialbyte") || '
                      '!strcmp(argv[1], "partialextend")) { stack=malloc(32); if(!stack)return 2; }\n' +
                      dispatch + "\nreturn 3; }\n" +
                      "__asm__(" + json.dumps(".text\n" + "".join(assembly)) + ");\n",
                      encoding="ascii")
    guest = work / "edges"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin", str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=20)
    table = work / "models.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.run(["nm", "-n", str(guest)], check=True,
                            capture_output=True, text=True, timeout=5).stdout
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


@pytest.mark.parametrize("case", ["dead", "consumed"])
def test_real_unsupported_effect_continues_to_actual_fault(tmp_path, observation_edges, case):
    result, records, _ = run_capture(tmp_path, observation_edges, (case,), patch_symbol=f"patch_{case}")
    assert result.returncode != 0
    assert records[-1] == {"kind": "end", "status": "ok"}, records[-5:]
    unknown = next(r for r in records if r["kind"] == "unknown" and r.get("helper") == "rdtsc")
    assert set(unknown["regs"]) == {0, 2}
    assert unknown["mem"] == []
    assert not any(unknown[k] for k in ("all_regs", "all_mem", "lifetime"))
    fault = next(r for r in records if r["kind"] == "fault")
    assert fault["pc"] == observation_edges[2][f"fault_{case}"]
    assert records.index(unknown) < records.index(fault)
    assert all(len(unknown[k]) <= 96 for k in ("reason", "opcode", "helper"))


@pytest.mark.parametrize("width", [8, 16, 32, 64])
@pytest.mark.parametrize("signed", [False, True])
def test_real_division_overflow_seeds_implicit_dividends(tmp_path, observation_edges, width, signed):
    case = f"{'i' if signed else 'u'}overflow{width}"
    result, records, _ = run_capture(tmp_path, observation_edges, (case,), patch_symbol=f"patch_{case}")
    assert result.returncode != 0
    assert records[-1] == {"kind": "end", "status": "ok"}, records[-5:]
    fault = next(r for r in records if r["kind"] == "fault")
    assert fault["pc"] == observation_edges[2][f"fault_{case}"]
    assert 0 in fault["regs"]
    assert (2 in fault["regs"]) == (width != 8)
    assert fault["mem"] == []


@pytest.mark.parametrize("width", [8, 16, 32, 64])
def test_real_division_parallel_outputs_preserve_architecture(tmp_path, observation_edges, width):
    case = f"success{width}"
    result, records, _ = run_capture(tmp_path, observation_edges, (case,), patch_symbol=f"patch_{case}")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    outputs = next(r for r in records if r["kind"] == "parallel_def"
                   and r["pc"] == observation_edges[2][f"op_{case}"])
    assert outputs["dst"] == ([0] if width == 8 else [0, 2])
    assert 0 in outputs["src"]  # Includes the old upper half for byte/word operations.
    assert (2 in outputs["src"]) == (width != 8)


def test_real_multiply_models_simultaneous_aliasing_outputs(tmp_path, observation_edges):
    result, records, _ = run_capture(tmp_path, observation_edges, ("multiply",), patch_symbol="patch_multiply")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    parallel = [r for r in records if r["kind"] == "parallel_def"
                and r["pc"] == observation_edges[2]["op_multiply"]]
    assert any(len(r["dst"]) == 2 and set(r["dst"]) & set(r["src"]) for r in parallel)


def test_real_readable_fresh_stack_is_not_initialized(tmp_path, observation_edges):
    result, records, _ = run_capture(tmp_path, observation_edges, ("stack",), patch_symbol="patch_stack")
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    stack = next(r for r in patch["regions"] if r["kind"] == "stack")
    assert stack["base"] == patch["regs"][4]
    assert bytes.fromhex(stack["data"])[:16] == bytes([42]) + bytes(15)
    init = int.from_bytes(bytes.fromhex(stack["init"]), "little")
    assert init & 0xFFFF == 0xFF


def test_real_prepatch_mapping_keeps_unrelated_lifetime(tmp_path, observation_edges):
    result, records, _ = run_capture(tmp_path, observation_edges, ("lifetime",), patch_symbol="patch_lifetime")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    obj = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][7])
    assert obj["lifetime_known"] is True
    assert int.from_bytes(bytes.fromhex(obj["init"]), "little") == 0xFF
    global_addr = observation_edges[2]["edge_global"]
    glob = next(r for r in patch["regions"] if r["kind"] == "global" and r["base"] <= global_addr < r["base"] + r["size"])
    offset = global_addr - glob["base"]
    assert bytes.fromhex(glob["data"])[offset:offset + 4] == (42).to_bytes(4, "little")
    assert (int.from_bytes(bytes.fromhex(glob["init"]), "little") >> offset) & 15 == 15


def test_real_prefix_scalar_copy_records_only_actual_written_bytes(tmp_path, observation_edges):
    result, records, _ = run_capture(tmp_path, observation_edges, ("scalarcopy",), patch_symbol="patch_scalarcopy")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    obj = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][7])
    assert obj["size"] == 32
    assert bytes.fromhex(obj["data"])[:8] == bytes.fromhex(obj["data"])[8:16]
    # The untouched source stays unknown; the destination has actual-write
    # evidence, not a claim that its uninitialized source was bitwise proved.
    assert int.from_bytes(bytes.fromhex(obj["init"]), "little") == 0xFF00


@pytest.mark.parametrize("case", ["returnstore", "timestampstore"])
def test_real_audited_unknown_scalar_results_are_initialized(tmp_path, observation_edges, case):
    result, records, _ = run_capture(tmp_path, observation_edges, (case,), patch_symbol=f"patch_{case}")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    obj = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][7])
    assert int.from_bytes(bytes.fromhex(obj["init"]), "little") == 0xFF


@pytest.mark.parametrize("case", ["partialbyte", "partialextend"])
def test_real_prefix_partial_register_store_records_actual_written_bytes(tmp_path, observation_edges, case):
    result, records, _ = run_capture(tmp_path, observation_edges, (case,), patch_symbol=f"patch_{case}")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    obj = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][7])
    assert bytes.fromhex(obj["data"])[8] == 0
    assert int.from_bytes(bytes.fromhex(obj["init"]), "little") == 0xFF00


@pytest.fixture(scope="module")
def observation_p0_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-p0")
    source = work / "p0.c"
    source.write_text(r'''
#include <stdlib.h>
void *live[2501];
extern void capture(void *, unsigned);
int main(int argc, char **argv) {
    unsigned mode = argc > 1 ? argv[1][0] - '0' : 0;
    if (mode == 4) {
        for (unsigned i = 0; i < 5; ++i) {
            void *p = malloc(16u << 20);
            if (!p) return 2;
            p = realloc(p, 0);
            free(p);
        }
        capture(0, 3);
    } else if (mode == 3) {
        /* More live objects than the former fixed table, then churn over
         * 16MiB of bitmap storage while retaining only one small block. */
        for (unsigned i = 0; i < 2501; ++i) {
            live[i] = calloc(1, 16);
            if (!live[i]) return 2;
        }
        for (unsigned i = 0; i < 4097; ++i) {
            void *p = malloc(32768);
            if (!p) return 2;
            free(p);
        }
        void *large = malloc(16u << 20);
        if (!large) return 2;
        free(large);
        live[0] = realloc(live[0], 24);
        if (!live[0]) return 2;
        free(live[1]);
        live[1] = 0;
        capture(live[2], mode);
    } else {
        void *p = malloc(32);
        if (!p) return 2;
        capture(p, mode);
    }
    return 2;
}
__asm__(
".text\n"
".globl capture, patch_site, prefix_site, non_target_site, target_deferred, fault_site\n"
"capture: cmp $5,%esi; je 6f\n"
"cmp $3,%esi; je patch_site\n"
"prefix_site: mov 32(%rdi),%ecx\n"
"patch_site: nop\n"
"cmp $3,%esi; je 9f\n"
"cmp $2,%esi; je 3f\n"
"non_target_site: mov 32(%rdi),%ecx\n"
"test %esi,%esi; jnz 4f\n"
"target_deferred: mov 36(%rdi),%ecx\n"
"jmp 9f\n"
"6: mov $2048,%r12d\n"
".globl patch_oracle\n"
"patch_oracle: nop\n"
"dec %r12d; jnz patch_oracle; jmp 4f\n"
"3: mov $4096,%r12d\n"
"2: add $1,%r10; dec %r12d; jnz 2b\n"
"4: mov $42,%eax; xor %ecx,%ecx; xor %edx,%edx\n"
"fault_site: div %ecx\n"
"9: xor %edi,%edi; mov $60,%eax; syscall\n"
);
''', encoding="ascii")
    guest = work / "p0"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin",
                    str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=20)
    table = work / "models.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.run(["nm", "-n", str(guest)], check=True,
                            capture_output=True, text=True, timeout=5).stdout
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


@pytest.fixture(scope="module")
def observation_calls_guest(tmp_path_factory):
    work = tmp_path_factory.mktemp("observation-calls")
    source = work / "calls.c"
    source.write_text(r'''
#include <stdlib.h>
#include <string.h>
extern void capture(unsigned);
int main(int argc, char **argv) { capture(argc > 1 ? argv[1][0] - '0' : 0); return 2; }
__asm__(
".text\n.globl capture, patch_site, segv_return, abort_return, fault_site\n"
"capture: sub $8,%rsp; mov %edi,%ebx; mov $26000,%r12d\n"
"test %ebx,%ebx; jnz patch_site\n"
"1: lea text(%rip),%rdi; call strlen@PLT; dec %r12d; jnz 1b\n"
"patch_site: nop\n"
"cmp $1,%ebx; je 3f\n"
"cmp $2,%ebx; je 4f\n"
"mov $26000,%r12d\n"
"2: lea text(%rip),%rdi; call strlen@PLT; dec %r12d; jnz 2b\n"
"mov $42,%eax; xor %ecx,%ecx; xor %edx,%edx\n"
"fault_site: div %ecx\n"
"3: mov $1,%edi; call strlen@PLT\n"
"segv_return: ud2\n"
"4: call abort@PLT\n"
"abort_return: ud2\n"
".section .rodata\ntext: .asciz \"abc\"\n"
);
''', encoding="ascii")
    guest = work / "calls"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin", str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=20)
    table = work / "models.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.check_output(["nm", "-n", str(guest)], text=True)
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


@pytest.mark.parametrize("mode,signal,site", [("1", 11, "segv_return"), ("2", 6, "abort_return")])
def test_dso_signal_uses_main_caller_and_saved_model_args(tmp_path, observation_calls_guest, mode, signal, site):
    result, records, _ = run_capture(tmp_path, observation_calls_guest, (mode,), fault_symbol=site)
    assert result.returncode == 128 + signal, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    fault, = [row for row in records if row["kind"] == "fault"]
    assert fault["pc"] == observation_calls_guest[2][site]
    assert fault["actual_pc"] != fault["pc"]
    assert fault["fault_kind"] == f"signal-{signal}"
    if signal == 11:
        assert len(fault["regs"]) == 3
        saved = {row["dst"]: row["src"] for row in records if row["kind"] == "def"}
        assert [saved[reg] for reg in fault["regs"]] == [[], [6], [2]]
        assert fault["mem"] == []  # No uninstrumented DSO temporary/interval seed.
    else:
        assert fault["regs"] == []


def test_saved_argument_slots_recycle_before_and_after_patch(tmp_path, observation_calls_guest):
    result, records, _ = run_capture(tmp_path, observation_calls_guest, ("0",), fault_symbol="fault_site")
    assert result.returncode == 136, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    summaries = [row for row in records if row["kind"] == "summary"]
    assert len(summaries) == 26000
    assert next(row for row in records if row["kind"] == "fault")["pc"] == observation_calls_guest[2]["fault_site"]


def test_prefix_and_non_target_findings_cannot_reserve_target(tmp_path, observation_p0_guest):
    result, records, _ = run_capture(tmp_path, observation_p0_guest, ("0",),
                                     fault_symbol="target_deferred")
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    faults = [r for r in records if r["kind"] == "fault"]
    assert len(faults) == 1
    assert faults[0]["pc"] == observation_p0_guest[2]["target_deferred"]
    assert faults[0]["fault_kind"] == "heap-buffer-overflow"


@pytest.mark.parametrize("filtered", [False, True])
def test_real_signal_outranks_earlier_deferred_finding(tmp_path, observation_p0_guest, filtered):
    result, records, _ = run_capture(tmp_path, observation_p0_guest, ("1",),
                                     fault_symbol="fault_site" if filtered else None)
    assert result.returncode != 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    faults = [r for r in records if r["kind"] == "fault"]
    assert len(faults) == 1
    assert faults[0]["pc"] == observation_p0_guest[2]["fault_site"]
    assert faults[0]["actual_pc"] == faults[0]["pc"]
    assert faults[0]["fault_kind"] == "signal-8"
    assert not any(r["kind"] == "terminal_signal" for r in records)
    phases = _native_diagnostics(tmp_path)
    assert phases["finish"]["status"] == phases["published"]["status"] == "ok"
    if not filtered:
        first_pc = observation_p0_guest[2]["non_target_site"]
        assert phases["finding_candidate"]["pc"] == phases["finding_admitted"]["pc"] == first_pc
        assert first_pc != faults[0]["pc"], "later signal must not reset first-finding telemetry"
        assert phases["finding_candidate"]["elapsed_us"] <= phases["finding_admitted"]["elapsed_us"]
        assert phases["finding_admitted"]["elapsed_us"] <= phases["finish"]["elapsed_us"]


@pytest.mark.parametrize("mode", ["full", "snapshot", "oracle"])
def test_exact_target_finding_survives_unrelated_later_signal(tmp_path, observation_p0_guest, mode):
    result, records, target = run_capture(tmp_path, observation_p0_guest, ("1",),
                                         mode=mode, fault_symbol="non_target_site")
    assert result.returncode == 136, result.stderr
    assert target.read_bytes().startswith(b"\x1f\x8b")
    assert records[-1] == {"kind": "end", "status": "ok"}
    fault, = [r for r in records if r["kind"] == "fault"]
    terminal, = [r for r in records if r["kind"] == "terminal_signal"]
    assert fault["pc"] == observation_p0_guest[2]["non_target_site"]
    assert fault["fault_kind"] == "heap-buffer-overflow"
    assert terminal["pc"] == observation_p0_guest[2]["fault_site"]
    assert terminal["actual_pc"] == terminal["pc"]
    assert terminal["fault_kind"] == "signal-8"
    assert records[-3:-1] == [fault, terminal], "target events end at the admitted finding"


def test_snapshot_mode_bounds_branches_without_window_overflow(tmp_path, observation_p0_guest):
    result, records, _ = run_capture(tmp_path, observation_p0_guest, ("2",),
                                     cap=1, mode="snapshot", fault_symbol="fault_site")
    assert result.returncode != 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert {r["kind"] for r in records} == {"header", "patch", "branch", "fault", "end"}
    assert len([r for r in records if r["kind"] == "branch"]) == 1024
    assert next(r for r in records if r["kind"] == "fault")["pc"] == observation_p0_guest[2]["fault_site"]


def test_oracle_mode_reaches_fault_without_event_or_visit_capacity(tmp_path, observation_p0_guest):
    result, records, _ = run_capture(tmp_path, observation_p0_guest, ("5",),
                                    patch_symbol="patch_oracle", mode="oracle", cap=1)
    assert result.returncode == 136, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch, = [row for row in records if row["kind"] == "patch"]
    fault, = [row for row in records if row["kind"] == "fault"]
    assert patch["pc"] == observation_p0_guest[2]["patch_oracle"]
    assert fault["pc"] == observation_p0_guest[2]["fault_site"]
    assert fault["fault_kind"] == "signal-8"
    assert {row["kind"] for row in records} == {"header", "patch", "fault", "end"}
    assert "regions" not in patch  # Oracle evidence cannot masquerade as slice input.


@pytest.mark.parametrize("case,site", [("0", "target_deferred"), ("1", "fault_site")])
def test_oracle_keeps_target_filter_and_signal_precedence(tmp_path, observation_p0_guest, case, site):
    _, records, _ = run_capture(tmp_path, observation_p0_guest, (case,),
                               mode="oracle", cap=1, fault_symbol=site)
    assert records[-1] == {"kind": "end", "status": "ok"}
    fault, = [row for row in records if row["kind"] == "fault"]
    assert fault["pc"] == observation_p0_guest[2][site]


@pytest.mark.parametrize("case,signal,site", [("1", 11, "segv_return"), ("2", 6, "abort_return")])
def test_oracle_dso_signal_preserves_caller_identity(tmp_path, observation_calls_guest, case, signal, site):
    result, records, _ = run_capture(tmp_path, observation_calls_guest, (case,), mode="oracle", cap=1)
    fault, = [row for row in records if row["kind"] == "fault"]
    assert result.returncode == 128 + signal, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert fault["pc"] == observation_calls_guest[2][site]
    assert fault["actual_pc"] != fault["pc"]


def test_zero_size_realloc_releases_pending_bitmap(tmp_path, observation_p0_guest):
    result, records, _ = run_capture(tmp_path, observation_p0_guest, ("4",), mode="snapshot", cap=1)
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(row for row in records if row["kind"] == "patch")
    heaps = [row for row in patch["regions"] if row["kind"] == "heap"]
    assert len(heaps) == 5
    assert all(row["state"] == "freed" and row["data"] == row["init"] == "" for row in heaps)


def test_live_object_growth_and_freed_bitmap_reclamation(tmp_path, observation_p0_guest):
    result, records, _ = run_capture(tmp_path, observation_p0_guest, ("3",), mode="snapshot", cap=1)
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    heaps = [r for r in patch["regions"] if r["kind"] == "heap"]
    current = [r for r in heaps if r["state"] == "live"]
    retired = [r for r in heaps if r["state"] == "freed"]
    assert len(current) == 2500
    assert len(retired) == 2048
    grown = next(r for r in current if r["size"] == 24)
    assert int.from_bytes(bytes.fromhex(grown["init"]), "little") == (1 << 16) - 1
    assert all(r["data"] == r["init"] == "" for r in retired)
    assert any(r["size"] == 16 << 20 for r in retired)
    assert len({r["object_id"] for r in heaps}) == len(heaps)
    assert not any(r["base"] == grown["base"] and r["object_id"] == grown["object_id"]
                   for r in retired)


@pytest.fixture(scope="module")
def observation_p1_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-cpu-dso")
    library = work / "writer.c"
    library.write_text(r'''
void p1_write(unsigned char *p, void *state) {
    p[8] = 7;
    p[9] = 9;
    __asm__ volatile("fxsave (%0)" : : "r"(state) : "memory");
}
void p1_bad(void) {
    __asm__ volatile("xor %%eax,%%eax; fxsave (%%rax)" : : : "rax", "memory");
}
''', encoding="ascii")
    subprocess.run(["cc", "-O0", "-shared", "-fPIC", str(library), "-o", str(work / "libwriter.so")],
                   check=True, capture_output=True, timeout=20)
    source = work / "p1.c"
    source.write_text(r'''
#include <stdlib.h>
unsigned p1_global = 42;
unsigned char p1_state[512] __attribute__((aligned(16)));
extern void p1_capture(void *, unsigned, void *);
int main(int argc, char **argv) {
    unsigned char *p = malloc(128), *other = malloc(16);
    if (!p || !other) return 2;
    *(unsigned long *)p = 42;
    *(double *)(p + 16) = 6.0;
    *(double *)(p + 24) = 2.0;
    *(unsigned long *)other = 43;
    p1_capture(p, argc > 1 ? argv[1][0] - '0' : 0, other);
    return 3;
}
__asm__(
".text\n.globl p1_capture, patch_zero, patch_fp, patch_indirect, patch_externalpre, patch_externalpost, patch_env, patch_bad\n"
".globl op_add, op_mul, op_div, op_convert, op_trunc, op_compare, result_store, compare_store, indirect_return, external_return, bad_return\n"
"p1_capture: sub $8,%rsp; mov %rdi,%r12; mov %rdx,%r13\n"
"cmp $1,%esi; je patch_fp\n"
"cmp $2,%esi; je patch_indirect\n"
"cmp $3,%esi; je 3f\n"
"cmp $4,%esi; je patch_externalpost\n"
"cmp $5,%esi; je patch_env\n"
"cmp $6,%esi; je patch_bad\n"
"pxor %xmm0,%xmm0; movdqu %xmm0,32(%r12)\n"
"patch_zero: nop; jmp p1_exit\n"
"patch_fp: movsd 16(%r12),%xmm0\n"
"op_add: addsd 24(%r12),%xmm0\n"
"op_mul: mulsd 24(%r12),%xmm0\n"
"op_div: divsd 24(%r12),%xmm0\n"
"mov (%r12),%eax\n"
"op_convert: cvtsi2sd %eax,%xmm1\n"
"op_trunc: cvttsd2si %xmm0,%eax\n"
"result_store: mov %eax,48(%r12); cmp $8,%eax; jne p1_fail\n"
"op_compare: ucomisd %xmm1,%xmm0\n"
"setb %al\n"
"compare_store: mov %al,52(%r12); cmp $1,%al; jne p1_fail\n"
"cvtsi2sdq (%r12),%xmm2; cvttsd2siq %xmm2,%rax; cmp $42,%rax; jne p1_fail\n"
"pshufd $0,%xmm2,%xmm3; punpcklqdq %xmm1,%xmm3; pand %xmm2,%xmm3; por %xmm0,%xmm3\n"
"jmp p1_exit\n"
"patch_indirect: lea p1_leaf(%rip),%rax; call *%rax\n"
"indirect_return: cmp $42,%rax; jne p1_fail\n"
"lea p1_text(%rip),%rdi; call puts@PLT\n"
"cmpq $42,(%r12); jne p1_fail; jmp p1_exit\n"
"p1_leaf: mov (%r12),%rax; ret\n"
"3: lea p1_state(%rip),%rsi; call p1_write@PLT\n"
"patch_externalpre: nop; jmp p1_exit\n"
"patch_externalpost: lea p1_state(%rip),%rsi; call p1_write@PLT\n"
"external_return: cmpq $42,(%r12); jne p1_fail; cmpq $43,(%r13); jne p1_fail; jmp p1_exit\n"
"patch_env: std; cld; mov %fs:0,%rax; mov %rax,64(%r12)\n"
"pxor %xmm0,%xmm0; mov $42,%eax; pinsrw $3,%eax,%xmm0; movdqu %xmm0,80(%r12)\n"
"jmp p1_exit\n"
"patch_bad: call p1_bad@PLT\n"
"bad_return: ud2\n"
"p1_exit: xor %edi,%edi; mov $60,%eax; syscall\n"
"p1_fail: mov $77,%edi; mov $60,%eax; syscall\n"
".section .rodata\np1_text: .asciz \"local diagnostic\"\n"
);
''', encoding="ascii")
    guest = work / "p1"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin", str(source),
                    "-L", str(work), "-Wl,-rpath," + str(work), "-lwriter", "-o", str(guest)],
                   check=True, capture_output=True, timeout=20)
    table = work / "models.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.check_output(["nm", "-n", str(guest)], text=True)
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


def test_pxor_zero_store_is_initialized_before_patch(tmp_path, observation_p1_guest):
    result, records, _ = run_capture(tmp_path, observation_p1_guest, ("0",), patch_symbol="patch_zero")
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    obj = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][12])
    assert bytes.fromhex(obj["data"])[32:48] == bytes(16)
    assert (int.from_bytes(bytes.fromhex(obj["init"]), "little") >> 32) & 0xFFFF == 0xFFFF
    assert obj["lifetime_known"] is True


def _stored_input_bytes(records, store):
    """Follow the emitted data dependence, including simultaneous outputs."""
    pending = set(store["src"])
    inputs = set()
    for row in reversed(records[:records.index(store)]):
        kind = row["kind"]
        if kind in {"def", "summary", "load"} and row["dst"] in pending:
            pending.remove(row["dst"])
            pending.update(row.get("src", row.get("addr_regs", [])))
            spans = [{"addr": row["addr"], "size": row["size"]}] if kind == "load" else row.get("mem", [])
            for span in spans:
                inputs.update(range(span["addr"], span["addr"] + span["size"]))
        elif kind == "parallel_def" and pending.intersection(row["dst"]):
            pending.difference_update(row["dst"])
            pending.update(row["src"])
        elif kind == "unknown":
            assert not row["all_mem"] and not row["lifetime"], row
            assert not pending.intersection(row["regs"]), row
    return inputs


def test_scalar_fp_and_compare_keep_memory_dependencies(tmp_path, observation_p1_guest):
    result, records, _ = run_capture(tmp_path, observation_p1_guest, ("1",), patch_symbol="patch_fp")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    base = patch["regs"][12]
    arithmetic = next(r for r in records if r["kind"] == "store" and r["addr"] == base + 48)
    compare = next(r for r in records if r["kind"] == "store" and r["addr"] == base + 52)
    assert set(range(base + 16, base + 32)) <= _stored_input_bytes(records, arithmetic)
    assert set(range(base, base + 4)) | set(range(base + 16, base + 32)) <= _stored_input_bytes(records, compare)
    assert not any(r["kind"] == "unknown" and r.get("helper") in
                   {"addsd", "mulsd", "divsd", "cvtsi2sd", "cvttsd2si", "ucomisd",
                    "pshufd_xmm", "punpcklqdq_xmm", "pand_xmm", "por_xmm"} for r in records)


@pytest.mark.parametrize("case,patch", [("2", "patch_indirect"), ("5", "patch_env")])
def test_guest_control_tls_flags_and_env_accesses_have_no_host_unknown(tmp_path, observation_p1_guest, case, patch):
    result, records, _ = run_capture(tmp_path, observation_p1_guest, (case,), patch_symbol=patch)
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    unknown = [r for r in records if r["kind"] == "unknown"]
    assert not any(r.get("helper") == "lookup_tb_ptr" or
                   r["reason"] == "undefined-scratch-live-in" or
                   r.get("opcode", "").startswith(("ld", "st")) for r in unknown)
    assert not any(r["all_mem"] or r["lifetime"] for r in unknown)


def test_prepatch_dso_stores_initialize_only_actual_ranges(tmp_path, observation_p1_guest):
    result, records, _ = run_capture(tmp_path, observation_p1_guest, ("3",), patch_symbol="patch_externalpre")
    assert result.returncode == 0, result.stderr
    patch = next(r for r in records if r["kind"] == "patch")
    root = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][12])
    other = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][13])
    assert bytes.fromhex(root["data"])[8:10] == bytes([7, 9])
    assert int.from_bytes(bytes.fromhex(root["init"]), "little") == 0xFF | 0x300 | (0xFFFF << 16)
    assert int.from_bytes(bytes.fromhex(other["init"]), "little") == 0xFF
    assert root["lifetime_known"] and other["lifetime_known"]
    assert records[-1] == {"kind": "end", "status": "ok"}


def test_postpatch_dso_and_helper_stores_emit_bounded_uncertainty(tmp_path, observation_p1_guest):
    result, records, _ = run_capture(tmp_path, observation_p1_guest, ("4",), patch_symbol="patch_externalpost")
    assert result.returncode == 0, (result.stderr, records[-5:])
    patch = next(r for r in records if r["kind"] == "patch")
    base = patch["regs"][12]
    unknown = [r for r in records if r["kind"] == "unknown"]
    assert not any(r["all_mem"] or r["lifetime"] or r["all_regs"] or
                   r["reason"] == "undefined-scratch-live-in" for r in unknown)
    spans = [s for r in unknown for s in r["mem"]]
    heap_bytes = {a for s in spans for a in range(max(base, s["addr"]), min(base + 128, s["addr"] + s["size"]))}
    assert heap_bytes == {base + 8, base + 9}
    state = observation_p1_guest[2]["p1_state"]
    assert any(s["addr"] <= state < s["addr"] + s["size"] for s in spans)
    barriers = [r for r in unknown if r["reason"] == "unsupported-external-call-effects"]
    assert barriers and all(set(r["regs"]) == {0, 1, 2, 6, 7, 8, 9, 10, 11} for r in barriers)
    assert records[-1] == {"kind": "end", "status": "ok"}


def test_faulted_helper_write_attempt_is_not_successful_store(tmp_path, observation_p1_guest):
    result, records, _ = run_capture(tmp_path, observation_p1_guest, ("6",), patch_symbol="patch_bad",
                                     fault_symbol="bad_return")
    assert result.returncode != 0
    assert records[-1] == {"kind": "end", "status": "ok"}
    fault = next(r for r in records if r["kind"] == "fault")
    assert fault["pc"] == observation_p1_guest[2]["bad_return"]
    assert not any(r["kind"] == "unknown" and any(s["addr"] < 512 for s in r["mem"]) for r in records)


@pytest.fixture(scope="module")
def observation_p3_guests(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-p3")
    source = work / "p3.c"
    source.write_text(r'''
#include <string.h>
unsigned long field, prefix_count, after_count, libc_effects;
char libc_source[8] = "fixture", libc_destination[8];
__attribute__((noinline)) int libc_effect(void) {
    memcpy(libc_destination, libc_source, sizeof(libc_source));
    ++libc_effects;
    return strcmp(libc_destination, libc_source);
}
#ifdef LARGE
unsigned char large_snapshot[3 * 1024 * 1024];
#endif
extern void middle(void *), cached(void *), cache_write(void *);
extern void first_fault(void), first_call(void), first_ret(void);
extern void visits(void *, unsigned), buffered(void), libc_boundary(void), constant_kill(void *);
int main(int argc, char **argv) {
    char mode = argc > 1 ? argv[1][0] : 'm';
    if (mode == 'l') { if (libc_effect()) return 4; libc_boundary(); }
#ifdef LARGE
    if (mode == 'z') {
        unsigned x = 1;
        for (unsigned i = 0; i < 65536; ++i) {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            large_snapshot[i] = x;
        }
    }
#endif
    if (mode == 'k') { constant_kill(&field); return field != 7; }
    if (mode == 'm') { middle(&field); return prefix_count != 1 || after_count != 1; }
    if (mode == 'c') { cache_write(&field); cached(&field); return field != 2; }
    if (mode == 'f') first_fault();
    if (mode == 'a') { first_call(); return after_count != 1; }
    if (mode == 'r') { first_ret(); return 0; }
    if (mode == 'b') buffered();
#ifdef LARGE
    visits(&field, 5);
#else
    visits(&field, 1025);
#endif
    return 3;
}
__asm__(
".text\n"
".globl middle, patch_middle, cached, patch_cached, cache_write, cached_store\n"
"middle: incq prefix_count(%rip)\n"
"mov $41,%r10d\n"
"patch_middle: incq after_count(%rip)\n"
"add $1,%r10d; cmp $42,%r10d; jne bad\n"
"ret\n"
"cache_write: mov (%rdi),%rax; add $1,%rax\n"
"cached_store: mov %rax,(%rdi); ret\n"
"cached: sub $8,%rsp\n"
"patch_cached: nop\n"
"call cache_write; add $8,%rsp; ret\n"
".globl first_fault, patch_first_fault, first_call, patch_first_call\n"
".globl first_ret, patch_first_ret\n"
"first_fault: xor %eax,%eax\n"
"patch_first_fault: mov (%rax),%ecx; ret\n"
"first_call: sub $8,%rsp\n"
"patch_first_call: call callee\n"
"add $8,%rsp; ret\n"
"callee: incq after_count(%rip); ret\n"
"first_ret:\n"
"patch_first_ret: ret\n"
".globl constant_kill, patch_kill, constant_store\n"
"constant_kill:\npatch_kill: nop\n"
"mov (%rdi),%rax\n"
"constant_store: movq $7,(%rdi); ret\n"
".globl libc_boundary, patch_libc, fault_libc, libc_ret\n"
"libc_boundary: sub $8,%rsp\n"
"patch_libc: incq after_count(%rip)\n"
"call libc_effect; test %eax,%eax; jnz bad\n"
"cmpq $2,libc_effects(%rip); jne bad\n"
"cmpq $1,after_count(%rip); jne bad\n"
"call ret_only\n"
"mov $42,%eax; xor %edx,%edx; xor %ecx,%ecx\n"
"fault_libc: div %ecx\n"
"ret_only:\nlibc_ret: ret\n"
".globl visits, patch_many, fault_many, buffered, patch_buffered, fault_buffered\n"
"visits: mov %esi,%r12d; lea -1(%rsi),%r13d\n"
"patch_many: mov (%rdi),%ecx\n"
"incq (%rdi); dec %r12d; jnz patch_many\n"
"sub %r13d,%ecx; mov $42,%eax; xor %edx,%edx\n"
"fault_many: div %ecx; ret\n"
"buffered: mov $1,%r12d\n"
"patch_buffered: incq after_count(%rip)\n"
"mov $1,%eax; mov $1,%edi; lea marker(%rip),%rsi; mov $1,%edx; syscall\n"
"xor %eax,%eax; xor %edi,%edi; sub $8,%rsp; mov %rsp,%rsi; mov $1,%edx; syscall\n"
"mov $42,%eax; xor %edx,%edx; xor %ecx,%ecx\n"
"fault_buffered: div %ecx\n"
"bad: mov $77,%edi; mov $60,%eax; syscall\n"
".section .rodata\nmarker: .byte 120\n"
);
''', encoding="ascii")
    fixtures = {}
    for size, flags in (("small", []), ("large", ["-DLARGE"])):
        guest = work / size
        subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin", *flags,
                        str(source), "-o", str(guest)],
                       check=True, capture_output=True, timeout=20)
        table = work / f"{size}.plt"
        subprocess.run(paths.find_models_command(str(guest), str(table)),
                       check=True, capture_output=True, timeout=20)
        output = subprocess.check_output(["nm", "-n", str(guest)], text=True, timeout=5)
        symbols = {row.split()[2]: int(row.split()[0], 16)
                   for row in output.splitlines() if len(row.split()) == 3}
        fixtures[size] = guest, table, symbols
    return fixtures


def test_patch_middle_of_tb_restarts_without_repeated_effects(tmp_path, observation_p3_guests):
    fixture = observation_p3_guests["small"]
    result, records, _ = run_capture(tmp_path, fixture, ("m",), patch_symbol="patch_middle")
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch, = [r for r in records if r["kind"] == "patch"]
    glob = next(r for r in patch["regions"] if r["kind"] == "global")
    data = bytes.fromhex(glob["data"])
    for symbol, expected in (("prefix_count", 1), ("after_count", 0)):
        offset = fixture[2][symbol] - glob["base"]
        assert int.from_bytes(data[offset:offset + 8], "little") == expected
    assert any(r["kind"] == "store" and r["addr"] == fixture[2]["after_count"] for r in records)
    assert not any(r["kind"] == "store" and r["addr"] == fixture[2]["prefix_count"] for r in records)


def test_prepatch_cached_tb_is_reinstrumented_after_activation(tmp_path, observation_p3_guests):
    fixture = observation_p3_guests["small"]
    result, records, _ = run_capture(tmp_path, fixture, ("c",), patch_symbol="patch_cached")
    assert result.returncode == 0, result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    stores = [r for r in records if r["kind"] == "store" and r["pc"] == fixture[2]["cached_store"]]
    assert len(stores) == 1
    assert stores[0]["addr"] == fixture[2]["field"]
    assert any(r["kind"] == "load" and r["addr"] == fixture[2]["field"] for r in records)


@pytest.mark.parametrize("mode,site", [("f", "fault"), ("a", "call"), ("r", "ret")])
def test_first_patch_instruction_preserves_fault_call_and_ret(tmp_path, observation_p3_guests, mode, site):
    fixture = observation_p3_guests["small"]
    symbol = f"patch_first_{site}"
    result, records, _ = run_capture(tmp_path, fixture, (mode,), patch_symbol=symbol)
    assert result.returncode == (139 if mode == "f" else 0), result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert [r["hit_id"] for r in records if r["kind"] == "patch"] == [0]
    if mode == "f":
        fault = records[-2]
        assert fault["kind"] == "fault" and fault["pc"] == fixture[2][symbol]
        assert fault["fault_kind"] == "signal-11" and fault["mem"] == [{"addr": 0, "size": 4}]
        assert fault["regs"]
    elif mode == "r":
        assert not any(r["kind"] == "branch" and r["pc"] == fixture[2][symbol]
                       for r in records), "ret is not a conditional predicate"
        patch = next(r for r in records if r["kind"] == "patch")
        assert any(r["kind"] == "load" and r["pc"] == fixture[2][symbol]
                   and r["addr"] == patch["regs"][4] for r in records)
    else:
        assert any(r["kind"] == "store" and r["addr"] == fixture[2]["after_count"] for r in records)


@pytest.mark.parametrize("mode,perturb", [("full", 85), ("snapshot", 85), ("snapshot", 170)])
def test_repeated_patch_visits_keep_first_and_latest_actual_ids(tmp_path, observation_p3_guests, mode, perturb):
    fixture = observation_p3_guests["small"]
    result, records, _ = run_capture(tmp_path, fixture, ("v",), patch_symbol="patch_many", mode=mode,
                                     perturb=perturb)
    assert result.returncode == 136, result.stderr
    patches = [r for r in records if r["kind"] == "patch"]
    expected = [*range(8), *range(8, 1025, 128)] if mode == "snapshot" else [*range(8), *range(1017, 1025)]
    assert [r["hit_id"] for r in patches] == expected
    sampling = {"total_visits": 1025, "retained_visits": len(expected)}
    if mode == "snapshot":
        sampling["policy"] = "geometric"
    assert records[-1] == {"kind": "end", "status": "ok", "sampling": sampling}
    assert records[0]["capture_mode"] == mode
    for patch in patches:
        glob = next(r for r in patch["regions"] if r["kind"] == "global")
        offset = fixture[2]["field"] - glob["base"]
        assert int.from_bytes(bytes.fromhex(glob["data"])[offset:offset + 8], "little") == patch["hit_id"]
    fault = records[-2]
    assert fault["kind"] == "fault" and fault["pc"] == fixture[2]["fault_many"]
    phases = _native_diagnostics(tmp_path)
    assert phases["patch"]["pc"] == fixture[2]["patch_many"]
    assert phases["finish"]["visits"] == 1025
    assert phases["finish"]["status"] == phases["published"]["status"] == "ok"
    if mode == "snapshot":
        assert not {"def", "parallel_def", "load", "store", "summary"} & {r["kind"] for r in records}
        assert "activated=0" in result.stderr.decode()
        assert not any(r["kind"] == "branch" for r in records), "unsampled final visits have no borrowed branch window"
        assert phases["finish"]["snapshot_encodes"] < 80
    else:
        assert phases["finish"]["snapshot_encodes"] == 1025
        loads = [r for r in records if r["kind"] == "load" and r["addr"] == fixture[2]["field"]]
        assert len(loads) == 2  # Current visit's explicit load and increment's load.
        assert "activated=1" in result.stderr.decode()


def test_large_repeated_snapshots_evict_without_cumulative_failure(tmp_path, observation_p3_guests):
    fixture = observation_p3_guests["large"]
    result, records, _ = run_capture(tmp_path, fixture, ("v",), patch_symbol="patch_many")
    assert result.returncode == 136, result.stderr
    patches = [r for r in records if r["kind"] == "patch"]
    assert [r["hit_id"] for r in patches] == [3, 4]
    assert records[-1] == {"kind": "end", "status": "ok",
                           "sampling": {"total_visits": 5, "retained_visits": 2}}
    assert sum(len(bytes.fromhex(r["data"])) for p in patches for r in p["regions"]) <= 8 * 1024 * 1024
    assert records[-2]["kind"] == "fault" and records[-2]["pc"] == fixture[2]["fault_many"]


def test_snapshot_payload_and_events_remain_in_memory_until_finish(tmp_path, observation_p3_guests):
    guest, table, symbols = observation_p3_guests["large"]
    target = tmp_path / "buffered.jsonl"
    env = {"PATH": os.environ["PATH"], "BINRADAR_FORKSERVER_ENABLE": "0",
           "BINRADAR_OSPREY_ENABLE": "0", "BINRADAR_TRACE_FILE": "none",
           "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
           "PLT_INFO_FILE": str(table), "BINRADAR_OBS_ANALYSIS": "1",
           "BINRADAR_OBS_PATCH_LOC": hex(symbols["patch_buffered"]),
           "BINRADAR_OBS_TRACE_FILE": str(target)}
    with subprocess.Popen([paths.TRACER_BIN, "-d", "page", str(guest), "b"],
                          env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        try:
            assert select.select([process.stdout], [], [], 5)[0], "guest did not reach post-patch handshake"
            assert os.read(process.stdout.fileno(), 1) == b"x"
            compressed_header = target.read_bytes()
            assert compressed_header.startswith(b"\x1f\x8b")
            live_header = json.loads(gzip.decompress(compressed_header))
            assert live_header["kind"] == "header" and live_header["schema_version"] == 2
            assert "architecture" in live_header
            assert len(compressed_header) < 1024
            _, stderr = process.communicate(b"x", timeout=5)
            assert process.returncode == 136, stderr
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=5)
    records = _read_trace(target, 256 * 1024 * 1024)[0]
    encoded = target.read_bytes()
    decoded = gzip.decompress(encoded)
    assert json.loads(decoded.splitlines()[0]) == live_header
    assert len(encoded) < len(decoded) // 4
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert records[-2]["pc"] == symbols["fault_buffered"]
    assert any(r["kind"] == "store" and r["addr"] == symbols["after_count"] for r in records)
    assert len(next(r for r in records if r["kind"] == "patch")["regions"][0]["data"]) > 6 * 1024 * 1024


@pytest.mark.parametrize("interrupted", [False, True], ids=["continued", "killed"])
def test_native_live_diagnostics_survive_controlled_continuation(tmp_path, observation_p3_guests, interrupted):
    guest, table, symbols = observation_p3_guests["small"]
    target = tmp_path / "observation.jsonl"
    diagnostics = tmp_path / "diagnostics.jsonl"
    env = {"PATH": os.environ["PATH"], "BINRADAR_FORKSERVER_ENABLE": "0",
           "BINRADAR_OSPREY_ENABLE": "0", "BINRADAR_TRACE_FILE": "none",
           "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
           "PLT_INFO_FILE": str(table), "BINRADAR_OBS_ANALYSIS": "1",
           "BINRADAR_OBS_PATCH_LOC": hex(symbols["patch_buffered"]),
           "BINRADAR_OBS_TRACE_FILE": str(target),
           "BINRADAR_OBS_DIAGNOSTICS_FILE": str(diagnostics)}
    with subprocess.Popen([paths.TRACER_BIN, "-d", "page", str(guest), "b"],
                          env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        try:
            assert select.select([process.stdout], [], [], 5)[0], "guest did not reach continuation barrier"
            assert os.read(process.stdout.fileno(), 1) == b"x"
            before = _native_diagnostics(tmp_path)
            prefix = diagnostics.read_bytes()
            assert list(before) == ["start", "patch"]
            assert before["patch"]["pc"] == symbols["patch_buffered"]
            assert json.loads(gzip.decompress(target.read_bytes()))["kind"] == "header"
            if interrupted:
                process.kill()
                _, stderr = process.communicate(timeout=5)
                assert process.returncode == -9, stderr
            else:
                _, stderr = process.communicate(b"x", timeout=5)
                assert process.returncode == 136, stderr
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=5)
    after = _native_diagnostics(tmp_path)
    assert diagnostics.read_bytes().startswith(prefix)
    assert all(after[kind] == row for kind, row in before.items())
    if interrupted:
        assert after == before
        assert "finish" not in after and "published" not in after
        assert json.loads(gzip.decompress(target.read_bytes()))["kind"] == "header"
    else:
        assert after["patch"]["elapsed_us"] <= after["finish"]["elapsed_us"]
        assert after["finish"]["status"] == after["published"]["status"] == "ok"
        records = _read_trace(target, 256 * 1024 * 1024)[0]
        assert records[-1] == {"kind": "end", "status": "ok"}
        assert records[-2]["pc"] == symbols["fault_buffered"]


def test_modeled_libc_before_after_activation_has_exact_once_guest_effects(tmp_path, observation_p3_guests):
    fixture = observation_p3_guests["small"]
    captured = {}
    for mode in ("oracle", "full"):
        work = tmp_path / mode
        work.mkdir()
        result, records, _ = run_capture(work, fixture, ("l",), mode=mode,
                                         patch_symbol="patch_libc", fault_symbol="fault_libc")
        assert result.returncode == 136, result.stderr
        assert records[-1] == {"kind": "end", "status": "ok"}
        fault, = [r for r in records if r["kind"] == "fault"]
        assert fault["pc"] == fixture[2]["fault_libc"]
        captured[mode] = records
    records = captured["full"]
    patch, = [r for r in records if r["kind"] == "patch"]
    glob = next(r for r in patch["regions"] if r["kind"] == "global")
    raw = bytes.fromhex(glob["data"])
    for symbol, expected in (("libc_effects", 1), ("after_count", 0)):
        offset = fixture[2][symbol] - glob["base"]
        assert int.from_bytes(raw[offset:offset + 8], "little") == expected
        stores = [r for r in records if r["kind"] == "store" and r["addr"] == fixture[2][symbol]]
        assert len(stores) == 1, "post-flush main-image effects execute and instrument once"
    copies = [r for r in records if r["kind"] == "copy" and
              r["dst_addr"] == fixture[2]["libc_destination"]]
    assert len(copies) == 1 and copies[0]["size"] == 8
    assert any(r["kind"] == "summary" and any(
        m["addr"] == fixture[2]["libc_source"] for m in r["mem"]) for r in records)
    eip_id = records[0]["architecture"]["hidden_base"] + 16
    assert not any(r["kind"] == "def" and r["dst"] == eip_id for r in records)
    assert not any(r["kind"] == "branch" and
                   (eip_id in r["src"] or r["pc"] == fixture[2]["libc_ret"]) for r in records)


def test_constant_store_kills_reused_scratch_origin(tmp_path, observation_p3_guests):
    fixture = observation_p3_guests["small"]
    result, records, _ = run_capture(tmp_path, fixture, ("k",), patch_symbol="patch_kill")
    assert result.returncode == 0, result.stderr
    store, = [r for r in records if r["kind"] == "store" and
              r["pc"] == fixture[2]["constant_store"]]
    assert _stored_input_bytes(records, store) == set(), "constant reuse must kill the earlier load"


@pytest.mark.parametrize("kind", ["events", "snapshot"])
def test_compressed_trace_ceiling_includes_snapshots_and_terminal(tmp_path, observation_calls_guest,
                                                                observation_p3_guests, kind):
    fixture = observation_calls_guest if kind == "events" else observation_p3_guests["large"]
    result, records, target = run_capture(tmp_path, fixture, ("0",) if kind == "events" else ("z",),
                                         patch_symbol="patch_site" if kind == "events" else "patch_many",
                                         byte_cap=32768)
    assert result.returncode == 136, result.stderr
    assert 0 < target.stat().st_size <= 32768
    assert records[-1]["status"] == ("window_overflow" if kind == "events" else "trace-byte-capacity")
    assert [r["kind"] for r in records] == ["header", "terminal_signal", "end"]
    assert target.stat().st_size < 2048
    raw = [json.loads(line) for line in gzip.decompress(target.read_bytes()).splitlines()]
    assert raw[0].pop("snapshot_payloads") == 1
    assert records == raw


def test_no_hit_full_capture_allocates_no_scalar_descriptors(tmp_path, observation_p3_guests):
    result, records, _ = run_capture(tmp_path, observation_p3_guests["small"], ("m",), patch_symbol="patch_many")
    assert result.returncode == 0, result.stderr
    assert records[0]["kind"] == "header" and records[0]["schema_version"] == 2
    assert records[1:] == [{"kind": "end", "status": "patch-not-reached"}]
    assert "descriptors=0 activated=0" in result.stderr.decode()
    phases = _native_diagnostics(tmp_path)
    assert list(phases) == ["start", "finish", "refusal", "published"]
    assert phases["refusal"]["reason"] == "patch-not-reached"
    assert phases["published"]["status"] == "patch-not-reached"


@pytest.fixture(scope="module")
def observation_resource_guests(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-resources")
    source = work / "resources.c"
    source.write_text(r'''
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
unsigned independent_value = 1;
void *resource_objects[3];
#ifdef LARGE_GLOBAL
unsigned char oversized_global[9u * 1024u * 1024u];
#endif
extern void *resource_malloc(unsigned long);
extern void resource_capture(void *);
extern void resource_constants(void);
unsigned constant_result;
int main(int argc, char **argv) {
    char mode = argc > 1 ? argv[1][0] : 'g';
    if (mode == 'c') { resource_constants(); return 2; }
    void *crossing = 0;
    if (mode == 'H') crossing = resource_malloc(453ul << 20);
    if (mode == 'O' || mode == 'o') {
        unsigned count = mode == 'O' ? 65537 : 3;
        for (unsigned i = 0; i < count; ++i) {
            crossing = malloc(1);
            if (!crossing) return 2;
        }
    }
    if (mode == 's') {
        unsigned char *p = malloc(262144);
        if (!p) return 2;
        for (unsigned i = 0; i < 262144; i += 64) p[i] = 7;
        crossing = p;
    }
    if (mode == 'R') {
        unsigned char *p = malloc(2048);
        if (!p) return 2;
        for (unsigned i = 0; i < 2048; i += 64) p[i] = 7;
        p = realloc(p, 1024);
        if (!p) return 2;
        p = realloc(p, 3072);
        if (!p) return 2;
        for (unsigned i = 0; i < 128; ++i) {
            unsigned char *q = malloc(4096);
            if (!q) return 2;
            for (unsigned j = 0; j < 4096; j += 64) q[j] = 7;
            if (i & 1) memset(q, 0, 4096);
            free(q);
        }
        resource_objects[1] = malloc(4096);
        if (!resource_objects[1]) return 2;
        crossing = p;
    }
    if (mode == 'j') {
        unsigned char *src = malloc(8192), *dst = calloc(1, 8192);
        if (!src || !dst) return 2;
        for (unsigned i = 0; i < 8192; i += 2) src[i] = 7;
        memcpy(dst, src, 8192);
        memmove(dst + 1, dst, 8191);
        src = realloc(src, 3072);
        if (!src) return 2;
        src = realloc(src, 6144);
        if (!src) return 2;
        resource_objects[0] = src; resource_objects[1] = dst;
        crossing = src;
    }
    if (mode == 'q') {
        for (unsigned i = 0; i < 2200; ++i) {
            unsigned char *p = malloc(1024);
            if (!p) return 2;
            for (unsigned j = 0; j < 16; ++j) p[j * 64] = 7;
            if (i & 1) memset(p, 0, 1024);
            free(p);
        }
        crossing = resource_malloc(32);
    }
    if (mode == 'M') {
        unsigned char **items = malloc(4096 * sizeof(*items));
        if (!items) return 2;
        for (unsigned i = 0; i < 4096; ++i) {
            items[i] = malloc(64);
            if (!items[i]) return 2;
            for (unsigned j = 0; j < 7; ++j) items[i][j * 8] = 7;
        }
        resource_objects[0] = items;
        crossing = items;
    }
    if (mode == 'h' || mode == 'p' || mode == 'n') crossing = resource_malloc(9ul << 20);
    if (mode == 'p') independent_value = 0;
    if (mode == 'i') {
        unsigned char *src = malloc(32), *dst = calloc(1, 32);
        if (!src || !dst) return 2;
        src[1] = 9;
        memcpy(dst, src, 16);
        memmove(dst + 1, dst, 16);
        dst = realloc(dst, 48);
        if (!dst) return 2;
        resource_objects[0] = src; resource_objects[1] = dst;
        crossing = dst;
    }
    if (mode == 'z') {
        unsigned char *p = calloc(1, (64ul << 20) + 8);
        if (!p) return 2;
        p = realloc(p, (64ul << 20) + 32);
        if (!p) return 2;
        resource_objects[0] = p;
        crossing = p + (64ul << 20);
    }
    if (mode == 'v') {
        unsigned char *src = resource_malloc(9ul << 20), *dst = resource_malloc(9ul << 20);
        if (!src || !dst) return 2;
        memset(src, 0, 9ul << 20);
        memcpy(dst, src, 9ul << 20);
        resource_objects[0] = src; resource_objects[1] = dst;
        crossing = dst;
    }
    if (mode == 'u') {
        crossing = resource_malloc(16384);
        if (!crossing) return 2;
        uintptr_t gap = (((uintptr_t)crossing + 4095) & ~(uintptr_t)4095) + 4096;
        if (mprotect((void *)gap, 4096, PROT_NONE)) return 2;
    }
    if (mode == 'b') crossing = resource_malloc((64ul << 20) + 8);
    if (mode == 'a') {
        if (!resource_malloc(32ul << 20)) return 2;
        crossing = resource_malloc(32ul << 20);
    }
    if (mode != 'g' && !crossing) return 2;
    resource_capture(crossing);
    return 3;
}
__asm__(
".text\n"
".globl resource_malloc, resource_malloc_call, resource_malloc_return\n"
"resource_malloc: sub $8,%rsp\n"
"resource_malloc_call: call malloc@PLT\n"
"resource_malloc_return: add $8,%rsp; ret\n"
".globl resource_capture, patch_site\n"
"resource_capture: push %rdi\n"
/* Report only the pointer metadata, never touch the large allocations. */
"mov $1,%eax; mov $1,%edi; mov %rsp,%rsi; mov $8,%edx; syscall\n"
"patch_site: nop\n"
"mov independent_value(%rip),%ecx; mov $42,%eax; xor %edx,%edx\n"
".globl resource_fault\nresource_fault: div %ecx\n"
"mov $1,%eax; mov $1,%edi; lea resource_done(%rip),%rsi; mov $1,%edx; syscall\n"
"xor %edi,%edi; mov $60,%eax; syscall\n"
".globl resource_constants, patch_constants, constant_dependency_store\n"
"resource_constants:\npatch_constants: nop\n"
"mov independent_value(%rip),%r9d; mov $1,%r10d; mov $128,%ecx\n"
"1: mov $7,%r10d; mov $8,%r10d; mov $9,%r10d; mov $10,%r10d\n"
"dec %ecx; jnz 1b\n"
"constant_dependency_store: mov %r9d,constant_result(%rip)\n"
"mov $1,%eax; mov $1,%edi; lea resource_done(%rip),%rsi; mov $1,%edx; syscall\n"
"xor %edi,%edi; mov $60,%eax; syscall\n"
".section .rodata\nresource_done: .byte 120\n"
);
''', encoding="ascii")
    fixtures = {}
    for name, flags in (("small", []), ("global", ["-DLARGE_GLOBAL"])):
        guest = work / name
        subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin", *flags,
                        str(source), "-o", str(guest)],
                       check=True, capture_output=True, timeout=20)
        table = work / f"{name}.plt"
        subprocess.run(paths.find_models_command(str(guest), str(table)),
                       check=True, capture_output=True, timeout=20)
        output = subprocess.check_output(["nm", "-n", str(guest)], text=True, timeout=5)
        symbols = {row.split()[2]: int(row.split()[0], 16)
                   for row in output.splitlines() if len(row.split()) == 3}
        fixtures[name] = guest, table, symbols
    return fixtures


def test_native_repeated_constants_compact_without_losing_load_dependency(tmp_path, observation_resource_guests):
    fixture = observation_resource_guests["small"]
    result, records, _ = run_capture(tmp_path, fixture, ("c",), patch_symbol="patch_constants",
                                     cap=2048)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    constants = [r for r in records if r["kind"] == "def" and r["dst"] == 10]
    assert len(constants) == 1 and constants[0]["src"] == []
    assert len([r for r in records if r["kind"] == "branch"]) == 128
    store, = [r for r in records if r["kind"] == "store" and
              r["pc"] == fixture[2]["constant_dependency_store"]]
    address = fixture[2]["independent_value"]
    assert _stored_input_bytes(records, store) == set(range(address, address + 4))


def _captured_segments(region):
    if "segments" in region:
        assert "data" not in region and "init" not in region
        return region["segments"]
    return [{"offset": 0, "data": region["data"], "init": region["init"]}]


@pytest.mark.parametrize("case", ["global", "heap"])
def test_native_oversized_snapshot_is_explicitly_partial(tmp_path, observation_resource_guests, case):
    fixture = observation_resource_guests["global" if case == "global" else "small"]
    result, records, _ = run_capture(tmp_path, fixture, ("g" if case == "global" else "h",),
                                     perturb=0)
    assert result.returncode == 0 and result.stdout[8:] == b"x", result.stderr
    patch, = [row for row in records if row["kind"] == "patch"]
    assert patch["capture_complete"] is False
    large, = [r for r in patch["regions"] if r["size"] >= 9 * 1024 * 1024]
    assert large["kind"] == case and "segments" in large
    assert large["segments"]
    if case == "heap":
        assert large["base"] == int.from_bytes(result.stdout[:8], "little")
        assert large["object_id"] > 0 and large["generation"] > 0
        assert large["state"] == "live" and large["lifetime_known"] is True
    captured = 0
    for region in patch["regions"]:
        end = 0
        for segment in _captured_segments(region):
            data, init = bytes.fromhex(segment["data"]), bytes.fromhex(segment["init"])
            assert len(init) == (len(data) + 7) // 8
            assert end <= segment["offset"] <= region["size"] - len(data)
            end = segment["offset"] + len(data)
            captured += len(data)
    assert 0 < captured <= 8 * 1024 * 1024
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert "refusal" not in _native_diagnostics(tmp_path)


def test_native_unreadable_object_page_is_an_explicit_gap(tmp_path, observation_resource_guests):
    result, records, _ = run_capture(tmp_path, observation_resource_guests["small"], ("u",),
                                     mode="snapshot", perturb=0)
    assert result.returncode == 0 and result.stdout[8:] == b"x", result.stderr
    patch, = [r for r in records if r["kind"] == "patch"]
    base = int.from_bytes(result.stdout[:8], "little")
    obj, = [r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == base]
    assert obj["size"] == 16384 and obj["state"] == "live"
    assert obj["lifetime_known"] is False
    gap = ((base + 4095) & ~4095) + 4096 - base
    assert sum(len(bytes.fromhex(s["data"])) for s in obj["segments"]) == 16384 - 4096
    assert all(s["offset"] + len(bytes.fromhex(s["data"])) <= gap or
               s["offset"] >= gap + 4096 for s in obj["segments"])
    assert patch["capture_complete"] is False
    assert records[-1] == {"kind": "end", "status": "ok"}


@pytest.mark.parametrize("case,size", [("b", (64 << 20) + 8), ("a", 32 << 20), ("H", 453 << 20)],
                         ids=["untouched-large", "aggregate-logical-size", "untouched-huge-extent"])
def test_native_large_allocations_use_lazy_shadow(tmp_path, observation_resource_guests, case, size):
    result, records, _ = run_capture(tmp_path, observation_resource_guests["small"], (case,),
                                     perturb=0)
    assert result.returncode == 0 and result.stdout[8:] == b"x", result.stderr
    patch, = [r for r in records if r["kind"] == "patch"]
    obj, = [r for r in patch["regions"] if r["kind"] == "heap" and
            r["base"] == int.from_bytes(result.stdout[:8], "little")]
    assert obj["size"] == size and obj["state"] == "live"
    assert obj["segments"]
    assert all(not any(bytes.fromhex(s["init"])) for s in obj["segments"])
    assert patch["capture_complete"] is False
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert "refusal" not in _native_diagnostics(tmp_path)


def test_native_large_uniform_fill_and_copy_do_not_allocate_dense_shadow(tmp_path, observation_resource_guests):
    result, records, _ = run_capture(tmp_path, observation_resource_guests["small"], ("v",),
                                     mode="snapshot", perturb=0)
    assert result.returncode == 0 and result.stdout[8:] == b"x", result.stderr
    patch, = [r for r in records if r["kind"] == "patch"]
    objects = [r for r in patch["regions"] if r["kind"] == "heap" and r["state"] == "live"
               and r["size"] == 9 << 20]
    assert len(objects) == 2
    for obj in objects:
        assert obj["segments"]
        for segment in obj["segments"]:
            data = bytes.fromhex(segment["data"])
            assert data == bytes(len(data))
            assert int.from_bytes(bytes.fromhex(segment["init"]), "little") == (1 << len(data)) - 1
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert "refusal" not in _native_diagnostics(tmp_path)


def test_native_copy_overlap_and_realloc_retain_exact_init(tmp_path, observation_resource_guests):
    result, records, _ = run_capture(tmp_path, observation_resource_guests["small"], ("i",),
                                     mode="snapshot", perturb=0)
    assert result.returncode == 0, result.stderr
    patch, = [r for r in records if r["kind"] == "patch"]
    heaps = [r for r in patch["regions"] if r["kind"] == "heap" and r["state"] == "live"]
    src, = [r for r in heaps if r["size"] == 32]
    dst, = [r for r in heaps if r["size"] == 48]
    assert int.from_bytes(bytes.fromhex(src["init"]), "little") == 1 << 1
    expected = (((1 << 32) - 1) & ~((1 << 17) - 1)) | (1 << 2)
    assert int.from_bytes(bytes.fromhex(dst["init"]), "little") == expected
    assert records[-1] == {"kind": "end", "status": "ok"}


def test_native_large_calloc_realloc_extension_is_uninitialized(tmp_path, observation_resource_guests):
    result, records, _ = run_capture(tmp_path, observation_resource_guests["small"], ("z",),
                                     mode="snapshot", perturb=0)
    assert result.returncode == 0, result.stderr
    patch, = [r for r in records if r["kind"] == "patch"]
    obj, = [r for r in patch["regions"] if r["kind"] == "heap" and r["state"] == "live"
            and r["size"] == (64 << 20) + 32]
    old_size = (64 << 20) + 8
    assert any(s["offset"] <= old_size < s["offset"] + len(bytes.fromhex(s["data"]))
               for s in obj["segments"])
    for segment in obj["segments"]:
        count = len(bytes.fromhex(segment["data"]))
        initialized_count = min(count, max(0, old_size - segment["offset"]))
        assert int.from_bytes(bytes.fromhex(segment["init"]), "little") == (1 << initialized_count) - 1
    assert records[-1] == {"kind": "end", "status": "ok"}


@pytest.mark.parametrize("image", ["small", "global"])
def test_native_sparse_capture_plans_independent_field_across_perturbations(
        tmp_path, observation_resource_guests, image):
    from binradar.observation_analysis import plan_observations

    fixture = observation_resource_guests[image]
    runs = []
    for case, argument, outcome in (("target", "p", "target_crash"), ("normal", "n", "normal")):
        for perturb in (85, 170):
            work = tmp_path / f"{case}-{perturb}"
            work.mkdir()
            result, records, _ = run_capture(work, fixture, (argument,), perturb=perturb,
                                             fault_symbol="resource_fault")
            assert result.returncode == (136 if case == "target" else 0), result.stderr
            assert records[-1] == {"kind": "end", "status": "ok"}
            patch, = [r for r in records if r["kind"] == "patch"]
            assert patch["capture_complete"] is False
            runs.append({"case_id": case, "outcome": outcome,
                         "perturb": perturb, "records": records})
    plan = plan_observations(runs, artifact_orig_sha256=hashlib.sha256(fixture[0].read_bytes()).hexdigest(),
                             patch_location=fixture[2]["patch_site"],
                             fault_reference=fixture[2]["resource_fault"])
    assert plan["slots"], plan
    assert any(slot["kind"] == "global" and slot["width"] == 4
               and slot["rva"] == hex(fixture[2]["independent_value"])
               for slot in plan["slots"])
    assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False
    assert any(row["code"] == "snapshot_byte_sampling" for row in plan["diagnostics"])
    assert all(slot["evidence_complete"] is True for slot in plan["slots"])


def test_native_strided_pages_overlap_and_realloc_prefix(tmp_path, observation_resource_guests):
    result, records, _ = run_capture(tmp_path, observation_resource_guests["small"], ("j",),
                                     mode="snapshot", perturb=0)
    assert result.returncode == 0, result.stderr
    patch, = [r for r in records if r["kind"] == "patch"]
    objects = {r["size"]: r for r in patch["regions"] if r.get("state") == "live"}
    src, dst = objects[6144], objects[8192]
    expected_src = sum(1 << i for i in range(0, 3072, 2))
    expected_dst = 1 | sum(1 << i for i in range(1, 8192, 2))
    assert int.from_bytes(bytes.fromhex(src["init"]), "little") == expected_src
    assert int.from_bytes(bytes.fromhex(dst["init"]), "little") == expected_dst
    assert records[-1] == {"kind": "end", "status": "ok"}


def test_native_fragmented_shadow_full_fill_and_free_reclaim(tmp_path, observation_resource_guests):
    result, records, _ = run_capture(tmp_path, observation_resource_guests["small"], ("q",),
                                     mode="snapshot", perturb=0)
    assert result.returncode == 0, result.stderr
    patch, = [r for r in records if r["kind"] == "patch"]
    retired = [r for r in patch["regions"] if r.get("state") == "freed"]
    assert len(retired) == 2048
    assert all(r["data"] == r["init"] == "" for r in retired)
    assert _native_diagnostics(tmp_path)["finish"]["shadow_bytes"] < 512 * 1024
    assert records[-1] == {"kind": "end", "status": "ok"}


def test_native_many_small_fragmented_objects_fit_shadow_budget(tmp_path, observation_resource_guests):
    result, records, _ = run_capture(tmp_path, observation_resource_guests["small"], ("M",),
                                     mode="snapshot", perturb=0)
    assert result.returncode == 0, result.stderr
    patch, = [r for r in records if r["kind"] == "patch"]
    objects = [r for r in patch["regions"] if r.get("state") == "live" and r["size"] == 64]
    assert len(objects) == 4096
    expected = sum(1 << (i * 8) for i in range(7))
    assert all(int.from_bytes(bytes.fromhex(r["init"]), "little") == expected for r in objects)
    assert _native_diagnostics(tmp_path)["finish"]["shadow_bytes"] < 1024 * 1024
    assert records[-1] == {"kind": "end", "status": "ok"}


@pytest.mark.parametrize("event_cap", [2000001, 2147483647])
def test_native_configured_large_limits_keep_full_capture(
        tmp_path, observation_resource_guests, event_cap):
    fixture = observation_resource_guests["small"]
    result, records, _ = run_capture(
        tmp_path, fixture, ("c",), patch_symbol="patch_constants", cap=event_cap,
        object_cap=2147483647, shadow_cap=2147483647)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    assert records[0]["capture_mode"] == "full"
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert any(row["kind"] == "load" for row in records)
    assert any(row["kind"] == "store" and
               row["pc"] == fixture[2]["constant_dependency_store"] for row in records)
    assert len([row for row in records if row["kind"] == "branch"]) == 128
    phases = _native_diagnostics(tmp_path)
    assert phases["start"]["event_limit"] == event_cap
    assert phases["start"]["object_limit"] == 2147483647
    assert phases["start"]["shadow_limit_bytes"] == 2147483647
    assert phases["start"]["snapshot_limit_bytes"] == 8 * 1024 * 1024
    assert phases["start"]["trace_limit_bytes"] == 256 * 1024 * 1024
    assert "refusal" not in phases


@pytest.mark.parametrize("byte_cap", [512 * 1024 * 1024, 2_147_483_647])
def test_native_configured_trace_byte_cap_above_default_is_accepted(
        tmp_path, observation_resource_guests, byte_cap):
    fixture = observation_resource_guests["small"]
    result, records, _ = run_capture(
        tmp_path, fixture, ("c",), patch_symbol="patch_constants", byte_cap=byte_cap)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    phases = _native_diagnostics(tmp_path)
    assert phases["start"]["trace_limit_bytes"] == byte_cap
    assert "refusal" not in phases


@pytest.mark.parametrize("setting", ["cap", "object_cap", "shadow_cap"])
@pytest.mark.parametrize("value", ["", "1.5", "0", "-1", "2147483648",
                                   "18446744073709551616", "nan", "inf",
                                   "+1", " 1", "1 ", "0x10"])
def test_native_configured_limits_reject_before_guest_or_output(
        tmp_path, observation_resource_guests, setting, value):
    result, records, target = run_capture(
        tmp_path, observation_resource_guests["small"], ("o",), **{setting: value})
    assert result.returncode == 1 and result.stdout == b"", result.stderr
    assert b"observation-analysis: invalid " in result.stderr
    assert not records and not target.exists()
    assert not (tmp_path / "diagnostics.jsonl").exists()


@pytest.mark.parametrize("object_cap", [None, 70000], ids=["default", "raised"])
def test_native_configured_object_limit_above_old_live_boundary(
        tmp_path, observation_resource_guests, object_cap):
    result, records, _ = run_capture(
        tmp_path, observation_resource_guests["small"], ("O",), object_cap=object_cap,
        perturb=0)
    assert result.returncode == 0 and result.stdout[8:] == b"x", result.stderr
    phases = _native_diagnostics(tmp_path)
    assert phases["start"]["object_limit"] == (65536 if object_cap is None else object_cap)
    assert phases["start"]["event_limit"] == 2000000
    assert phases["start"]["shadow_limit_bytes"] == 8 * 1024 * 1024
    if object_cap is None:
        assert records[-1] == {"kind": "end", "status": "object-metadata-capacity"}
        refusal = phases["refusal"]
        assert refusal["resource"] == "object" and refusal["detail"] == "live-object-limit"
        assert refusal["live_objects"] == refusal["object_limit"] == 65536
        assert phases["published"]["status"] == "object-metadata-capacity"
    else:
        assert records[-1] == {"kind": "end", "status": "ok"}
        patch, = [row for row in records if row["kind"] == "patch"]
        assert patch.get("capture_complete", True) is True
        objects = [row for row in patch["regions"] if row.get("state") == "live"
                   and row["kind"] == "heap" and row["size"] == 1]
        assert len(objects) == 65537
        assert len({row["object_id"] for row in objects}) == 65537
        assert all(row["lifetime_known"] and row["init"] == "00" for row in objects)
        assert "refusal" not in phases


@pytest.mark.parametrize("object_cap", [2, 3])
def test_native_configured_lower_object_limit_refuses_without_eviction(
        tmp_path, observation_resource_guests, object_cap):
    result, records, _ = run_capture(
        tmp_path, observation_resource_guests["small"], ("o",), object_cap=object_cap)
    assert result.returncode == 0 and result.stdout[8:] == b"x", result.stderr
    phases = _native_diagnostics(tmp_path)
    if object_cap == 2:
        assert records[-1] == {"kind": "end", "status": "object-metadata-capacity"}
        assert phases["refusal"]["live_objects"] == phases["refusal"]["object_limit"] == 2
    else:
        assert records[-1] == {"kind": "end", "status": "ok"}
        patch, = [row for row in records if row["kind"] == "patch"]
        assert len([row for row in patch["regions"] if row.get("state") == "live"
                    and row["kind"] == "heap" and row["size"] == 1]) == 3
        assert "refusal" not in phases


@pytest.mark.parametrize("shadow_cap,detail", [(None, None), (1, "init-page-shadow"),
                                               (32768, "fragmented-object-shadow")])
def test_native_configured_lower_shadow_limit_really_refuses(
        tmp_path, observation_resource_guests, shadow_cap, detail):
    result, records, _ = run_capture(
        tmp_path, observation_resource_guests["small"], ("s",), shadow_cap=shadow_cap,
        perturb=0)
    assert result.returncode == 0 and result.stdout[8:] == b"x", result.stderr
    phases = _native_diagnostics(tmp_path)
    if shadow_cap is None:
        assert records[-1] == {"kind": "end", "status": "ok"}
        patch, = [row for row in records if row["kind"] == "patch"]
        obj, = [row for row in patch["regions"] if row.get("state") == "live"
                and row["kind"] == "heap" and row["size"] == 262144]
        assert bytes.fromhex(obj["init"]) == (b"\x01" + bytes(7)) * 4096
        assert phases["start"]["shadow_limit_bytes"] == 8 * 1024 * 1024
        assert "refusal" not in phases
    else:
        assert records[-1] == {"kind": "end", "status": "initialization-shadow-capacity"}
        refusal = phases["refusal"]
        assert refusal["resource"] == "shadow" and refusal["detail"] == detail
        assert phases["start"]["shadow_limit_bytes"] == refusal["shadow_limit_bytes"] == shadow_cap
        assert refusal["shadow_bytes"] <= shadow_cap
        assert refusal["requested_bytes"] > shadow_cap - refusal["shadow_bytes"]
        assert phases["published"]["status"] == "initialization-shadow-capacity"


def test_native_configured_limits_preserve_free_and_realloc_initializedness(
        tmp_path, observation_resource_guests):
    result, records, _ = run_capture(
        tmp_path, observation_resource_guests["small"], ("R",), object_cap=2,
        shadow_cap=32768, perturb=0)
    assert result.returncode == 0 and result.stdout[8:] == b"x", result.stderr
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch, = [row for row in records if row["kind"] == "patch"]
    assert patch.get("capture_complete", True) is True
    objects = [row for row in patch["regions"] if row.get("state") == "live"
               and row["kind"] == "heap"]
    resized, = [row for row in objects if row["size"] == 3072]
    fresh, = [row for row in objects if row["size"] == 4096]
    assert len(objects) == 2
    assert int.from_bytes(bytes.fromhex(resized["init"]), "little") == sum(
        1 << offset for offset in range(0, 1024, 64))
    assert not any(bytes.fromhex(fresh["init"]))
    assert all(row["data"] == row["init"] == "" for row in patch["regions"]
               if row.get("state") == "freed")
    phases = _native_diagnostics(tmp_path)
    assert phases["start"]["object_limit"] == 2
    assert phases["start"]["shadow_limit_bytes"] == 32768
    assert phases["finish"]["shadow_bytes"] <= 32768
    assert "refusal" not in phases


@pytest.fixture(scope="module")
def observation_payload_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-payloads")
    source = work / "payloads.c"
    source.write_text(r'''
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
unsigned char payload_source[16384];
void *unknown_page;
extern void payload_capture(void *, void *, int);
void payload_change_init(void *p) { memcpy(p, unknown_page, 1); }
void *payload_replace(void *p) {
    free(p);
    p = malloc(sizeof(payload_source));
    if (!p) _Exit(2);
    memcpy(p, payload_source, sizeof(payload_source));
    return p;
}
int main(int argc, char **argv) {
    uint32_t x = 0x12345678;
    for (unsigned i = 0; i < sizeof(payload_source); i++) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        payload_source[i] = x;
    }
    payload_source[0] = 0;
    unknown_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned char *p = malloc(sizeof(payload_source)), *q = malloc(sizeof(payload_source));
    if (unknown_page == MAP_FAILED || !p || !q) return 2;
    memcpy(p, payload_source, sizeof(payload_source));
    memcpy(q, payload_source, sizeof(payload_source));
    payload_capture(p, q, argc > 1 ? argv[1][0] : 's');
    return 3;
}
__asm__(
".text\n.globl payload_capture, payload_patch\n"
"payload_capture: sub $8,%rsp; mov %rdi,%r12; mov %rsi,%r13; mov %edx,%r15d; mov $40,%r14d\n"
"payload_patch: nop\n"
"cmp $20,%r14d; jne 1f\n"
"cmp $109,%r15d; jne 2f\n"
"xorb $1,(%r12); jmp 1f\n"
"2: cmp $105,%r15d; jne 3f\n"
"mov %r12,%rdi; call payload_change_init; jmp 1f\n"
"3: cmp $103,%r15d; jne 1f\n"
"mov %r12,%rdi; call payload_replace; mov %rax,%r12\n"
"1: dec %r14d; jnz payload_patch\n"
"mov $1,%eax; mov $1,%edi; lea payload_marker(%rip),%rsi; mov $1,%edx; syscall\n"
"xor %edi,%edi; mov $60,%eax; syscall\n"
".section .rodata\npayload_marker: .byte 120\n"
);
''')
    guest = work / "payloads"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin", str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=20)
    table = work / "models.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)), check=True, capture_output=True, timeout=20)
    output = subprocess.check_output(["nm", "-n", str(guest)], text=True, timeout=5)
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


@pytest.mark.parametrize("mode", ["s", "m", "i", "g"],
                         ids=["unchanged", "changed-bytes", "changed-init", "new-lifetime"])
def test_native_payload_references_preserve_bytes_init_and_lifetime(tmp_path, observation_payload_guest, mode):
    result, records, target = run_capture(tmp_path, observation_payload_guest, (mode,),
                                          patch_symbol="payload_patch", perturb=0)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    assert records[-1]["status"] == "ok"
    with gzip.open(target, "rt") as stream:
        raw = [json.loads(line) for line in stream]
    assert raw[0]["snapshot_payloads"] == 1
    definitions = {r["id"]: r for r in raw if r["kind"] == "snapshot_payload"}
    patches = [r for r in raw if r["kind"] == "patch"]
    payload_ids = {region["payload_id"] for p in patches for region in p["regions"] if "payload_id" in region}
    assert payload_ids == definitions.keys(), "evicted owners must leave neither dangling nor orphan definitions"
    assert max(i for i, r in enumerate(raw) if r["kind"] == "snapshot_payload") < next(
        i for i, r in enumerate(raw) if r["kind"] == "patch")
    for p in patches:
        for region in p["regions"]:
            if "payload_id" in region:
                assert not {"data", "init", "segments"} & region.keys()
                assert region.get("state", "live") == "live"
                assert definitions[region["payload_id"]]["size"] == region["size"]
    normalized = [r for r in records if r["kind"] == "patch"]
    roots = [next(r for r in p["regions"] if r.get("state") == "live" and r["base"] == p["regs"][12])
             for p in normalized]
    twins = [next(r for r in p["regions"] if r.get("state") == "live" and r["base"] == p["regs"][13])
             for p in normalized]
    before, after = roots[0], roots[-1]
    before_bytes, after_bytes = bytes.fromhex(before["data"]), bytes.fromhex(after["data"])
    assert len(before_bytes) == len(after_bytes) == 16384
    assert all(t["data"] == before["data"] for t in twins)
    if mode == "m":
        assert before_bytes[0] == 0 and after_bytes[0] == 1 and before_bytes[1:] == after_bytes[1:]
    else:
        assert before_bytes == after_bytes
    assert int.from_bytes(bytes.fromhex(before["init"]), "little") == (1 << 16384) - 1
    expected_init = ((1 << 16384) - 1) ^ (1 if mode == "i" else 0)
    assert int.from_bytes(bytes.fromhex(after["init"]), "little") == expected_init
    identities = {(r["object_id"], r["generation"]) for r in roots}
    assert len(identities) == (2 if mode == "g" else 1)
    heap_payloads = {r["payload_id"] for p in patches for r in p["regions"]
                     if r["kind"] == "heap" and r.get("state") == "live" and r["size"] == 16384}
    assert len(heap_payloads) == (2 if mode in ("m", "i") else 1)
    assert _native_diagnostics(tmp_path)["finish"]["retained_payloads"] == len(definitions)


@pytest.fixture(scope="module")
def observation_recovery_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-recovery")
    source = work / "recovery.c"
    source.write_text(r'''
#include <stdlib.h>
unsigned long patch_effects, continuation_effects, loop_effects;
void *recovery_objects[3];
extern void recover(void *, int, int), pinned(void *, int), bulk(void *), same_pc(void *);
extern void bulk_copy(void *, void *, unsigned);
int main(int argc, char **argv) {
    char mode = argc > 1 ? argv[1][0] : 'r';
    void *p = malloc(32);
    recovery_objects[0] = p;
    recovery_objects[1] = malloc(16);
    if (!p || !recovery_objects[1]) return 2;
    if (mode == 'b') bulk(p);
    if (mode == 'e') same_pc(p);
    if (mode == 'x' || mode == 'u' || mode == 'y') {
        void *dst = malloc(128);
        if (!dst) return 2;
        if (mode == 'y') free(p);
        bulk_copy(p, dst, mode == 'x' ? 64 : mode == 'y' ? 24 : 16);
    }
    if (mode == 'p' || mode == 's') pinned(p, mode == 's');
    recover(p, mode == 'f' ? 0 : mode == 'w' ? 2 : 1, mode == 't');
    return 3;
}
__asm__(
".text\n"
".globl recover, patch_recover\n"
"recover: push %r12; push %r13; push %r14\n"
"mov %rdi,%r13; mov %esi,%r14d; mov %edx,%r15d; xor %r12d,%r12d\n"
"patch_recover: incq patch_effects(%rip)\n"
"test %r12d,%r12d; jnz 2f\n"
"mov $8192,%ecx\n"
"1: add $1,%r10; dec %ecx; jnz 1b\n"
"incq continuation_effects(%rip)\n"
"cmp $2,%r14d; jne 4f\n"
".globl overflow_finding\noverflow_finding: mov 32(%r13),%eax\n"
"mov $1,%r14d\n"
"4:\n"
/* These committed effects occur after refusal, before the next real patch. */
"mov recovery_objects+8(%rip),%rax; movb $7,3(%rax)\n"
"mov $32,%edi; call calloc_one\n"
"mov %rax,recovery_objects+16(%rip)\n"
"mov %r13,%rdi; call free@PLT\n"
"mov recovery_objects+16(%rip),%r13; movb $9,1(%r13)\n"
"inc %r12d; test %r14d,%r14d; jnz patch_recover\n"
"2: cmpq $1,continuation_effects(%rip); jne recovery_bad\n"
"lea 1(%r14),%eax; cmp %rax,patch_effects(%rip); jne recovery_bad\n"
"test %r15d,%r15d; jz recovery_done\n"
".globl recovered_finding\nrecovered_finding: mov 32(%r13),%eax\n"
"jmp recovery_done\n"
"calloc_one: mov %rdi,%rsi; mov $1,%edi; sub $8,%rsp\n"
"call calloc@PLT; add $8,%rsp; ret\n"
".globl pinned, patch_pinned, pinned_finding, pinned_signal\n"
"pinned: mov %esi,%r12d\n"
"patch_pinned: incq patch_effects(%rip)\n"
/* A local scalar metadata fixture, not an external subject reproduction. */
"pinned_finding: mov 32(%rdi),%eax\n"
"mov $8192,%ecx\n"
"3: incq loop_effects(%rip); dec %ecx; jnz 3b\n"
"incq continuation_effects(%rip)\n"
"cmpq $8192,loop_effects(%rip); jne recovery_bad\n"
"cmpq $1,patch_effects(%rip); jne recovery_bad\n"
"cmpq $1,continuation_effects(%rip); jne recovery_bad\n"
"test %r12d,%r12d; jz recovery_done\n"
"mov $42,%eax; xor %edx,%edx; xor %ecx,%ecx\n"
"pinned_signal: div %ecx\n"
".globl bulk_copy, patch_bulk_copy, bulk_copy_return, post_model_scalar\n"
"bulk_copy: sub $8,%rsp; mov %rdi,%r13; mov %rdx,%r14\n"
"mov %rsi,%rdi; mov %r13,%rsi\n"
"patch_bulk_copy: nop\n"
"call memcpy@PLT\n"
"bulk_copy_return: add $8,%rsp\n"
"cmp $16,%r14d; jne recovery_done\n"
"post_model_scalar: mov 32(%r13),%eax; jmp recovery_done\n"
".globl same_pc, patch_same_pc, same_pc_access\n"
"same_pc: mov %rdi,%r13; xor %r14d,%r14d\n"
"patch_same_pc: nop\n"
"same_pc_access: mov 32(%r13),%eax\n"
"test %r14d,%r14d; jnz recovery_bad\n"
"inc %r14d; xor %r13d,%r13d; jmp same_pc_access\n"
".globl bulk, patch_bulk, bulk_request\n"
"bulk:\npatch_bulk: nop\n"
/* QEMU validates the unmapped span before the fd and returns EFAULT.
 * The invalid fd also prevents any host-kernel payload output. */
"mov %rdi,%rsi; mov $-1,%edi; mov $16777216,%edx; mov $1,%eax\n"
"bulk_request: syscall\n"
"cmp $-14,%rax; jne recovery_bad\n"
"recovery_done: mov $1,%eax; mov $1,%edi\n"
"lea recovery_marker(%rip),%rsi; mov $1,%edx; syscall\n"
"xor %edi,%edi; mov $60,%eax; syscall\n"
"recovery_bad: mov $77,%edi; mov $60,%eax; syscall\n"
".section .rodata\nrecovery_marker: .byte 120\n"
);
''', encoding="ascii")
    guest = work / "recovery"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin", str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=20)
    table = work / "models.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=20)
    output = subprocess.check_output(["nm", "-n", str(guest)], text=True, timeout=5)
    symbols = {row.split()[2]: int(row.split()[0], 16)
               for row in output.splitlines() if len(row.split()) == 3}
    return guest, table, symbols


@pytest.mark.parametrize("compressed", [False, True], ids=["event-limit", "compressed-buffer"])
def test_native_overflow_recovers_only_at_next_patch(tmp_path, observation_recovery_guest, compressed):
    result, records, _ = run_capture(tmp_path, observation_recovery_guest, ("r",),
                                     patch_symbol="patch_recover", cap=None if compressed else 128,
                                     byte_cap=32768 if compressed else None, perturb=0)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    patches = [r for r in records if r["kind"] == "patch"]
    assert [r["hit_id"] for r in patches] == [0, 1]
    latest = patches[-1]
    heaps = [r for r in latest["regions"] if r["kind"] == "heap"]
    retired, = [r for r in heaps if r["state"] == "freed"]
    assert retired["size"] == 32 and retired["data"] == retired["init"] == ""
    fresh, = [r for r in heaps if r["state"] == "live" and r["size"] == 32]
    persistent, = [r for r in heaps if r["state"] == "live" and r["size"] == 16]
    assert int.from_bytes(bytes.fromhex(fresh["init"]), "little") == (1 << 32) - 1
    assert int.from_bytes(bytes.fromhex(persistent["init"]), "little") == 1 << 3
    assert all(r["lifetime_known"] for r in heaps)
    phases = _native_diagnostics(tmp_path)
    assert phases["refusal"]["reason"] == "window_overflow"
    assert phases["refusal"]["detail"] == ("event-buffer" if compressed else "event-limit")
    assert phases["finish"]["instrumentation_retired"] is False
    assert records[-1] == {"kind": "end", "status": "ok"}


@pytest.mark.parametrize("compressed", [False, True], ids=["event-limit", "compressed-buffer"])
def test_native_overflow_same_window_stays_compact_and_refused(tmp_path, observation_recovery_guest, compressed):
    result, records, target = run_capture(tmp_path, observation_recovery_guest, ("f",),
                                          patch_symbol="patch_recover", cap=None if compressed else 128,
                                          byte_cap=32768 if compressed else None, perturb=0)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    assert [r["kind"] for r in records] == ["header", "end"]
    assert records[-1]["status"] == "window_overflow"
    assert target.stat().st_size < 2048


@pytest.mark.parametrize("compressed", [False, True], ids=["event-limit", "compressed-buffer"])
def test_native_recovered_window_retains_later_target_finding(tmp_path, observation_recovery_guest, compressed):
    result, records, _ = run_capture(tmp_path, observation_recovery_guest, ("t",),
                                     patch_symbol="patch_recover", fault_symbol="recovered_finding",
                                     cap=None if compressed else 128,
                                     byte_cap=32768 if compressed else None, perturb=0)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    assert [r["hit_id"] for r in records if r["kind"] == "patch"] == [0, 1]
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["pc"] == observation_recovery_guest[2]["recovered_finding"]
    assert records[-1] == {"kind": "end", "status": "ok"}
    phases = _native_diagnostics(tmp_path)
    assert phases["refusal"]["finding_admitted"] is False
    assert phases["finding_admitted"]["pc"] == fault["pc"]


@pytest.mark.parametrize("compressed", [False, True], ids=["event-limit", "compressed-buffer"])
def test_native_fault_in_overflow_window_cannot_be_replaced_by_later_patch(
        tmp_path, observation_recovery_guest, compressed):
    result, records, target = run_capture(tmp_path, observation_recovery_guest, ("w",),
                                          patch_symbol="patch_recover", fault_symbol="overflow_finding",
                                          cap=None if compressed else 128,
                                          byte_cap=32768 if compressed else None, perturb=0)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    assert [r["kind"] for r in records] == ["header", "end"]
    assert records[-1]["status"] == "window_overflow" and target.stat().st_size < 2048
    phases = _native_diagnostics(tmp_path)
    assert phases["finding_candidate"]["pc"] == observation_recovery_guest[2]["overflow_finding"]
    assert "finding_admitted" not in phases
    assert phases["finish"]["instrumentation_retired"] is True


def test_native_finding_reservation_at_event_limit_is_sticky(tmp_path, observation_guest):
    baseline, limited = tmp_path / "baseline", tmp_path / "limited"
    baseline.mkdir()
    limited.mkdir()
    args = ("normal", "deferred", "continue", "exit")
    original, _, _ = run_capture(baseline, observation_guest, args)
    cap = _native_diagnostics(baseline)["finding_admitted"]["event_count"] - 1
    result, records, _ = run_capture(limited, observation_guest, args, cap=cap)
    assert original.returncode == result.returncode == 0
    assert original.stdout == result.stdout == b"x"
    assert records[-1] == {"kind": "end", "status": "window_overflow"}
    assert [r["kind"] for r in records] == ["header", "end"]
    phases = _native_diagnostics(limited)
    assert phases["refusal"]["event_count"] == cap + 1
    assert "finding_admitted" not in phases
    assert phases["finish"]["instrumentation_retired"] is True


@pytest.mark.parametrize("signal,filtered", [(False, False), (True, False), (True, True)],
                         ids=["saved-finding", "later-signal", "exact-target-plus-signal"])
def test_native_pinned_overflow_retires_without_repeated_effects(
        tmp_path, observation_recovery_guest, signal, filtered):
    result, records, _ = run_capture(tmp_path, observation_recovery_guest, ("s" if signal else "p",),
                                     patch_symbol="patch_pinned", cap=128,
                                     fault_symbol="pinned_finding" if filtered else None, perturb=0)
    assert result.returncode == (136 if signal else 0), result.stderr
    phases = _native_diagnostics(tmp_path)
    assert phases["finding_admitted"]["pc"] == observation_recovery_guest[2]["pinned_finding"]
    assert phases["refusal"]["reason"] == "window_overflow"
    assert phases["finish"]["instrumentation_retired"] is True
    if signal and not filtered:
        assert [r["kind"] for r in records] == ["header", "terminal_signal", "end"]
        assert records[-1]["status"] == "window_overflow"
    else:
        fault, = [r for r in records if r["kind"] == "fault"]
        assert fault["pc"] == observation_recovery_guest[2]["pinned_finding"]
        assert records[-1] == {"kind": "end", "status": "ok"}
    if signal:
        terminal, = [r for r in records if r["kind"] == "terminal_signal"]
        assert terminal["pc"] == observation_recovery_guest[2]["pinned_signal"]
        assert terminal["fault_kind"] == "signal-8"
    else:
        assert result.stdout == b"x", "all post-refusal guest effects execute exactly once"


def test_native_bulk_request_finding_is_metadata_only(tmp_path, observation_recovery_guest):
    result, records, target = run_capture(tmp_path, observation_recovery_guest, ("b",),
                                          patch_symbol="patch_bulk", fault_symbol="bulk_request", perturb=0)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["fault_kind"] == "syscall-request"
    assert fault["access_width"] == 16 << 20 and fault["requested_size"] == 32
    assert fault["access_addr"] == fault["object_base"]
    assert fault["object_id"] > 0 and fault["generation"] > 0
    assert fault["mem"] == [] and fault["addr_regs"] == [6] and fault["size_regs"] == [2]
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert target.stat().st_size < 32768


@pytest.mark.parametrize("case,width,kind", [("x", 64, "heap-buffer-overflow"),
                                            ("y", 24, "heap-use-after-free")])
def test_native_bulk_model_preflight_keeps_saved_address_and_count(
        tmp_path, observation_recovery_guest, case, width, kind):
    result, records, _ = run_capture(tmp_path, observation_recovery_guest, (case,),
                                     patch_symbol="patch_bulk_copy", perturb=0)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["fault_kind"] == kind and fault["access_width"] == width
    assert fault["requested_size"] == 32 and fault["object_id"] > 0
    assert fault["access_addr"] == fault["object_base"] and fault["mem"] == []
    assert len(fault["addr_regs"]) == 2 and len(fault["size_regs"]) == 1
    definitions = {r["dst"]: r for r in records[:records.index(fault)] if r["kind"] == "def"}
    assert [definitions[reg]["src"] for reg in fault["addr_regs"]] == [[7], [6]]
    assert definitions[fault["size_regs"][0]]["src"] == [2]
    assert records[-1] == {"kind": "end", "status": "ok"}


@pytest.mark.parametrize("signal", [False, True])
def test_exact_finding_retires_without_recording_discarded_continuation(
        tmp_path, observation_recovery_guest, signal):
    result, records, _ = run_capture(tmp_path, observation_recovery_guest,
                                     ("s" if signal else "p",), patch_symbol="patch_pinned",
                                     fault_symbol="pinned_finding", cap=128, perturb=0,
                                     stop_at_finding=True)
    assert result.returncode == (136 if signal else 0), result.stderr
    phases = _native_diagnostics(tmp_path)
    assert "refusal" not in phases
    assert phases["finish"]["instrumentation_retired"] is True
    assert phases["finish"]["event_count"] == phases["finding_admitted"]["event_count"] < 128
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["pc"] == observation_recovery_guest[2]["pinned_finding"]
    assert fault["hit_id"] == 0 and fault["fault_kind"] == "heap-buffer-overflow"
    assert records[-1] == {"kind": "end", "status": "ok"}
    if signal:
        terminal, = [r for r in records if r["kind"] == "terminal_signal"]
        assert terminal["pc"] == observation_recovery_guest[2]["pinned_signal"]
    else:
        assert result.stdout == b"x", "retirement must preserve every guest continuation effect"


@pytest.mark.parametrize("stop", [False, True])
def test_same_pc_real_signal_requires_its_own_continuation_window(
        tmp_path, observation_recovery_guest, stop):
    result, records, _ = run_capture(tmp_path, observation_recovery_guest, ("e",),
                                     patch_symbol="patch_same_pc", fault_symbol="same_pc_access",
                                     cap=128, perturb=0, stop_at_finding=stop)
    assert result.returncode == 139, result.stderr
    phases = _native_diagnostics(tmp_path)
    assert phases["finding_admitted"]["pc"] == observation_recovery_guest[2]["same_pc_access"]
    if stop:
        assert phases["finish"]["instrumentation_retired"] is True
        assert [r["kind"] for r in records] == ["header", "terminal_signal", "end"]
        assert records[-1]["status"] == "continuation-signal-window"
        assert records[-2]["pc"] == observation_recovery_guest[2]["same_pc_access"]
    else:
        fault, = [r for r in records if r["kind"] == "fault"]
        assert fault["fault_kind"] == "signal-11" and fault["hit_id"] == 0
        assert records[-1] == {"kind": "end", "status": "ok"}


@pytest.mark.parametrize("required", [9, 1024])
def test_snapshot_requested_hit_is_actual_and_survives_geometric_eviction(
        tmp_path, observation_p3_guests, required):
    fixture = observation_p3_guests["small"]
    result, records, _ = run_capture(tmp_path, fixture, ("v",), patch_symbol="patch_many",
                                     mode="snapshot", perturb=170, required_hit=required)
    assert result.returncode == 136, result.stderr
    patches = [r for r in records if r["kind"] == "patch"]
    assert len(patches) <= 16
    ids = [r["hit_id"] for r in patches]
    assert ids == sorted(set(ids)) and required in ids
    requested = next(r for r in patches if r["hit_id"] == required)
    glob = next(r for r in requested["regions"] if r["kind"] == "global")
    offset = fixture[2]["field"] - glob["base"]
    assert int.from_bytes(bytes.fromhex(glob["data"])[offset:offset + 8], "little") == required
    assert records[-1] == {"kind": "end", "status": "ok", "sampling": {
        "total_visits": 1025, "retained_visits": len(patches), "policy": "geometric"}}
    assert _native_diagnostics(tmp_path)["finish"]["snapshot_encodes"] < 81


def test_snapshot_requested_hit_survives_raw_byte_eviction(tmp_path, observation_p3_guests):
    result, records, _ = run_capture(tmp_path, observation_p3_guests["large"], ("v",),
                                     patch_symbol="patch_many", mode="snapshot", required_hit=0)
    assert result.returncode == 136, result.stderr
    patches = [r for r in records if r["kind"] == "patch"]
    assert [r["hit_id"] for r in patches] == [0, 4]
    assert records[-1]["status"] == "ok"
    assert sum(len(bytes.fromhex(r["data"])) for p in patches for r in p["regions"]) <= 8 * 1024 * 1024


def test_native_model_return_restores_scalar_fault_seed(tmp_path, observation_recovery_guest):
    result, records, _ = run_capture(tmp_path, observation_recovery_guest, ("u",),
                                     patch_symbol="patch_bulk_copy", perturb=0)
    assert result.returncode == 0 and result.stdout == b"x", result.stderr
    fault, = [r for r in records if r["kind"] == "fault"]
    assert fault["pc"] == observation_recovery_guest[2]["post_model_scalar"]
    assert fault["access_width"] == 4 and fault["mem"] == [{"addr": fault["access_addr"], "size": 4}]
    assert fault["regs"] and fault["addr_regs"] == fault["size_regs"] == []
    assert not set(fault["regs"]) & set(range(records[0]["architecture"]["saved_base"],
                                            records[0]["architecture"]["saved_limit"]))
    assert records[-1] == {"kind": "end", "status": "ok"}


@pytest.mark.parametrize("value", ["", "+32768", " 32768", "32768 ", "0x8000",
                                   "32767", str(2_147_483_647 + 1),
                                   "18446744073709551616", "nan"])
def test_native_configured_trace_byte_cap_rejects_non_decimal_and_boundaries(
        tmp_path, observation_resource_guests, value):
    result, records, target = run_capture(
        tmp_path, observation_resource_guests["small"], ("o",), byte_cap=value)
    assert result.returncode == 1 and result.stdout == b"", result.stderr
    assert b"observation-analysis: invalid trace byte cap" in result.stderr
    assert not records and not target.exists()
    assert not (tmp_path / "diagnostics.jsonl").exists()
