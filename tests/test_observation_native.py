"""Real opt-in native capture; fixtures contain only local allocation/syscalls."""

import json
import os
from pathlib import Path
import subprocess

import pytest

from binradar import paths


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
    capture(r, argc > 4 ? 3 : argc > 3 ? 2 : argc > 2);
    return 3;
}
__asm__(
".text\n"
".globl capture, patch_site, fault_site\n"
"capture: mov $2,%r13d\n"
"patch_site: nop\n"
"cmp $3,%esi\n"
"jne 4f\n"
".globl deferred_site, after_deferred_site\n"
"deferred_site: mov 32(%rdi),%ecx\n"
"after_deferred_site: mov $1,%ecx\n"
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
                patch_symbol="patch_site"):
    guest, table, symbols = fixture
    target = tmp_path / "observation.jsonl"
    env = {"PATH": os.environ["PATH"], "BINRADAR_FORKSERVER_ENABLE": "0",
           "BINRADAR_OSPREY_ENABLE": "0", "BINRADAR_TRACE_FILE": "none",
           "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
           "PLT_INFO_FILE": str(table), "MALLOC_PERTURB_": "85",
           "BINRADAR_OBS_PATCH_LOC": hex(symbols[patch_symbol]),
           "BINRADAR_OBS_TRACE_FILE": str(target)}
    if enabled:
        env["BINRADAR_OBS_ANALYSIS"] = "1"
    if cap is not None:
        env["BINRADAR_OBS_MAX_EVENTS"] = str(cap)
    result = subprocess.run([paths.TRACER_BIN, "-d", "page", str(guest), *args],
                            env=env, input=input_bytes, capture_output=True,
                            timeout=10, check=False)
    records = [json.loads(line) for line in target.read_text().splitlines()] if target.exists() else []
    return result, records, target


@pytest.mark.parametrize("normal", [False, True])
def test_real_heap_two_hop_global_and_initialization(tmp_path, observation_guest, normal):
    result, records, _ = run_capture(tmp_path, observation_guest, ("normal",) if normal else ())
    assert bool(result.returncode == 0) == normal, (result.stdout, result.stderr)
    assert records[0] == {"kind": "header", "schema_version": 2}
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


def test_real_disabled_mode_has_no_analysis_file(tmp_path, observation_guest):
    result, records, target = run_capture(tmp_path, observation_guest, ("normal",), enabled=False)
    assert result.returncode == 0, result.stderr
    assert not records and not target.exists()


def test_real_capacity_is_explicit_not_complete(tmp_path, observation_guest):
    _, records, _ = run_capture(tmp_path, observation_guest, ("normal",), cap=1)
    assert records[-1] == {"kind": "end", "status": "window_overflow"}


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


def test_real_prepatch_unknown_lifetime_is_not_forgotten(tmp_path, observation_edges):
    result, records, _ = run_capture(tmp_path, observation_edges, ("lifetime",), patch_symbol="patch_lifetime")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    obj = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][7])
    assert obj["lifetime_known"] is False
    assert int.from_bytes(bytes.fromhex(obj["init"]), "little") == 0
    global_addr = observation_edges[2]["edge_global"]
    glob = next(r for r in patch["regions"] if r["kind"] == "global" and r["base"] <= global_addr < r["base"] + r["size"])
    offset = global_addr - glob["base"]
    assert bytes.fromhex(glob["data"])[offset:offset + 4] == (42).to_bytes(4, "little")
    assert (int.from_bytes(bytes.fromhex(glob["init"]), "little") >> offset) & 15 == 15


def test_real_scalar_copy_preserves_uninitialized_bytes(tmp_path, observation_edges):
    result, records, _ = run_capture(tmp_path, observation_edges, ("scalarcopy",), patch_symbol="patch_scalarcopy")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    obj = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][7])
    assert obj["size"] == 32
    assert bytes.fromhex(obj["data"])[:8] == bytes.fromhex(obj["data"])[8:16]
    assert int.from_bytes(bytes.fromhex(obj["init"]), "little") == 0


@pytest.mark.parametrize("case", ["returnstore", "timestampstore"])
def test_real_audited_unknown_scalar_results_are_initialized(tmp_path, observation_edges, case):
    result, records, _ = run_capture(tmp_path, observation_edges, (case,), patch_symbol=f"patch_{case}")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    obj = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][7])
    assert int.from_bytes(bytes.fromhex(obj["init"]), "little") == 0xFF


@pytest.mark.parametrize("case,mask", [("partialbyte", 1 << 8), ("partialextend", 0xFF << 8)])
def test_real_partial_register_initialization_preserves_only_defined_bits(tmp_path, observation_edges, case, mask):
    result, records, _ = run_capture(tmp_path, observation_edges, (case,), patch_symbol=f"patch_{case}")
    assert result.returncode == 0, (result.stderr, records[-5:])
    assert records[-1] == {"kind": "end", "status": "ok"}
    patch = next(r for r in records if r["kind"] == "patch")
    obj = next(r for r in patch["regions"] if r["kind"] == "heap" and r["base"] == patch["regs"][7])
    assert bytes.fromhex(obj["data"])[8] == 0
    assert int.from_bytes(bytes.fromhex(obj["init"]), "little") == mask
