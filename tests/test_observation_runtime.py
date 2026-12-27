"""Real local runtime captures and artifact-bound plan preparation."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from binradar import binradar_setup, paths
from binradar import binradar_taosc_predicates as predicates
from binradar.binradar_verifier import BinRadarQemuRunner
from binradar.observation_plan import (
    artifact_observation_environment, cleared_observation_environment,
    load_observation_binding, prepare_observation_plan,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def allocator_route_disassembly(monkeypatch):
    from binradar import observation_plan

    # No subject execution: exact instruction boundaries include unrelated
    # indirect calls and a one-byte free cleanup, both B0-prone if overhooked.
    text = '''
0000000000001000 <malloc@plt>:
 1000: ff 25 00 00 00 00 jmp *0x0(%rip)
0000000000001010 <free@plt>:
 1010: ff 25 00 00 00 00 jmp *0x0(%rip)
 2000: e8 fb ef ff ff call 1000 <malloc@plt>
 2005: c3 ret
 2010: e8 eb 0f 00 00 call 3000 <tail_adjust>
 2015: c3 ret
 2020: e8 eb 0f 00 00 call 3010 <tail_free>
 2025: 58 pop %rax
 2026: c3 ret
 2030: ff d0 call *%rax
 2032: 58 pop %rax
 2033: c3 ret
 2040: ff d3 call *%rbx
 2042: 58 pop %rax
 2043: c3 ret
 2050: e8 cb 0f 00 00 call 3020 <mixed>
 2055: c3 ret
 3000: 48 83 c7 08 add $8,%rdi
 3004: e9 f7 df ff ff jmp 1000 <malloc@plt>
 3010: e9 fb df ff ff jmp 1010 <free@plt>
 3020: 48 85 ff test %rdi,%rdi
 3023: 0f 84 e7 df ff ff je 1010 <free@plt>
 3029: e9 d2 df ff ff jmp 1000 <malloc@plt>
'''
    monkeypatch.setattr(observation_plan.subprocess, "check_output", lambda *args, **kwargs: text)
    return observation_plan


@pytest.mark.parametrize("selected", [False, True])
def test_only_required_indirect_allocator_returns_are_instrumented(tmp_path, allocator_route_disassembly, selected):
    planner = allocator_route_disassembly
    root = {"kind": "alloc_site", "site_pc": "0x2032", "selection": "last"} if selected else {
        "kind": "reg", "reg": "rdi"}
    slots = [{"id": 0, "kind": "deref_chain", "root": root,
              "offsets": [0], "width": 4, "signed": False}]
    _, calls = planner._runtime_allocator_routes(tmp_path / "fixture.orig", slots)
    assert calls == [(0x2000, 0x2005, 0), (0x2010, 0x2015, 0),
                     *([(0x2030, 0x2032, -1)] if selected else []), (0x2050, 0x2055, -1)]
    # An unrelated indirect/free return never becomes a required B0 site.
    assert not {0x2025, 0x2042} & {ret for _, ret, _ in calls}


@pytest.mark.parametrize("evidence", [None, [], ["0x900000"], ["0x2032"]])
def test_saved_heap_metadata_requires_runtime_visibility_proof(tmp_path, monkeypatch,
                                                             allocator_route_disassembly, evidence):
    planner = allocator_route_disassembly
    original = tmp_path / "fixture.orig"
    original.write_bytes(b"benign ELF stand-in; regions supplied below")
    monkeypatch.setattr(planner, "_elf_regions", lambda path: ([(0x1000, 0x4000)], []))
    slot = {"id": 0, "kind": "heap_meta", "root": {"kind": "reg", "reg": "rdi"},
            "offsets": [], "meta_op": "is_live", "width": 8, "signed": False}
    if evidence is not None:
        slot["allocator_ret_pcs"] = evidence
    plan = {"schema_version": 1, "analysis_status": "ok", "slots": [slot],
            "artifact_orig_sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
            "patch_location": "0x2005"}
    plan_path = tmp_path / "observation-plan.json"
    saved = json.dumps(plan)
    plan_path.write_text(saved)
    if evidence == ["0x2032"]:
        binding = planner.prepare_observation_plan(tmp_path, original, 0x2005)
        assert binding["count"] == 1
        _, calls = planner._runtime_allocator_routes(original, [slot])
        assert (0x2030, 0x2032, -1) in calls
    else:
        with pytest.raises(ValueError, match="allocator visibility"):
            planner.prepare_observation_plan(tmp_path, original, 0x2005)
        assert not (tmp_path / "brobs_plan.inc").exists()
    assert plan_path.read_text() == saved


@pytest.mark.parametrize("cwe", [False, True])
def test_shared_guest_capture_contract(tmp_path, cwe):
    binary = tmp_path / "runtime-contract"
    command = ["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
               "-Wno-unused-function", "-Wno-unused-parameter",
               "-Wno-missing-field-initializers", "-Wno-implicit-fallthrough",
               "-Iutils/e9patch/examples", "-Itests/fixtures/brobs"]
    if cwe:
        expression = ("o0 == 18446744073709551615 && o1 >= s->rdx && o1 > o2 && "
                      "2 * o8 <= i->end - i->begin")
        parsed = predicates.parse_CWE805_predicate(expression)
        predicates.validate_predicate_observations(parsed, 14)
        nullable = "!valid(o2) || (o2 >= s->rdx)"
        predicates._emit_brpatches_inc(tmp_path / "brpatches.inc", [
            predicates.PredicateRecord(1, 1, expression, parsed),
            predicates.PredicateRecord(2, 2, nullable, predicates.parse_CWE805_predicate(nullable))])
        command += ["-DBRPATCH_CWE805", "-DBRPATCH_ALLOC_MALLOC", f"-I{tmp_path}"]
    command += ["tests/test_br_observation.c", "-o", str(binary)]
    compiled = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=15)
    assert compiled.returncode == 0, compiled.stderr
    result = subprocess.run([str(binary)], cwd=tmp_path, capture_output=True,
                            start_new_session=True, timeout=5)
    assert result.returncode == 0, (result.stdout, result.stderr)


def test_static_selector_switches_observation_dependencies_at_slot_63(tmp_path):
    (tmp_path / 'brobs_plan.inc').write_text('''
#define BROBS_COUNT 64
#define BROBS_PATCH_LOCATION 0ull
#define BROBS_GLOBAL_BEGIN 0ull
#define BROBS_GLOBAL_END 128ull
#define BROBS_STACK_SIZE 4096ull
#define BROBS_ALLOC_SITE_COUNT 0
static const struct brobs_slot brobs_slots[64] = {
    [0 ... 62] = {.kind=BROBS_REG, .width=8, .root_index=0},
    [63] = {.kind=BROBS_REG, .width=8, .root_index=15},
};
''')
    expressions = ['o0 == 42', 'valid(o63) && o63 > o0', 'o0 < o63']
    predicates._emit_brpatches_inc(tmp_path / 'brpatches.inc', [
        predicates.PredicateRecord(i, i, text, predicates.parse_CWE805_predicate(text))
        for i, text in enumerate(expressions, 1)])
    source = tmp_path / 'selector.c'
    source.write_text('''
#define TAOSC_DEST 0x1234
#include "brpatch.c"
int main(void) {
    struct STATE state = {.rax=42, .r15=43};
    uint32_t selector[] = {0, 0};
    patch_shm = selector;
    env_patch_id = MAGIC_VALUE_PATCH;
    const uint32_t ids[] = {1, 2, 2, 0, 3, 1};
    for (unsigned i = 0; i < sizeof(ids) / sizeof(*ids); ++i) {
        selector[0] = ids[i]; selector[1] = i + 1;
        if (i == 2) state.r15 = 41;
        dest(&state);
    }
    return 0;
}
''')
    exe = tmp_path / 'selector'
    subprocess.run(['cc', '-std=gnu11', '-O2', '-DBRPATCH_CWE805', '-DBRPATCH_ALLOC_MALLOC',
                    '-Iutils/e9patch/examples', '-Iresources/patches', f'-I{tmp_path}', source, '-o', exe],
                   cwd=ROOT, check=True, timeout=15)
    result = subprocess.run([exe], check=True, capture_output=True, text=True, timeout=5)
    assert result.stderr.splitlines() == [
        f'[patch] [id {pid}] [br {branch}] [v {i}]'
        for i, (pid, branch) in enumerate([(1, 0), (2, 0), (2, 1), (0, 0), (3, 1), (1, 0)], 1)]


@pytest.fixture(scope="module", params=[False, True], ids=["fixed-image", "pie-image"])
def runtime_artifact(tmp_path_factory, request):
    work = tmp_path_factory.mktemp("real-observation-runtime")
    source = work / "fixture.c"
    source.write_text(r'''
#include <stdlib.h>
#include <stdint.h>
#include <sys/mman.h>
#include <string.h>
struct item { struct item *next; uint32_t value; };
unsigned char guarded_page[8192] __attribute__((aligned(4096)));
extern void observe(struct item *);
extern void *tail_malloc(size_t), *tail_adjust(size_t), *tail_calloc(size_t, size_t);
extern void *tail_realloc(void *, size_t), *mixed_tail(void *, size_t);
extern void tail_free(void *), free_pop(void *);
__attribute__((noinline)) static void *recursive_malloc(size_t size, unsigned depth) {
    if (depth) {
        void *inner = recursive_malloc(8, depth - 1);
        tail_free(inner);
    }
    return tail_malloc(size);
}
int main(int argc, char **argv) {
    struct item *root = malloc(sizeof(*root));
    struct item *leaf = calloc(1, sizeof(*leaf));
    if (!root || !leaf) return 3;
    root->next = leaf; root->value = 9; leaf->value = 42;
    guarded_page[0] = 7;
    char mode = argc > 1 ? argv[1][0] : 'l';
    if (mode == 'f') free(leaf);
    if (mode == 'o') root->next = (struct item *)((char *)leaf + sizeof(*leaf) - 4);
    if (mode == 'n') root = 0;
    if (mode == 'u') root = (struct item *)0x12345000;
    if (mode == 'p' && mprotect(guarded_page, 4096, PROT_NONE)) return 4;
    struct item local = {leaf, 9};
    if (mode == 's') root = &local;
    if (mode == 'i') {
        void *(*volatile allocate)(size_t) = malloc;
        root = allocate(sizeof(*root));
        if (!root) return 3;
        *root = local;
    }
    if (mode == 't' || mode == 'w' || mode == 'k' || mode == 'r' || mode == 'a') {
        if (mode == 't') root = tail_malloc(sizeof(*root));
        if (mode == 'w') root = tail_adjust(sizeof(*root) - 8);
        if (mode == 'k') {
            void *(*volatile allocate)(size_t) = tail_malloc;
            root = allocate(sizeof(*root));
        }
        if (mode == 'r') root = recursive_malloc(sizeof(*root), 3);
        if (mode == 'a') root = tail_calloc(2, sizeof(*root) / 2);
        if (!root) return 3;
        *root = local;
    }
    if (mode == 'z' && tail_malloc(0)) return 5;
    if (mode == 'e' || mode == 'h') {
        root = tail_realloc(root, mode == 'e' ? 24 : 8);
        if (!root) return 3;
    }
    if (mode == 'm') {
        root = mixed_tail(NULL, 24);
        if (!root) return 3;
        *root = local;
    }
    if (mode == 'g') mixed_tail(leaf, 0);
    if (mode == 'j') {
        void (*volatile deallocate)(void *) = tail_free;
        deallocate(leaf);
    }
    if (mode == 'v') tail_free(leaf);
    if (mode == 'c') free_pop(leaf);
    if (mode == 'd' || mode == 'b') {
        if (mode == 'd') root = (struct item *)strdup("abcdefghijklmnop");
        else {
            char *(*volatile duplicate)(const char *) = strdup;
            root = (struct item *)duplicate("abcdefghijklmnop");
        }
        if (!root) return 3;
        *root = local;
    }
    observe(root);
    return 0;
}
__asm__(".text\n.globl observe,patch_site\nobserve:\npatch_site:\n"
        "mov $0,%eax\nret\n"
        ".globl tail_malloc,tail_adjust,tail_calloc,tail_realloc,tail_free\n"
        "tail_malloc:\ntest %rdi,%rdi\nje 1f\njmp malloc@PLT\n1: xor %eax,%eax\nret\n"
        "tail_adjust:\nadd $8,%rdi\njmp tail_malloc\n"
        "tail_calloc:\njmp calloc@PLT\ntail_realloc:\njmp realloc@PLT\n"
        "tail_free:\njmp free@PLT\n"
        ".globl free_pop\nfree_pop:\nsub $24,%rsp\npush %rdi\npush %rsi\n"
        "call tail_free\npop %rax\npop %rdx\nadd $24,%rsp\nret\n"
        ".globl mixed_tail\nmixed_tail:\ntest %rsi,%rsi\nje free@PLT\n"
        "mov %rsi,%rdi\njmp malloc@PLT\n");
''')
    original = work / "fixture.orig"
    relocation = ["-fPIE", "-pie"] if request.param else ["-fno-pie", "-no-pie"]
    subprocess.run(["cc", "-O0", *relocation, "-fno-builtin",
                    str(source), "-o", str(original)], check=True, capture_output=True, timeout=10)
    symbols = {}
    for line in subprocess.check_output(["nm", "-n", str(original)], text=True).splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbols[fields[2]] = int(fields[0], 16)
    # Real libtiff retains allocator PLT names, but not its tail-wrapper names.
    subprocess.run(["strip", "--strip-all", str(original)], check=True,
                   capture_output=True, timeout=5)
    plan = {
        "schema_version": 1, "analysis_status": "ok",
        "artifact_orig_sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
        "patch_location": hex(symbols["patch_site"]), "alloc_hooks": [],
        "slots": [
            {"id": 0, "kind": "global", "rva": hex(symbols["guarded_page"]), "width": 1, "signed": False},
            {"id": 1, "kind": "deref_chain", "root": {"kind": "reg", "reg": "rdi"},
             "offsets": [0, 8], "width": 4, "signed": False},
            {"id": 2, "kind": "heap_meta", "root": {"kind": "reg", "reg": "rdi"},
             "offsets": [], "meta_op": "obj_size", "width": 8, "signed": False},
        ],
    }
    # This manual fixture deliberately requests every allocator-capable
    # route, including the indirect malloc/tail-wrapper cases below. Ordinary
    # analyzed plans name only return PCs actually supplying their metadata.
    from binradar.observation_plan import _allocator_calls
    plan["slots"][2]["allocator_ret_pcs"] = [hex(ret) for _, ret, _ in _allocator_calls(original)]
    (work / "observation-plan.json").write_text(json.dumps(plan))
    (work / "stack-size").write_text("128\n")
    (work / "patch-destination").write_text("0\n")
    (work / "patch-location").write_text(f"{symbols['patch_site']:x}\n")
    shutil.copyfile(paths.BRPATCH_SOURCE, work / "brpatch.c")
    env = {"BINARY": "fixture", "PATCH_LOC": hex(symbols["patch_site"]),
           "TEST_CMD": "@@", "BRCACHE_STACK_SIZE": "128",
           "INDIRECT_MALLOC_VIA_PLT": "0" if request.param else "1"}
    descriptor = "AV1>o1p0"
    (work / "predicates").write_text(descriptor + "\n")
    selected = predicates.SetupPredicates(predicates.PredicateFamily.GENERIC_ERM, None,
                                          [predicates.PredicateRecord(1, 1, descriptor, descriptor)], None)
    binradar_setup.prepare_patch(work, work, env, selected)
    metadata = binradar_setup.build_cached_binary(work, work, env, predicates.PredicateFamily.GENERIC_ERM,
                                                 None, persist_metadata=False)
    binding = load_observation_binding(work)
    predicates.write_runtime_predicates(work / "brpatches.sbsv", predicates.PredicateFamily.GENERIC_ERM,
                                         [], observation=binding)
    env.update(BRCACHED_E9_EXCLUDE_RANGES=metadata.exclude_ranges_str(),
               BRCACHED_E9_RELOCATED_CALL_JUMPS=metadata.relocated_calls_str(),
               BINRADAR_PATCH_KIND="generic-erm", BRCACHE_STACK_SIZE="128")
    subprocess.run(paths.find_models_command(str(original), str(work / "models.plt")),
                   check=True, capture_output=True, timeout=15)
    return work, env, binding


def _capture(tmp_path, runtime_artifact, engine, mode="l", descriptor="p0",
             accepted_exits=(0, 128)):
    work, settings, binding = runtime_artifact
    artifact = work / "fixture.brcached"
    environment = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C",
                   "HOME": str(tmp_path), "TMPDIR": str(tmp_path),
                   "PATCH_ID": "1", "TAOSC_PRED": descriptor, "PATCH_FD": "2",
                   "BRCACHE_STACK_SIZE": settings["BRCACHE_STACK_SIZE"],
                   "BINRADAR_FORKSERVER_ENABLE": "0",
                   "BINRADAR_REPLAY_SERVER": "0", "BINRADAR_OSPREY_ENABLE": "0",
                   "BINRADAR_TRACE_FILE": "none", "BINRADAR_MEMCHECK_ENABLE": "1",
                   "BINRADAR_MEMCHECK_POLICY": "coverage-v8",
                   "PLT_INFO_FILE": str(work / "models.plt")}
    environment.update(artifact_observation_environment(artifact))
    if engine == "native":
        command = [str(artifact), mode]
    elif engine == "tracer":
        runner = BinRadarQemuRunner.from_env(str(work), settings)
        environment.update(E9_EXCLUDE_RANGES=settings["BRCACHED_E9_EXCLUDE_RANGES"],
                           E9_RELOCATED_CALL_JUMPS=settings["BRCACHED_E9_RELOCATED_CALL_JUMPS"],
                           E9_RELOCATED_INSTRUCTIONS=runner.tracer_instruction_pairs(str(artifact)),
                           E9_ORIGINAL_ENTRYPOINT=runner.tracer_original_entrypoint(str(artifact)))
        command = [paths.TRACER_BIN, "-d", "page", str(artifact), mode]
    else:
        qemu = Path(paths.QASAN_QEMU_BIN).resolve(strict=True)
        library = paths.qasan_library(qemu)
        assert library.is_file(), "QASAN library is required; no unsanitized fallback"
        environment["AFL_PATH"] = str(library.parent)
        command = [str(qemu), "--asan", "host", str(artifact), "--", mode]
    with (tmp_path / "capture.brch").open("wb") as capture:
        environment["PATCH_CACHED_FD"] = str(capture.fileno())
        result = subprocess.run(command, cwd=tmp_path, env=environment,
                                pass_fds=(capture.fileno(),), capture_output=True,
                                start_new_session=True, timeout=8, check=False)
    assert result.returncode in accepted_exits, (
        f"{engine}: exit {result.returncode}\n"
        + result.stdout.decode("utf-8", errors="replace")
        + result.stderr.decode("utf-8", errors="replace"))
    snapshots, error = predicates.parse_cached_snapshots(
        (tmp_path / "capture.brch").read_bytes(), expected_observation_count=binding["count"],
        expected_observation_plan_crc32=binding["plan_crc32"])
    assert error is None and len(snapshots) == 1, (error, result.stdout, result.stderr)
    return snapshots[0]


@pytest.mark.parametrize("engine", ["native", "tracer", "qasan"])
@pytest.mark.parametrize("mode,expected", [
    ("l", ((0, 0, 0), (7, 42, 16))),
    ("n", ((0, 1, 1), (7, 0, 0))),
    ("u", ((0, 2, 2), (7, 0, 0))),
    ("f", ((0, 3, 0), (7, 0, 16))),
    ("o", ((0, 4, 0), (7, 0, 16))),
    ("p", ((2, 0, 0), (0, 42, 16))),
    ("s", ((0, 0, 2), (7, 42, 0))),
    ("i", ((0, 0, 2), (7, 42, 0))),
    ("d", ((0, 0, 2), (7, 42, 0))),
    ("b", ((0, 0, 2), (7, 42, 0))),
    ("t", ((0, 0, 0), (7, 42, 16))),
    ("w", ((0, 0, 0), (7, 42, 16))),
    ("k", ((0, 0, 0), (7, 42, 16))),
    ("r", ((0, 0, 0), (7, 42, 16))),
    ("a", ((0, 0, 0), (7, 42, 16))),
    ("z", ((0, 0, 0), (7, 42, 16))),
    ("e", ((0, 0, 0), (7, 42, 24))),
    ("h", ((0, 0, 0), (7, 42, 8))),
    ("v", ((0, 3, 0), (7, 0, 16))),
    ("m", ((0, 0, 0), (7, 42, 24))),
    ("g", ((0, 3, 0), (7, 0, 16))),
    ("j", ((0, 3, 0), (7, 0, 16))),
])
def test_real_capture_is_equal_across_engines(tmp_path, runtime_artifact, engine, mode, expected):
    # Non-PIE takes malloc's main PLT address; PIE's GOT function pointer
    # resolves directly to libc and does not pass an instrumented main entry.
    if mode == "i" and runtime_artifact[1]["INDIRECT_MALLOC_VIA_PLT"] == "1":
        expected = ((0, 0, 0), (7, 42, 16))
    captured = _capture(tmp_path, runtime_artifact, engine, mode)
    assert captured.observation_status == expected[0]
    assert captured.observation_values == expected[1]
    assert captured.branch == 0


@pytest.mark.parametrize("engine", ["native", "tracer", "qasan"])
def test_real_free_pop_return_keeps_lifetime_tracking(tmp_path, runtime_artifact, engine):
    # The real libtiff blockers placed B0/SIGILL hooks on the one-byte POP
    # following a proved free tail call. Free must retire at its actual entry
    # without needing a result hook at this cleanup boundary. Keep the real
    # stripped artifact and require every engine to reach the observation.
    captured = _capture(tmp_path, runtime_artifact, engine, "c")
    assert captured.observation_status == (0, 3, 0)
    assert captured.observation_values == (7, 0, 16)
    assert captured.branch == 0


@pytest.mark.parametrize("engine", ["native", "tracer", "qasan"])
@pytest.mark.parametrize("descriptor,expected", [("o1", 2), ("AV1>o1p0", 0)])
def test_real_unavailable_observation_requires_guard(tmp_path, runtime_artifact, engine, descriptor, expected):
    captured = _capture(tmp_path, runtime_artifact, engine, "f", descriptor)
    assert captured.branch == expected
    assert predicates.evaluate_cached_branch(descriptor, captured) == expected


@pytest.mark.parametrize("mode", ["l", "f", "n", "u", "o", "p"])
def test_static_standalone_matches_cached_guard(tmp_path, runtime_artifact, mode):
    work, _, _ = runtime_artifact
    captured = _capture(tmp_path, runtime_artifact, "native", mode, "AV1>o1p0")
    result = subprocess.run([str(work / "fixture.brpatched"), mode], cwd=tmp_path,
                            env={"PATCH_ID": "1", "PATCH_FD": "2"},
                            capture_output=True, start_new_session=True, timeout=5)
    assert result.returncode == (128 if captured.branch == 1 else 0), result.stderr
    assert captured.branch == (1 if mode in ("l", "p") else 0)


def test_runtime_identity_rejects_plan_artifact_and_original_changes(tmp_path, runtime_artifact):
    source, _, _ = runtime_artifact
    work = tmp_path / "copy"
    shutil.copytree(source, work)
    artifact = work / "fixture.brcached"
    environment = artifact_observation_environment(artifact)
    assert environment["BINRADAR_BROBS_COUNT"] == "3"
    with pytest.raises(ValueError, match="identity mismatch"):
        artifact_observation_environment(artifact, known_digests={artifact.name: "0" * 64})
    original = work / "fixture.orig"
    original.write_bytes(original.read_bytes() + b"changed")
    with pytest.raises(ValueError, match="identity mismatch"):
        artifact_observation_environment(artifact)
    shutil.copyfile(source / "fixture.orig", original)
    plan_path = work / "observation-plan.json"
    plan = json.loads(plan_path.read_text())
    plan["slots"][1]["offsets"] = [0, 12]
    plan_path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="identity mismatch"):
        artifact_observation_environment(artifact)
    shutil.copyfile(source / "observation-plan.json", plan_path)
    artifact.write_bytes(artifact.read_bytes() + b"changed")
    with pytest.raises(ValueError, match="identity mismatch"):
        artifact_observation_environment(artifact)


def test_plain_original_runs_with_cleared_observation_authority(tmp_path, runtime_artifact):
    work, _, _ = runtime_artifact
    environment = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C",
                   "BINRADAR_MEMCHECK_ENABLE": "1", "BINRADAR_TRACE_FILE": "none",
                   "BINRADAR_FORKSERVER_ENABLE": "0", "BINRADAR_REPLAY_SERVER": "0",
                   "BINRADAR_OSPREY_ENABLE": "0", "PLT_INFO_FILE": str(work / "models.plt"),
                   **cleared_observation_environment()}
    result = subprocess.run([paths.TRACER_BIN, "-d", "page", str(work / "fixture.orig"), "l"],
                            cwd=tmp_path, env=environment, capture_output=True,
                            start_new_session=True, timeout=5)
    assert result.returncode == 0, (result.stdout, result.stderr)


@pytest.mark.parametrize("defect", [None, "missing-proof", "false-proof", "integer-proof", "empty",
                                    "bounded-empty", "bad-discovery", "missing-origin",
                                    "missing-completeness", "false-complete", "wrong-seed", "wrong-pc",
                                    "too-many-origins"])
def test_partial_plan_requires_certified_slots_and_typed_origins(tmp_path, defect):
    from binradar.observation_plan import load_observation_plan

    origin = {"case_id": "target:0", "perturb": 85, "hit_id": 0,
              "origin": "fault:reg:16", "reason": "unknown-helper", "pc": 0x401020}
    slot = {"id": 0, "kind": "reg", "root": {"kind": "reg", "reg": "rax"},
            "width": 4, "signed": False, "evidence_complete": True}
    plan = {"schema_version": 1, "analysis_status": "ok", "analysis_completeness": "partial",
            "artifact_orig_sha256": "a" * 64, "patch_location": "0x401000",
            "slots": [slot], "unresolved_origins": [origin]}
    if defect == "missing-proof":
        del slot["evidence_complete"]
    elif defect == "false-proof":
        slot["evidence_complete"] = False
    elif defect == "integer-proof":
        slot["evidence_complete"] = 1
    elif defect == "empty":
        plan.update(slots=[], analysis_status="no_additional_separating_slot")
    elif defect == "bounded-empty":
        plan.update(slots=[], analysis_status="no_additional_separating_slot",
                    discovery_complete=False, unresolved_origins=[])
    elif defect == "bad-discovery":
        plan["discovery_complete"] = 0
    elif defect == "missing-origin":
        plan["unresolved_origins"] = []
    elif defect == "missing-completeness":
        del plan["analysis_completeness"]
    elif defect == "false-complete":
        plan["analysis_completeness"] = "complete"
    elif defect == "wrong-seed":
        origin["perturb"] = True
    elif defect == "wrong-pc":
        origin["pc"] = "0x401020"
    elif defect == "too-many-origins":
        plan["unresolved_origins"] *= 1025
    path = tmp_path / "observation-plan.json"
    path.write_text(json.dumps(plan))
    if defect not in (None, "empty", "bounded-empty"):
        with pytest.raises(ValueError):
            load_observation_plan(path)
    else:
        admitted, binding = load_observation_plan(path, original_sha256="a" * 64, patch_location=0x401000)
        assert binding["count"] == len(plan["slots"])
        assert admitted["analysis_completeness"] == "partial"
        assert admitted["unresolved_origins"] == plan["unresolved_origins"]
        assert admitted.get("discovery_complete", True) == (defect != "bounded-empty")
        if admitted["slots"]:
            assert admitted["slots"][0]["evidence_complete"] is True


@pytest.mark.parametrize("allocation_root", [False, True], ids=["register-root", "return-pc-root"])
@pytest.mark.parametrize("sparse_snapshot", [False, True], ids=["dense", "sparse"])
def test_analyzed_heap_plan_builds_and_captures(tmp_path, allocation_root, sparse_snapshot):
    from binradar import plan_observations as planner
    from binradar.observation_plan import _allocator_calls

    source = tmp_path / "heap.c"
    source.write_text(r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
extern void observe(uint32_t *);
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    FILE *input = fopen(argv[1], "rb");
    uint32_t *value = malloc(16);
    if (!input || !value) return 3;
#if OBSERVER_BACKGROUND_BYTES
    volatile unsigned char *background = malloc(OBSERVER_BACKGROUND_BYTES);
    if (!background) return 3;
    background[OBSERVER_BACKGROUND_BYTES - 1] = 1;
#endif
    *value = (unsigned char)fgetc(input);
    fclose(input);
    observe(value);
    return 1;
}
__asm__(".text\n.globl observe,patch_site,fault_site\nobserve:\npatch_site:\n"
        "mov $42,%eax\nmov (%rdi),%ecx\nxor %edx,%edx\nfault_site:\ndiv %ecx\nret\n");
''')
    original = tmp_path / "fixture.orig"
    background_bytes = 16 * 1024 * 1024 if sparse_snapshot else 0
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin",
                    f"-DOBSERVER_BACKGROUND_BYTES={background_bytes}", str(source),
                    "-o", str(original)], check=True, capture_output=True, timeout=10)
    symbols = {fields[2]: int(fields[0], 16)
               for line in subprocess.check_output(["nm", "-n", str(original)], text=True).splitlines()
               if len(fields := line.split()) == 3}
    crash, normal = tmp_path / "crash", tmp_path / "normal"
    crash.write_bytes(b"\0")
    normal.write_bytes(b"\1")
    output = tmp_path / "analysis"
    assert planner.main(["--binary", str(original), "--patch-location", hex(symbols["patch_site"]),
                         "--fault-reference", hex(symbols["fault_site"]), "--crash-input", str(crash),
                         "--normal-input", str(normal), "--output-dir", str(output),
                         "--timeout", "8"]) == 0
    plan = json.loads((output / "observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok", plan
    if sparse_snapshot:
        assert plan["analysis_completeness"] == "partial", plan
    payloads = [slot["id"] for slot in plan["slots"] if slot["kind"] == "deref_chain"
                and slot["root"]["kind"] == "reg" and slot["offsets"] == [0]]
    metadata = [slot["id"] for slot in plan["slots"] if slot["kind"] == "heap_meta"
                and slot["meta_op"] == "obj_size" and not slot["offsets"]]
    assert payloads and metadata, plan
    if allocation_root:
        # Exercise the trace's return-PC identity through real E9 hooks, not a
        # presumed five-byte call address or a source-only table assertion.
        ret = next(ret for _, ret, kind in _allocator_calls(original) if kind == 0)
        selected_root = plan["slots"][payloads[0]]["root"]
        for slot in plan["slots"]:
            if slot.get("root") == selected_root:
                slot["root"] = {"kind": "alloc_site", "site_pc": hex(ret), "selection": "last"}
        plan["alloc_hooks"] = [{"site_id": 0, "kind": "tracked_allocator", "ret_pc": hex(ret)}]
    (tmp_path / "observation-plan.json").write_text(json.dumps(plan))
    (tmp_path / "stack-size").write_text("0\n")
    (tmp_path / "patch-destination").write_text("0\n")
    shutil.copyfile(paths.BRPATCH_SOURCE, tmp_path / "brpatch.c")
    settings = {"BINARY": "fixture", "PATCH_LOC": hex(symbols["patch_site"]), "TEST_CMD": "@@",
                "BRCACHE_STACK_SIZE": "0", "BINRADAR_PATCH_KIND": "generic-erm"}
    e9 = binradar_setup.build_cached_binary(tmp_path, tmp_path, settings,
                                           predicates.PredicateFamily.GENERIC_ERM, None,
                                           persist_metadata=False)
    binding = load_observation_binding(tmp_path)
    predicates.write_runtime_predicates(tmp_path / "brpatches.sbsv",
                                         predicates.PredicateFamily.GENERIC_ERM, [], observation=binding)
    settings.update(BRCACHED_E9_EXCLUDE_RANGES=e9.exclude_ranges_str(),
                    BRCACHED_E9_RELOCATED_CALL_JUMPS=e9.relocated_calls_str())
    subprocess.run(paths.find_models_command(str(original), str(tmp_path / "models.plt")),
                   check=True, capture_output=True, timeout=10)
    observed = []
    for engine in ("native", "tracer", "qasan"):
        capture = _capture(tmp_path, (tmp_path, settings, binding), engine,
                           str(normal), accepted_exits=(1,))
        for slot in payloads:
            assert capture.observation_status[slot] == 0 and capture.observation_values[slot] == 1
        for slot in metadata:
            assert capture.observation_status[slot] == 0 and capture.observation_values[slot] == 16
        assert capture.stack == b""
        observed.append((capture.observation_status, capture.observation_values, capture.branch))
    assert observed[0] == observed[1] == observed[2]


def test_legacy_artifact_without_bound_sidecar_is_rejected(tmp_path):
    artifact = tmp_path / "old.brcached"
    artifact.write_bytes(b"old cache")
    (tmp_path / "old.orig").write_bytes(b"old original")
    with pytest.raises(ValueError, match="metadata"):
        artifact_observation_environment(artifact)


def test_plan_codegen_rejects_foreign_original_and_out_of_bounds_root(tmp_path, runtime_artifact):
    source, settings, _ = runtime_artifact
    work = tmp_path / "copy"
    shutil.copytree(source, work)
    plan_path = work / "observation-plan.json"
    plan = json.loads(plan_path.read_text())
    plan["artifact_orig_sha256"] = "0" * 64
    plan_path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="binding mismatch"):
        prepare_observation_plan(work, work / "fixture.orig", int(settings["PATCH_LOC"], 0))
    plan["artifact_orig_sha256"] = hashlib.sha256((work / "fixture.orig").read_bytes()).hexdigest()
    plan["slots"][0]["rva"] = "0x1"
    plan_path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="outside writable"):
        prepare_observation_plan(work, work / "fixture.orig", int(settings["PATCH_LOC"], 0))
    plan["slots"] = [{"id": 0, "kind": "deref_chain", "root": {"kind": "stack", "offset": 512},
                      "offsets": [0], "width": 4, "signed": False}]
    plan_path.write_text(json.dumps(plan))
    binding = prepare_observation_plan(work, work / "fixture.orig", int(settings["PATCH_LOC"], 0))
    assert binding["count"] == 1
    assert (work / "stack-size").read_text() == "128\n"
    plan["slots"][0]["root"]["offset"] = 4096
    plan_path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="observation stack extent"):
        prepare_observation_plan(work, work / "fixture.orig", int(settings["PATCH_LOC"], 0))


@pytest.mark.parametrize("status,extra,expected_ok", [
    ("initialization-shadow-capacity", {"analysis_completeness": "partial", "discovery_complete": False}, True),
    ("window_overflow", {}, True),
    ("patch-not-reached", {}, True),
    ("execution_error", {}, False),
    ("", {}, False),
])
def test_k0_fallback_plan_validation_preserves_status_and_rejects_malformed(tmp_path, status, extra, expected_ok):
    from binradar.observation_plan import load_observation_plan

    base = {
        "schema_version": 1, "analysis_status": status,
        "artifact_orig_sha256": "a" * 64, "patch_location": "0x401000",
        "slots": [], **extra,
    }
    path = tmp_path / "observation-plan.json"
    # Without k0_fallback=True, diagnostic-only plans are always rejected.
    path.write_text(json.dumps(base))
    with pytest.raises(ValueError, match="incomplete or diagnostic-only"):
        load_observation_plan(path, original_sha256="a" * 64, patch_location=0x401000)

    # Non-boolean k0_fallback is rejected.
    path.write_text(json.dumps({**base, "k0_fallback": 1}))
    with pytest.raises(ValueError, match="k0_fallback"):
        load_observation_plan(path, original_sha256="a" * 64, patch_location=0x401000)

    # With k0_fallback=True, non-fatal statuses admit canonical K=0 binding while keeping analysis_status intact.
    path.write_text(json.dumps({**base, "k0_fallback": True}))
    if expected_ok:
        admitted, binding = load_observation_plan(path, original_sha256="a" * 64, patch_location=0x401000)
        assert admitted["analysis_status"] == status
        assert admitted["k0_fallback"] is True
        assert binding == {"schema_version": 1, "count": 0, "plan_crc32": 0, "plan_sha256": "0" * 64}
    else:
        with pytest.raises(ValueError, match="cannot fall back to K=0"):
            load_observation_plan(path, original_sha256="a" * 64, patch_location=0x401000)

    # Non-empty slots with k0_fallback=True are rejected even for admissible statuses.
    if expected_ok:
        slot = {"id": 0, "kind": "reg", "root": {"kind": "reg", "reg": "rax"}, "width": 4, "signed": False}
        path.write_text(json.dumps({**base, "k0_fallback": True, "slots": [slot]}))
        with pytest.raises(ValueError, match="cannot contain slots"):
            load_observation_plan(path, original_sha256="a" * 64, patch_location=0x401000)
