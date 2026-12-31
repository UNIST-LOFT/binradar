"""H31: independent verification and FINAL reporting for published GPE selections."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from binradar import (
    binradar_evidence as evidence,
    concrete_stream as concrete,
    gpe_capture as codec,
    gpe_generation as gpe,
    gpe_verification as verify,
)
from binradar.binradar_replay import ReplayServer
from binradar.general_patch import compile_patch

ROOT = Path(__file__).resolve().parents[1]

# Tiny benign host program: reads first byte of input file into %eax at check_site;
# if byte == 'B' (66), aborts (SIGABRT) unless the GPE guard jumps to safe_exit.
PROGRAM_C = r"""
#include <stdio.h>
#include <stdlib.h>

extern int check_val(int v);
__asm__(
".text\n"
".globl check_val\n.type check_val,@function\n"
"check_val:\n"
"mov %edi, %eax\n"
".globl check_site\ncheck_site:\n"
"add $0, %eax\n"
"cmp $66, %eax\n"
"je trigger_abort\n"
"xor %eax, %eax\n"
"ret\n"
"trigger_abort:\n"
"call abort@PLT\n"
".globl safe_exit\n.type safe_exit,@function\n"
"safe_exit:\n"
"xor %eax, %eax\n"
"ret\n"
".size check_val,.-check_val\n"
);

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    int c = fgetc(f);
    fclose(f);
    if (c == EOF) return 4;
    return check_val(c);
}
"""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_concrete_run(root: Path, original: Path, poc_path: Path, location: int,
                       cases: list[tuple[str, bytes, str]], terminal: str = "done") -> Path:
    run = root / "concrete"
    run.mkdir(parents=True, exist_ok=True)
    minimized = run / "minimized"
    minimized.mkdir()
    poc_bytes = poc_path.read_bytes()
    identity = {
        "schema_version": 1,
        "kind": "original-only-minimizer",
        "original_sha256": _sha(original.read_bytes()),
        "binary": original.name.removesuffix(".orig"),
        "invocation": ["@@"],
        "patch_location": hex(location),
        "poc": {"path": "input/poc/crash.bin", "sha256": _sha(poc_bytes)},
    }
    (run / "original-identity.json").write_text(json.dumps(identity))
    manifest = run / "minimizer.sbsv"
    manifest.write_bytes(concrete.HEADER)
    writer = concrete.ConcreteWriter(run, identity, execution={}, started_at=1.0)
    for idx, (name, payload, exit_kind) in enumerate(cases, start=0):
        dest = minimized / name
        dest.write_bytes(payload)
        row_exit = "ok" if exit_kind == "normal" else exit_kind
        row = (
            f"[testcase] [original-result] [id {idx}] [file {name}] "
            f"[input-sha256 {_sha(payload)}] [version 4] [exit {row_exit}] "
            f"[patch-loc {hex(location)}] [func-entry {hex(location)}] [patch-hit 1] [func-hit 1] "
            f"[fault-addr {hex(location) if exit_kind == 'crash' else '0x0'}] "
            f"[tracer-fault-valid false] [tracer-fault-source unavailable] [tracer-fault-addr 0x0] "
            f"[tracer-fault-image none] [tracer-fault-image-offset 0x0] [memcheck-policy coverage-v9] "
            f"[patch-func-candidates []] [stacktrace []] "
            f"[concrete-oracle qasan-main-v2] [concrete-fault-valid {'true' if exit_kind == 'crash' else 'false'}] "
            f"[raw-fault-addr {hex(location) if exit_kind == 'crash' else '0x0'}] "
            f"[concrete-fault-source {'native' if exit_kind == 'crash' else 'unavailable'}] [time 1]\n"
        ).encode("utf-8")
        with manifest.open("ab") as stream:
            stream.write(row)
        writer.append(row)
        writer.commit(_sha(payload))
    if terminal == "done":
        done_row = b"[minimizer] [done]\n"
        with manifest.open("ab") as stream:
            stream.write(done_row)
        writer.append(done_row)
    writer.close(terminal)
    return run


@pytest.fixture(scope="module")
def native_fixture(tmp_path_factory):
    if shutil.which("cc") is None:
        pytest.skip("host C compiler required")
    try:
        from binradar import paths
        paths.e9compile()
        paths.e9tool()
    except Exception as exc:
        pytest.skip(f"E9 tools unavailable: {exc}")

    base = tmp_path_factory.mktemp("gpe-verify-fixture")
    src_c = base / "prog.c"
    src_c.write_text(PROGRAM_C)
    source = base / "init"
    source.mkdir()
    orig = source / "prog.orig"
    subprocess.run(["cc", "-O0", "-no-pie", "-fno-builtin", str(src_c), "-o", str(orig)],
                   check=True, capture_output=True)
    nm = subprocess.run(["nm", str(orig)], check=True, capture_output=True, text=True).stdout
    syms = {parts[2]: int(parts[0], 16) for line in nm.splitlines() if len(parts := line.split()) == 3}
    site = syms["check_site"]
    dest = syms["safe_exit"]

    (source / "input/poc").mkdir(parents=True)
    poc = source / "input/poc/crash.bin"
    poc.write_bytes(b"B")
    (source / "patch-location").write_text(f"{hex(site)}\n")
    (source / "destinations").write_text(f"{hex(dest)}\n")
    (source / "generate-concrete.env").write_text(
        'BINARY="prog"\nTEST_CMD="@@"\nPOC_INPUT="input/poc/crash.bin"\n'
        'POC_DIR="input/poc"\n' f'PATCH_LOC="{hex(site)}"\n'
    )
    concrete_run = _make_concrete_run(
        base, orig, poc, site,
        [("poc.bin", b"B", "crash"), ("good.bin", b"G", "normal")],
        terminal="done",
    )
    gen_dir = base / "generation"
    generation = gpe.build_generation(source, concrete_run, gen_dir, destination=dest)
    return {
        "base": base,
        "source": source,
        "orig": orig,
        "site": site,
        "dest": dest,
        "concrete_run": concrete_run,
        "gen_dir": gen_dir,
        "generation": generation,
    }


def _publish(pub_dir: Path, fixture: dict, statement: str, *, origin: str = "no-llm",
             as_subject_result: bool = False, status: str = "evaluated",
             reconciled: bool = True) -> Path:
    pub_dir.mkdir(parents=True, exist_ok=True)
    gen: gpe.Generation = fixture["generation"]
    desc = compile_patch(statement, gen.plan)
    brgm = codec.encode_manifest(gen.binding, {1: desc})
    brgm_path = pub_dir / "candidate.brgm"
    brgm_path.write_bytes(brgm)
    selector = {
        "mode": "direct", "id": 1, "iteration": 0, "descriptor": desc.hex(),
        "activation": {"PATCH_ID": "1", "TAOSC_PRED": desc.hex()}, "verified": False,
    }
    (pub_dir / "selector.json").write_text(json.dumps(selector, indent=2))
    gen_manifest_path = fixture["gen_dir"] / "generation.json"
    pub = {
        "format": "gpe-synthesis-publication-v1",
        "kind": "gpe-direct-candidate",
        "status": "published",
        "generation_id": gen.generation_id,
        "context": "ctx-1",
        "epoch_id": "epoch-1",
        "scope_digest": "scope-1",
        "evaluation_id": "eval-1",
        "candidate": {"id": "cand-1", "statement": statement, "descriptor": desc.hex(), "origin": origin},
        "origins": [origin],
        "descriptor": desc.hex(),
        "selector": selector,
        "artifact": {"path": str(gen.artifact), "sha256": gen.manifest["files"][gen.artifact.name]},
        "generation_manifest": {"path": str(gen_manifest_path), "sha256": _sha(gen_manifest_path.read_bytes())},
        "binding": gen.manifest["brgc_binding"],
        "candidate_manifest": {"path": str(brgm_path), "sha256": _sha(brgm)},
        "coverage": "complete",
        "verified": False,
        "verification": "not_run",
        "binradar_verification": "not_run",
    }
    cand_path = pub_dir / "candidate.json"
    cand_path.write_text(json.dumps(pub, indent=2))
    if not as_subject_result:
        return cand_path
    subj = {
        "format": "gpe-subject-result-v1",
        "status": status,
        "reconciled": reconciled,
        "generation_id": gen.generation_id,
        "final_epoch": "epoch-1",
        "last_completed_epoch": "epoch-1",
        "candidate": pub if status in ("evaluated", "partial") else None,
        "closure": {"warm": {}, "gaps": {}, "exclusions": 0},
        "budget": {"elapsed": 1.0, "evaluations": 1},
        "archive": {},
        "cleanup_gaps": {},
        "elapsed_seconds": 1.0,
        "coverage": "complete" if status == "evaluated" else "partial",
        "verified": False,
        "verification": "not_run",
        "binradar_verification": "not_run",
    }
    res_path = pub_dir / "result.json"
    res_path.write_text(json.dumps(subj, indent=2))
    return res_path


@pytest.fixture
def inert_publication(tmp_path):
    """Authenticated publication/corpus with inert files; no compiler or target runs."""
    from binradar import gpe_evaluation as evaluation, observation_plan
    from binradar.general_patch import Plan

    source = tmp_path / 'init'
    (source / 'input/poc').mkdir(parents=True)
    original = source / 'prog.orig'
    original.write_bytes(b'inert original identity')
    poc = source / 'input/poc/crash.bin'
    poc.write_bytes(b'B')
    (source / 'patch-location').write_text('0x1000\n')
    (source / 'generate-concrete.env').write_text(
        'BINARY="prog"\nTEST_CMD="@@"\nPOC_INPUT="input/poc/crash.bin"\nPATCH_LOC="0x1000"\n')
    concrete_run = _make_concrete_run(tmp_path / 'producer', original, poc, 0x1000,
                                    [('poc.bin', b'B', 'crash'), ('normal.bin', b'G', 'normal')])
    # The winning action may be a child coordinator, not the root or LLM arm.
    gen_dir = tmp_path / 'paired/arms/no-llm/runs/owner/destination-search/1/runs/child/generation'
    gen_dir.mkdir(parents=True)
    artifact = gen_dir / 'prog.brgpatched'
    artifact.write_bytes(b'inert rewritten identity; never executable')
    plan = Plan()
    observation = observation_plan.zero_observation_binding()
    providers = {'allocator': None, 'quarantine_bytes': 0}
    binding = gpe._capture_binding(plan, 0x1000, 0, observation, providers, 'e' * 64)
    runtime = gen_dir / 'gpe-runtime.brgm'
    runtime.write_bytes(codec.encode_manifest(binding))
    manifest = {
        'schema_version': 1, 'gpe_version': 1, 'brgc_version': 1, 'selector_version': 1,
        'artifact': artifact.name, 'runtime_manifest': runtime.name,
        'files': {path.name: _sha(path.read_bytes()) for path in (artifact, runtime)},
        'run': gpe._run_binding(concrete_run)[0], 'site': {'address': 0x1000},
        'destination': 0, 'plan': json.loads(json.dumps(gpe._plan_fields(plan))),
        'observation': observation, 'providers': providers, 'execution_sha256': 'e' * 64,
        'brgc_binding': codec.encode_binding(binding).hex(),
        'policy': evaluation.NATIVE_POLICY, 'verified': False,
    }
    manifest['generation_id'] = gpe._digest(manifest)
    (gen_dir / 'generation.json').write_text(json.dumps(manifest))
    generation = gpe.load_generation(gen_dir, concrete_run)
    fixture = {'source': source, 'concrete_run': concrete_run, 'gen_dir': gen_dir,
               'generation': generation}
    arm = tmp_path / 'paired/arms/llm'
    result = _publish(arm / 'search', fixture, 'if (rax == 66) goto error_handling;',
                      origin='llm', as_subject_result=True)
    saved = json.loads(result.read_bytes())
    saved['candidate']['concrete_run'] = str(concrete_run)
    result = arm / 'result.json'
    result.write_text(json.dumps(saved))
    return {**fixture, 'publication': result}


def test_paired_llm_final_uses_full_shared_corpus_and_reaches_fresh_mutation(
    inert_publication, tmp_path, monkeypatch
):
    from contextlib import contextmanager
    from types import SimpleNamespace
    from binradar import gpe_evaluation as evaluation

    fixture = inert_publication

    def execute(engine, case, candidate):
        target = case.input_path.read_bytes() == b'B'
        # Synthetic independent observations: candidate repairs PoC but breaks
        # the normal corpus member. PoC-only verification would miss rejection.
        outcome = evaluation.Outcome('signal', 11) if candidate.id == 0 or not target else evaluation.Outcome('normal', 0)
        branch = int(candidate.id != 0 and target)
        return SimpleNamespace(outcome=outcome, verdict='pass' if outcome.kind == 'normal' else 'fail',
                               reason=None,
                               recording=SimpleNamespace(branch_log=evaluation.BranchLog(candidate, (branch,), True)))

    @contextmanager
    def resident(generation, source, concrete_run, output, **kwargs):
        # Model only a completed empty resident protocol, never native mutation
        # generation. Authenticate the actual propagated producer as usual.
        gpe.load_generation(generation.artifact.parent, concrete_run)
        output.mkdir(parents=True)
        server = ReplayServer(str(output), 'GPE/1', gpe_generation=generation)
        server.execution_sha256 = 'e' * 64
        server._mutation_ids = []
        server.update_generation(state='ready', retained_mutations=0,
                                 generation_stop='exhausted', remaining_plans=0)
        server.start()
        try:
            yield SimpleNamespace(stop_reason='exhausted')
        finally:
            server.close()

    monkeypatch.setattr(evaluation.Evaluator, '_execute_system', execute)
    monkeypatch.setattr(verify.replay, 'resident', resident)
    before = fixture['publication'].read_bytes()
    record = verify.verify_published(fixture['publication'], tmp_path / 'final',
                                     source=fixture['source'], concrete_engine='native', workers=1)
    assert record['concrete']['counts']['total'] == 2
    assert record['concrete']['counts']['normals'] == 1
    assert record['concrete']['counts']['repairs'] == 1
    assert record['concrete']['rejections'] == [
        {'case_id': 'concrete:1', 'scope': 'normal', 'reason': 'introduced-crash'}]
    assert record['verdict'] == 'rejected'
    assert record['concrete']['coverage'] == 'complete'
    assert record['mutation']['status'] == 'unavailable'
    assert record['mutation']['reason'] == 'zero-retained-mutations'
    assert record['coverage'] == 'partial'
    assert fixture['publication'].read_bytes() == before


@pytest.mark.parametrize('defect', ['missing', 'different-producer'])
def test_paired_llm_recorded_corpus_cannot_silently_fall_back_to_poc(
    inert_publication, tmp_path, defect
):
    fixture = inert_publication
    saved = json.loads(fixture['publication'].read_bytes())
    if defect == 'missing':
        saved['candidate']['concrete_run'] = str(tmp_path / 'missing-producer')
    else:
        other = _make_concrete_run(tmp_path / 'other', fixture['source'] / 'prog.orig',
                                   fixture['source'] / 'input/poc/crash.bin', 0x1000,
                                   [('poc.bin', b'B', 'crash')])
        saved['candidate']['concrete_run'] = str(other)
    fixture['publication'].write_text(json.dumps(saved))
    with pytest.raises((OSError, ValueError)):
        verify.verify_published(fixture['publication'], tmp_path / 'final',
                                source=fixture['source'], concrete_engine='native')
    assert not (tmp_path / 'final').exists()


def test_real_native_verification_passes_repaired_candidate_and_keeps_publication_unverified(
    native_fixture, tmp_path
):
    pub_dir = tmp_path / "pub"
    res_path = _publish(pub_dir, native_fixture, "if (rax == 66) goto error_handling;", as_subject_result=True)
    before_res = res_path.read_bytes()
    before_cand = (pub_dir / "candidate.json").read_bytes()

    held_out = tmp_path / "held-out"
    held_out.mkdir()
    (held_out / "ok1.bin").write_bytes(b"X")
    (held_out / "ok2.bin").write_bytes(b"Z")

    out_dir = tmp_path / "verify-out"
    record = verify.verify_published(
        pub_dir,
        out_dir,
        source=native_fixture["source"],
        concrete_run=native_fixture["concrete_run"],
        held_out=held_out,
        concrete_engine="native",
        disable_binradar=True,
    )
    assert record["format"] == "gpe-verification-v1"
    assert record["verified"] is True
    assert record["final_observed"] is True
    assert record["verdict"] == "not_rejected"
    assert record["coverage"] == "complete"
    assert record["concrete"]["status"] == "not_rejected"
    assert record["concrete"]["counts"]["repairs"] == 1
    assert record["concrete"]["counts"]["normal_preserved"] == 1
    assert record["concrete"]["counts"]["normal_fires"] == 0
    assert record["concrete"]["counts"]["traps"] == 0
    assert record["concrete"]["held_out"]["total"] == 2
    assert record["concrete"]["held_out"]["normal"] == 2
    assert record["concrete"]["held_out"]["fired"] == 0
    assert record["mutation"]["status"] == "not_run"

    # Separate FINAL files written; synthesis publication untouched.
    assert (out_dir / "gpe-final.json").is_file()
    assert (out_dir / "gpe-final.sbsv").is_file()
    assert not (out_dir / "final.sbsv").exists()
    sbsv_text = (out_dir / "gpe-final.sbsv").read_text()
    assert "[gpe-final] [done] [verdict not_rejected] [verified true]" in sbsv_text
    assert res_path.read_bytes() == before_res
    assert (pub_dir / "candidate.json").read_bytes() == before_cand


def test_real_native_verification_rejects_unfixed_crash_and_predicate_trap(native_fixture, tmp_path):
    pub_unfixed = tmp_path / "pub-unfixed"
    _publish(pub_unfixed, native_fixture, "if (false) goto error_handling;")
    rec_unfixed = verify.verify_published(
        pub_unfixed,
        tmp_path / "out-unfixed",
        source=native_fixture["source"],
        concrete_run=native_fixture["concrete_run"],
        concrete_engine="native",
        disable_binradar=True,
    )
    assert rec_unfixed["verified"] is True
    assert rec_unfixed["verdict"] == "rejected"
    assert rec_unfixed["concrete"]["status"] == "rejected"
    assert rec_unfixed["concrete"]["counts"]["target_crashes"] == 1
    assert rec_unfixed["concrete"]["rejections"][0]["reason"] == "same-crash"

    pub_trap = tmp_path / "pub-trap"
    _publish(pub_trap, native_fixture, "if (rax / 0 == 1) goto error_handling;")
    rec_trap = verify.verify_published(
        pub_trap,
        tmp_path / "out-trap",
        source=native_fixture["source"],
        concrete_run=native_fixture["concrete_run"],
        concrete_engine="native",
        disable_binradar=True,
    )
    assert rec_trap["verified"] is True
    assert rec_trap["verdict"] == "rejected"
    assert rec_trap["concrete"]["counts"]["traps"] >= 1
    assert any(r["reason"] == "predicate-trap" for r in rec_trap["concrete"]["rejections"])


def test_partial_concrete_source_never_claims_complete_coverage(native_fixture, tmp_path):
    partial_run = _make_concrete_run(
        tmp_path / "p", native_fixture["orig"],
        native_fixture["source"] / "input/poc/crash.bin", native_fixture["site"],
        [("poc.bin", b"B", "crash"), ("good.bin", b"G", "normal")],
        terminal="cancelled",
    )
    gen_dir = tmp_path / "gen-partial"
    gen = gpe.build_generation(native_fixture["source"], partial_run, gen_dir, destination=native_fixture["dest"])
    fx = {**native_fixture, "generation": gen, "gen_dir": gen_dir, "concrete_run": partial_run}
    pub_dir = tmp_path / "pub-partial"
    _publish(pub_dir, fx, "if (rax == 66) goto error_handling;")
    rec = verify.verify_published(
        pub_dir,
        tmp_path / "out-partial",
        source=native_fixture["source"],
        concrete_run=partial_run,
        concrete_engine="native",
        disable_binradar=True,
    )
    assert rec["verdict"] == "not_rejected"
    assert rec["concrete"]["coverage"] == "partial"
    assert rec["coverage"] == "partial"


def test_authentication_rejects_unreconciled_tampered_and_overlapping_paths(native_fixture, tmp_path):
    pub_partial = tmp_path / "pub-ckpt"
    _publish(pub_partial, native_fixture, "if (rax == 66) goto error_handling;",
             as_subject_result=True, status="partial", reconciled=False)
    with pytest.raises(ValueError, match="non-reconciled"):
        verify.load_published_selection(pub_partial)

    pub_ok = tmp_path / "pub-tamper"
    cand = _publish(pub_ok, native_fixture, "if (rax == 66) goto error_handling;")
    # Tamper selector.json descriptor
    sel = json.loads((pub_ok / "selector.json").read_text())
    sel["descriptor"] = "00"
    (pub_ok / "selector.json").write_text(json.dumps(sel))
    with pytest.raises(ValueError, match="selector.json"):
        verify.load_published_selection(cand)

    # Overlapping output path rejected
    pub_valid = tmp_path / "pub-valid"
    _publish(pub_valid, native_fixture, "if (rax == 66) goto error_handling;")
    with pytest.raises(ValueError, match="overlaps"):
        verify.verify_published(pub_valid, pub_valid / "nested", concrete_engine="native", disable_binradar=True)


def test_mutation_verification_with_resident_peer_handles_rejection_and_empty_inventory(
    native_fixture, tmp_path, monkeypatch
):
    gen: gpe.Generation = native_fixture["generation"]
    pub_dir = tmp_path / "pub-mut"
    _publish(pub_dir, native_fixture, "if (rax == 66) goto error_handling;")
    sel = verify.load_published_selection(pub_dir)

    # 1. Zero retained mutations -> unavailable
    rdir_empty = tmp_path / "res-empty"
    rdir_empty.mkdir()
    server = ReplayServer(str(rdir_empty), "GPE/1", gpe_generation=gen)
    server.execution_sha256 = "c" * 64
    server._mutation_ids = []
    server.update_generation(state="ready", retained_mutations=0, generation_stop="exhausted", remaining_plans=0)
    server.start()
    try:
        res = verify._evaluate_resident_mutations(sel, rdir_empty, Path(server.path), timeout=10)
        assert res["status"] == "unavailable" and res["reason"] == "zero-retained-mutations"
    finally:
        server.close()

    # 2. Controlled resident returning one crash-normal and one introduced-crash -> rejected
    rdir_rej = tmp_path / "res-rej"
    rdir_rej.mkdir()
    monkeypatch.setattr(
        verify,
        "_neutral_mutation_outcomes",
        lambda _p: ({"valid": True}, {2: {"outcome": "target-crash", "branches": "0"},
                                      3: {"outcome": "normal", "branches": "0"}}),
    )
    server2 = ReplayServer(str(rdir_rej), "GPE/1", gpe_generation=gen)
    server2.execution_sha256 = "d" * 64
    server2._mutation_ids = [2, 3]
    server2.update_generation(state="ready", retained_mutations=2, generation_stop="exhausted", remaining_plans=0)

    def fake_evaluate(self, patches, *, mutation_ids=None):
        binding_hex = codec.encode_binding(gen.binding).hex()
        desc_hex = sel.descriptor.hex()
        return [
            {"patch": 1, "mutation": 2, "outcome": "normal", "reason": None, "source": "executed",
             "capture": {"gpe_binding": binding_hex, "mutation": 2, "descriptor": desc_hex,
                         "patch_id": 1, "reuse": "fresh"}},
            {"patch": 1, "mutation": 3, "outcome": "target-crash", "reason": None, "source": "executed",
             "capture": {"gpe_binding": binding_hex, "mutation": 3, "descriptor": desc_hex,
                         "patch_id": 1, "reuse": "fresh"}},
            {"done": True, "inventory_revision": 2, "cases": 2, "patches": 1, "mutations": 2,
             "unavailable": 0, "ignored": 0, "coverage": "complete"},
        ]

    monkeypatch.setattr(verify.replay.GPEReplayClient, "evaluate", fake_evaluate)
    server2.start()
    try:
        res2 = verify._evaluate_resident_mutations(sel, rdir_rej, Path(server2.path), timeout=10)
        assert res2["status"] == "rejected"
        assert res2["coverage"] == "complete"
        assert res2["counts"]["crash_normal"] == 1
        assert res2["counts"]["introduced_crash"] == 1
        assert res2["rejections"] == [{"mutation": 3, "reason": "introduced-crash"}]
    finally:
        server2.close()


@pytest.mark.parametrize('evidence_state', [
    'complete', 'normal-fire', 'runtime-stderr', 'runtime-branch',
    'capture-error', 'missing-capture', 'incomplete-branch', 'trap',
])
def test_native_final_requires_usable_evidence_even_for_normal_exit_125(
    inert_publication, tmp_path, monkeypatch, evidence_state
):
    from contextlib import contextmanager
    import os
    from types import SimpleNamespace
    from binradar import gpe_evaluation as evaluation

    selection = verify.load_published_selection(inert_publication['publication'])
    generation = selection.generation
    cases, _, _, _ = verify._load_concrete_cases(
        selection, inert_publication['concrete_run'], inert_publication['source'], None)
    normal = next(case for case in cases if case.scope == 'normal')
    held_out = [verify._ConcreteCase('held-out:control', normal.path, normal.sha256, 'held-out')]

    @contextmanager
    def spawn(command, *, env, stderr, **kwargs):
        identifier = int(env['PATCH_ID'])
        target = (kwargs['cwd'] / '.gpe-input.bin').read_bytes() == b'B'
        branch = int(identifier != 0 and (target or evidence_state == 'normal-fire'))
        damaged = identifier != 0
        if damaged and evidence_state == 'trap':
            branch = 2
        frame = codec.Frame(generation.plan, id=identifier, iteration=0, branch=branch,
                            regs=(66 if branch else 0,) + (0,) * 15)
        text = f'[patch] [id {identifier}] [br {branch}] [v 0]\n'.encode()
        diagnostic = b'[gpe-error] unsupported native lifetime provider\n'
        if damaged and evidence_state in ('runtime-branch', 'trap'):
            text += diagnostic
        elif damaged and evidence_state == 'incomplete-branch':
            text += b'truncated branch event'
        os.write(int(env['PATCH_FD']), text)
        if not (damaged and evidence_state in ('missing-capture', 'trap')):
            os.write(int(env['PATCH_CACHED_FD']), codec.encode_capture(generation.binding, [frame]))
        if damaged and evidence_state == 'runtime-stderr':
            stderr.write(diagnostic)
        elif damaged and evidence_state == 'capture-error':
            stderr.write(b'[gpe-capture-error] incomplete capture\n')
        yield SimpleNamespace(process=SimpleNamespace(wait=lambda timeout: 125 if identifier else -11),
                              failure=None)

    monkeypatch.setattr(evaluation.qasan_execution, 'spawn', spawn)
    result = verify._verify_concrete_native(
        selection, cases, held_out, tmp_path / 'scratch', workers=1,
        case_timeout=1, memory_mb=64, normal_exit=125, deadline=None)
    complete = evidence_state in ('complete', 'normal-fire')
    assert result['fault_reference']['valid'] is True
    assert result['counts']['repairs'] == int(complete)
    assert result['counts']['normal_preserved'] == int(evidence_state == 'complete')
    assert result['held_out']['normal'] == int(complete)
    assert result['counts']['normal_fires'] == int(evidence_state == 'normal-fire')
    if evidence_state == 'trap':
        assert result['status'] == 'rejected'
        assert result['counts']['traps'] == 2
        assert result['held_out']['traps'] == 1
    elif complete:
        assert result['coverage'] == 'complete'
    else:
        assert result['status'] == 'unavailable'
        assert result['counts']['gaps'] == 2
        assert result['held_out']['gaps'] == 1
        assert result['cases'][0]['fired'] is True
        assert all(row['reason'] for row in result['cases'])


@pytest.mark.parametrize('channel', ['stderr', 'branch'])
def test_native_final_does_not_authenticate_failed_neutral_signal(
    inert_publication, tmp_path, monkeypatch, channel
):
    from contextlib import contextmanager
    import os
    from types import SimpleNamespace
    from binradar import gpe_evaluation as evaluation

    selection = verify.load_published_selection(inert_publication['publication'])
    cases, _, _, _ = verify._load_concrete_cases(
        selection, inert_publication['concrete_run'], inert_publication['source'], None)

    @contextmanager
    def spawn(command, *, env, stderr, **kwargs):
        diagnostic = b'[gpe-error] unsupported native lifetime provider\n'
        if channel == 'branch':
            os.write(int(env['PATCH_FD']), diagnostic)
        else:
            stderr.write(diagnostic)
        yield SimpleNamespace(process=SimpleNamespace(wait=lambda timeout: -11), failure=None)

    monkeypatch.setattr(evaluation.qasan_execution, 'spawn', spawn)
    result = verify._verify_concrete_native(
        selection, cases, [], tmp_path / 'scratch', workers=1,
        case_timeout=1, memory_mb=64, normal_exit=125, deadline=None)
    assert result['fault_reference']['valid'] is False
    assert result['status'] == 'unavailable'
    assert result['counts']['target_crashes'] == 0
    assert result['rejections'] == []


@pytest.mark.parametrize('evidence_state', [
    'complete', 'missing-branch', 'count-mismatch', 'malformed-branch', 'runtime-error', 'trap',
])
def test_qasan_final_gaps_do_not_count_as_normal_preservation(tmp_path, evidence_state):
    from types import SimpleNamespace
    from binradar import gpe_evaluation as evaluation

    path = tmp_path / 'control.bin'
    path.write_bytes(b'benign input')
    candidate = evaluation.Selection(evaluation.NEUTRAL, id=1, iteration=0)
    case = verify._ConcreteCase('control', path, _sha(path.read_bytes()), 'normal')
    branches = b'[patch] [id 1] [br 0] [v 0]\n'
    hits = 1
    error = None
    if evidence_state == 'missing-branch':
        branches = b''
    elif evidence_state == 'count-mismatch':
        hits = 2
    elif evidence_state == 'malformed-branch':
        branches += b'truncated branch event'
    elif evidence_state == 'runtime-error':
        branches = b'[patch] [id 1] [br 1] [v 0]\n'
        error = 'gpe-runtime-error'
    elif evidence_state == 'trap':
        branches = b'[patch] [id 1] [br 2] [v 0]\n[gpe-capture-error] incomplete capture\n'
        error = 'gpe-runtime-error'
    probe = SimpleNamespace(exit_info='ok', patch_hit_cnt=hits, concrete_fault_addr=None)
    runner = SimpleNamespace(probe=lambda *a, **kw: (probe, branches, error))
    row = verify._run_qasan_case(runner, case, candidate, '.bin', 0x1000, tmp_path, None, 64, 1)
    held_out = {**row, 'id': 'held-out:control', 'scope': 'held-out'}
    result = verify._summarize_concrete('qasan', {}, [row], [held_out])
    complete = evidence_state == 'complete'
    assert result['counts']['normal_preserved'] == int(complete)
    assert result['held_out']['normal'] == int(complete)
    if evidence_state == 'trap':
        assert result['status'] == 'rejected'
        assert result['counts']['traps'] == result['held_out']['traps'] == 1
    elif not complete:
        assert result['counts']['gaps'] == result['held_out']['gaps'] == 1
    if evidence_state == 'runtime-error':
        assert row['fired'] is True
        assert result['held_out']['fired'] == 1


def test_cli_help_and_invocation(native_fixture, tmp_path):
    help_res = subprocess.run(
        [sys.executable, str(ROOT / "binradar-verify-gpe.py"), "--help"],
        capture_output=True, text=True, timeout=10,
    )
    assert help_res.returncode == 0
    assert "--publication" in help_res.stdout and "--concrete-engine" in help_res.stdout

    pub_dir = tmp_path / "pub-cli"
    _publish(pub_dir, native_fixture, "if (rax == 66) goto error_handling;")
    out_dir = tmp_path / "out-cli"
    run_res = subprocess.run(
        [
            sys.executable, str(ROOT / "binradar-verify-gpe.py"),
            "--publication", str(pub_dir),
            "--output", str(out_dir),
            "--source", str(native_fixture["source"]),
            "--concrete-run", str(native_fixture["concrete_run"]),
            "--concrete-engine", "native",
            "--disable-binradar",
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert run_res.returncode == 0, run_res.stderr
    summary = json.loads(run_res.stdout)
    assert summary["format"] == "gpe-verification-v1"
    assert summary["verdict"] == "not_rejected"
    assert summary["verified"] is True
