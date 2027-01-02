"""H31: independent verification and FINAL reporting for published GPE selections."""
from __future__ import annotations

import hashlib
import json
import os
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
                       cases: list[tuple[str, bytes, str]], terminal: str = "done",
                       times: list[int] | None = None) -> Path:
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
        row_exit = "ok" if exit_kind == "normal" else "crash"
        fault = location + 1 if exit_kind == "other-crash" else location if exit_kind == "crash" else 0
        timestamp = 1 if times is None else times[idx]
        row = (
            f"[testcase] [original-result] [id {idx}] [file {name}] "
            f"[input-sha256 {_sha(payload)}] [version 4] [exit {row_exit}] "
            f"[patch-loc {hex(location)}] [func-entry {hex(location)}] [patch-hit 1] [func-hit 1] "
            f"[fault-addr {hex(fault)}] "
            f"[tracer-fault-valid false] [tracer-fault-source unavailable] [tracer-fault-addr 0x0] "
            f"[tracer-fault-image none] [tracer-fault-image-offset 0x0] [memcheck-policy coverage-v9] "
            f"[patch-func-candidates []] [stacktrace []] "
            f"[concrete-oracle qasan-main-v2] [concrete-fault-valid {'true' if row_exit == 'crash' else 'false'}] "
            f"[raw-fault-addr {hex(fault)}] "
            f"[concrete-fault-source {'native' if row_exit == 'crash' else 'unavailable'}] [time {timestamp}]\n"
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
    if gen.manifest.get("frozen_view") is not None:
        from binradar.frozen_corpus import load_view
        reference = gen.manifest["frozen_view"]
        receipt = verify._relative_path(reference["path"], fixture["gen_dir"])
        view = load_view(receipt)
        pub.update(input_mode="frozen", frozen_view=view.reference(pub_dir), frozen_inputs=view.summary)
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
    assert rec['verdict'] == 'unavailable' and rec['verified'] is False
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


def test_real_fresh_nonnamespace_empty_resident_is_closed_ready_and_final_unavailable(native_fixture, tmp_path):
    import time
    from binradar import paths
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip('matching native tracer required')
    pub = _publish(tmp_path / 'empty-resident-publication', native_fixture,
                   'if (rax == 66) goto error_handling;')
    selection = verify.load_published_selection(pub)
    output = tmp_path / 'fresh-empty-resident'
    with verify.replay.resident(selection.generation, native_fixture['source'],
            native_fixture['concrete_run'], output, timeout=10, child_timeout=2,
            attempts=1, entrypoint=native_fixture['site'], mount_namespace=False,
            deadline_monotonic=time.monotonic() + 15) as active:
        client = verify.replay.GPEReplayClient(output / 'replay.sock', selection.generation, timeout=2)
        inventory = client.inventory()
        assert client.inventory_closed and inventory.mutation_ids == ()
        assert client.status()['state'] == 'ready'
        result = verify._evaluate_resident_mutations(selection, output, output / 'replay.sock', timeout=2,
                                                      generation_stop=active.stop_reason)
        assert result['status'] == result['coverage'] == 'unavailable'
        assert result['reason'] == 'zero-retained-mutations'
        assert result['counts']['retained'] == 0


def test_committed_attempt_one_supplies_exact_typed_mutation_reference(tmp_path):
    def frame(iteration, signal, callee):
        payload = (evidence.BINRADAR_ITERATION_STRUCT.pack(iteration, 1)
                   + evidence.BINRADAR_GROUP_STRUCT.pack(0, evidence.OUTCOME_CRASH,
                       evidence.BINRADAR_GROUP_CALLEE_SITE, 1, 0x400123, 1, 1)
                   + signal.to_bytes(2, 'little') + b'\xab' * 32 + callee.to_bytes(8, 'little')
                   + b'\0\0')  # One neutral branch and the patch-0 member.
        return evidence.RecordType.BINRADAR_ITERATION, payload, evidence.BINRADAR_ITERATION_TIMEOUT_EXCLUDED

    evidence._atomic_writer(tmp_path / 'binradar.br', evidence.EvidenceKind.BINRADAR, [
        frame(1, 11, 42), frame(2, 11, 42), frame(3, 6, 42), frame(4, 11, 43)])
    reference, outcomes = verify._neutral_mutation_outcomes(tmp_path)
    assert reference['valid'] and reference['fault_addr'] == '0x400123'
    assert reference['source'] == 'guest-signal' and reference['fault_signal'] == 11
    assert reference['callee_image_id'] == 'ab' * 32 and reference['callee_image_offset'] == '0x2a'
    assert {key: row['outcome'] for key, row in outcomes.items()} == {
        2: 'target-crash', 3: 'other-crash', 4: 'other-crash'}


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
    'complete', 'missing-branch', 'count-mismatch', 'zero-count-fire', 'zero-count-trap',
    'malformed-branch', 'runtime-error', 'trap', 'pending-rle-fire', 'pending-rle-trap',
    'foreign-pending-rle',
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
    elif evidence_state in ('zero-count-fire', 'zero-count-trap'):
        branch = 2 if evidence_state == 'zero-count-trap' else 1
        branches = f'[patch] [id 1] [br {branch}] [v 0]\n'.encode()
        hits = 0
    elif evidence_state in ('pending-rle-fire', 'pending-rle-trap'):
        branch = 2 if evidence_state == 'pending-rle-trap' else 1
        branches = (b'[gpe-error] capture failed\n'
                    + f'[patch-rle] [id 1] [br {branch}] [v 0] [n 1000000]\n'.encode())
        hits = 1000000
    elif evidence_state == 'foreign-pending-rle':
        branches = (b'[gpe-error] capture failed\n'
                    b'[patch-rle] [id 9] [br 2] [v 0] [n 1]\n'
                    b'[patch-rle] [id 1] [br 2] [v 0] [n 1]\n')
    probe = SimpleNamespace(exit_info='ok', patch_hit_cnt=hits, concrete_fault_addr=None)
    runner = SimpleNamespace(probe=lambda *a, **kw: (probe, branches, error))
    row = verify._run_qasan_case(runner, case, candidate, '.bin', 0x1000, tmp_path, None, 64, 1)
    held_out = {**row, 'id': 'held-out:control', 'scope': 'held-out'}
    result = verify._summarize_concrete('qasan', {}, [row], [held_out])
    complete = evidence_state == 'complete'
    assert result['counts']['normal_preserved'] == int(complete)
    assert result['held_out']['normal'] == int(complete)
    trapped = evidence_state in ('trap', 'zero-count-trap', 'pending-rle-trap')
    assert row['trapped'] is trapped
    if trapped:
        assert result['status'] == 'rejected'
        assert result['counts']['traps'] == result['held_out']['traps'] == 1
    elif not complete:
        assert result['counts']['gaps'] == result['held_out']['gaps'] == 1
    if evidence_state in ('runtime-error', 'zero-count-fire', 'pending-rle-fire'):
        assert row['fired'] is True
        assert result['held_out']['fired'] == 1
    if not complete:
        assert row['hits'] is None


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


@pytest.mark.parametrize('gap', ['concrete', 'mutation', 'reference', None])
def test_final_not_rejected_requires_every_required_domain_and_reference(inert_publication, tmp_path, monkeypatch, gap):
    def concrete(selection, cases, held_out, scratch, **kwargs):
        rows = [{'id': case.case_id, 'scope': case.scope, 'status': 'evaluated',
                 'outcome': 'normal', 'fired': case.scope == 'target', 'hits': 1}
                for case in cases]
        if gap == 'concrete':
            rows[-1] = {**rows[-1], 'status': 'gap', 'reason': 'bounded-fixture-gap'}
        return verify._summarize_concrete('native', {'valid': gap != 'reference'}, rows, [])
    monkeypatch.setattr(verify, '_verify_concrete_native', concrete)
    monkeypatch.setattr(verify, '_verify_mutation', lambda *a, **k: {
        'status': 'unavailable' if gap == 'mutation' else 'not_rejected',
        'coverage': 'unavailable' if gap == 'mutation' else 'complete',
        'fault_reference': {'valid': True}, 'counts': {'evaluated': int(gap != 'mutation')},
        'rejections': []})
    record = verify.verify_published(inert_publication['publication'], tmp_path / 'required-domains',
        source=inert_publication['source'], concrete_engine='native')
    assert record['verdict'] == ('not_rejected' if gap is None else 'unavailable')
    assert record['verified'] is (gap is None)
    assert record['required_domains'] == ['concrete', 'mutation']
    assert record['disabled_domains'] == []


def test_explicit_final_deadline_above_1800_is_not_default_clipped(inert_publication, tmp_path, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(verify, 'time', SimpleNamespace(monotonic=lambda: 100.0))
    seen = []
    def concrete(selection, cases, held, scratch, **kwargs):
        seen.append(kwargs['deadline'])
        return verify._summarize_concrete('native', {'valid': False}, [], [])
    def mutation(*args, **kwargs):
        seen.append(kwargs['timeout'])
        return {'status': 'unavailable', 'coverage': 'unavailable', 'counts': {}, 'rejections': []}
    monkeypatch.setattr(verify, '_verify_concrete_native', concrete)
    monkeypatch.setattr(verify, '_verify_mutation', mutation)
    record = verify.verify_published(inert_publication['publication'], tmp_path / 'long-final',
        source=inert_publication['source'], concrete_engine='native', deadline_monotonic=7300)
    assert seen == [7300, 7200] and record['deadline_monotonic'] == 7300


def test_unpinned_final_overwrite_replaces_only_inactive_output(inert_publication, tmp_path):
    output = tmp_path / 'replaceable-final'
    args = dict(source=inert_publication['source'], concrete_engine='native', deadline_monotonic=0)
    first = verify.verify_published(inert_publication['publication'], output, **args)
    stale = output / 'stale-owned-file'
    stale.write_text('obsolete output')
    with gpe._output_lock(output):
        with pytest.raises(ValueError, match='active writer'):
            verify.verify_published(inert_publication['publication'], output, overwrite=True, **args)
        assert stale.is_file()
    second = verify.verify_published(inert_publication['publication'], output, overwrite=True, **args)
    assert second['verification_id'] != first['verification_id'] and not stale.exists()
    assert json.loads((output / 'gpe-final.json').read_bytes())['verification_id'] == second['verification_id']


def test_final_overwrite_preserves_another_publication_directory(inert_publication, tmp_path):
    output = tmp_path / 'another-publication'
    output.mkdir()
    publication = output / 'candidate.json'
    publication.write_bytes(b'preserve another published selection')
    with pytest.raises(ValueError, match='fresh attempt'):
        verify.verify_published(inert_publication['publication'], output, overwrite=True,
            source=inert_publication['source'], concrete_engine='native', deadline_monotonic=0)
    assert publication.read_bytes() == b'preserve another published selection'


def test_final_overwrite_protects_explicit_held_out_input_inside_output(inert_publication, tmp_path):
    output = tmp_path / 'held-source'
    output.mkdir()
    held = output / 'normal.bin'
    held.write_bytes(b'preserve actual evidence')
    with pytest.raises(ValueError, match='overlaps'):
        verify.verify_published(inert_publication['publication'], output, overwrite=True,
            source=inert_publication['source'], concrete_engine='native',
            deadline_monotonic=0, held_out_inputs=[held])
    assert held.read_bytes() == b'preserve actual evidence'


def test_independent_verification_hashes_each_native_identity_once_per_admission(inert_publication, tmp_path, monkeypatch):
    from collections import Counter
    from binradar import native_exec
    calls = Counter()
    original = native_exec.sha256
    def digest(path):
        calls[Path(path).resolve()] += 1
        return original(path)
    monkeypatch.setattr(native_exec, 'sha256', digest)
    files = [inert_publication['generation'].artifact,
             inert_publication['gen_dir'] / 'generation.json',
             inert_publication['source'] / 'prog.orig']
    for index in range(2):
        verify.verify_published(inert_publication['publication'], tmp_path / f'hash-final-{index}',
            source=inert_publication['source'], concrete_engine='native', deadline_monotonic=0)
        assert [calls[path.resolve()] for path in files] == [index + 1] * len(files)


def test_expired_final_never_promotes_unrun_domains(inert_publication, tmp_path, monkeypatch):
    monkeypatch.setattr(verify.evaluation.Evaluator, '_execute_system',
                        lambda *args: pytest.fail('expired concrete execution'))
    monkeypatch.setattr(verify.replay, 'resident',
                        lambda *args, **kwargs: pytest.fail('expired mutation generation'))
    record = verify.verify_published(inert_publication['publication'], tmp_path / 'expired',
        source=inert_publication['source'], concrete_engine='native', deadline_monotonic=0)
    assert record['verified'] is False and record['verdict'] == 'unavailable'
    assert record['concrete']['counts']['total'] == 2
    assert record['concrete']['counts']['gaps'] == 2
    assert record['mutation']['reason'] == 'verification-deadline'
    assert record['coverage'] == 'unavailable'


def test_final_output_cannot_replace_pinned_attempt_even_with_overwrite(inert_publication, tmp_path):
    output = tmp_path / 'retained-final'
    first = verify.verify_published(inert_publication['publication'], output,
        source=inert_publication['source'], concrete_engine='native', deadline_monotonic=0)
    before = (output / 'gpe-final.json').read_bytes()
    (output / '.gpe-final.pinned').write_text(json.dumps({'verification_id': first['verification_id']}))
    with pytest.raises(ValueError, match='fresh attempt'):
        verify.verify_published(inert_publication['publication'], output,
            source=inert_publication['source'], concrete_engine='native',
            deadline_monotonic=0, overwrite=True)
    assert (output / 'gpe-final.json').read_bytes() == before
    assert json.loads(before)['verification_id'] == first['verification_id']


def test_independent_admission_detects_same_stat_artifact_rewrite(inert_publication):
    import os
    artifact = inert_publication['generation'].artifact
    verify.load_published_selection(inert_publication['publication'])
    state = artifact.stat()
    data = artifact.read_bytes()
    artifact.write_bytes(bytes((data[0] ^ 1,)) + data[1:])
    os.utime(artifact, ns=(state.st_atime_ns, state.st_mtime_ns))
    with pytest.raises(ValueError, match='artifact changed'):
        verify.load_published_selection(inert_publication['publication'])


def test_final_publication_pin_detects_replaced_selection(inert_publication, tmp_path):
    publication = inert_publication['publication']
    pinned = _sha(publication.read_bytes())
    publication.write_bytes(publication.read_bytes() + b'\n')
    with pytest.raises(ValueError, match='SHA-256'):
        verify.verify_published(publication, tmp_path / 'pin-failed',
            expected_publication_sha256=pinned, source=inert_publication['source'],
            concrete_engine='native')
    assert not (tmp_path / 'pin-failed').exists()


def test_final_records_effective_limits_and_separate_held_out(inert_publication, tmp_path, monkeypatch):
    from binradar.gpe_policy import resolve_execution_policy
    policy = resolve_execution_policy(options={'case_timeout': 180, 'memory_mb': 12288,
                                              'capture_max_bytes': 67108864}, environ={})
    held = tmp_path / 'held out.bin'
    held.write_bytes(b'independent benign bytes')
    seen = []

    def concrete(selection, cases, held_out, scratch, **kwargs):
        seen.append(kwargs)
        assert len(cases) == 2 and len(held_out) == 1
        rows = [{'id': case.case_id, 'scope': case.scope, 'status': 'gap', 'reason': 'fixture-gap'}
                for case in cases]
        held_rows = [{'id': held_out[0].case_id, 'scope': 'held-out', 'status': 'gap',
                      'reason': 'fixture-held-out-gap'}]
        return verify._summarize_concrete('native', {'valid': False}, rows, held_rows)

    monkeypatch.setattr(verify, '_verify_concrete_native', concrete)
    record = verify.verify_published(inert_publication['publication'], tmp_path / 'held-final',
        source=inert_publication['source'], concrete_engine='native', disable_binradar=True,
        execution_policy=policy, held_out_inputs=[held])
    assert seen[0]['case_timeout'] == 180 and seen[0]['memory_mb'] == 12288
    assert record['execution_policy'] == policy
    assert record['concrete']['held_out']['total'] == 1
    assert record['concrete']['held_out']['gaps'] == 1
    assert record['verified'] is False
    assert record['held_out_inputs'][0]['sha256'] == _sha(held.read_bytes())
    assert not Path(record['source_publication']['path']).is_absolute()


def test_concrete_error_does_not_hide_independent_mutation_rejection(inert_publication, tmp_path, monkeypatch):
    def failed(*args, **kwargs):
        raise RuntimeError('controlled concrete worker error')

    monkeypatch.setattr(verify, '_verify_concrete_native', failed)
    monkeypatch.setattr(verify, '_verify_mutation', lambda *args, **kwargs: {
        'status': 'rejected', 'coverage': 'partial', 'counts': {'evaluated': 1, 'retained': 2},
        'reason': 'predicate-trap', 'rejections': [{'mutation': 1, 'reason': 'predicate-trap'}]})
    record = verify.verify_published(inert_publication['publication'], tmp_path / 'domain-error',
        source=inert_publication['source'], concrete_engine='native')
    assert record['concrete']['status'] == 'unavailable'
    assert record['concrete']['counts']['gaps'] == 2
    assert 'controlled concrete worker error' in record['concrete']['reason']
    assert record['verdict'] == 'rejected' and record['verified'] is True
    assert record['coverage'] == 'partial'


@pytest.mark.parametrize('stop', ['deadline', 'error'])
def test_mutation_final_keeps_completed_batch_when_later_replay_stops(
    inert_publication, tmp_path, monkeypatch, stop
):
    from types import SimpleNamespace
    selection = verify.load_published_selection(inert_publication['publication'])
    clock = SimpleNamespace(now=1.0)
    monkeypatch.setattr(verify, 'time', SimpleNamespace(monotonic=lambda: clock.now))
    monkeypatch.setattr(verify, '_neutral_mutation_outcomes', lambda path: (
        {'valid': True}, {mid: {'outcome': 'normal'} for mid in range(1, 258)}))
    calls = []
    class Client:
        def __init__(self, endpoint, generation, **kwargs):
            assert kwargs['deadline_monotonic'] == 10
        def status(self):
            return {'generation_stop': 'exhausted', 'remaining_plans': 0}
        def inventory(self):
            return SimpleNamespace(mutation_ids=tuple(range(1, 258)), resident_id='private-final',
                                   execution_sha256='a' * 64)
        def evaluate(self, patches, *, mutation_ids):
            calls.append(tuple(mutation_ids))
            if len(calls) > 1:
                raise TimeoutError('controlled replay failure')
            if stop == 'deadline':
                clock.now = 10
            rows = [{'mutation': mid, 'outcome': 'normal', 'capture': {'patch_id': 1}}
                    for mid in mutation_ids]
            rows[0] = {'mutation': mutation_ids[0], 'outcome': 'unavailable',
                       'reason': 'predicate-trap'}
            return [*rows, {'done': True}]
    monkeypatch.setattr(verify.replay, 'GPEReplayClient', Client)
    result = verify._evaluate_resident_mutations(selection, tmp_path, tmp_path / 'unused.sock',
                                                 timeout=120, deadline_monotonic=10)
    assert result['counts']['retained'] == 257
    assert result['counts']['evaluated'] == 256 and result['counts']['gaps'] == 1
    assert result['status'] == 'rejected' and result['coverage'] == 'partial'
    assert result['rejections'] == [{'mutation': 1, 'reason': 'predicate-trap'}]
    assert len(calls) == (1 if stop == 'deadline' else 2)


@pytest.mark.parametrize('provider', ['missing', 'mixed'])
def test_missing_permission_peer_is_mutation_gap_not_cross_domain_success(
    inert_publication, tmp_path, monkeypatch, provider
):
    from dataclasses import replace
    from binradar import gpe_mapping, paths
    from binradar.general_patch import Plan
    selection = verify.load_published_selection(inert_publication['publication'])
    engine = tmp_path / 'local-tracer'
    engine.write_bytes(b'inert local peer; never executed')
    monkeypatch.setattr(paths, 'TRACER_BIN', str(engine))
    monkeypatch.setattr(gpe_mapping, '_capability', lambda *args: True)
    plan = Plan(memory_count=1, denied_mask=1)
    providers = {} if provider == 'missing' else {
        'permissions': gpe_mapping.CAPABILITY,
        'permissions_binding': {'capability': gpe_mapping.CAPABILITY,
            'peers': {'tracer': {'available': True, 'sha256': 'b' * 64}}}}
    binding = codec.Binding(plan, 0x1000, 0, codec.plan_digest(plan), '0' * 64, 'a' * 64)
    generation = replace(selection.generation, plan=plan, binding=binding,
                         manifest={**selection.generation.manifest, 'providers': providers})
    denied = replace(selection, generation=generation)
    resident = tmp_path / 'resident'
    resident.mkdir()
    (resident / 'replay.sock').touch()
    monkeypatch.setattr(verify, '_evaluate_resident_mutations', lambda *args, **kwargs: {
        'status': 'not_rejected', 'coverage': 'complete', 'counts': {'evaluated': 1},
        'rejections': []})
    arguments = dict(source=None, concrete_run=None, resident_run=resident, output=tmp_path / 'final',
                     timeout=1, child_timeout=1, attempts=0, entrypoint=None, disable_binradar=False)
    result = verify._verify_mutation(denied, **arguments)
    assert result['status'] == 'unavailable' and result['coverage'] == 'unavailable'
    assert 'mapping provider unavailable' in result['reason']
    scalar = verify._verify_mutation(selection, **arguments)
    assert scalar['status'] == 'not_rejected'


def test_legacy_final_infers_source_before_resolving_limits(inert_publication, tmp_path, monkeypatch):
    from binradar.gpe_policy import resolve_execution_policy
    source = inert_publication['gen_dir'].parent / 'workdir'
    shutil.copytree(inert_publication['source'], source)
    (source / 'config.env').write_text(
        'BINRADAR_QEMU_EXEC_TIMEOUT="180"\nBINRADAR_QEMU_MEMORY_MB="12288"\n'
        'BRCACHE_MAX_CAPTURE_BYTES="67108864"\nTAOSC_LLM_MOUNT_NAMESPACE="1"\n')
    for key in ('BINRADAR_QEMU_EXEC_TIMEOUT', 'BINRADAR_QEMU_MEMORY_MB',
                'BRCACHE_MAX_CAPTURE_BYTES', 'TAOSC_LLM_MOUNT_NAMESPACE'):
        monkeypatch.delenv(key, raising=False)
    result = verify.verify_published(inert_publication['publication'], tmp_path / 'inferred-final',
        concrete_engine='native', deadline_monotonic=0)
    assert result['execution_policy'] == resolve_execution_policy(source)
    assert result['execution_policy']['effective']['case_timeout'] == 180
    assert result['execution_policy']['effective']['mount_namespace'] is True


@pytest.mark.parametrize('namespace', [False, True])
def test_resident_entrypoint_miss_retains_concrete_result(inert_publication, tmp_path, monkeypatch, namespace):
    _independent_native_observations(monkeypatch)
    def miss(*args, **kwargs):
        assert kwargs['mount_namespace'] is namespace
        error = RuntimeError if namespace else EOFError
        raise error('forkserver EOF: [snapshot] [exit] [normal] [entrypoint-hit 0]')
    monkeypatch.setattr(verify.replay, 'resident', miss)
    result = verify.verify_published(inert_publication['publication'], tmp_path / 'missed-entry',
        source=inert_publication['source'], concrete_engine='native', mount_namespace=namespace)
    assert result['concrete']['status'] == 'not_rejected'
    assert result['mutation']['reason'] == 'resident-entrypoint-not-reached'
    assert result['verdict'] == 'unavailable' and not result['verified']


def test_fresh_resident_reserves_replay_and_keeps_rejection_on_late_cleanup(
        inert_publication, tmp_path, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    selection = verify.load_published_selection(inert_publication['publication'])
    monkeypatch.setattr(verify, 'time', SimpleNamespace(monotonic=lambda: 100))
    @contextmanager
    def resident(*args, timeout, deadline_monotonic, **kwargs):
        assert 0 < timeout < deadline_monotonic - 100
        yield SimpleNamespace(stop_reason='deadline')
        raise TimeoutError('resident cleanup deadline')
    def evaluate(*args, generation_stop, deadline_monotonic, **kwargs):
        assert generation_stop == 'deadline' and 180 < deadline_monotonic < 200
        return {'status': 'rejected', 'coverage': 'partial', 'reason': 'predicate-trap'}
    monkeypatch.setattr(verify.replay, 'resident', resident)
    monkeypatch.setattr(verify, '_evaluate_resident_mutations', evaluate)
    result = verify._verify_mutation(selection, source=inert_publication['source'],
        concrete_run=inert_publication['concrete_run'], resident_run=None, output=tmp_path / 'late-final',
        timeout=100, child_timeout=1, attempts=0, entrypoint=None, disable_binradar=False, deadline_monotonic=200)
    assert result['reason'] == 'predicate-trap' and result['coverage'] == 'partial'
    assert result['cleanup_gap'] == 'resident cleanup deadline'


def test_mutation_omitted_policy_preserves_manifest_fallback(inert_publication, tmp_path, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    selection = verify.load_published_selection(inert_publication['publication'])
    seen = []
    @contextmanager
    def resident(*args, **kwargs):
        seen.append(kwargs)
        yield SimpleNamespace(stop_reason='fixture')
    monkeypatch.setattr(verify.replay, 'resident', resident)
    monkeypatch.setattr(verify, '_evaluate_resident_mutations', lambda *a, **kw: {'status': 'fixture'})
    result = verify._verify_mutation(selection, source=inert_publication['source'],
        concrete_run=inert_publication['concrete_run'], resident_run=None,
        output=tmp_path / 'fresh-final', timeout=1, child_timeout=1, attempts=0,
        entrypoint=None, disable_binradar=False)
    assert result['status'] == 'fixture'
    assert seen[0]['mount_namespace'] is None and seen[0]['capture_max_bytes'] is None


def test_native_final_always_closes_evaluator_on_reference_exception(inert_publication, tmp_path, monkeypatch):
    selection = verify.load_published_selection(inert_publication['publication'])
    closed = []
    class Evaluator:
        def __init__(self, *args, **kwargs):
            pass
        def system_case(self, *args, **kwargs):
            raise RuntimeError('fixture reference exception')
        def close(self):
            closed.append(True)
    monkeypatch.setattr(verify.evaluation, 'Evaluator', Evaluator)
    case = verify._ConcreteCase('poc', inert_publication['source'] / 'input/poc/crash.bin',
                                _sha(b'B'), 'target', representative=True)
    with pytest.raises(RuntimeError, match='fixture reference exception'):
        verify._verify_concrete_native(selection, [case], [], tmp_path / 'scratch', workers=1,
            case_timeout=1, memory_mb=128, normal_exit=0, deadline=None)
    assert closed == [True]


def _freeze_inert_publication(fixture, tmp_path, *, cutoff=900, terminal='done', subject_result=False,
                             legacy=False):
    from binradar.frozen_corpus import create_view
    source = fixture['source']
    (source / 'destinations').write_text('0x1100\n')
    collected = _make_concrete_run(tmp_path / 'frozen-collection', source / 'prog.orig',
        source / 'input/poc/crash.bin', 0x1000,
        [('poc.bin', b'B', 'crash'), ('normal.bin', b'G', 'normal'),
         ('post-cut.bin', b'X', 'normal'), ('later-target.bin', b'C', 'crash'),
         ('other.bin', b'O', 'other-crash')], terminal=terminal, times=[125, 900, 1201, 1300, 1400])
    run = source / 'out/br-gen-con'
    run.parent.mkdir(parents=True)
    collected.rename(run)
    if legacy:
        (run / concrete.WATERMARK).unlink()
        (run / concrete.PRODUCER_STATUS).unlink(missing_ok=True)
    attempt = tmp_path / 'frozen-attempt'
    attempt.mkdir()
    view = create_view(source, attempt / 'frozen-view.json', cutoff_ms=cutoff)
    manifest = dict(fixture['generation'].manifest)
    manifest.pop('generation_id')
    manifest.update(run=view.run_binding, input_mode='frozen', frozen_inputs=view.binding,
                    frozen_view=view.reference(fixture['gen_dir']))
    manifest['generation_id'] = gpe._digest(manifest)
    (fixture['gen_dir'] / 'generation.json').write_text(json.dumps(manifest))
    generation = gpe._generation(fixture['gen_dir'], manifest)
    frozen_fixture = {**fixture, 'generation': generation, 'concrete_run': run}
    publication = _publish(attempt / 'search', frozen_fixture,
        'if (rax == 66) goto error_handling;', as_subject_result=subject_result)
    saved = json.loads(publication.read_bytes())
    candidate = saved['candidate'] if subject_result else saved
    candidate['concrete_run'] = str(Path('../../init/out/br-gen-con'))
    # A synthesis epoch used only the representative. FINAL must not borrow
    # that smaller denominator instead of checking every offered SYSTEM row.
    candidate['system_ids'] = [0]
    publication.write_text(json.dumps(saved))
    return {**frozen_fixture, 'view': view, 'publication': publication}


def _independent_native_observations(monkeypatch, *, reject_tail=False, events=None):
    from types import SimpleNamespace
    from binradar import gpe_evaluation as evaluation
    def execute(engine, case, candidate):
        payload = case.input_path.read_bytes()
        if _sha(payload) != case.input_sha256:
            return SimpleNamespace(outcome=None, verdict='unavailable',
                reason='input-changed-after-admission', recording=None)
        if events is not None:
            events.append(('execute', payload, candidate.id))
        target = payload in (b'B', b'C')
        crash = candidate.id == 0 or (reject_tail and payload == b'X')
        outcome = evaluation.Outcome('signal', 11) if crash else evaluation.Outcome('normal', 0)
        branches = (int(candidate.id != 0 and target),)
        return SimpleNamespace(outcome=outcome, verdict='fail' if crash else 'pass', reason=None,
            recording=SimpleNamespace(branch_log=evaluation.BranchLog(candidate, branches, True)))
    monkeypatch.setattr(evaluation.Evaluator, '_execute_system', execute)


def test_frozen_final_keeps_manifest_order_sparse_ids_and_duplicate_payload_rows(
        inert_publication, tmp_path):
    from types import SimpleNamespace
    fixture = _freeze_inert_publication(inert_publication, tmp_path)
    representative, normal = fixture['view'].rows
    rows = ({**normal, 'id': 7}, {**representative, 'id': 19}, {**representative, 'id': 55})
    view = SimpleNamespace(rows=rows, representative_id=19)
    cases = verify._frozen_cases(view, rows)
    assert [(case.case_id, case.scope, case.representative) for case in cases] == [
        ('concrete:7', 'normal', False), ('concrete:19', 'target', True),
        ('concrete:55', 'target', False)]
    assert cases[1].sha256 == cases[2].sha256


def test_frozen_final_checks_unwarmed_offered_rows_without_tail_payload_access(
        inert_publication, tmp_path, monkeypatch):
    from binradar.frozen_corpus import FrozenView
    fixture = _freeze_inert_publication(inert_publication, tmp_path)
    events = []
    _independent_native_observations(monkeypatch, events=events)
    suffixes = {fixture['concrete_run'] / 'minimized' / name
                for name in ('post-cut.bin', 'later-target.bin', 'other.bin')}
    original_open, original_stat = Path.open, Path.stat
    def opened(path, *args, **kwargs):
        assert path not in suffixes, 'disabled tail opened an excluded payload'
        return original_open(path, *args, **kwargs)
    def stated(path, *args, **kwargs):
        assert path not in suffixes, 'disabled tail inspected an excluded payload'
        return original_stat(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', opened)
    monkeypatch.setattr(Path, 'stat', stated)
    monkeypatch.setattr(FrozenView, 'tail_rows', lambda *a, **k: pytest.fail('tail opened while disabled'))
    record = verify.verify_published(fixture['publication'], tmp_path / 'final',
                                    concrete_engine='native', disable_binradar=True, workers=1)
    assert record['verdict'] == 'not_rejected'
    assert [(row['id'], row['scope']) for row in record['concrete']['cases']] == [
        ('concrete:0', 'target'), ('concrete:1', 'normal')]
    assert record['concrete']['counts']['repairs'] == 1
    assert record['concrete']['counts']['normal_preserved'] == 1
    assert record['frozen_inputs']['offered_count'] == 2
    assert record['frozen_tail']['status'] == 'not_run'
    assert [(payload, candidate) for _, payload, candidate in events] == [(b'B', 0), (b'B', 1), (b'G', 1)]


@pytest.mark.parametrize('subject_result', [False, True])
@pytest.mark.parametrize('defect', ['publication-missing', 'generation-missing', 'missing-file',
                                   'receipt-corrupt', 'view-id', 'input-digest', 'foreign-cut'])
def test_frozen_final_rejects_missing_corrupt_or_mismatched_references(
        inert_publication, tmp_path, defect, subject_result):
    fixture = _freeze_inert_publication(inert_publication, tmp_path, subject_result=subject_result)
    publication = fixture['publication']
    saved = json.loads(publication.read_bytes())
    candidate = saved['candidate'] if subject_result else saved
    if defect == 'publication-missing':
        del candidate['frozen_view']
    elif defect == 'generation-missing':
        manifest_path = fixture['gen_dir'] / 'generation.json'
        manifest = json.loads(manifest_path.read_bytes())
        del manifest['frozen_view']
        manifest.pop('generation_id')
        manifest['generation_id'] = gpe._digest(manifest)
        manifest_path.write_text(json.dumps(manifest))
        candidate['generation_id'] = manifest['generation_id']
        candidate['generation_manifest']['sha256'] = _sha(manifest_path.read_bytes())
        if subject_result:
            saved['generation_id'] = manifest['generation_id']
    elif defect == 'missing-file':
        fixture['view'].path.unlink()
    elif defect == 'receipt-corrupt':
        with fixture['view'].path.open('ab') as stream:
            stream.write(b'\n')
    elif defect in ('view-id', 'input-digest'):
        candidate['frozen_view'][defect.replace('-', '_')] = 'f' * 64
    else:
        from binradar.frozen_corpus import create_view
        other = create_view(fixture['source'], tmp_path / 'later-attempt/frozen-view.json', cutoff_ms=1300)
        candidate['frozen_view'] = other.reference(publication.parent)
    publication.write_text(json.dumps(saved))
    with pytest.raises((OSError, ValueError)):
        verify.verify_published(publication, tmp_path / 'invalid-final',
                                concrete_engine='native', disable_binradar=True)
    assert not (tmp_path / 'invalid-final').exists()


def test_frozen_tail_runs_after_in_scope_domains_and_keeps_original_labels(
        inert_publication, tmp_path, monkeypatch):
    fixture = _freeze_inert_publication(inert_publication, tmp_path)
    events = []
    _independent_native_observations(monkeypatch, reject_tail=True, events=events)
    held = tmp_path / 'control.bin'
    held.write_bytes(b'H')
    def mutation(selection, **kwargs):
        assert kwargs['concrete_run'] == fixture['view'].run
        assert kwargs['source'] == fixture['view'].source
        events.append(('mutation',))
        return {'status': 'not_rejected', 'coverage': 'complete', 'fault_reference': {'valid': True},
                'counts': {'evaluated': 1}, 'rejections': []}
    monkeypatch.setattr(verify, '_verify_mutation', mutation)
    result = verify.verify_published(fixture['publication'], tmp_path / 'tail-final',
        concrete_engine='native', verify_frozen_tail=True, held_out_inputs=[held], workers=1)
    assert result['concrete']['status'] == 'not_rejected'
    assert result['concrete']['counts']['total'] == 2
    assert result['concrete']['held_out']['total'] == 1
    tail = result['frozen_tail']
    assert tail['status'] == tail['verdict'] == 'rejected'
    assert tail['counts']['total'] == 3
    assert tail['counts']['targets'] == tail['counts']['normals'] == tail['counts']['other_crashes_input'] == 1
    assert [(row['id'], row['scope']) for row in tail['cases']] == [
        ('concrete:2', 'normal'), ('concrete:3', 'target'), ('concrete:4', 'other-crash')]
    assert tail['rejections'] == [{'case_id': 'concrete:2', 'scope': 'normal', 'reason': 'introduced-crash'}]
    assert result['verdict'] == 'rejected' and result['verified'] is True
    assert 'frozen-tail' in result['required_domains']
    assert events == [('execute', b'B', 0), ('execute', b'B', 1), ('execute', b'G', 1),
                      ('execute', b'H', 1), ('mutation',), ('execute', b'X', 1),
                      ('execute', b'C', 1), ('execute', b'O', 1)]


@pytest.mark.parametrize('cap,allowance', [(None, 75), (12, 12)])
def test_empty_mutation_inventory_cannot_starve_tail_or_claim_success(
        inert_publication, tmp_path, monkeypatch, cap, allowance):
    from types import SimpleNamespace
    fixture = _freeze_inert_publication(inert_publication, tmp_path)
    _independent_native_observations(monkeypatch)
    start = verify.time.monotonic()
    now = [start]
    monkeypatch.setattr(verify, 'time', SimpleNamespace(monotonic=lambda: now[0]))

    def mutation(*args, timeout, deadline_monotonic, **kwargs):
        assert timeout == allowance and deadline_monotonic == start + allowance
        now[0] = deadline_monotonic
        return {'status': 'unavailable', 'coverage': 'unavailable', 'reason': 'zero-retained-mutations',
                'counts': {'retained': 0, 'evaluated': 0}, 'rejections': []}

    monkeypatch.setattr(verify, '_verify_mutation', mutation)
    result = verify.verify_published(fixture['publication'], tmp_path / 'bounded-phases',
        concrete_engine='native', verify_frozen_tail=True, workers=1, timeout=100, mutation_timeout=cap)
    assert result['frozen_tail']['counts']['evaluated'] == 3
    assert result['concrete']['status'] == result['frozen_tail']['status'] == 'not_rejected'
    assert result['unavailable_domains'] == {'mutation': 'zero-retained-mutations'}
    assert result['verdict'] == 'unavailable' and not result['verified']


def test_frozen_tail_empty_is_not_applicable(inert_publication, tmp_path, monkeypatch):
    from binradar.frozen_corpus import FrozenView
    fixture = _freeze_inert_publication(inert_publication, tmp_path, cutoff=9999)
    _independent_native_observations(monkeypatch)
    monkeypatch.setattr(FrozenView, 'tail_rows', lambda *a, **k: pytest.fail('empty tail needs no payload access'))
    result = verify.verify_published(fixture['publication'], tmp_path / 'empty-tail-final',
        concrete_engine='native', disable_binradar=True, verify_frozen_tail=True, workers=1)
    assert result['frozen_tail']['status'] == 'not_applicable'
    assert result['frozen_tail']['counts']['total'] == 0
    assert result['verdict'] == 'not_rejected'


def test_partial_frozen_parent_cannot_produce_complete_success(inert_publication, tmp_path, monkeypatch):
    fixture = _freeze_inert_publication(inert_publication, tmp_path, terminal='cancelled')
    _independent_native_observations(monkeypatch)
    result = verify.verify_published(fixture['publication'], tmp_path / 'partial-frozen-final',
        concrete_engine='native', disable_binradar=True, workers=1)
    assert result['concrete']['counts']['evaluated'] == 2
    assert result['concrete']['source_gap'] == 'concrete-source-cancelled'
    assert result['verdict'] == 'unavailable' and result['verified'] is False
    assert result['coverage'] == 'partial'


@pytest.mark.parametrize('tail_error', ['deadline', 'changed-input'])
def test_requested_frozen_tail_gaps_prevent_overall_success(
        inert_publication, tmp_path, monkeypatch, tail_error):
    from types import SimpleNamespace
    from binradar.frozen_corpus import FrozenView
    fixture = _freeze_inert_publication(inert_publication, tmp_path)
    _independent_native_observations(monkeypatch)
    started = verify.time.monotonic()
    clock = [started]
    monkeypatch.setattr(verify, 'time', SimpleNamespace(monotonic=lambda: clock[0]))
    def mutation(*args, **kwargs):
        if tail_error == 'deadline':
            clock[0] = started + 11.0
        else:
            (fixture['view'].run / 'minimized/post-cut.bin').write_bytes(b'changed original tail')
        return {'status': 'not_rejected', 'coverage': 'complete', 'fault_reference': {'valid': True},
                'counts': {'evaluated': 1}, 'rejections': []}
    monkeypatch.setattr(verify, '_verify_mutation', mutation)
    if tail_error == 'deadline':
        monkeypatch.setattr(FrozenView, 'tail_rows', lambda *a, **k: pytest.fail('expired FINAL read tail payloads'))
    result = verify.verify_published(fixture['publication'], tmp_path / 'tail-gap-final',
        concrete_engine='native', verify_frozen_tail=True, workers=1, deadline_monotonic=started + 10)
    assert result['concrete']['status'] == 'not_rejected'
    assert result['frozen_tail']['status'] == 'unavailable'
    assert result['frozen_tail']['counts']['gaps'] == (3 if tail_error == 'deadline' else 1)
    assert result['frozen_tail']['counts']['evaluated'] == (0 if tail_error == 'deadline' else 2)
    assert result['frozen_tail']['counts']['total'] == 3
    assert result['verdict'] == 'unavailable' and result['verified'] is False
    assert result['coverage'] == 'partial'
    if tail_error == 'deadline':
        assert result['frozen_tail']['reason'] == 'verification-deadline'
        assert result['elapsed_seconds'] == 11
    else:
        assert result['frozen_tail']['cases'][0]['reason'] == 'input-changed-after-admission'
        assert [row['status'] for row in result['frozen_tail']['cases'][1:]] == ['evaluated'] * 2


def test_frozen_tail_deadline_keeps_completed_outcomes_and_gaps_remaining_rows(
        inert_publication, tmp_path, monkeypatch):
    from types import SimpleNamespace
    fixture = _freeze_inert_publication(inert_publication, tmp_path)
    _independent_native_observations(monkeypatch)
    execute = verify.evaluation.Evaluator._execute_system
    started = verify.time.monotonic()
    clock = [started]
    monkeypatch.setattr(verify, 'time', SimpleNamespace(monotonic=lambda: clock[0]))
    def bounded_execute(engine, case, candidate):
        result = execute(engine, case, candidate)
        if case.input_path.read_bytes() == b'X':
            clock[0] = started + 11
        return result
    monkeypatch.setattr(verify.evaluation.Evaluator, '_execute_system', bounded_execute)
    result = verify.verify_published(fixture['publication'], tmp_path / 'bounded-tail-final',
        concrete_engine='native', disable_binradar=True, verify_frozen_tail=True,
        workers=1, deadline_monotonic=started + 10)
    assert result['concrete']['coverage'] == 'complete'
    tail = result['frozen_tail']
    assert tail['coverage'] == 'partial' and tail['status'] == 'unavailable'
    assert tail['counts']['evaluated'] == 1 and tail['counts']['gaps'] == 2
    assert tail['cases'][0]['id'] == 'concrete:2' and tail['cases'][0]['status'] == 'evaluated'
    assert [row['reason'] for row in tail['cases'][1:]] == ['verification-deadline'] * 2
    assert result['verdict'] == 'unavailable' and result['verified'] is False


@pytest.mark.parametrize('legacy', [False, True])
@pytest.mark.parametrize('explicit_source', [False, True])
def test_frozen_final_resolves_actual_writer_output_after_archive_move(
        inert_publication, tmp_path, monkeypatch, legacy, explicit_source):
    from dataclasses import replace
    from binradar import gpe_evaluation as evaluation
    monkeypatch.syspath_prepend(str(ROOT / 'utils/taosc-llm/src'))
    from taosc_llm.incremental.publication import publish
    from taosc_llm.incremental.session import Session
    from taosc_llm.incremental.store import EvidencePool

    fixture = _freeze_inert_publication(inert_publication, tmp_path, legacy=legacy)
    generation = fixture['generation']
    def execute(engine, case, candidate):
        value = case.input_path.read_bytes()[0]
        branch = int(value == 66)
        frame = codec.Frame(engine.generation.plan, id=candidate.id, iteration=0,
                            branch=branch, regs=(value,) + (0,) * 15)
        recording = engine.recording(case, candidate,
            capture=codec.encode_capture(engine.binding, [frame]),
            branch_log=evaluation.BranchLog(candidate, (branch,), True),
            completed=True, outcome=evaluation.Outcome('normal', 0))
        return replace(engine.compare(case, candidate, recording), source='executed')
    monkeypatch.setattr(evaluation.Evaluator, '_execute_system', execute)
    publication = tmp_path / 'actual-writer/search/candidate.json'
    with EvidencePool(tmp_path / 'actual-writer/pool', generation, create=True,
                      concrete_run=fixture['view'].run) as pool:
        for position, row in enumerate(fixture['view'].rows):
            target = row['id'] == fixture['view'].representative_id
            case = pool.evaluator.system_case(row['path'], oracle=evaluation.Oracle('normal', 0),
                                             admitted_sha256=row['sha256'])
            case_id = f"system:{row['id']}"
            pool.admit_cases([{'case_id': case_id, 'case': case,
                'original': {'classification': 'target_crash' if target else 'normal',
                    'producer_row': {key: row[key] for key in ('id', 'sha256', 'original')}},
                'order': position, 'representative': target}])
            pool.begin(case_id)
            neutral = pool.evaluator.selection('if (false) goto error_handling;', id=0)
            frame = codec.Frame(generation.plan, regs=(row['path'].read_bytes()[0],) + (0,) * 15)
            outcome = evaluation.Outcome('signal', 11) if target else evaluation.Outcome('normal', 0)
            recording = pool.evaluator.recording(case, neutral,
                capture=codec.encode_capture(generation.binding, [frame]),
                branch_log=evaluation.BranchLog(neutral, (0,), True), completed=True, outcome=outcome)
            pool.finish(case_id, state='usable', reason=None,
                neutral={'alignment': 'crash-outcome-only' if target else 'normal',
                         'outcome': {'kind': outcome.kind, 'value': outcome.value}, 'hits': 1},
                recording=recording)
        epoch = pool.seal()
        with Session(pool, epoch_id=epoch.epoch_id, output=publication.parent,
                     cache_dir=tmp_path / 'actual-writer/cache') as session:
            publish(session, session.evaluate('if (rax == 66) goto error_handling;', origin='manual'))
    before = publication.read_bytes()
    relative_publication = publication.relative_to(tmp_path)
    view_id = fixture['view'].binding['view_id']
    relocated = tmp_path.with_name(f'{tmp_path.name}-relocated-{int(legacy)}-{int(explicit_source)}')
    tmp_path.rename(relocated)
    moved_publication = relocated / relative_publication
    assert moved_publication.read_bytes() == before
    _independent_native_observations(monkeypatch)
    options = ({'source': relocated / 'init', 'concrete_run': relocated / 'init/out/br-gen-con'}
               if explicit_source else {})
    result = verify.verify_published(moved_publication, relocated / 'archive-final',
        concrete_engine='native', disable_binradar=True, workers=1, **options)
    assert result['verdict'] == 'not_rejected'
    assert result['frozen_inputs']['view_id'] == view_id
    assert result['concrete']['counts']['total'] == 2
    assert moved_publication.read_bytes() == before


@pytest.mark.parametrize('engine', ['native', 'qasan'])
@pytest.mark.parametrize('damage', ['changed', 'missing', 'deadline'])
def test_frozen_tail_staging_preserves_rejection_and_independent_peers(
        inert_publication, tmp_path, monkeypatch, engine, damage):
    from contextlib import contextmanager
    from types import SimpleNamespace
    from binradar import gpe_evaluation as evaluation

    fixture = _freeze_inert_publication(inert_publication, tmp_path)
    selection = verify.load_published_selection(fixture['publication'])
    started = verify.time.monotonic()
    clock = [started]
    monkeypatch.setattr(verify, 'time', SimpleNamespace(monotonic=lambda: clock[0]))
    damaged = fixture['view'].run / 'minimized/later-target.bin'
    if damage == 'changed':
        damaged.write_bytes(b'corrupt benign tail input')
    elif damage == 'missing':
        damaged.unlink()
    executed = []
    def completed(payload):
        executed.append(payload)
        if damage == 'deadline' and payload == b'X':
            clock[0] = started + 11

    @contextmanager
    def spawn(command, *, env, staged, **kwargs):
        payload = staged.read_bytes()
        # This seam follows the real native input copy/digest check, unlike
        # replacing Evaluator._execute_system and bypassing its staging.
        os.write(int(env['PATCH_FD']), b'[patch] [id 1] [br 0] [v 0]\n')
        frame = codec.Frame(selection.generation.plan, id=1, branch=0,
                            regs=(payload[0],) + (0,) * 15)
        os.write(int(env['PATCH_CACHED_FD']), codec.encode_capture(selection.generation.binding, [frame]))
        def wait(*, timeout):
            completed(payload)
            return -11 if payload == b'X' else 0
        yield SimpleNamespace(process=SimpleNamespace(wait=wait), failure=None)
    monkeypatch.setattr(evaluation, 'system_spawn', spawn)

    class Qasan:
        def __init__(self, *args, **kwargs):
            pass
        def probe(self, staged, *args, **kwargs):
            payload = staged.read_bytes()
            completed(payload)
            crash = payload == b'X'
            probe = SimpleNamespace(exit_info='crash' if crash else 'ok',
                concrete_fault_addr=0x1000 if crash else None, patch_hit_cnt=1)
            return probe, b'[patch] [id 1] [br 0] [v 0]\n', None
        def close(self):
            pass
    monkeypatch.setattr(verify, 'GpeQasan', Qasan)
    reference = {'valid': True, 'signal': 11, 'fault_addr': '0x1000'}
    tail = verify._verify_frozen_tail(selection, requested=True, source=fixture['source'],
        engine=engine, output=tmp_path, workers=1, case_timeout=1, memory_mb=128,
        normal_exit=0, deadline=started + 10, policy=None, fault_reference=reference)
    assert tail['status'] == tail['verdict'] == 'rejected'
    assert tail['coverage'] == 'partial'
    assert tail['rejections'] == [{'case_id': 'concrete:2', 'scope': 'normal',
                                   'reason': 'introduced-crash'}]
    assert tail['counts']['total'] == 3
    assert tail['counts']['gaps'] == (2 if damage == 'deadline' else 1)
    assert tail['counts']['evaluated'] == (1 if damage == 'deadline' else 2)
    assert executed == ([b'X'] if damage == 'deadline' else [b'X', b'O'])
    assert tail['cases'][1]['status'] == 'gap'
    if damage == 'deadline':
        assert [row['reason'] for row in tail['cases'][1:]] == ['verification-deadline'] * 2
    else:
        assert tail['cases'][2]['status'] == 'evaluated'


@pytest.mark.parametrize('frozen', [False, True])
def test_frozen_tail_requires_timed_view(inert_publication, tmp_path, frozen):
    fixture = (_freeze_inert_publication(inert_publication, tmp_path, cutoff=None)
               if frozen else inert_publication)
    with pytest.raises(ValueError, match='requires a timed frozen_view'):
        verify.verify_published(fixture['publication'], tmp_path / 'untimed-tail-final',
                                concrete_engine='native', verify_frozen_tail=True)
    assert not (tmp_path / 'untimed-tail-final').exists()


@pytest.mark.parametrize('failure', ['probe', 'reference-digest'])
def test_qasan_final_always_closes_oracle_on_reference_exception(
        inert_publication, tmp_path, monkeypatch, failure):
    selection = verify.load_published_selection(inert_publication['publication'])
    closed = []
    class Qasan:
        def __init__(self, *args, **kwargs):
            pass
        def probe(self, *args, **kwargs):
            raise RuntimeError('fixture oracle exception')
        def close(self):
            closed.append(True)
    monkeypatch.setattr(verify, 'GpeQasan', Qasan)
    if failure == 'reference-digest':
        (inert_publication['source'] / 'input/poc/crash.bin').write_bytes(b'changed benign input')
    with pytest.raises((RuntimeError, ValueError), match='fixture oracle exception|reference input digest'):
        verify._verify_concrete_qasan(selection, inert_publication['source'], [], [],
            tmp_path / 'scratch', workers=1, case_timeout=1, memory_mb=128, deadline=None)
    assert closed == [True]
