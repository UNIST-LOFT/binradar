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
