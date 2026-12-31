"""H32: incremental GPE campaign runner, resource accounting, comparison, collector and monitor."""
from __future__ import annotations

from importlib import import_module
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _make_fake_just(bin_dir: Path, subject_behavior: dict[str, dict]) -> Path:
    """Create a tiny executable 'just' shim for fast deterministic campaign tests."""
    script = bin_dir / "just"
    behavior_file = bin_dir / "behavior.json"
    behavior_file.write_text(json.dumps(subject_behavior))
    script.write_text(
        f"""#!{sys.executable}
import json, os, sys
from pathlib import Path

behavior = json.loads(Path({str(behavior_file)!r}).read_text())
args = sys.argv[1:]
assert args[0] == "--justfile"
subject = args[1].removesuffix("/Justfile")
stage = args[2]
rest = args[3:]
entry = behavior.get(subject, {{}})

if stage == "taosc-init":
    work = Path(subject) / rest[0]
    work.mkdir(parents=True, exist_ok=True)
    sys.exit(0)

if stage == "gpe-run":
    mode, work, out = rest[0], rest[1], rest[2]
    out_dir = Path(subject) / out
    out_dir.mkdir(parents=True, exist_ok=True)
    if "BINRADAR_EXPERIMENT_PROGRESS" in os.environ:
        p = Path(os.environ["BINRADAR_EXPERIMENT_PROGRESS"])
        p.write_text(json.dumps({{"phase": "DONE", "mode": mode}}))
    status = entry.get(mode, "evaluated")
    cand = None
    if status == "evaluated":
        cand = {{
            "format": "gpe-synthesis-publication-v1", "kind": "gpe-direct-candidate",
            "status": "published", "generation_id": "gen-1", "context": "ctx-1",
            "epoch_id": "ep-1", "scope_digest": "sc-1", "evaluation_id": "ev-1",
            "candidate": {{"id": "c-1", "statement": "if (rax == 1) goto error_handling;",
                          "descriptor": "0100", "origin": "no-llm" if mode == "no-llm" else "llm"}},
            "origins": ["no-llm" if mode == "no-llm" else "llm"], "descriptor": "0100",
            "artifact": {{"path": "/tmp/a.brgpatched", "sha256": "a" * 64}},
            "report": {{"format": "gpe-synthesis-v1", "generation_id": "gen-1", "context": "ctx-1",
                        "epoch_id": "ep-1", "scope_digest": "sc-1", "evaluation_id": "ev-1",
                        "candidate": {{"id": "c-1", "statement": "if (rax == 1) goto error_handling;",
                                      "descriptor": "0100", "origin": "no-llm" if mode == "no-llm" else "llm"}},
                        "mode": "host",
                        "rows": [{{"id": "system:0", "domain": "system", "scope": "target",
                                   "outcome": "normal", "hits": 1, "fired": True, "trapped": False, "regression": None}}],
                        "exclusions": [], "qualification": {{}}, "oracle_basis": {{}},
                        "rejected": False, "trap_witness": None, "verified": False}},
            "summary": {{
                "total": 1, "excluded": 0, "known_trap_rejected": False,
                "fixed_qualification": {{}}, "oracle_basis": {{}}, "verified": False,
                "domains": {{
                    "system": {{"total": 1, "known_outcomes": 1, "unknown_outcomes": 0,
                                "target_crashes": 0, "other_crashes": 0, "comparable": 0,
                                "regressions": 0, "normal_fires": 0, "repairs": 1,
                                "traps": 0, "gaps": 0, "excluded": 0}},
                    "function": {{"total": 0, "known_outcomes": 0, "unknown_outcomes": 0,
                                  "target_crashes": 0, "other_crashes": 0, "comparable": 0,
                                  "regressions": 0, "normal_fires": 0, "repairs": 0,
                                  "traps": 0, "gaps": 0, "excluded": 0}},
                }},
            }},
            "coverage": "complete", "verified": False, "verification": "not_run", "binradar_verification": "not_run",
        }}
    if mode == "paired":
        arm = lambda m: {{
            "format": "gpe-subject-result-v1", "status": status, "reconciled": True,
            "generation_id": "gen-1", "final_epoch": "ep-1", "last_completed_epoch": "ep-1",
            "candidate": cand, "closure": {{"warm": {{}}, "gaps": {{}}, "exclusions": 0}},
            "budget": {{"elapsed": 0.1, "evaluations": 1}}, "archive": {{}}, "cleanup_gaps": {{}},
            "elapsed_seconds": 0.1, "coverage": "complete" if cand else "unavailable",
            "verified": False, "verification": "not_run", "binradar_verification": "not_run",
        }}
        rec = {{
            "format": "gpe-paired-result-v1", "schema_version": 1, "status": status,
            "matched": True, "generation_id": "gen-1", "final_epoch": "ep-1", "scope_digest": "sc-1",
            "arms": {{"no-llm": arm("no-llm"), "llm": arm("llm")}},
            "llm_slot_wait_seconds": 0.0, "elapsed_seconds": 0.2,
            "verified": False, "verification": "not_run", "binradar_verification": "not_run",
        }}
        (out_dir / "paired-result.json").write_text(json.dumps(rec))
    else:
        rec = {{
            "format": "gpe-subject-result-v1", "status": status, "reconciled": True,
            "generation_id": "gen-1", "final_epoch": "ep-1", "last_completed_epoch": "ep-1",
            "candidate": cand, "closure": {{"warm": {{}}, "gaps": {{}}, "exclusions": 0}},
            "budget": {{"elapsed": 0.1, "evaluations": 1}}, "archive": {{}}, "cleanup_gaps": {{}},
            "elapsed_seconds": 0.1, "coverage": "complete" if cand else "unavailable",
            "verified": False, "verification": "not_run", "binradar_verification": "not_run",
        }}
        (out_dir / "result.json").write_text(json.dumps(rec))
    print(json.dumps(rec))
    sys.exit(0)

if stage == "gpe-verify":
    work, gpe_dir, out = rest[0], rest[1], rest[2]
    out_dir = (Path(subject) / out).resolve()
    arm_dir = out_dir / "no-llm"
    arm_dir.mkdir(parents=True, exist_ok=True)
    verdict = entry.get("verdict", "not_rejected")
    vrec = {{
        "format": "gpe-verification-v1", "schema_version": 1,
        "verified": verdict in ("not_rejected", "rejected"), "final_observed": True,
        "verdict": verdict, "verification_status": verdict,
        "binradar_verification": "not_run", "coverage": "complete", "elapsed_seconds": 0.05,
        "source_publication": {{
            "path": "/tmp/result.json", "format": "gpe-subject-result-v1",
            "generation_id": "gen-1", "context": "ctx-1", "epoch_id": "ep-1", "scope_digest": "sc-1",
            "candidate_id": "c-1", "statement": "if (rax == 1) goto error_handling;",
            "descriptor": "0100", "origin": "no-llm", "origins": ["no-llm"],
            "artifact_path": "/tmp/a.brgpatched", "artifact_sha256": "a" * 64,
        }},
        "concrete": {{"engine": "native", "status": verdict, "coverage": "complete", "counts": {{"total": 2, "evaluated": 2, "repairs": 1}}}},
        "mutation": {{"status": "not_run", "coverage": "unavailable", "counts": {{}}}},
    }}
    (arm_dir / "gpe-final.json").write_text(json.dumps(vrec))
    summary = {{
        "format": "gpe-verification-summary-v1", "verdict": verdict,
        "verified": verdict in ("not_rejected", "rejected"), "coverage": "complete",
        "output": str(out_dir),
        "arms": {{"no-llm": {{"verdict": verdict, "verified": vrec["verified"],
                             "coverage": "complete", "output": str(arm_dir)}}}},
    }}
    print(json.dumps(summary))
    sys.exit(0)

sys.exit(2)
"""
    )
    script.chmod(0o755)
    return script


def test_gpe_independent_campaign_verification_and_resource_accounting(tmp_path):
    bench = tmp_path / "bench"
    bench.mkdir()
    for subj in ("proj/bug1", "proj/bug2"):
        (bench / subj).mkdir(parents=True)
    (bench / "exp.list").write_text("proj/bug1\nproj/bug2\n")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    _make_fake_just(fake_bin, {
        "proj/bug1": {"no-llm": "evaluated", "llm": "evaluated", "verdict": "not_rejected"},
        "proj/bug2": {"no-llm": "no_candidate", "llm": "no_candidate"},
    })
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "PYTHONPATH": str(ROOT / "utils/taosc-llm/src"),
    }
    res = subprocess.run(
        [
            sys.executable, str(ROOT / "benchmarks/scripts/experiment.py"), "run",
            "workdir-gpe-1", "--workflow", "gpe",
            "--jobs", "4", "--llm-jobs", "2", "--llm-slots", "1",
            "--subject-timeout", "3600",
            "--cpu-cap", "8", "--memory-cap-bytes", str(8 * 1024**3),
            "--disk-cap-bytes", str(20 * 1024**3),
        ],
        cwd=bench, env=env, capture_output=True, text=True, timeout=30,
    )
    assert res.returncode == 0, res.stderr

    camp = (bench / "logs/experiment-taosc-llm/latest").resolve()
    manifest = json.loads((camp / "manifest.json").read_text())
    assert manifest["workflow"] == "gpe"
    assert manifest["budget_scope"] == "subject-end-to-end"
    assert manifest["subject_timeout"] == 3600.0
    assert manifest["resource_caps"] == {
        "scope": "campaign", "cpu": 8.0,
        "memory_bytes": 8 * 1024**3, "disk_bytes": 20 * 1024**3,
    }
    state = json.loads((camp / "state.json").read_text())
    assert state["status"] == "completed"
    # bug1 ran gpe-verify and recorded verified verdict; bug2 skipped gpe-verify cleanly.
    b1 = state["subjects"]["proj/bug1"]
    assert b1["gpe-verify"]["status"] == "ok"
    assert b1["gpe-verify"]["verification"] == "not_rejected"
    assert b1["gpe-verify"]["verified"] is True
    b2 = state["subjects"]["proj/bug2"]
    assert b2["gpe-verify"]["status"] == "skipped"
    assert "no published GPE candidate" in b2["gpe-verify"]["reason"]

    resources = json.loads((camp / "resources.json").read_text())
    assert resources["format"] == "binradar-campaign-resources-v1"
    assert resources["subjects"]["completed"] == 2
    assert resources["verification"]["not_rejected"] == 1
    assert resources["verification"]["not_run"] == 1

    # Compare against a synthetic staged campaign in the same benchmark namespace with identical budget & caps.
    staged = camp.parent / "staged-control"
    staged.mkdir()
    (staged / "manifest.json").write_text(json.dumps({**manifest, "workflow": "staged"}))
    (staged / "resources.json").write_text(json.dumps(resources))
    cmp_res = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks/scripts/experiment.py"),
         "compare", str(staged), str(camp)],
        cwd=bench, env=env, capture_output=True, text=True, timeout=10,
    )
    assert cmp_res.returncode == 0, cmp_res.stderr
    cmp_data = json.loads(cmp_res.stdout)
    assert cmp_data["configured_parity"] == "equal"
    assert cmp_data["baseline_workflow"] == "staged"
    assert cmp_data["candidate_workflow"] == "gpe"
    assert cmp_data["resource_usage"] == "measured"
    assert cmp_data["verification"] == "measured"
    assert cmp_data["cutover"] == "not_authorized"


def test_gpe_paired_campaign_and_collector_verification_projection(tmp_path, monkeypatch):
    bench = tmp_path / "bench-paired"
    bench.mkdir()
    (bench / "proj/bug1").mkdir(parents=True)
    (bench / "exp.list").write_text("proj/bug1\n")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    _make_fake_just(fake_bin, {"proj/bug1": {"paired": "evaluated", "verdict": "rejected"}})
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "PYTHONPATH": str(ROOT / "utils/taosc-llm/src"),
    }
    res = subprocess.run(
        [
            sys.executable, str(ROOT / "benchmarks/scripts/experiment.py"), "run",
            "workdir-gpe-p", "--workflow", "gpe", "--paired",
            "--jobs", "2", "--llm-slots", "1", "--subject-timeout", "1800",
        ],
        cwd=bench, env=env, capture_output=True, text=True, timeout=30,
    )
    assert res.returncode == 0, res.stderr
    camp = (bench / "logs/experiment-taosc-llm/latest").resolve()
    state = json.loads((camp / "state.json").read_text())
    cell_pair = state["subjects"]["proj/bug1"]["gpe-paired"]
    assert cell_pair["status"] == "ok" and cell_pair["matched"] is True
    cell_ver = state["subjects"]["proj/bug1"]["gpe-verify"]
    assert cell_ver["status"] == "ok" and cell_ver["verification"] == "rejected"

    # Collector projects both paired-result.json (unverified) and gpe-final.json (verified FINAL)!
    monkeypatch.syspath_prepend(str(ROOT / "utils/taosc-llm/src"))
    collect = import_module("taosc_llm.collect_results")
    paired_dir = bench / "proj/bug1/workdir-gpe-p-gpe/paired"
    paired_row = collect.collect_report(collect.RunSpec("proj/bug1", paired_dir))
    assert paired_row["mode"] == "gpe"
    assert paired_row["workflow"] == "gpe-paired"
    assert paired_row["matched"] is True
    assert paired_row["verified"] is False
    assert paired_row["verification_status"] == "not_run"

    verify_dir = bench / "proj/bug1/workdir-gpe-p-gpe/verify/no-llm"
    verify_row = collect.collect_report(collect.RunSpec("proj/bug1", verify_dir))
    assert verify_row["mode"] == "gpe"
    assert verify_row["workflow"] == "gpe-verification"
    assert verify_row["verified"] is True
    assert verify_row["final_observed"] is True
    assert verify_row["verification_status"] == "rejected"
    assert verify_row["concrete_status"] == "rejected"

    # Monitor displays saved gpe-final.json with verified=True and FINAL status!
    monkeypatch.syspath_prepend(str(ROOT / "benchmarks/scripts"))
    monitor_mod = import_module("experiment_monitor")
    mon = monitor_mod.Monitor(verify_dir, ())
    assert mon.saved_file == "gpe-final.json"
    snap = mon.snapshot()
    fields = monitor_mod._gpe_fields(snap.rows[0].gpe)
    assert fields["Verified"] is True
    assert fields["Verification"] == "rejected"
