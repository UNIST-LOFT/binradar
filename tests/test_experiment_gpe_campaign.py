"""H32: incremental GPE campaign runner, resource accounting, comparison, collector and monitor."""
from __future__ import annotations

from importlib import import_module
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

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
    expected_mode = "--paired" if "paired" in entry else "--independent"
    assert rest[3:] == [expected_mode], rest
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


@pytest.mark.parametrize("cohort", ["loftix", "arvo"])
@pytest.mark.parametrize("paired", [False, True])
def test_real_gpe_campaign_fresh_setup_is_serial_and_json_only(tmp_path, cohort, paired):
    if shutil.which("just") is None:
        pytest.skip("just is not installed")
    bench = tmp_path / "bench"
    subject = bench / "proj/bug"
    work = subject / "init work"
    work.mkdir(parents=True)
    (bench / "exp.list").write_text("proj/bug\n")
    (subject / "Justfile").write_text(
        f'import "{ROOT / "benchmarks" / cohort / (cohort + ".justfile")}"\n')
    evidence = {
        "args": "prog @@\n", "poc": "input/poc/crash", "weakness": "CWE-617\n",
        "patch-location": "0x401000\n", "destinations": "0x401010\n",
        "patch-format": "ERM generic\n", "trace/qasan.log": "saved trace\n",
        "prog.orig": "saved original", "input/poc/crash": "saved poc",
    }
    for name, value in evidence.items():
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
    config = ('BINARY="prog"\nTEST_CMD="@@"\nPOC_INPUT="input/poc/crash"\n'
              'POC_DIR="input/poc"\n')
    (subject / "config.env").write_text(config)
    tools = tmp_path / "bin"
    tools.mkdir()
    calls = tmp_path / "setup-calls"
    entered = tmp_path / "entered"
    entered.mkdir()
    uv = tools / "uv"
    uv.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "assert args[:2] == ['run', '--project'], args\n"
        "if args[3] == 'python':\n"
        "    if args[5] == 'setup':\n"
        "        (Path(os.environ['SETUP_ENTERED']) / str(os.getpid())).touch()\n"
        "    os.execv(sys.executable, [sys.executable, *args[4:]])\n"
        "assert args[3] == 'taosc-llm-gpe', args\n"
        "source = Path(args[args.index('--source') + 1])\n"
        "settings = (source / 'generate-concrete.env').read_text()\n"
        "assert 'BINRADAR_GENERATE_CONCRETE=\"1\"' in settings, settings\n"
        "assert 'BINRADAR_CONCRETE_INPUT_SCHEDULE=\"fifo\"' in settings, settings\n"
        "arm = {'format': 'gpe-subject-result-v1', 'status': 'no_candidate',\n"
        "       'reconciled': True, 'verified': False}\n"
        "result = ({'format': 'gpe-paired-result-v1', 'verified': False,\n"
        "           'matched': True, 'arms': {'no-llm': arm, 'llm': arm}}\n"
        "          if args[4] == 'coordinate-paired' else arm)\n"
        "print(json.dumps(result))\n"
    )
    uv.chmod(0o755)
    setup = tools / "binradar-setup"
    setup.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "from pathlib import Path\n"
        "from binradar.binradar_setup import _generate_concrete\n"
        "with open(os.environ['SETUP_CALLS'], 'a') as log: log.write('setup\\n')\n"
        "_generate_concrete(Path.cwd(), Path(sys.argv[sys.argv.index('-w') + 1]))\n"
    )
    setup.chmod(0o755)
    env = {
        **os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
        "PYTHONPATH": os.pathsep.join((str(ROOT), str(ROOT / "utils/taosc-llm/src"))),
        "BINARY": "prog", "POC_INPUT": "input/poc/crash", "POC_DIR": "input/poc",
        "GUIX_SPEC": "fixture", "TEST_CMD": "@@", "SETUP_CALLS": str(calls),
        "SETUP_ENTERED": str(entered),
    }
    command = [sys.executable, str(ROOT / "benchmarks/scripts/experiment.py"), "run",
               "init work", "--workflow", "gpe", "--from-stage", "gpe-synthesis",
               "--no-gpe-verify", "--jobs", "2", "--llm-jobs", "1"]
    if paired:
        command.append("--paired")
    # The real recipes must block even before checking for the handoff. This
    # makes the race deterministic without delaying or executing a native tool.
    with (subject / ".init work.gpe-setup.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        process = subprocess.Popen(command, cwd=bench, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            expected = 1 if paired else 2
            while len(list(entered.iterdir())) < expected and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            assert len(list(entered.iterdir())) == expected
            assert not calls.exists(), "setup ran outside the shared lock"
            fcntl.flock(lock, fcntl.LOCK_UN)
            stdout, stderr = process.communicate(timeout=15)
            assert process.returncode == 0, (stdout, stderr)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=5)
    assert calls.read_text().splitlines() == ["setup"]
    campaign = (bench / "logs/experiment-taosc-llm/latest").resolve()
    state = json.loads((campaign / "state.json").read_text())
    stages = ["gpe-paired"] if paired else ["gpe-no-llm", "gpe-llm"]
    for stage in stages:
        assert state["subjects"]["proj/bug"][stage]["status"] == "ok"
    # The setup implementation really emits stdout, but it must not enter the
    # coordinator JSON stream consumed by the campaign scheduler.
    diagnostics = "\n".join((campaign / stage / "proj_bug.err").read_text() for stage in stages)
    assert "original execution environment saved to" in diagnostics
    settings_before = (work / "generate-concrete.env").read_bytes()
    resumed = subprocess.run(command, cwd=bench, env=env, capture_output=True, text=True, timeout=15)
    assert resumed.returncode == 0, resumed.stderr
    assert calls.read_text().splitlines() == ["setup"]
    assert (work / "generate-concrete.env").read_bytes() == settings_before
    for name, value in evidence.items():
        assert (work / name).read_text() == value


def test_gpe_setup_failure_keeps_diagnostics_off_authoritative_stdout(tmp_path):
    work = tmp_path / 'init'
    work.mkdir()
    tools = tmp_path / 'tools'
    tools.mkdir()
    setup = tools / 'binradar-setup'
    setup.write_text(f'#!{sys.executable}\nimport sys\n'
                     'print("setup diagnostic")\n'
                     'print("setup failed", file=sys.stderr)\n'
                     'sys.exit(7)\n')
    setup.chmod(0o755)
    result = subprocess.run(
        [sys.executable, str(ROOT / 'benchmarks/scripts/gpe_campaign.py'), 'setup', str(work)],
        env={**os.environ, 'PATH': f'{tools}:{os.environ["PATH"]}'},
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode != 0
    assert result.stdout == ''
    assert 'setup diagnostic' in result.stderr and 'setup failed' in result.stderr
    assert not (work / 'generate-concrete.env').exists()


@pytest.mark.parametrize("mode", ["independent", "paired"])
def test_gpe_verification_selects_requested_layout_without_touching_evidence(tmp_path, monkeypatch, mode):
    monkeypatch.syspath_prepend(str(ROOT / "benchmarks/scripts"))
    helper = import_module("gpe_campaign")
    verifier = import_module("binradar.gpe_verification")
    gpe_dir = tmp_path / "gpe"
    snapshots = {}
    for layout in ("independent", "paired"):
        for name in ("no-llm", "llm"):
            path = gpe_dir / name / "result.json" if layout == "independent" else gpe_dir / "paired/arms" / name / "result.json"
            path.parent.mkdir(parents=True)
            data = json.dumps({"format": "gpe-subject-result-v1", "status": "evaluated",
                               "reconciled": True, "verified": False, "layout": layout}).encode()
            path.write_bytes(data)
            snapshots[path] = data
    calls = []

    def verify(path, output, **kwargs):
        calls.append((path, kwargs))
        return {"verdict": "not_rejected", "verified": True, "coverage": "complete"}

    monkeypatch.setattr(verifier, "verify_published", verify)
    result = helper._verify(tmp_path / "init", gpe_dir, tmp_path / "verify", mode=mode,
                            native=False, disable_binradar=False)
    assert result["mode"] == mode
    expected = [gpe_dir / name / "result.json" if mode == "independent"
                else gpe_dir / "paired/arms" / name / "result.json" for name in ("no-llm", "llm")]
    assert [path for path, _ in calls] == expected
    assert all(options["concrete_engine"] == "qasan" and options["disable_binradar"] is False
               for _, options in calls)
    with pytest.raises(ValueError, match="Both independent and paired"):
        helper._verify(tmp_path / "init", gpe_dir, tmp_path / "ambiguous", mode=None,
                       native=False, disable_binradar=False)
    assert not (tmp_path / "ambiguous").exists()
    assert all(path.read_bytes() == data for path, data in snapshots.items())


@pytest.mark.parametrize("mode", ["independent", "paired"])
def test_gpe_verification_does_not_fall_back_to_other_layout(tmp_path, monkeypatch, mode):
    monkeypatch.syspath_prepend(str(ROOT / "benchmarks/scripts"))
    helper = import_module("gpe_campaign")
    other = tmp_path / "gpe" / ("paired/arms/no-llm" if mode == "independent" else "no-llm")
    other.mkdir(parents=True)
    (other / "result.json").write_text(json.dumps({"format": "gpe-subject-result-v1",
                                                  "status": "evaluated", "reconciled": True}))
    with pytest.raises(ValueError, match="No reconciled published GPE candidate"):
        helper._verify(tmp_path / "init", tmp_path / "gpe", tmp_path / "verify", mode=mode,
                       native=False, disable_binradar=False)
    assert not (tmp_path / "verify").exists()
