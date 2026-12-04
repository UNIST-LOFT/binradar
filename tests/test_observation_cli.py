"""Real direct-execution CLI fixtures and producer-evidence rejection boundaries."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from binradar import paths
from binradar.plan_observations import AnalysisError, _corpus, _read_trace

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def observation_guests(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required for observation CLI integration")
    root = tmp_path_factory.mktemp("observation-cli")
    guests = {}
    for post_read in (False, True):
        read = """
    xor %eax, %eax
    mov %r12, %rdi
    lea value(%rip), %rsi
    mov $1, %edx
    syscall
"""
        source = root / f"guest-{int(post_read)}.S"
        source.write_text("""
.global _start, patch_site, fault_site, value
.section .text
_start:
    mov 16(%rsp), %rdi
    xor %esi, %esi
    mov $2, %eax
    syscall
    mov %rax, %r12
""" + ("" if post_read else read) + """
    xor %eax, %eax
    xor %ebx, %ebx
    xor %ecx, %ecx
    xor %edx, %edx
    xor %esi, %esi
    xor %edi, %edi
    xor %ebp, %ebp
    xor %r8d, %r8d
    xor %r9d, %r9d
    xor %r10d, %r10d
    xor %r11d, %r11d
    xor %r13d, %r13d
    xor %r14d, %r14d
    xor %r15d, %r15d
    lea stack_end(%rip), %rsp
patch_site:
    nop
""" + (read if post_read else "") + """
    movzbl value(%rip), %ecx
    mov $42, %eax
    xor %edx, %edx
fault_site:
    div %ecx
    xor %edi, %edi
    mov $60, %eax
    syscall
.section .data
value: .byte 0
.section .bss
.balign 16
stack: .skip 4096
stack_end:
.section .note.GNU-stack,"",@progbits
""")
        guest = root / f"guest-{int(post_read)}"
        subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(source)],
                       check=True, capture_output=True, timeout=10)
        symbols = {}
        for line in subprocess.check_output(["nm", "-n", str(guest)], text=True).splitlines():
            parts = line.split()
            if len(parts) == 3:
                symbols[parts[2]] = int(parts[0], 16)
        guests[post_read] = (guest, symbols)
    return guests


def _command(tmp_path, guest, symbols):
    crash, normal = tmp_path / "crash", tmp_path / "normal"
    crash.write_bytes(b"\0")
    normal.write_bytes(b"\1")
    return [sys.executable, "-m", "binradar.plan_observations", "--binary", str(guest),
            "--patch-location", hex(symbols["patch_site"]),
            "--fault-reference", hex(symbols["fault_site"]),
            "--crash-input", str(crash), "--normal-input", str(normal),
            "--output-dir", str(tmp_path / "plan"), "--timeout", "5"]


@pytest.mark.parametrize("post_read", [False, True])
def test_real_observation_command(tmp_path, observation_guests, post_read):
    guest, symbols = observation_guests[post_read]
    command = _command(tmp_path, guest, symbols)
    if not post_read:
        command = command[:-2]  # Exercise the default budget on a real successful plan.
    environment = dict(os.environ, BINRADAR_REPLAY_SERVER="1", BINRADAR_FORKSERVER_ENABLE="1",
                       BINRADAR_OBS_PATCH_LOC="0xbad", E9_EXCLUDE_RANGES="invalid-inherited-state")
    result = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True,
                            text=True, timeout=25, check=False)
    path = tmp_path / "plan/observation-plan.json"
    assert path.is_file(), (result.stdout, result.stderr)
    plan = json.loads(path.read_text())
    assert result.returncode == 0, (plan, result.stdout, result.stderr)
    if post_read:
        assert plan["analysis_status"] == "no_additional_separating_slot", plan
        assert plan["unobservable_reason"] == "post-patch-input-read"
        assert plan["slots"] == []
    else:
        assert plan["analysis_status"] == "ok", plan
        assert any(slot["kind"] == "global" and int(slot["rva"], 16) == symbols["value"]
                   and slot["width"] == 1 for slot in plan["slots"]), plan
    terminal = json.loads(result.stdout.strip().splitlines()[-1])
    assert terminal["analysis_status"] == plan["analysis_status"]
    assert len(list((tmp_path / "plan/traces").glob("*.jsonl"))) == 5
    for path in (tmp_path / "plan/traces").glob("0001-*.jsonl"):
        kinds = {json.loads(line)["kind"] for line in path.read_text().splitlines()}
        assert kinds <= {"header", "patch", "branch", "end"}
        assert "patch" in kinds
    assert len(plan["artifact_orig_sha256"]) == 64


@pytest.mark.parametrize("workers", [1, 2])
def test_repeated_snapshots_keep_target_slots_with_serial_and_parallel_workers(
        tmp_path, observation_guests, workers):
    from binradar.observation_plan import load_observation_plan

    original, _ = observation_guests[False]
    source = tmp_path / "repeated.S"
    source.write_text(original.with_suffix(".S").read_text().replace(
        "patch_site:\n    nop\n",
        "    mov $65, %r13d\npatch_site:\n    nop\n"
        "    dec %r13d\n    jnz patch_site\n"))
    guest = tmp_path / "repeated"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(source)],
                   check=True, capture_output=True, timeout=10)
    symbols = {parts[2]: int(parts[0], 16)
               for line in subprocess.check_output(["nm", "-n", str(guest)], text=True).splitlines()
               if len(parts := line.split()) == 3}
    command = _command(tmp_path, guest, symbols) + ["--workers", str(workers)]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=10)
    plan, binding = load_observation_plan(tmp_path / "plan/observation-plan.json")
    assert result.returncode == 0 and plan["analysis_status"] == "ok", (plan, result.stderr)
    assert binding["count"] > 0
    assert any(slot["kind"] == "global" and int(slot["rva"], 16) == symbols["value"]
               for slot in plan["slots"])
    assert plan["corpus_counts"]["completed"] == 2
    assert plan["analysis_completeness"] == "partial" and not plan["discovery_complete"]
    assert any(row["code"] == "snapshot_sampling" for row in plan["diagnostics"])
    for path in sorted((tmp_path / "plan/traces").glob("000*-*.jsonl")):
        records = [json.loads(line) for line in path.read_text().splitlines()]
        snapshots = [row for row in records if row["kind"] == "patch"]
        assert 1 <= len(snapshots) <= 16
        assert snapshots[-1]["hit_id"] == 64
        assert records[-1]["status"] == "ok"
        assert records[-1]["sampling"] == {"total_visits": 65,
                                            "retained_visits": len(snapshots)}
        if path.name == "0000-085.jsonl":
            assert records[-2]["kind"] == "fault"
            assert records[-2]["pc"] == symbols["fault_site"]
            assert any(row["kind"] == "load" and row["addr"] == symbols["value"]
                       for row in records)
        else:
            assert not any(row["kind"] in ("def", "load", "store", "unknown")
                           for row in records)


def test_representative_poc_resolves_supplied_native_pc_difference(tmp_path, observation_guests):
    guest, symbols = observation_guests[False]
    wrong = {**symbols, "fault_site": symbols["patch_site"]}
    result = subprocess.run(_command(tmp_path, guest, wrong), cwd=ROOT,
                            capture_output=True, text=True, timeout=15, check=False)
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert result.returncode == 0
    assert plan["analysis_status"] == "ok", plan
    assert plan["slots"]
    assert plan["supplied_fault_reference"] == hex(symbols["patch_site"])
    assert plan["native_fault_reference"] == plan["fault_reference"] == hex(symbols["fault_site"])
    assert plan["collection"]["representative_probe"]["status"] == "complete"
    assert {"code": "native_fault_reference_mismatch", "supplied": hex(symbols["patch_site"]),
            "native": hex(symbols["fault_site"]), "case_id": "target_crash:0"} in plan["diagnostics"]


@pytest.mark.parametrize("exit_code", [1, 2, 139, 253, 255])
def test_real_nonzero_normal_exit_remains_contrast_evidence(tmp_path, observation_guests, exit_code):
    original, _ = observation_guests[False]
    source = tmp_path / "exit.S"
    source.write_text(original.with_suffix(".S").read_text().replace(
        "    xor %edi, %edi\n    mov $60, %eax", f"    mov ${exit_code}, %edi\n    mov $60, %eax"))
    guest = tmp_path / "exit"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(source)],
                   check=True, capture_output=True, timeout=10)
    symbols = {parts[2]: int(parts[0], 16)
               for line in subprocess.check_output(["nm", "-n", str(guest)], text=True).splitlines()
               if len(parts := line.split()) == 3}
    result = subprocess.run(_command(tmp_path, guest, symbols), cwd=ROOT,
                            capture_output=True, text=True, timeout=10)
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert result.returncode == 0 and plan["analysis_status"] == "ok", plan
    normal, = [state for state in plan["collection"]["cases"] if state["outcome"] == "normal"]
    assert normal["status"] == "complete"
    assert [attempt["returncode"] for attempt in normal["attempts"]] == [exit_code, exit_code]
    assert any(slot["kind"] == "global" for slot in plan["slots"])


def test_non_target_deferred_finding_on_normal_is_ignored(tmp_path, observation_guests, monkeypatch):
    from binradar import plan_observations as planner
    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        result = execute(command, scratch, environment, timeout, prefix)
        if (scratch / "input").read_bytes() == b"\1":
            trace = scratch / "trace.jsonl"
            records = [json.loads(line) for line in trace.read_text().splitlines()]
            records.insert(-1, {"kind": "fault", "pc": symbols["patch_site"],
                                "fault_kind": "heap-oob", "regs": [], "mem": []})
            trace.write_text("".join(json.dumps(row) + "\n" for row in records))
        return result

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok" and plan["corpus_counts"]["completed"] == 2, plan
    assert plan["slots"]
    retained = (tmp_path / "plan/traces/0001-085.jsonl").read_text()
    assert '"heap-oob"' in retained  # Diagnostics retain the ignored finding.


def test_first_seed_timeout_skips_second_without_stopping_later_inputs(tmp_path, observation_guests, monkeypatch):
    from binradar import plan_observations as planner
    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    bad = tmp_path / "bad"
    bad.write_bytes(b"\0bad")
    later = tmp_path / "later"
    later.write_bytes(b"\0later")
    command += ["--crash-input", str(bad), "--crash-input", str(later), "--workers", "1"]
    execute = planner._run_worker
    attempted = []

    def worker(command, scratch, environment, timeout, prefix):
        if (scratch / "input").read_bytes() == bad.read_bytes():
            attempted.append(environment["MALLOC_PERTURB_"])
            raise subprocess.TimeoutExpired(command, timeout)
        return execute(command, scratch, environment, timeout, prefix)

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok" and plan["corpus_counts"]["completed"] == 3, plan
    assert attempted == ["85"]
    assert plan["collection"]["cases"][-2]["status"] == "excluded"
    assert plan["collection"]["cases"][-1]["status"] == "complete"


def test_representative_timeout_does_not_install_supplied_oracle(tmp_path, observation_guests, monkeypatch):
    from binradar import plan_observations as planner
    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        execute(command, scratch, environment, timeout, prefix)
        raise subprocess.TimeoutExpired(command, timeout)

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["native_fault_reference"] is None and not plan["slots"]
    assert plan["collection"]["status"] == "native_reference_unavailable"
    assert plan["collection"]["representative_probe"]["status"] == "timeout"
    assert not any(case["attempts"] for case in plan["collection"]["cases"])


@pytest.mark.parametrize('status', [0, 125])
def test_worker_inherits_limits_and_preserves_command_status(tmp_path, status):
    import resource
    from binradar.plan_observations import _run_worker

    scratch = tmp_path / 'scratch'
    scratch.mkdir()
    external = tmp_path / 'synthetic-input'
    external.write_text('worker input')
    limits = ('RLIMIT_CPU', 'RLIMIT_FSIZE', 'RLIMIT_NOFILE', 'RLIMIT_CORE')
    expected = {name: list(resource.getrlimit(getattr(resource, name))) for name in limits}
    command = [sys.executable, '-I', '-S', '-c',
               "import json, pathlib, resource, sys; "
               "assert pathlib.Path(sys.argv[1]).read_text() == 'worker input'; "
               "print(json.dumps({name: resource.getrlimit(getattr(resource, name)) "
               "for name in sys.argv[3:]})); sys.exit(int(sys.argv[2]))",
               str(external), str(status), *limits]
    result = _run_worker(command, scratch, {'PATH': os.defpath}, 5, tmp_path / 'worker')
    assert result == status
    assert json.loads((tmp_path / 'worker.stdout').read_text()) == expected


def test_incomplete_trace_cannot_be_normal(tmp_path):
    trace = tmp_path / "trace.jsonl"
    trace.write_text('{"kind":"header","schema_version":2}\n')
    with pytest.raises(AnalysisError, match="incomplete"):
        _read_trace(trace, 1000)
    trace.write_text('{"kind":"header","schema_version":2}\n{"kind":"end","status":"ok"}\n')
    with pytest.raises(AnalysisError, match="budget"):
        _read_trace(trace, 1)


def test_changed_corpus_artifact_is_rejected_before_execution(tmp_path):
    (tmp_path / "original-identity.json").write_text(json.dumps({
        "schema_version": 1, "kind": "original-only-minimizer", "original_sha256": "a" * 64,
        "patch_location": "0x401000", "invocation": ["@@"]}))
    with pytest.raises(AnalysisError, match="identity mismatch"):
        _corpus(tmp_path, "b" * 64, 0x401000)


def test_current_concrete_corpus_preserves_outcomes_and_input_identity(tmp_path):
    import hashlib
    from binradar import binradar_verifier as verifier

    minimized = tmp_path / "minimized"
    minimized.mkdir()
    identity = {"schema_version": 1, "kind": "original-only-minimizer",
                "original_sha256": "a" * 64, "patch_location": "0x401000",
                "invocation": ["-x", "@@"], "poc": {"sha256": hashlib.sha256(b"\0").hexdigest()}}
    (tmp_path / "original-identity.json").write_text(json.dumps(identity))
    rows = ["[minimizer] [baseline] [version 1] [baseline original]\n"]
    for index, crash in enumerate((True, False, True)):
        data = bytes([index])
        (minimized / str(index)).write_bytes(data)
        observation = verifier.BinRadarProbeResult(
            0x401000, 0x401000, [], "crash" if crash else "ok", 1, 1,
            0x401010 + index if crash else 0, [], concrete_oracle=verifier.CONCRETE_ORACLE,
            concrete_fault_valid=crash, concrete_fault_source="native" if crash else "unavailable")
        rows.append(f"[testcase] [original-result] [id {index}] [file {index}] "
                    f"[input-sha256 {hashlib.sha256(data).hexdigest()}] "
                    f"{observation.serialize()} [time 0]\n")
    rows.append("[minimizer] [done]\n")
    (tmp_path / "minimizer.sbsv").write_text("".join(rows))
    cases, invocation = _corpus(tmp_path, "a" * 64, 0x401000)
    assert invocation == ["-x", "@@"]
    assert [case["outcome"] for case in cases] == ["target_crash", "normal", "other_crash"]
    identity["poc"]["sha256"] = hashlib.sha256(b"\1").hexdigest()
    (tmp_path / "original-identity.json").write_text(json.dumps(identity))
    with pytest.raises(AnalysisError, match="representative PoC lacks"):
        _corpus(tmp_path, "a" * 64, 0x401000)
    (minimized / "0").write_bytes(b"changed")
    with pytest.raises(AnalysisError, match="input identity changed"):
        _corpus(tmp_path, "a" * 64, 0x401000)


def test_cli_rejects_conflicting_evidence_sources(tmp_path):
    result = subprocess.run([sys.executable, "-m", "binradar.plan_observations",
                             "--binary", "unused", "--patch-location", "0x401000",
                             "--fault-reference", "0x401010", "--concrete-run", str(tmp_path),
                             "--crash-input", "unused", "--output-dir", str(tmp_path / "plan")],
                            cwd=ROOT, capture_output=True, text=True, timeout=5, check=False)
    assert result.returncode == 2
    assert "not both" in result.stderr
    assert not (tmp_path / "plan").exists()


def test_perturb_seed_is_valid_glibc_decimal():
    from binradar.plan_observations import _environment
    from pathlib import Path
    assert _environment(Path('/tmp'), 85)['MALLOC_PERTURB_'] == '85'
    assert _environment(Path('/tmp'), 170)['MALLOC_PERTURB_'] == '170'


@pytest.mark.parametrize("failure", ["timeout", "exit", "incomplete"])
def test_failed_case_does_not_discard_other_complete_cases(tmp_path, observation_guests, monkeypatch, failure):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    bad = tmp_path / "bad"
    bad.write_bytes(b"\0bad")
    option = "--crash-input"
    original_input = command[command.index(option) + 1]
    command[command.index(option) + 1] = str(bad)
    command += [option, original_input]
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        result = execute(command, scratch, environment, timeout, prefix)
        if (scratch / "input").read_bytes() != bad.read_bytes() or environment["MALLOC_PERTURB_"] != "170":
            return result
        trace = scratch / "trace.jsonl"
        if failure == "timeout":
            # Even a complete-looking trace cannot salvage a timed-out attempt.
            raise subprocess.TimeoutExpired(command, timeout)
        if failure == "exit":
            trace.unlink()
            return 125
        if failure == "incomplete":
            trace.write_text('{"kind":"header","schema_version":2}\n')
        return result

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok", plan
    assert plan["slots"]
    assert plan["corpus_counts"]["completed"] == 2
    states = plan["collection"]["cases"]
    assert [state["outcome"] for state in states[:2]] == ["target_crash", "normal"]
    excluded, = [state for state in states if state["status"] == "excluded"]
    assert excluded["attempts"][0]["status"] == "complete"
    assert excluded["attempts"][1]["status"] in ("timeout", "unavailable")
    assert len(list((tmp_path / "plan/traces").glob("*.jsonl"))) == (6 if failure == "exit" else 7)


@pytest.mark.parametrize("good_pair", [False, True])
def test_incomplete_capture_never_contributes_partial_case(tmp_path, observation_guests, monkeypatch, good_pair):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    bad = tmp_path / "bad"
    bad.write_bytes(b"\0bad")
    if good_pair:
        command += ["--crash-input", str(bad)]
    else:
        command[command.index("--crash-input") + 1] = str(bad)
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        if (scratch / "input").read_bytes() != bad.read_bytes():
            return execute(command, scratch, environment, timeout, prefix)
        (scratch / "trace.jsonl").write_text(
            '{"kind":"header","schema_version":2}\n'
            '{"kind":"end","status":"window_overflow"}\n')
        return 0

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == ("ok" if good_pair else "window_overflow")
    assert bool(plan["slots"]) == good_pair
    assert plan["corpus_counts"]["completed"] == (2 if good_pair else 0)
    assert any("window_overflow" in row.get("detail", "") for row in plan["diagnostics"])


@pytest.mark.parametrize("live_writer", [False, True])
def test_trace_capacity_keeps_completed_cases(tmp_path, observation_guests, monkeypatch, live_writer):
    import time
    from binradar import plan_observations as planner
    from binradar.observation_plan import load_observation_plan

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    command += ["--workers", "1", "--crash-input", str(tmp_path / "crash"),
                "--normal-input", str(tmp_path / "normal")]
    execute = planner._run_worker
    attempts = []

    def worker(command, scratch, environment, timeout, prefix):
        attempts.append(prefix.name)
        if prefix.name != "0002-085":
            return execute(command, scratch, environment, timeout, prefix)
        retained = sum(path.stat().st_size for path in prefix.parent.glob("*.jsonl"))
        if live_writer:
            monkeypatch.setattr(planner, "_MAX_TRACE_BYTES", retained + 4096)
            # A real producer must be killed, not awaited until its replay cap.
            command = [sys.executable, "-c", "import time\n"
                       "with open('trace.jsonl','wb',buffering=0) as f:\n"
                       " while True: f.write(b'x'*1024); time.sleep(.005)\n"]
            return execute(command, scratch, environment, timeout, prefix)
        result = execute(command, scratch, environment, timeout, prefix)
        monkeypatch.setattr(planner, "_MAX_TRACE_BYTES", retained)
        return result

    monkeypatch.setattr(planner, "_run_worker", worker)
    started = time.monotonic()
    assert planner.main(command) == 0
    assert time.monotonic() - started < 3
    plan, binding = load_observation_plan(tmp_path / "plan/observation-plan.json")
    assert binding["count"] > 0 and plan["analysis_status"] == "ok"
    assert plan["corpus_counts"]["completed"] == 2
    assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False
    assert plan["collection"]["status"] == "trace_capacity_exhausted"
    assert all(state["status"] in ("complete", "excluded") for state in plan["collection"]["cases"])
    assert any(row["code"] == "collection_trace_capacity_exhausted" for row in plan["diagnostics"])
    assert sum(path.stat().st_size for path in (tmp_path / "plan/traces").glob("*.jsonl")) <= planner._MAX_TRACE_BYTES
    assert "0002-170" not in attempts and "0003-085" not in attempts
    assert any(slot["kind"] == "global" and int(slot["rva"], 16) == symbols["value"] for slot in plan["slots"])


def test_case_budget_is_not_divided_by_corpus_size(tmp_path, observation_guests, monkeypatch):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    command[-1] = "4"
    # The first representative must get the same useful shared allowance even
    # with a full queue of later cases, not 3 seconds divided by 32 waves.
    command += [part for _ in range(30) for part in ("--crash-input", str(tmp_path / "crash"))]
    command += ["--workers", "1"]
    execute = planner._run_worker
    observed = []

    def worker(command, scratch, environment, timeout, prefix):
        if prefix.name == "0000-085":
            observed.append(timeout)
            assert timeout > 1, timeout
        if prefix.name not in ("probe-085", "0000-085", "0000-170", "0001-085", "0001-170"):
            raise subprocess.TimeoutExpired(command, timeout)
        return execute(command, scratch, environment, timeout, prefix)

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert observed and plan["analysis_status"] == "ok", plan
    assert plan["corpus_counts"]["completed"] == 2
    assert plan["slots"]


def test_total_deadline_is_not_restarted_for_each_worker(tmp_path, observation_guests, monkeypatch):
    import time
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    command[-1] = "0.8"
    execute = planner._run_worker
    budgets = []

    def worker(command, scratch, environment, timeout, prefix):
        budgets.append(timeout)
        if prefix.name == "probe-085":
            return execute(command, scratch, environment, timeout, prefix)
        return execute([sys.executable, "-c", "import time; time.sleep(10)"],
                       scratch, environment, timeout, prefix)

    monkeypatch.setattr(planner, "_run_worker", worker)
    started = time.monotonic()
    assert planner.main(command) == 0
    elapsed = time.monotonic() - started
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "missing_target_crash", plan
    assert plan["slots"] == []
    assert len(budgets) == 3 and all(0 < value < .6 for value in budgets)
    assert all(value < budgets[0] for value in budgets[1:])
    assert .55 <= elapsed < 2
    assert plan["collection"]["status"] == "budget_exhausted"
    assert plan["collection"]["analysis_reserve_seconds"] == pytest.approx(.2)
    assert any(row["code"] == "collection_budget_exhausted" for row in plan["diagnostics"])
    assert plan["inputs"] and len(plan["artifact_orig_sha256"]) == 64


def test_collection_timeout_keeps_complete_contrast_pair(tmp_path, observation_guests, monkeypatch):
    from binradar import plan_observations as planner
    from binradar.observation_plan import load_observation_plan

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    command[-1] = "2"
    slow_input = tmp_path / "slow"
    slow_input.write_bytes(b"\0slow")
    command += ["--crash-input", str(slow_input)]
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        if (scratch / "input").read_bytes() == slow_input.read_bytes():
            command = [sys.executable, "-c", "import time; time.sleep(10)"]
        return execute(command, scratch, environment, timeout, prefix)

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    path = tmp_path / "plan/observation-plan.json"
    plan, binding = load_observation_plan(path)
    assert plan["analysis_status"] == "ok", plan
    assert binding["count"] >= 1
    assert plan["collection"]["status"] == "budget_exhausted"
    assert plan["collection"]["analysis_reserve_seconds"] == pytest.approx(.5)
    assert plan["corpus_counts"]["completed"] == 2
    assert [case["status"] for case in plan["collection"]["cases"]] == ["complete", "complete", "excluded"]
    assert plan["collection"]["elapsed_seconds"] < 2
    assert any(row["code"] == "worker_timeout" for row in plan["diagnostics"])


def test_native_partial_plan_admits_independent_divisor(tmp_path, observation_guests):
    from binradar.observation_plan import load_observation_plan

    original, _ = observation_guests[False]
    source = tmp_path / "partial.S"
    # The dividend depends on an unmodeled syscall return; the divisor remains
    # a fully explained global. Masking keeps every normal division in range.
    source.write_text(original.with_suffix(".S").read_text().replace(
        "    mov $42, %eax\n",
        "    mov $39, %eax\n    syscall\n    and $1, %eax\n    movzbl value(%rip), %ecx\n"))
    guest = tmp_path / "partial"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(source)],
                   check=True, capture_output=True, timeout=10)
    symbols = {parts[2]: int(parts[0], 16)
               for line in subprocess.check_output(["nm", "-n", str(guest)], text=True).splitlines()
               if len(parts := line.split()) == 3}
    result = subprocess.run(_command(tmp_path, guest, symbols), cwd=ROOT,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    plan, binding = load_observation_plan(tmp_path / "plan/observation-plan.json")
    assert plan["analysis_status"] == "ok", plan
    assert plan["analysis_completeness"] == "partial"
    assert plan["unresolved_origins"] and binding["count"] >= 1
    assert all(slot["evidence_complete"] is True for slot in plan["slots"])
    assert any(slot["kind"] == "global" for slot in plan["slots"])


@pytest.mark.parametrize("consumed", [False, True])
def test_complete_unknown_effect_trace_reaches_admission(tmp_path, observation_guests, monkeypatch, consumed):
    from binradar import plan_observations as planner
    from binradar.observation_plan import load_observation_plan

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        result = execute(command, scratch, environment, timeout, prefix)
        trace = scratch / "trace.jsonl"
        records = [json.loads(line) for line in trace.read_text().splitlines()]
        faults = [record for record in records if record["kind"] == "fault"]
        if faults:
            record = {"kind": "unknown", "pc": symbols["fault_site"], "reason": "test-unknown-result",
                      "regs": faults[0]["regs"] if consumed else [15], "mem": [],
                      "all_regs": False, "all_mem": False, "lifetime": False}
            records.insert(-2, record)
            trace.write_text("".join(json.dumps(record) + "\n" for record in records))
        return result

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    path = tmp_path / "plan/observation-plan.json"
    plan = json.loads(path.read_text())
    assert plan["corpus_counts"]["completed"] == 2
    if consumed:
        assert plan["analysis_status"] == "no_additional_separating_slot", plan
        assert not plan["slots"] and plan["unresolved_origins"]
        assert load_observation_plan(path)[1]["count"] == 0
    else:
        assert plan["analysis_status"] == "ok", plan
        assert load_observation_plan(path)[1]["count"] >= 1


@pytest.mark.parametrize("phase", ["preparation", "models", "analysis"])
def test_total_deadline_also_bounds_host_work(tmp_path, observation_guests, monkeypatch, phase):
    import time
    from elftools.elf.elffile import ELFFile
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    if phase == "models":
        guest = Path(sys.executable).resolve()
        with guest.open("rb") as stream:
            entry = ELFFile(stream).header["e_entry"]
        symbols = {"patch_site": entry, "fault_site": entry}
    command = _command(tmp_path, guest, symbols)[3:]
    deadline = 2 if phase == "analysis" else .5
    command[-1] = str(deadline)

    def slow(*args, **kwargs):
        time.sleep(10)
        pytest.fail("the whole-planner deadline did not interrupt host work")

    monkeypatch.setattr(planner, {"preparation": "_copy_frozen", "models": "_run_worker",
                                  "analysis": "plan_observations"}[phase], slow)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "timeout", plan
    assert plan["slots"] == []
    assert plan["diagnostics"][-1]["phase"] == phase
    assert plan["collection"]["elapsed_seconds"] < deadline + .5


@pytest.mark.parametrize("alternate_signal", [False, True])
def test_stability_seed_outcome_does_not_replace_primary_fault(tmp_path, alternate_signal):
    from binradar import plan_observations as planner

    source = tmp_path / "perturb.c"
    source.write_text(r'''
#include <stdio.h>
#include <stdlib.h>
unsigned value, alternate;
extern void capture(void);
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    FILE *input = fopen(argv[1], "rb");
    if (!input) return 3;
    value = (unsigned char)fgetc(input);
    fclose(input);
    const char *seed = getenv("MALLOC_PERTURB_");
    alternate = seed && seed[0] == '1';
    capture();
    return 1;
}
__asm__(".text\n.globl capture,patch_site,fault_site\ncapture:\npatch_site:\n"
        "mov $42,%eax\ncmp $0,alternate(%rip)\njne 1f\n"
        "mov value(%rip),%ecx\nxor %edx,%edx\nfault_site: div %ecx\nret\n1:\n"
''' + ('"sub $8,%rsp\\ncall abort@PLT\\nud2\\n");\n' if alternate_signal else '"ret\\n");\n'))
    guest = tmp_path / "perturb"
    subprocess.run(["cc", "-O0", "-fno-pie", "-no-pie", "-fno-builtin", str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=10)
    symbols = {fields[2]: int(fields[0], 16)
               for line in subprocess.check_output(["nm", "-n", str(guest)], text=True).splitlines()
               if len(fields := line.split()) == 3}
    assert planner.main(_command(tmp_path, guest, symbols)[3:]) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok", plan
    assert plan["corpus_counts"]["completed"] == 2
    assert plan["native_fault_reference"] == hex(symbols["fault_site"])
    assert any(slot["kind"] == "global" and int(slot["rva"], 16) == symbols["value"]
               for slot in plan["slots"])
    assert not any(slot["kind"] == "global" and int(slot["rva"], 16) == symbols["alternate"]
                   for slot in plan["slots"])
    attempts = plan["collection"]["cases"][0]["attempts"]
    assert attempts[0]["fault_reference"] == hex(symbols["fault_site"])
    assert attempts[1]["stability_only"] is True
    assert attempts[1]["returncode"] == (134 if alternate_signal else 1)
    assert attempts[1]["fault_reference"] != hex(symbols["fault_site"])


def test_hard_analysis_deadline_preserves_certified_slots(tmp_path, observation_guests, monkeypatch):
    import time
    from binradar import plan_observations as planner
    from binradar.observation_plan import load_observation_plan

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    command[-1] = "2"
    analyze = planner.plan_observations

    def interrupted(runs, **kwargs):
        result = analyze(runs, **kwargs)
        assert result["slots"]
        kwargs["checkpoint"](result)
        time.sleep(10)

    monkeypatch.setattr(planner, "plan_observations", interrupted)
    assert planner.main(command) == 0
    plan, binding = load_observation_plan(tmp_path / "plan/observation-plan.json")
    assert binding["count"] > 0 and plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False
    assert any(d["code"] == "planning_timeout" and d["phase"] == "analysis" for d in plan["diagnostics"])
    assert any(s["kind"] == "global" and int(s["rva"], 16) == symbols["value"] for s in plan["slots"])


def test_target_only_corpus_still_discovers_fault_values(tmp_path, observation_guests):
    import hashlib
    from binradar import binradar_verifier as verifier, plan_observations as planner

    guest, symbols = observation_guests[False]
    corpus = tmp_path / "corpus"
    (corpus / "minimized").mkdir(parents=True)
    (corpus / "minimized/0").write_bytes(b"\0")
    digest = hashlib.sha256(b"\0").hexdigest()
    (corpus / "original-identity.json").write_text(json.dumps({
        "schema_version": 1, "kind": "original-only-minimizer",
        "original_sha256": hashlib.sha256(guest.read_bytes()).hexdigest(),
        "patch_location": hex(symbols["patch_site"]), "invocation": ["@@"], "poc": {"sha256": digest}}))
    observation = verifier.BinRadarProbeResult(
        symbols["patch_site"], symbols["patch_site"], [], "crash", 1, 1, symbols["fault_site"], [],
        concrete_oracle=verifier.CONCRETE_ORACLE, concrete_fault_valid=True, concrete_fault_source="native")
    (corpus / "minimizer.sbsv").write_text(
        "[minimizer] [baseline] [version 1] [baseline original]\n"
        f"[testcase] [original-result] [id 0] [file 0] [input-sha256 {digest}] {observation.serialize()} [time 0]\n"
        "[minimizer] [done]\n")
    assert planner.main(["--binary", str(guest), "--patch-location", hex(symbols["patch_site"]),
                         "--fault-reference", hex(symbols["fault_site"]), "--concrete-run", str(corpus),
                         "--output-dir", str(tmp_path / "plan")]) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok", plan
    assert any(slot["kind"] == "global" and int(slot["rva"], 16) == symbols["value"]
               for slot in plan["slots"]), plan
    assert {"code": "missing_outcome", "outcomes": ["normal"]} in plan["diagnostics"]
    assert plan["corpus_counts"]["completed"] == 1
    assert plan["collection"]["timeout_seconds"] == 900


def test_guest_input_mutation_is_not_a_skippable_case_failure(tmp_path, observation_guests, monkeypatch):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        result = execute(command, scratch, environment, timeout, prefix)
        (scratch / "input").write_bytes(b"modified")
        return result

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 1
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "execution_error"
    assert plan["slots"] == []
    assert "guest modified original/input" in plan["diagnostics"][-1]["detail"]
    assert (tmp_path / "crash").read_bytes() == b"\0"


@pytest.mark.parametrize("timeout", [False, True])
def test_worker_drains_children_on_completion_and_timeout(tmp_path, timeout):
    import time
    from binradar.plan_observations import _run_worker

    ready, escaped = tmp_path / "ready", tmp_path / "escaped"
    child = (f"from pathlib import Path; import time; Path({str(ready)!r}).touch(); "
             f"time.sleep(.4); Path({str(escaped)!r}).touch()")
    leader = ("import subprocess, sys, time; from pathlib import Path; "
              f"subprocess.Popen([sys.executable, '-c', {child!r}]);\n"
              f"while not Path({str(ready)!r}).exists(): time.sleep(.001)\n"
              + ("time.sleep(10)\n" if timeout else ""))
    command = [sys.executable, "-c", leader]
    if timeout:
        with pytest.raises(subprocess.TimeoutExpired):
            _run_worker(command, tmp_path, {"PATH": os.defpath}, .2, tmp_path / "worker")
    else:
        assert _run_worker(command, tmp_path, {"PATH": os.defpath}, 2, tmp_path / "worker") == 0
    assert ready.is_file()
    time.sleep(.45)
    assert not escaped.exists()


def test_parallel_worker_pool_cancels_and_reaps_active_processes(tmp_path):
    import time
    from binradar.plan_observations import _WorkerPool, _run_worker, PlanningTimeout

    scratches = [tmp_path / str(index) for index in range(2)]
    for scratch in scratches:
        scratch.mkdir()
    pids = []

    def worker(scratch):
        return _run_worker([sys.executable, "-c",
                            "import os,time; from pathlib import Path; "
                            "Path('pid').write_text(str(os.getpid())); time.sleep(10)"],
                           scratch, {"PATH": os.defpath}, 5, scratch / "worker")

    with pytest.raises(PlanningTimeout):
        with _WorkerPool(2, scratches) as pool:
            futures = [pool.submit(worker) for _ in scratches]
            deadline = time.monotonic() + 2
            while not all((scratch / "pid").exists() for scratch in scratches):
                assert time.monotonic() < deadline, "both workers must run concurrently"
                time.sleep(.005)
            pids = [int((scratch / "pid").read_text()) for scratch in scratches]
            raise PlanningTimeout("cancel in-flight collection")
    assert all(future.done() for future in futures)
    for pid in pids:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


@pytest.mark.parametrize("seconds", ["0", "-1", "nan", "inf", "3601"])
def test_cli_rejects_invalid_total_budget(tmp_path, seconds):
    from binradar.plan_observations import main

    with pytest.raises(SystemExit) as error:
        main(["--binary", "unused", "--patch-location", "0x401000", "--fault-reference", "0x401010",
              "--crash-input", "unused", "--normal-input", "unused", "--timeout", seconds,
              "--output-dir", str(tmp_path / "plan")])
    assert error.value.code == 2
    assert not (tmp_path / "plan").exists()
