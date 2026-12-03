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
        assert plan["analysis_status"] == "post_patch_input_read", plan
        assert plan["unobservable_reason"] == "post-patch-input-read"
        assert plan["slots"] == []
    else:
        assert plan["analysis_status"] == "ok", plan
        assert any(slot["kind"] == "global" and int(slot["rva"], 16) == symbols["value"]
                   and slot["width"] == 1 for slot in plan["slots"]), plan
    terminal = json.loads(result.stdout.strip().splitlines()[-1])
    assert terminal["analysis_status"] == plan["analysis_status"]
    assert len(list((tmp_path / "plan/traces").glob("*.jsonl"))) == 4
    assert len(plan["artifact_orig_sha256"]) == 64


def test_wrong_target_fault_never_admits_slots(tmp_path, observation_guests):
    guest, symbols = observation_guests[False]
    wrong = {**symbols, "fault_site": symbols["patch_site"]}
    result = subprocess.run(_command(tmp_path, guest, wrong), cwd=ROOT,
                            capture_output=True, text=True, timeout=15, check=False)
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert result.returncode == 0
    assert plan["analysis_status"] == "no_contrastive_pairs"
    assert plan["slots"] == []
    detail = plan["diagnostics"][0]["detail"]
    assert "fault reference mismatch" in detail
    assert f"expected {hex(symbols['patch_site'])}" in detail
    assert hex(symbols["fault_site"]) in detail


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


@pytest.mark.parametrize("failure", ["timeout", "exit", "incomplete", "mismatch", "normal_exit"])
def test_failed_case_does_not_discard_other_complete_cases(tmp_path, observation_guests, monkeypatch, failure):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    bad = tmp_path / "bad"
    bad.write_bytes(b"\1bad" if failure == "normal_exit" else b"\0bad")
    option = "--normal-input" if failure == "normal_exit" else "--crash-input"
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
        if failure == "mismatch":
            records = [json.loads(line) for line in trace.read_text().splitlines()]
            for record in records:
                if record.get("kind") == "fault":
                    record["pc"] = symbols["patch_site"]
            trace.write_text("".join(json.dumps(record) + "\n" for record in records))
        return 125 if failure == "normal_exit" else result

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
    assert len(list((tmp_path / "plan/traces").glob("*.jsonl"))) == (5 if failure == "exit" else 6)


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
    assert plan["corpus_counts"]["completed"] == (2 if good_pair else 1)
    assert any("window_overflow" in row.get("detail", "") for row in plan["diagnostics"])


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
        delay = .1 if len(budgets) == 1 else 10
        return execute([sys.executable, "-c", f"import time; time.sleep({delay})"],
                       scratch, environment, timeout, prefix)

    monkeypatch.setattr(planner, "_run_worker", worker)
    started = time.monotonic()
    assert planner.main(command) == 0
    elapsed = time.monotonic() - started
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "no_contrastive_pairs", plan
    assert plan["slots"] == []
    assert len(budgets) == 2 and budgets[1] < budgets[0] < .6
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
        assert plan["analysis_status"] == "incomplete_dependencies", plan
        assert not plan["slots"] and plan["unresolved_origins"]
        with pytest.raises(ValueError, match="diagnostic-only"):
            load_observation_plan(path)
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


def test_missing_normal_corpus_is_diagnostic_without_execution(tmp_path, observation_guests, monkeypatch):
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
    monkeypatch.setattr(planner, "_run_worker", lambda *a: pytest.fail("no contrast outcome; do not execute"))
    assert planner.main(["--binary", str(guest), "--patch-location", hex(symbols["patch_site"]),
                         "--fault-reference", hex(symbols["fault_site"]), "--concrete-run", str(corpus),
                         "--output-dir", str(tmp_path / "plan")]) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "no_contrastive_pairs"
    assert plan["slots"] == []
    assert plan["diagnostics"] == [{"code": "missing_outcome", "outcomes": ["normal"]}]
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


@pytest.mark.parametrize("seconds", ["0", "-1", "nan", "inf", "3601"])
def test_cli_rejects_invalid_total_budget(tmp_path, seconds):
    from binradar.plan_observations import main

    with pytest.raises(SystemExit) as error:
        main(["--binary", "unused", "--patch-location", "0x401000", "--fault-reference", "0x401010",
              "--crash-input", "unused", "--normal-input", "unused", "--timeout", seconds,
              "--output-dir", str(tmp_path / "plan")])
    assert error.value.code == 2
    assert not (tmp_path / "plan").exists()
