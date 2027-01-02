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


def _trace_records(path):
    return _read_trace(path, 256 * 1024 * 1024)[0]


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


def _command(tmp_path, guest, symbols, *, require_stability=True):
    crash, normal = tmp_path / "crash", tmp_path / "normal"
    crash.write_bytes(b"\0")
    normal.write_bytes(b"\1")
    return [sys.executable, "-m", "binradar.plan_observations", "--binary", str(guest),
            "--patch-location", hex(symbols["patch_site"]),
            "--fault-reference", hex(symbols["fault_site"]),
            "--crash-input", str(crash), "--normal-input", str(normal),
            "--output-dir", str(tmp_path / "plan"),
            *(["--require-stability"] if require_stability else []), "--timeout", "5"]


def test_default_planner_collects_only_primary_snapshots(tmp_path, observation_guests):
    guest, symbols = observation_guests[False]
    result = subprocess.run(_command(tmp_path, guest, symbols, require_stability=False),
                            cwd=ROOT, capture_output=True, text=True, timeout=10)
    plan = json.loads((tmp_path / 'plan/observation-plan.json').read_text())
    assert result.returncode == 0 and plan['analysis_status'] == 'ok', (plan, result.stderr)
    assert plan['slots'] and plan['analysis_completeness'] == 'partial'
    assert all([attempt['perturb'] for attempt in case['attempts']] == [85]
               for case in plan['collection']['cases'])
    assert {path.name for path in (tmp_path / 'plan/traces').glob('*.jsonl')} == {
        'probe-085.jsonl', '0000-085.jsonl', '0001-085.jsonl'}
    assert any(row['code'] == 'stability_not_checked' for row in plan['diagnostics'])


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
        kinds = {row["kind"] for row in _trace_records(path)}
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
        records = _trace_records(path)
        snapshots = [row for row in records if row["kind"] == "patch"]
        assert 1 <= len(snapshots) <= 16
        assert snapshots[-1]["hit_id"] == 64
        assert records[-1]["status"] == "ok"
        sampling = {"total_visits": 65, "retained_visits": len(snapshots)}
        if path.name != "0000-085.jsonl":
            sampling["policy"] = "geometric"
            assert records[0]["capture_mode"] == "snapshot"
        assert records[-1]["sampling"] == sampling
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
            records = _trace_records(trace)
            records.insert(-1, {"kind": "fault", "pc": symbols["patch_site"],
                                "fault_kind": "heap-oob", "regs": [], "mem": []})
            trace.write_text("".join(json.dumps(row) + "\n" for row in records))
        return result

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok" and plan["corpus_counts"]["completed"] == 2, plan
    assert plan["slots"]
    retained = _trace_records(tmp_path / "plan/traces/0001-085.jsonl")
    assert any(row.get("fault_kind") == "heap-oob" for row in retained)


def test_first_seed_timeout_skips_second_without_stopping_later_inputs(tmp_path, observation_guests, monkeypatch):
    from binradar import plan_observations as planner
    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    bad = tmp_path / "bad"
    bad.write_bytes(b"\0bad")
    later = tmp_path / "later"
    later.write_bytes(b"\0later")
    command += ["--crash-input", str(bad), "--crash-input", str(later), "--workers", "1",
                "--case-timeout", "2"]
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
        "schema_version": 1, "kind": "original-only-minimizer", "binary": "fixture",
        "original_sha256": "a" * 64, "patch_location": "0x401000", "invocation": ["@@"],
        "poc": {"path": "representative", "sha256": "c" * 64}}))
    with pytest.raises(AnalysisError, match="identity mismatch"):
        _corpus(tmp_path, "b" * 64, 0x401000)


def test_current_concrete_corpus_preserves_outcomes_and_input_identity(tmp_path):
    import hashlib
    from binradar import binradar_verifier as verifier

    minimized = tmp_path / "minimized"
    minimized.mkdir()
    identity = {"schema_version": 1, "kind": "original-only-minimizer", "binary": "fixture",
                "original_sha256": "a" * 64, "patch_location": "0x401000",
                "invocation": ["-x", "@@"],
                "poc": {"path": "representative", "sha256": hashlib.sha256(b"\0").hexdigest()}}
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
    cases, invocation, suffix = _corpus(tmp_path, "a" * 64, 0x401000)
    assert suffix == ""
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


def test_environment_inherits_ordinary_host_variables_and_strips_controls(tmp_path):
    from binradar.binradar_verifier import MEMCHECK_POLICY
    from binradar.plan_observations import _environment

    base = {
        "PATH": "/usr/bin", "GUIX_PROFILE": "/gnu", "XDG_CACHE_HOME": "/cache",
        "LANG": "C", "LC_ALL": "C", "LC_CTYPE": "C",
        "VIRTUAL_ENV": "/venv", "CUSTOM_ORDINARY": "kept",
        "LD_PRELOAD": "hook.so", "LD_LIBRARY_PATH": "/bad", "ASAN_OPTIONS": "1",
        "QASAN_OPTIONS": "1", "QEMU_EXECVE": "1", "BINRADAR_FORKSERVER_ENABLE": "1",
        "TAOSC_PRED": "x", "BRCACHE_KEY": "x", "BROBS_ALLOC": "1", "E9_PATCH": "x",
        "SYMBOLIC_MODE": "1", "FUZZOLIC_SOLVER": "1", "OSPREY_ENABLE": "1",
        "VALGRIND_OPTS": "-v", "AFL_DEBUG": "1",
        "PLT_INFO_FILE": "/plt", "PATCH_ID": "7", "GLIBC_TUNABLES": "x",
        "GCONV_PATH": "/gconv", "MALLOC_CHECK_": "3", "DEBUG_RUN": "1",
        "OPENAI_API_KEY": "sk", "ANTHROPIC_BASE_URL": "https://x",
        "HF_TOKEN": "hf", "MY_AUTH_COOKIE": "cookie", "DB_PASSWORD": "pw",
        "SOME_SECRET": "secret", "API_KEY": "key", "PI_PROVIDER": "pi",
        "github_pat_token": "lowercase-token",
    }
    environment = _environment(tmp_path, 85, base_env=base)
    assert environment["CUSTOM_ORDINARY"] == "kept"
    assert environment["GUIX_PROFILE"] == "/gnu"
    assert environment["XDG_CACHE_HOME"] == "/cache"
    assert environment["LANG"] == "C"
    assert environment["VIRTUAL_ENV"] == "/venv"
    for key in ("LD_PRELOAD", "LD_LIBRARY_PATH", "ASAN_OPTIONS", "QASAN_OPTIONS",
                "QEMU_EXECVE", "TAOSC_PRED", "BRCACHE_KEY", "BROBS_ALLOC", "E9_PATCH",
                "SYMBOLIC_MODE", "FUZZOLIC_SOLVER", "OSPREY_ENABLE", "VALGRIND_OPTS",
                "AFL_DEBUG", "PLT_INFO_FILE", "PATCH_ID", "GLIBC_TUNABLES",
                "GCONV_PATH", "MALLOC_CHECK_", "DEBUG_RUN", "OPENAI_API_KEY",
                "ANTHROPIC_BASE_URL", "HF_TOKEN", "MY_AUTH_COOKIE", "DB_PASSWORD",
                "SOME_SECRET", "API_KEY", "PI_PROVIDER", "github_pat_token"):
        assert key not in environment
    assert environment["PATH"] == "/usr/bin"
    assert environment["LC_ALL"] == "C.UTF-8"
    assert environment["HOME"] == str(tmp_path)
    assert environment["TMPDIR"] == str(tmp_path)
    assert environment["MALLOC_PERTURB_"] == "85"
    assert environment["BINRADAR_OBS_ANALYSIS"] == "1"
    assert environment["BINRADAR_OBS_STOP_AT_FINDING"] == "0"
    assert environment["BINRADAR_OBS_REQUIRED_HIT"] == f"{2**64 - 1:020d}"
    assert environment["BINRADAR_FORKSERVER_ENABLE"] == "0"
    assert environment["BINRADAR_REPLAY_SERVER"] == "0"
    assert environment["BINRADAR_MEMCHECK_ENABLE"] == "1"
    assert environment["BINRADAR_MEMCHECK_POLICY"] == MEMCHECK_POLICY
    assert environment["BINRADAR_TRACE_FILE"] == "none"
    assert environment["BINRADAR_OSPREY_ENABLE"] == "0"


def test_environment_defaults_path_and_does_not_mutate_source(tmp_path):
    from binradar.plan_observations import _environment

    base = {"LD_PRELOAD": "hook.so", "BINRADAR_MEMCHECK_ENABLE": "0"}
    environment = _environment(tmp_path, 170, base_env=base)
    assert environment["PATH"] == os.defpath
    assert environment["MALLOC_PERTURB_"] == "170"
    assert environment["BINRADAR_MEMCHECK_ENABLE"] == "1"
    assert base == {"LD_PRELOAD": "hook.so", "BINRADAR_MEMCHECK_ENABLE": "0"}


@pytest.fixture
def cross_device_summaries(monkeypatch):
    import errno

    def reject_summary_rename(operation):
        def renamed(source, destination, *args, **kwargs):
            if Path(source).name == "trace.summary.json":
                raise OSError(errno.EXDEV, "cross-device summary publication")
            return operation(source, destination, *args, **kwargs)
        return renamed

    monkeypatch.setattr(os, "rename", reject_summary_rename(os.rename))
    monkeypatch.setattr(os, "replace", reject_summary_rename(os.replace))


@pytest.mark.parametrize("failure", ["timeout", "exit", "incomplete"])
def test_failed_case_does_not_discard_other_complete_cases(
        tmp_path, observation_guests, monkeypatch, failure, cross_device_summaries):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    bad = tmp_path / "bad"
    bad.write_bytes(b"\0bad")
    option = "--crash-input"
    original_input = command[command.index(option) + 1]
    command[command.index(option) + 1] = str(bad)
    command += [option, original_input, "--case-timeout", "2"]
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
    assert len(list((tmp_path / "plan/traces").glob("*.jsonl"))) == 5
    summaries = list((tmp_path / "plan/traces").glob("*.summary.json"))
    assert len(summaries) == 2
    assert all(path.stat().st_size < 16 * 1024 for path in summaries)
    assert all(json.loads(path.read_text())["attempt"] for path in summaries)


def test_summary_storage_error_remains_invocation_failure(
        tmp_path, observation_guests, monkeypatch, cross_device_summaries):
    import builtins
    import errno
    import io
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:] + ["--workers", "1"]
    traces = tmp_path / "plan/traces"
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        result = execute(command, scratch, environment, timeout, prefix)
        if prefix.name == "0001-085":
            (scratch / "trace.jsonl").write_text('{"kind":"header","schema_version":2}\n')
        return result

    def fail_summary_write(operation):
        def opened(file, mode="r", *args, **kwargs):
            if (isinstance(file, (str, os.PathLike)) and Path(file).parent == traces
                    and Path(file).name.endswith(".summary.json")
                    and any(flag in mode for flag in "wax")):
                raise OSError(errno.EIO, "injected summary storage failure", str(file))
            return operation(file, mode, *args, **kwargs)
        return opened

    monkeypatch.setattr(planner, "_run_worker", worker)
    monkeypatch.setattr(builtins, "open", fail_summary_write(builtins.open))
    monkeypatch.setattr(io, "open", fail_summary_write(io.open))
    assert planner.main(command) == 1
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "execution_error" and not plan["slots"], plan
    assert plan["collection"]["status"] == "failed"
    assert plan["diagnostics"][-1]["reason"] == "OSError"
    assert "injected summary storage failure" in plan["diagnostics"][-1]["detail"]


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
        ceiling = int(environment["BINRADAR_OBS_MAX_TRACE_BYTES"])
        if live_writer:
            # A producer ignoring its native lease must be killed locally.
            command = [sys.executable, "-c",
                       f"from pathlib import Path; import time; "
                       f"Path('trace.jsonl').write_bytes(b'x'*{ceiling + 1}); time.sleep(10)"]
            return execute(command, scratch, environment, timeout, prefix)
        (scratch / "trace.jsonl").write_bytes(b"x" * (ceiling + 1))
        return 0

    monkeypatch.setattr(planner, "_run_worker", worker)
    monkeypatch.setattr(planner, "_MAX_TRACE_BYTES", 512 * 1024)
    started = time.monotonic()
    assert planner.main(command) == 0
    assert time.monotonic() - started < 3
    plan, binding = load_observation_plan(tmp_path / "plan/observation-plan.json")
    assert binding["count"] > 0 and plan["analysis_status"] == "ok"
    assert plan["corpus_counts"]["completed"] == 3
    assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False
    assert plan["collection"]["status"] == "trace_capacity_exhausted"
    assert all(state["status"] in ("complete", "excluded") for state in plan["collection"]["cases"])
    assert any(row["code"] == "collection_trace_capacity_exhausted" for row in plan["diagnostics"])
    assert sum(path.stat().st_size for path in (tmp_path / "plan/traces").glob("*.jsonl")) <= planner._MAX_TRACE_BYTES
    assert "0002-170" not in attempts and "0003-170" in attempts
    assert not (tmp_path / "plan/traces/0002-085.jsonl").exists()
    assert (tmp_path / "plan/traces/0002-085.summary.json").stat().st_size < 16 * 1024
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
    command += ["--workers", "2"]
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
    assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False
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
        records = _trace_records(trace)
        faults = [record for record in records if record["kind"] == "fault"]
        if faults and records[0].get("capture_mode") != "snapshot":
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


def test_target_only_corpus_still_discovers_fault_values(tmp_path, observation_guests, monkeypatch):
    import hashlib
    from binradar import binradar_verifier as verifier, plan_observations as planner

    guest, symbols = observation_guests[False]
    corpus = tmp_path / "corpus"
    (corpus / "minimized").mkdir(parents=True)
    (corpus / "minimized/0").write_bytes(b"\0")
    digest = hashlib.sha256(b"\0").hexdigest()
    (corpus / "original-identity.json").write_text(json.dumps({
        "schema_version": 1, "kind": "original-only-minimizer", "binary": str(guest),
        "original_sha256": hashlib.sha256(guest.read_bytes()).hexdigest(),
        "patch_location": hex(symbols["patch_site"]), "invocation": ["@@"],
        "poc": {"sha256": digest, "path": "input/poc/1.pdf"}}))
    observation = verifier.BinRadarProbeResult(
        symbols["patch_site"], symbols["patch_site"], [], "crash", 1, 1, symbols["fault_site"], [],
        concrete_oracle=verifier.CONCRETE_ORACLE, concrete_fault_valid=True, concrete_fault_source="native")
    (corpus / "minimizer.sbsv").write_text(
        "[minimizer] [baseline] [version 1] [baseline original]\n"
        f"[testcase] [original-result] [id 0] [file 0] [input-sha256 {digest}] {observation.serialize()} [time 0]\n"
        "[minimizer] [done]\n")
    execute = planner._run_worker
    names = []

    def worker(command, scratch, environment, timeout, prefix):
        names.append(command[-1])
        assert (scratch / command[-1]).read_bytes() == b"\0"
        return execute(command, scratch, environment, timeout, prefix)

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(["--binary", str(guest), "--patch-location", hex(symbols["patch_site"]),
                         "--fault-reference", hex(symbols["fault_site"]), "--concrete-run", str(corpus),
                         "--output-dir", str(tmp_path / "plan")]) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok", plan
    assert any(slot["kind"] == "global" and int(slot["rva"], 16) == symbols["value"]
               for slot in plan["slots"]), plan
    assert len(names) >= 2 and set(names) == {"input.pdf"}  # Oracle and case replays.
    assert {"code": "missing_outcome", "outcomes": ["normal"]} in plan["diagnostics"]
    assert plan["corpus_counts"]["completed"] == 1
    assert plan["collection"]["timeout_seconds"] == 1800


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


def test_elf_got_fault_value_is_not_admitted_as_observation(tmp_path, observation_guests):
    from binradar import plan_observations as planner

    original, _ = observation_guests[False]
    source = tmp_path / "got.S"
    source.write_text(original.with_suffix(".S").read_text().replace(
        ".section .data\nvalue:", '.section .got,"aw",@progbits\nvalue:'))
    guest = tmp_path / "got"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(source)],
                   check=True, capture_output=True, timeout=10)
    symbols = {parts[2]: int(parts[0], 16)
               for line in subprocess.check_output(["nm", "-n", str(guest)], text=True).splitlines()
               if len(parts := line.split()) == 3}
    assert planner.main(_command(tmp_path, guest, symbols)[3:]) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["corpus_counts"]["completed"] == 2, plan
    assert plan["analysis_status"] == "no_additional_separating_slot" and not plan["slots"], plan


@pytest.fixture
def telemetry_records():
    rows = [
        {"kind": "start", "clock": "monotonic", "monotonic_start_us": 1000000, "mode": "full"},
        {"kind": "patch", "pc": 0x401000},
        {"kind": "finding_candidate", "pc": 0x401010},
        {"kind": "finding_admitted", "pc": 0x401010, "event_count": 12, "finding_end_bytes": 100},
        {"kind": "refusal", "reason": "window_overflow", "resource": "event", "detail": "event-limit",
         "event_count": 21, "event_limit": 20, "finding_admitted": True},
        {"kind": "finish", "status": "ok"},
        {"kind": "published", "status": "ok"},
    ]
    return [{"schema_version": 1, "elapsed_us": index * 100, **row}
            for index, row in enumerate(rows)]


@pytest.mark.parametrize("complete", [False, True])
def test_telemetry_reader_preserves_completed_prefix(tmp_path, telemetry_records, complete):
    from binradar import plan_observations as planner

    rows = telemetry_records if complete else telemetry_records[:3]
    payload = b"".join((json.dumps(row) + "\n").encode() for row in rows)
    if not complete:
        payload += b'{"schema_version":1,"kind":"finding_admitted"'
    path = tmp_path / "diagnostics.jsonl"
    path.write_bytes(payload)
    observed = planner._read_telemetry(path)
    assert observed["records"] == rows
    assert observed["status"] == ("complete" if complete else "partial")
    assert observed.get("truncated", False) == (not complete)
    if not complete:
        assert not any(row["kind"] in ("finding_admitted", "finish", "published")
                       for row in observed["records"])


@pytest.mark.parametrize("defect", ["bytes", "line", "duplicate", "backward", "boolean-time",
                                    "schema", "nested", "missing-start", "missing-finish", "float"])
def test_invalid_telemetry_is_not_complete(tmp_path, telemetry_records, defect):
    from binradar import plan_observations as planner

    rows = telemetry_records
    if defect == "duplicate":
        rows[2] = dict(rows[1])
    elif defect == "backward":
        rows[3]["elapsed_us"] = 0
    elif defect == "boolean-time":
        rows[1]["elapsed_us"] = True
    elif defect == "schema":
        rows[1]["schema_version"] = 2
    elif defect == "nested":
        rows[1]["payload"] = {"unbounded": []}
    elif defect == "missing-start":
        rows = rows[1:]
    elif defect == "missing-finish":
        rows = rows[:-2] + rows[-1:]
    elif defect == "float":
        rows[1]["pc"] = 1.5
    payload = b"".join((json.dumps(row) + "\n").encode() for row in rows)
    if defect == "bytes":
        payload = b"x" * (planner._MAX_TELEMETRY_BYTES + 1)
    elif defect == "line":
        payload = b"x" * planner._MAX_TELEMETRY_LINE_BYTES + b"\n"
    path = tmp_path / "diagnostics.jsonl"
    path.write_bytes(payload)
    observed = planner._read_telemetry(path)
    assert observed["status"] == "invalid"
    assert "reason" in observed


def test_missing_telemetry_is_unavailable_and_storage_errors_propagate(tmp_path, monkeypatch):
    import errno
    from binradar import plan_observations as planner

    path = tmp_path / "diagnostics.jsonl"
    assert planner._read_telemetry(path)["status"] == "missing"
    original_open = Path.open

    def failed(source, *args, **kwargs):
        if source == path:
            raise OSError(errno.EIO, "injected diagnostic storage failure")
        return original_open(source, *args, **kwargs)

    monkeypatch.setattr(Path, "open", failed)
    with pytest.raises(OSError) as error:
        planner._read_telemetry(path)
    assert error.value.errno == errno.EIO


def test_failed_summary_keeps_bounded_telemetry(tmp_path, telemetry_records):
    from binradar import plan_observations as planner

    for row in telemetry_records:
        row.update({f"extra{i}": "x" * 128 for i in range(5)})
    diagnostic = tmp_path / "diagnostics.jsonl"
    diagnostic.write_text("".join(json.dumps(row) + "\n" for row in telemetry_records))
    telemetry = planner._read_telemetry(diagnostic)
    assert telemetry["status"] == "complete"
    raw = tmp_path / "trace.jsonl"
    raw.write_bytes(b"incomplete")
    planner._discard_trace(raw, {"detail": "x" * 20000, "telemetry": telemetry})
    summary = raw.with_suffix(".summary.json")
    assert summary.stat().st_size < 16 * 1024
    assert json.loads(summary.read_text())["attempt"]["telemetry"] == telemetry
    assert not raw.exists()


def test_native_capacity_telemetry_survives_failed_capture(tmp_path, observation_guests):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:] + ["--max-events", "1"]
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "window_overflow" and not plan["slots"], plan
    attempt = plan["collection"]["cases"][0]["attempts"][0]
    telemetry = attempt["telemetry"]
    assert telemetry["status"] == "complete"
    refusal, = [row for row in telemetry["records"] if row["kind"] == "refusal"]
    assert refusal["reason"] == "window_overflow"
    assert refusal["event_count"] > refusal["event_limit"] == 1
    summary = tmp_path / "plan/traces/0000-085.summary.json"
    assert summary.stat().st_size < 16 * 1024
    assert json.loads(summary.read_text())["attempt"]["telemetry"] == telemetry
    assert not summary.with_name("0000-085.jsonl").exists()


def test_timeout_summary_preserves_only_flushed_telemetry(
        tmp_path, observation_guests, monkeypatch, telemetry_records):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    command += ["--crash-input", str(tmp_path / "crash"), "--case-timeout", "2"]
    execute = planner._run_worker
    prefix_records = telemetry_records[:3]

    def worker(command, scratch, environment, timeout, prefix):
        if prefix.name == "0000-085":
            diagnostic = Path(environment["BINRADAR_OBS_DIAGNOSTICS_FILE"])
            diagnostic.write_text("".join(json.dumps(row) + "\n" for row in prefix_records)
                                  + '{"schema_version":1,"kind":"finding_admitted"')
            raise subprocess.TimeoutExpired(command, timeout)
        return execute(command, scratch, environment, timeout, prefix)

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok" and plan["corpus_counts"]["completed"] == 2, plan
    attempt = plan["collection"]["cases"][0]["attempts"][0]
    assert attempt["status"] == "timeout"
    assert attempt["telemetry"]["status"] == "partial"
    assert attempt["telemetry"]["records"] == prefix_records
    summary = tmp_path / "plan/traces/0000-085.summary.json"
    assert json.loads(summary.read_text())["attempt"]["telemetry"] == attempt["telemetry"]
    assert summary.stat().st_size < 16 * 1024
    assert not (tmp_path / "plan/traces/0000-085.jsonl").exists()


@pytest.mark.parametrize("diagnostic", [b"invalid\n", b"x" * 8193])
def test_malformed_diagnostics_do_not_replace_analysis_evidence(
        tmp_path, observation_guests, monkeypatch, diagnostic):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        result = execute(command, scratch, environment, timeout, prefix)
        if prefix.name == "0000-085":
            (scratch / "diagnostics.jsonl").write_bytes(diagnostic)
        return result

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok" and plan["slots"], plan
    assert plan["collection"]["cases"][0]["attempts"][0]["telemetry"]["status"] == "invalid"


def test_trace_decoder_preserves_uint64_and_rejects_non_json_values(tmp_path):
    path = tmp_path / "trace.jsonl"
    header = b'{"kind":"header","schema_version":2}\n'
    end = b'{"kind":"end","status":"ok"}\n'
    path.write_bytes(header + b'{"kind":"patch","regs":[18446744073709551615]}\n' + end)
    assert _read_trace(path, 1024)[0][1]["regs"] == [2**64 - 1]
    for bad in (b'NaN', b'Infinity', b'"\xff"'):
        path.write_bytes(header + b'{"kind":"patch","pc":' + bad + b'}\n' + end)
        with pytest.raises(AnalysisError, match="corrupt"):
            _read_trace(path, 1024)


@pytest.mark.parametrize("encoding", ["plain", "gzip", "members"])
def test_trace_reader_accepts_bounded_plain_and_gzip_members(tmp_path, encoding):
    import gzip

    rows = [{"kind": "header", "schema_version": 2, "architecture": {"name": "x86_64"}},
            {"kind": "patch", "pc": 0x401000}, {"kind": "end", "status": "ok"}]
    lines = [(json.dumps(row) + "\n").encode() for row in rows]
    payload = b"".join(lines)
    if encoding == "gzip":
        payload = gzip.compress(payload)
    elif encoding == "members":
        payload = b"".join(gzip.compress(line) for line in lines)
    trace = tmp_path / "trace.jsonl"
    trace.write_bytes(payload)
    records, remaining = _read_trace(trace, len(payload))
    assert records == rows and remaining == 0
    with pytest.raises(AnalysisError, match="compressed byte budget"):
        _read_trace(trace, len(payload) - 1)


@pytest.mark.parametrize("encoding", ["plain", "gzip"])
@pytest.mark.parametrize("operation", ["open", "payload"])
def test_trace_reader_preserves_storage_errors(tmp_path, monkeypatch, encoding, operation):
    import errno
    import gzip
    import io

    payload = b'{"kind":"header","schema_version":2}\n{"kind":"end","status":"ok"}\n'
    if encoding == "gzip":
        payload = gzip.compress(payload)
    trace = tmp_path / "trace.jsonl"
    trace.write_bytes(payload)
    failure = OSError(errno.EIO, "injected trace storage failure")

    class FailedTrace(io.BytesIO):
        reads = 0

        def read(self, *args):
            self.reads += 1
            if self.reads > 1:  # Permit sniffing; fail inside gzip decoding.
                raise failure
            return super().read(*args)

        def readline(self, *args):
            raise failure  # Plain-text payload reads bypass read().

    original_open = Path.open

    def opened(path, *args, **kwargs):
        if path == trace:
            if operation == "open":
                raise failure
            return FailedTrace(payload)
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", opened)
    with pytest.raises(OSError) as raised:
        _read_trace(trace, len(payload))
    assert raised.value is failure


@pytest.mark.parametrize("phase", ["primary", "partner", "reload"])
def test_trace_storage_error_invalidates_complete_pairs(
        tmp_path, observation_guests, monkeypatch, phase):
    import errno
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:] + ["--workers", "1"]
    traces = tmp_path / "plan/traces"
    failed_path = traces / "0001-085.jsonl" if phase == "reload" else None
    execute, original_open = planner._run_worker, Path.open
    failures = []

    def worker(command, scratch, environment, timeout, prefix):
        nonlocal failed_path
        result = execute(command, scratch, environment, timeout, prefix)
        seed = "170" if phase == "partner" else "085"
        if phase != "reload" and prefix.name == f"0001-{seed}":
            failed_path = scratch / "trace.jsonl"
        return result

    def opened(path, *args, **kwargs):
        if path == failed_path:
            failures.append(path)
            raise OSError(errno.EIO, "injected trace storage failure", str(path))
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(planner, "_run_worker", worker)
    monkeypatch.setattr(Path, "open", opened)
    assert planner.main(command) == 1
    assert failures
    assert all((traces / f"0000-{seed}.jsonl").is_file() for seed in ("085", "170"))
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "execution_error" and not plan["slots"], plan
    assert plan["collection"]["status"] == "failed"
    assert plan["diagnostics"][-1]["reason"] == "OSError"
    assert "injected trace storage failure" in plan["diagnostics"][-1]["detail"]


@pytest.mark.parametrize("damage", ["truncated", "crc", "deflate", "trailing", "record"])
def test_trace_reader_rejects_corrupt_or_truncated_gzip(tmp_path, damage):
    import gzip

    raw = b'{"kind":"header","schema_version":2}\n{"kind":"end","status":"ok"}\n'
    payload = gzip.compress(raw)
    if damage == "truncated":
        payload = payload[:-1]
    elif damage == "crc":
        payload = payload[:-8] + bytes([payload[-8] ^ 1]) + payload[-7:]
    elif damage == "deflate":
        payload = payload[:10] + b"\xff" * 16 + payload[-8:]
    elif damage == "trailing":
        payload += b"invalid trailing member"
    else:
        payload = gzip.compress(raw.rstrip(b"\n"))
    trace = tmp_path / "trace.jsonl"
    trace.write_bytes(payload)
    with pytest.raises(AnalysisError, match="corrupt|truncated"):
        _read_trace(trace, len(payload))


@pytest.mark.parametrize("members", [False, True])
def test_trace_reader_bounds_decompressed_bytes_across_members(tmp_path, monkeypatch, members):
    import gzip
    from binradar import plan_observations as planner

    header = b'{"kind":"header","schema_version":2}\n'
    rest = (json.dumps({"kind": "def", "data": "x" * 2048}) + "\n").encode()
    rest += b'{"kind":"end","status":"ok"}\n'
    trace = tmp_path / "trace.jsonl"
    trace.write_bytes(gzip.compress(header) + gzip.compress(rest) if members else gzip.compress(header + rest))
    monkeypatch.setattr(planner, "_MAX_DECOMPRESSED_TRACE_BYTES", 256)
    with pytest.raises(AnalysisError, match="decompressed byte budget"):
        _read_trace(trace, trace.stat().st_size)


@pytest.mark.parametrize("reload", [False, True])
def test_configured_decompressed_limit_bounds_read_and_reload(tmp_path, monkeypatch, reload):
    import gzip
    from binradar import plan_observations as planner

    payload = (b'{"kind":"header","schema_version":2}\n'
               b'{"kind":"patch","pc":4096,"padding":"' + b'x' * 1024 + b'"}\n'
               b'{"kind":"end","status":"ok"}\n')
    path = tmp_path / "trace.jsonl"
    size = path.write_bytes(gzip.compress(payload))

    def read(limit):
        if reload:
            return planner._records_loader(
                path, size, result=0, patch_location=4096, target_pc=4097, outcome="normal",
                stability_only=False, excluded_global_ranges=[], max_decompressed_bytes=limit)()
        return _read_trace(path, size, max_decompressed_bytes=limit)[0]

    monkeypatch.setattr(planner, "_MAX_DECOMPRESSED_TRACE_BYTES", 64)
    assert read(len(payload))[1]["pc"] == 4096
    monkeypatch.setattr(planner, "_MAX_DECOMPRESSED_TRACE_BYTES", len(payload) * 2)
    with pytest.raises(AnalysisError, match="decompressed byte budget"):
        read(len(payload) - 1)


def test_pair_leases_account_private_buffers_and_preserve_admitted_partner(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    from binradar import plan_observations as planner

    monkeypatch.setattr(planner, "_MAX_TRACE_BYTES", 1024 * 1024)
    budget = planner._TraceBudget([tmp_path / "a", tmp_path / "b"])
    ready = threading.Barrier(2)
    failed = threading.Event()
    observed = {}

    def successful_pair():
        lease = budget.acquire()
        assert lease is not None
        ready.wait(timeout=2)
        assert failed.wait(2)
        source = tmp_path / "primary"
        source.write_bytes(b"primary")
        lease.retain(source, tmp_path / "primary.jsonl", lease.primary)
        partner = tmp_path / "partner"
        partner.write_bytes(b"snapshot")
        assert lease.partner >= 32 * 1024
        lease.retain(partner, tmp_path / "partner.jsonl", lease.partner)
        lease.close(complete=True)

    def failed_primary():
        lease = budget.acquire()
        assert lease is not None
        ready.wait(timeout=2)
        try:
            assert budget.reserved == budget.limit and budget.retained == 0
            assert budget.acquire() is None  # Invisible buffers own all capacity.
            raw = tmp_path / "failed.jsonl"
            raw.write_bytes(b"x" * lease.primary)
            planner._discard_trace(raw, {"detail": "window_overflow"})
            observed["summary"] = raw.with_suffix(".summary.json")
        finally:
            lease.close()
            failed.set()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(successful_pair), pool.submit(failed_primary)]
        for future in futures:
            future.result(timeout=3)
    assert budget.reserved == 0 and budget.retained == len(b"primarysnapshot")
    assert (tmp_path / "primary.jsonl").read_bytes() == b"primary"
    assert (tmp_path / "partner.jsonl").read_bytes() == b"snapshot"
    assert not (tmp_path / "failed.jsonl").exists()
    assert observed["summary"].stat().st_size < 16 * 1024
    retry = budget.acquire()
    assert retry is not None  # A failed primary did not poison later admission.
    retry.close()


def test_failed_partner_releases_primary_retention_and_diagnostic_is_bounded(tmp_path, monkeypatch):
    from binradar import plan_observations as planner

    monkeypatch.setattr(planner, "_MAX_TRACE_BYTES", 512 * 1024)
    budget = planner._TraceBudget([tmp_path])
    lease = budget.acquire()
    source, primary = tmp_path / "source", tmp_path / "primary.jsonl"
    source.write_bytes(b"useful primary")
    lease.retain(source, primary, lease.primary)
    assert budget.retained == primary.stat().st_size
    planner._discard_trace(primary, {"detail": "timeout"},
                           [{"kind": "header", "schema_version": 2},
                            {"kind": "unknown", "detail": "x" * 20000}])
    lease.close()
    assert budget.retained == budget.reserved == 0 and not primary.exists()
    summary = primary.with_suffix(".summary.json")
    assert summary.stat().st_size < 16 * 1024
    assert json.loads(summary.read_text())["records"][0]["kind"] == "header"


@pytest.mark.parametrize("result", [-6, 134])
def test_exact_target_finding_precedes_validated_terminal_signal(result):
    from binradar.plan_observations import _replay_fault

    target = {"kind": "fault", "pc": 0x401020, "fault_kind": "heap-oob", "regs": [], "mem": []}
    terminal = {"kind": "terminal_signal", "pc": 0x401030, "actual_pc": 0x401030,
                "fault_kind": "signal-6"}
    records = [{"kind": "patch", "pc": 0x401010}, target, terminal]
    assert _replay_fault(records, result, 0x401010, 0x401020) is target
    assert _replay_fault(records, result, 0x401010, 0x401040) is terminal
    with pytest.raises(AnalysisError, match="outcome disagree"):
        _replay_fault(records, 0, 0x401010, 0x401020)


def test_concurrent_primary_capacity_failure_does_not_cancel_target_partner(
        tmp_path, observation_guests, monkeypatch):
    import threading
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    command += ["--workers", "4", "--crash-input", str(tmp_path / "crash"),
                "--normal-input", str(tmp_path / "normal")]
    monkeypatch.setattr(planner, "_MAX_TRACE_BYTES", 1024 * 1024)
    execute = planner._run_worker
    partner_started, primary_failed = threading.Event(), threading.Event()

    def worker(command, scratch, environment, timeout, prefix):
        if prefix.name == "0000-170":
            partner_started.set()
            assert primary_failed.wait(2)
        if prefix.name == "0001-085":
            assert partner_started.wait(2)
            ceiling = int(environment["BINRADAR_OBS_MAX_TRACE_BYTES"])
            (scratch / "trace.jsonl").write_bytes(b"x" * (ceiling + 1))
            primary_failed.set()
            return 0
        return execute(command, scratch, environment, timeout, prefix)

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok" and plan["corpus_counts"]["completed"] == 3, plan
    assert plan["collection"]["cases"][0]["status"] == "complete"
    assert plan["collection"]["cases"][1]["status"] == "excluded"
    assert (tmp_path / "plan/traces/0000-170.jsonl").is_file()
    assert not (tmp_path / "plan/traces/0001-085.jsonl").exists()
    assert (tmp_path / "plan/traces/0001-085.summary.json").stat().st_size < 16 * 1024


def test_changed_retained_trace_is_invocation_failure_not_case_rejection(
        tmp_path, observation_guests, monkeypatch):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    analyze = planner.plan_observations

    def changed(runs, **kwargs):
        target = tmp_path / "plan/traces/0000-085.jsonl"
        target.write_bytes(b"changed retained capture")
        return analyze(runs, **kwargs)

    monkeypatch.setattr(planner, "plan_observations", changed)
    assert planner.main(command) == 1
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "execution_error" and not plan["slots"], plan
    assert "retained analysis trace changed" in plan["diagnostics"][-1]["detail"]


def test_collection_drops_decoded_events_before_analyzing_complete_pairs(
        tmp_path, observation_guests, monkeypatch):
    import weakref
    from binradar import plan_observations as planner

    class DecodedRecords(list):
        pass

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    command += ["--workers", "1", "--crash-input", str(tmp_path / "crash"),
                "--normal-input", str(tmp_path / "normal")]
    read_trace, analyze = planner._read_trace, planner.plan_observations
    decoded = []

    def tracked(path, remaining):
        records, remaining = read_trace(path, remaining)
        tracked_records = DecodedRecords(records)
        decoded.append(weakref.ref(tracked_records))
        return tracked_records, remaining

    def bounded(runs, **kwargs):
        # Complete evidence remains analyzable without retaining every decoded
        # event stream from the corpus throughout native collection.
        assert not any(ref() for ref in decoded)
        result = analyze(runs, **kwargs)
        assert result["slots"]
        return result

    monkeypatch.setattr(planner, "_read_trace", tracked)
    monkeypatch.setattr(planner, "plan_observations", bounded)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok" and plan["corpus_counts"]["completed"] == 4, plan


def test_representative_supplied_target_survives_later_unrelated_signal(
        tmp_path, observation_guests, monkeypatch):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    command = _command(tmp_path, guest, symbols)[3:]
    execute = planner._run_worker

    def worker(command, scratch, environment, timeout, prefix):
        assert environment["BINRADAR_OBS_FAULT_PC"] == hex(symbols["fault_site"])
        result = execute(command, scratch, environment, timeout, prefix)
        if (scratch / "input").read_bytes() == b"\0":
            trace = scratch / "trace.jsonl"
            rows = _trace_records(trace)
            fault = next(row for row in rows if row["kind"] == "fault")
            fault["fault_kind"] = "heap-oob"
            rows.insert(-1, {"kind": "terminal_signal", "pc": symbols["patch_site"],
                             "fault_kind": "signal-8"})
            trace.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return result

    monkeypatch.setattr(planner, "_run_worker", worker)
    assert planner.main(command) == 0
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert plan["analysis_status"] == "ok" and plan["native_fault_reference"] == hex(symbols["fault_site"])
    assert plan["corpus_counts"]["completed"] == 2
    probe = plan["collection"]["representative_probe"]
    assert probe["terminal_signal"] == {"pc": symbols["patch_site"], "fault_kind": "signal-8"}
    assert not any(row["code"] == "native_fault_reference_mismatch" for row in plan["diagnostics"])


def _assert_invalid_observation_options(tmp_path, *options):
    from binradar.plan_observations import main

    output = tmp_path / "plan"
    with pytest.raises(SystemExit) as error:
        main(["--binary", "unused", "--patch-location", "0x401000", "--fault-reference", "0x401010",
              "--crash-input", "unused", "--normal-input", "unused", "--output-dir", str(output), *options])
    assert error.value.code == 2
    assert not output.exists()


@pytest.mark.parametrize("seconds", ["0", "-1", "nan", "inf", "3601"])
def test_cli_rejects_invalid_total_budget(tmp_path, seconds):
    _assert_invalid_observation_options(tmp_path, "--timeout", seconds)


@pytest.mark.parametrize("directory", [False, True])
def test_cli_requires_existing_config_file(tmp_path, directory):
    path = tmp_path / "config.env"
    if directory:
        path.mkdir()
    _assert_invalid_observation_options(tmp_path, "--config", str(path))


_NATIVE_LIMITS = ("max_events", "max_objects", "max_shadow_bytes")
_TRACE_LIMITS = ("total_trace_bytes", "max_decompressed_trace_bytes")


@pytest.mark.parametrize("source", ["config", "cli"])
@pytest.mark.parametrize("field,value", [
    *(("case_timeout", value) for value in ("", "nan", "inf", "0", "-1")),
    *((field, value) for field in _NATIVE_LIMITS + _TRACE_LIMITS
      for value in ("", "0", "-1", "1.5", "0x10")),
    *((field, "2147483648") for field in _NATIVE_LIMITS),
    *((field, str(64 * 1024**3 + 1)) for field in _TRACE_LIMITS),
    ("total_trace_bytes", "32767"),
])
def test_invalid_observation_limits_fail_before_output(tmp_path, source, field, value):
    if source == "config":
        config = tmp_path / "config.env"
        config.write_text(f'BINRADAR_OBS_{field.upper()}="{value}"\n')
        _assert_invalid_observation_options(tmp_path, "--config", str(config))
    else:
        _assert_invalid_observation_options(tmp_path, "--" + field.replace("_", "-"), value)


@pytest.mark.parametrize("field", _NATIVE_LIMITS + _TRACE_LIMITS)
def test_config_integer_limits_require_unsigned_decimal(tmp_path, field):
    config = tmp_path / "config.env"
    config.write_text(f"BINRADAR_OBS_{field.upper()}=+10\n")
    _assert_invalid_observation_options(tmp_path, "--config", str(config))


@pytest.fixture
def synthetic_collection(tmp_path, monkeypatch):
    """Exercise host admission and cleanup without executing a native subject."""
    from elftools.elf.elffile import ELFFile
    from binradar import observation_plan, plan_observations as planner

    binary = Path(sys.executable).resolve()
    with binary.open("rb") as stream:
        entry = ELFFile(stream).header["e_entry"]
    symbols = {"patch_site": entry, "fault_site": entry + 1}
    execute = planner._run_worker
    budgets, admitted, analyzed = [], [], []
    trace_budget = planner._TraceBudget

    class TrackedBudget(trace_budget):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            budgets.append(self)

    def analyze(runs, **kwargs):
        analyzed.append(kwargs)
        for run in runs:
            assert run["records_loader"]()[-1]["status"] == "ok"
            admitted.append((run["case_id"], run["perturb"]))
        result = {"analysis_status": "ok", "slots": [], "diagnostics": [],
                  "analysis_completeness": "complete", "discovery_complete": True}
        kwargs["checkpoint"](result)
        return result

    monkeypatch.setattr(paths, "TRACER_BIN", str(binary))
    monkeypatch.setattr(paths, "find_models_command", lambda *args, **kwargs: ["models"])
    monkeypatch.setattr(observation_plan, "_allocator_routes", lambda *args, **kwargs: ([], []))
    monkeypatch.setattr(planner, "plan_observations", analyze)
    monkeypatch.setattr(planner, "_TraceBudget", TrackedBudget)
    monkeypatch.setattr(planner, "_MAX_TRACE_BYTES", 1024 * 1024)

    def run(hook, *, workers=2, case_timeout=None, timeout=3, extra=0, probe=None, concrete=False,
            require_stability=True, extra_args=()):
        command = _command(tmp_path, binary, symbols, require_stability=require_stability)[3:]
        if timeout is None:
            del command[-2:]
        else:
            command[-1] = str(timeout)
        command += ["--workers", str(workers)]
        if case_timeout is not None:
            command += ["--case-timeout", str(case_timeout)]
        command += list(extra_args)
        if "--frozen-view" in extra_args:
            index = command.index("--fault-reference")
            del command[index:index + 2]
            for option in ('--crash-input', '--normal-input'):
                index = command.index(option)
                del command[index:index + 2]
        elif isinstance(concrete, _ConcretePlanningProducer):
            for option in ("--crash-input", "--normal-input"):
                index = command.index(option)
                del command[index:index + 2]
            command += ["--concrete-run", str(concrete.run), "--stream"]
        elif concrete:
            from binradar import binradar_verifier as verifier

            corpus = tmp_path / "corpus"
            (corpus / "minimized").mkdir(parents=True)
            rows = ["[minimizer] [baseline] [version 1] [baseline original]\n"]
            for index in range(2 * (extra + 1)):
                crash = index % 2 == 0
                source = corpus / "minimized" / str(index)
                source.write_bytes(b"\0" if crash else b"\1")
                observation = verifier.BinRadarProbeResult(
                    entry, entry, [], "crash" if crash else "ok", 1, 1,
                    symbols["fault_site"] if crash else 0, [],
                    concrete_oracle=verifier.CONCRETE_ORACLE, concrete_fault_valid=crash,
                    concrete_fault_source="native" if crash else "unavailable")
                rows.append(f"[testcase] [original-result] [id {index}] [file {index}] "
                            f"[input-sha256 {planner._sha256(source)}] {observation.serialize()} [time 0]\n")
            (corpus / "minimizer.sbsv").write_text("".join(rows) + "[minimizer] [done]\n")
            (corpus / "original-identity.json").write_text(json.dumps({
                "schema_version": 1, "kind": "original-only-minimizer", "binary": str(binary),
                "original_sha256": planner._sha256(binary), "patch_location": hex(entry),
                "invocation": ["@@"],
                "poc": {"path": "representative", "sha256": planner._sha256(corpus / "minimized/0")}}))
            for option in ("--crash-input", "--normal-input"):
                index = command.index(option)
                del command[index:index + 2]
            command += ["--concrete-run", str(corpus)]
        else:
            for _ in range(extra):
                command += ["--crash-input", str(tmp_path / "crash"),
                            "--normal-input", str(tmp_path / "normal")]

        def worker(command, scratch, environment, allowance, prefix):
            if "BINRADAR_OBS_MODE" not in environment:
                (scratch / "plt_info.txt").write_text("")
                return 0

            def publish():
                records = [{"kind": "header", "schema_version": 2},
                           {"kind": "patch", "pc": symbols["patch_site"], "hit_id": 0}]
                if (scratch / command[-1]).read_bytes() == b"\0":
                    records.append({"kind": "fault", "pc": symbols["fault_site"], "hit_id": 0,
                                    "fault_kind": "heap-oob", "regs": [], "mem": []})
                records.append({"kind": "end", "status": "ok"})
                (scratch / "trace.jsonl").write_text("".join(json.dumps(row) + "\n" for row in records))
                return 0

            if environment["BINRADAR_OBS_MODE"] == "oracle":
                return publish() if probe is None else probe(scratch, environment, allowance, prefix, publish)
            return hook(scratch, environment, allowance, prefix, publish)

        monkeypatch.setattr(planner, "_run_worker", worker)
        status = planner.main(command)
        plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
        if budgets:
            budget, = budgets
            assert budget.reserved == 0
            assert budget.retained == sum(path.stat().st_size for path in (tmp_path / "plan/traces").glob("*.jsonl"))
        else:
            assert status != 0
        return status, plan, admitted

    run.budgets, run.analyzed = budgets, analyzed
    run.binary, run.symbols = binary, symbols
    return run, execute


@pytest.mark.parametrize("workers,overrides", [
    (1, {}), (4, {}), (2, {"max_events": 23, "case_timeout": 0.75}),
    (2, {"case_timeout": 1.25, "max_events": 42, "max_objects": 17, "max_shadow_bytes": 8192,
         "total_trace_bytes": 4_000_000, "max_decompressed_trace_bytes": 2048}),
])
def test_collection_uses_config_and_explicit_overrides(
        tmp_path, synthetic_collection, monkeypatch, workers, overrides):
    from binradar import plan_observations as planner

    run, _ = synthetic_collection
    config = tmp_path / "config.env"
    config.write_text('''# Subject settings are not planner defaults.
POC_INPUT="other input"
BINARY=elsewhere
GUIX_SPEC='other package'
BINRADAR_QEMU_EXEC_TIMEOUT=99
BINRADAR_AFL_EXEC_TIMEOUT=77

BINRADAR_OBS_CASE_TIMEOUT="1.5"
BINRADAR_OBS_MAX_EVENTS='2000001'
BINRADAR_OBS_MAX_OBJECTS=100000
BINRADAR_OBS_MAX_SHADOW_BYTES=16777216
BINRADAR_OBS_TOTAL_TRACE_BYTES="2147483648"
BINRADAR_OBS_MAX_DECOMPRESSED_TRACE_BYTES=4096
''')
    limits = {"max_events": 2_000_001, "max_objects": 100_000, "max_shadow_bytes": 16_777_216,
              "total_trace_bytes": 1 << 31, "max_decompressed_trace_bytes": 4096, **overrides}
    timeout = limits.pop("case_timeout", 1.5)
    args = ["--config", str(config)]
    for field, value in overrides.items():
        args.extend(["--" + field.replace("_", "-"), str(value)])
    # Every trace exceeds this default, including those reloaded by the analyzer.
    monkeypatch.setattr(planner, "_MAX_DECOMPRESSED_TRACE_BYTES", 64)
    ceiling = min(2_147_483_647, limits["total_trace_bytes"] // workers)

    def worker(scratch, environment, allowance, prefix, publish):
        assert 0 < allowance <= timeout
        for field in _NATIVE_LIMITS:
            assert environment["BINRADAR_OBS_" + field.upper()] == str(limits[field])
        trace_limit = environment["BINRADAR_OBS_MAX_TRACE_BYTES"]
        solo_ceiling = min(2_147_483_647, limits["total_trace_bytes"])
        expected_ceiling = solo_ceiling if environment["BINRADAR_OBS_MODE"] == "oracle" else ceiling
        assert len(trace_limit) == 10 and trace_limit.isdecimal() and 0 < int(trace_limit) <= expected_ceiling
        if environment["BINRADAR_OBS_MODE"] == "oracle":
            assert trace_limit == f"{solo_ceiling:010d}"
        return publish()

    status, plan, admitted = run(worker, probe=worker, workers=workers, extra=1,
                                 require_stability=False, extra_args=args)
    assert status == 0 and len(admitted) == 4, plan
    collection = plan["collection"]
    assert collection["config"] == str(config)
    assert collection["case_timeout_seconds"] == collection["first_pass_seconds"] == timeout
    assert {key: collection[key] for key in limits} == limits
    assert run.budgets[0].limit == limits["total_trace_bytes"]
    analysis, = run.analyzed
    assert analysis["max_events"] == limits["max_events"]
    assert analysis["max_objects"] == limits["max_objects"]


def test_config_case_timeout_disables_paired_retry(tmp_path, synthetic_collection):
    run, _ = synthetic_collection
    config = tmp_path / "config.env"
    config.write_text("BINRADAR_OBS_CASE_TIMEOUT=1.5\n")

    def worker(scratch, environment, allowance, prefix, publish):
        assert 0 < allowance <= 1.5
        if environment["BINRADAR_OBS_MODE"] == "full":
            raise subprocess.TimeoutExpired("target", allowance)
        return publish()

    status, plan, _ = run(worker, probe=worker, extra_args=["--config", str(config)])
    collection = plan["collection"]
    assert status == 0 and collection["retry_pass_seconds"] is None
    target, normal = collection["cases"]
    assert target["reason"] == "timeout" and normal["status"] == "complete"
    assert [attempt["pass"] for attempt in target["attempts"]] == [1, 1]


def test_config_decompressed_limit_excludes_oversized_case(tmp_path, synthetic_collection):
    import gzip

    run, _ = synthetic_collection
    config = tmp_path / "config.env"
    config.write_text("BINRADAR_OBS_MAX_DECOMPRESSED_TRACE_BYTES=1024\n")

    def worker(scratch, environment, allowance, prefix, publish):
        result = publish()
        if environment["BINRADAR_OBS_MODE"] == "snapshot":
            path = scratch / "trace.jsonl"
            path.write_bytes(gzip.compress(b" " * 1024 + path.read_bytes()))
        return result

    status, plan, admitted = run(worker, require_stability=False, extra_args=["--config", str(config)])
    assert status == 0 and admitted == [("target_crash:0", 85)]
    normal = plan["collection"]["cases"][1]
    assert normal["status"] == "excluded" and "decompressed byte budget" in normal["attempts"][0]["detail"]


def test_config_trace_exhaustion_reports_collection_limit(tmp_path, synthetic_collection):
    run, _ = synthetic_collection
    config = tmp_path / "config.env"
    config.write_text("BINRADAR_OBS_TOTAL_TRACE_BYTES=32768\n")

    def probe(scratch, environment, allowance, prefix, publish):
        assert environment["BINRADAR_OBS_MAX_TRACE_BYTES"] == "0000032768"
        return publish()  # Retaining the probe leaves less than one minimum lease.

    status, plan, admitted = run(probe, probe=probe, workers=1, require_stability=False,
                                 extra_args=["--config", str(config)])
    assert status == 0 and not admitted
    diagnostic, = [row for row in plan["diagnostics"] if row["code"] == "collection_trace_capacity_exhausted"]
    assert diagnostic["limit_bytes"] == run.budgets[0].limit == 32768
    assert diagnostic["retained_bytes"] > 0


@pytest.mark.parametrize("later_target", [False, True])
def test_no_complete_target_ignores_normal_capture_failure(synthetic_collection, later_target):
    run, _ = synthetic_collection

    def worker(scratch, environment, allowance, prefix, publish):
        if prefix.name == "0000-085":
            raise subprocess.TimeoutExpired("first target", allowance)
        failure = ("window_overflow" if environment["BINRADAR_OBS_MODE"] == "full"
                   else "object-metadata-capacity")
        (scratch / "trace.jsonl").write_text(
            '{"kind":"header","schema_version":2}\n' + json.dumps({"kind": "end", "status": failure}) + "\n")
        return 0

    status, plan, admitted = run(worker, workers=1, require_stability=False, extra=int(later_target))
    assert status == 0 and not admitted
    cases = plan["collection"]["cases"]
    assert cases[0]["reason"] == "timeout" and "capture_status" not in cases[0]["attempts"][0]
    assert cases[1]["attempts"][0]["capture_status"] == "object-metadata-capacity"
    if later_target:
        assert cases[2]["attempts"][0]["capture_status"] == "window_overflow"
    assert plan["analysis_status"] == ("window_overflow" if later_target else "missing_target_crash")


@pytest.mark.parametrize('defect', ['none', 'missing', 'different', 'signal', 'incomplete'])
def test_default_retains_only_complete_exact_finding_after_timeout(synthetic_collection, defect):
    run, _ = synthetic_collection
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append((prefix.name, environment['MALLOC_PERTURB_']))
        result = publish()
        if prefix.name == '0000-085':
            path = scratch / 'trace.jsonl'
            records = _trace_records(path)
            if defect == 'missing':
                records = [row for row in records if row['kind'] != 'fault']
            elif defect == 'different':
                records[-2]['pc'] += 1
            elif defect == 'signal':
                records[-2]['fault_kind'] = 'signal-8'
            elif defect == 'incomplete':
                records.pop()
            path.write_text(''.join(json.dumps(row) + '\n' for row in records))
            raise subprocess.TimeoutExpired('collection deadline after finding', allowance)
        return result

    status, plan, admitted = run(worker, require_stability=False)
    assert status == 0
    case = plan['collection']['cases'][0]
    assert all(seed == '85' for _, seed in launches)
    assert not any('retry' in name for name, _ in launches)
    if defect == 'none':
        assert case['status'] == 'partial' and case['reason'] == 'post_finding_timeout'
        assert case['attempts'][0]['process_outcome'] == 'unavailable'
        assert ('target_crash:0', 85) in admitted
    else:
        assert case['status'] == 'excluded'
        assert ('target_crash:0', 85) not in admitted


@pytest.mark.parametrize("workers", [1, 2, 3, 4])
def test_paired_scheduler_starts_mates_within_worker_ceiling_and_publishes_in_order(
        tmp_path, synthetic_collection, workers):
    import threading
    import time

    run, _ = synthetic_collection
    barriers = {f"{index:04d}": threading.Barrier(2) for index in (0, 2)} if workers > 1 else {}
    lock = threading.Lock()
    active, peak, launches = 0, 0, []

    def worker(scratch, environment, allowance, prefix, publish):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
            launches.append(prefix.name)
        try:
            barrier = barriers.get(prefix.name[:4])
            if barrier is not None:
                barrier.wait(timeout=1)
            # The stability snapshot finishes ahead of a long primary tail.
            if environment["MALLOC_PERTURB_"] == "85":
                time.sleep(.03)
            return publish()
        finally:
            with lock:
                active -= 1

    status, plan, admitted = run(worker, workers=workers, extra=1)
    expected = [(case, seed) for case in ("target_crash:0", "normal:0", "target_crash:1", "normal:1")
                for seed in (85, 170)]
    assert status == 0 and plan["corpus_counts"]["completed"] == 4, plan
    assert admitted == expected
    assert peak <= workers and peak >= min(workers, 2)
    for case in plan["collection"]["cases"]:
        assert case["status"] == "complete"
        assert [attempt["perturb"] for attempt in case["attempts"]] == [85, 170]
        primary, partner = case["attempts"]
        if workers > 1 and case["outcome"] == "target_crash":
            assert partner["started_seconds"] < primary["started_seconds"] + primary["elapsed_seconds"]
        else:
            assert partner["started_seconds"] >= primary["started_seconds"] + primary["elapsed_seconds"]


@pytest.mark.parametrize("workers", [1, 2])
def test_case_timeout_bounds_complete_pair_without_seed_budget_restart(
        tmp_path, synthetic_collection, workers):
    import time

    run, execute = synthetic_collection
    allowances = {}

    def worker(scratch, environment, allowance, prefix, publish):
        allowances[prefix.name] = allowance
        if environment["MALLOC_PERTURB_"] == "85":
            time.sleep(.08)
            return publish()
        return execute([sys.executable, "-c", "import time; time.sleep(10)"],
                       scratch, environment, allowance, prefix)

    started = time.monotonic()
    status, plan, admitted = run(worker, workers=workers, case_timeout=.2)
    assert time.monotonic() - started < 1.2
    assert status == 0 and not admitted and plan["corpus_counts"]["completed"] == 0
    assert all(case["status"] == "excluded" for case in plan["collection"]["cases"])
    assert 0 < allowances["0000-170"] <= .2
    if workers == 1:
        assert allowances["0000-170"] < allowances["0000-085"] - .06
    else:
        assert allowances["0000-170"] > .12
    assert all(case["elapsed_seconds"] < .4 for case in plan["collection"]["cases"])
    assert all(attempt["pass"] == 1 for case in plan["collection"]["cases"] for attempt in case["attempts"])
    assert plan["collection"]["retry_pass_seconds"] is None
    assert not list((tmp_path / "plan/traces").glob("*-retry-*"))
    assert not (tmp_path / "plan/traces/0000-085.jsonl").exists()
    assert (tmp_path / "plan/traces/0000-085.summary.json").is_file()


def test_shared_collection_deadline_does_not_launch_late_pairs(tmp_path, synthetic_collection):
    import time

    run, execute = synthetic_collection
    launched = {}

    def worker(scratch, environment, allowance, prefix, publish):
        launched[prefix.name] = allowance
        return execute([sys.executable, "-c", "import time; time.sleep(10)"],
                       scratch, environment, allowance, prefix)

    started = time.monotonic()
    status, plan, admitted = run(worker, timeout=.5, extra=1)
    assert time.monotonic() - started < 1.2
    assert status == 0 and not admitted
    assert set(launched) == {"0000-085", "0000-170"}
    assert all(.15 < allowance < .375 for allowance in launched.values())
    assert plan["collection"]["status"] == "budget_exhausted"
    assert all(case["attempts"] == [] for case in plan["collection"]["cases"][1:])
    assert all(case["status"] == "excluded" for case in plan["collection"]["cases"])
    assert all(case["reason"] == "collection_budget_exhausted" for case in plan["collection"]["cases"])
    assert not list((tmp_path / "plan/traces").glob("000*.jsonl"))


@pytest.mark.parametrize("seed,defect", [(85, "incomplete"), (170, "incomplete"),
                                         (85, "timeout"), (170, "timeout"), (85, "fault_mismatch")])
def test_concurrent_failed_pair_discards_completed_mate_and_releases_lease(
        tmp_path, synthetic_collection, seed, defect):
    import threading

    run, _ = synthetic_collection
    mate_published = threading.Event()

    def worker(scratch, environment, allowance, prefix, publish):
        if not prefix.name.startswith("0000-"):
            return publish()
        if int(environment["MALLOC_PERTURB_"]) != seed:
            result = publish()
            mate_published.set()
            return result
        assert mate_published.wait(1)
        if defect == "timeout":
            raise subprocess.TimeoutExpired("synthetic replay", allowance)
        result = publish()
        path = scratch / "trace.jsonl"
        records = _trace_records(path)
        if defect == "incomplete":
            records[-1]["status"] = "window_overflow"
        else:
            next(row for row in records if row["kind"] == "fault")["pc"] += 16
        path.write_text("".join(json.dumps(row) + "\n" for row in records))
        return result

    status, plan, admitted = run(worker, extra=1, case_timeout=1)
    assert status == 0 and plan["corpus_counts"]["completed"] == 3, plan
    failed = plan["collection"]["cases"][0]
    assert failed["status"] == "excluded"
    assert failed["reason"] == {"timeout": "timeout", "incomplete": "window_overflow",
                                "fault_mismatch": "fault_reference_mismatch"}[defect]
    assert [attempt["perturb"] for attempt in failed["attempts"]] == [85, 170]
    failed_attempt, = [attempt for attempt in failed["attempts"] if attempt["perturb"] == seed]
    mate_attempt, = [attempt for attempt in failed["attempts"] if attempt["perturb"] != seed]
    assert failed_attempt["status"] in ("timeout", "unavailable")
    assert mate_attempt["status"] == "complete"
    assert all(case != "target_crash:0" for case, _ in admitted)
    for perturb in (85, 170):
        assert not (tmp_path / f"plan/traces/0000-{perturb:03d}.jsonl").exists()
        summary = tmp_path / f"plan/traces/0000-{perturb:03d}.summary.json"
        assert summary.stat().st_size < 16 * 1024
    mate = 170 if seed == 85 else 85
    summary = json.loads((tmp_path / f"plan/traces/0000-{mate:03d}.summary.json").read_text())
    assert summary["attempt"]["perturb"] == mate
    assert summary["attempt"]["status"] == "complete"
    assert summary["attempt"]["pair_status"] == "incomplete"


@pytest.mark.parametrize("defect", ["storage", "identity"])
def test_fatal_concurrent_partner_failure_reaps_primary_before_lease_rollback(
        tmp_path, synthetic_collection, defect):
    import errno
    import time

    run, execute = synthetic_collection
    pidfile = tmp_path / "active.pid"

    def worker(scratch, environment, allowance, prefix, publish):
        if prefix.name == "0000-085":
            code = ("import os,time; from pathlib import Path; "
                    f"p=Path({str(pidfile)!r}); p.with_suffix('.part').write_text(str(os.getpid())); "
                    "p.with_suffix('.part').replace(p); time.sleep(10)")
            return execute([sys.executable, "-c", code], scratch, environment, allowance, prefix)
        deadline = time.monotonic() + 1
        while not pidfile.exists() and time.monotonic() < deadline:
            time.sleep(.005)
        assert pidfile.exists()
        if defect == "storage":
            raise OSError(errno.EIO, "synthetic partner storage failure")
        result = publish()
        (scratch / "input").write_bytes(b"changed")
        return result

    status, plan, admitted = run(worker)
    assert status == 1 and not admitted and not plan["slots"], plan
    assert plan["analysis_status"] == "execution_error" and plan["collection"]["status"] == "failed"
    expected = "storage failure" if defect == "storage" else "guest modified original/input"
    assert expected in plan["diagnostics"][-1]["detail"]
    with pytest.raises(ProcessLookupError):
        os.kill(int(pidfile.read_text()), 0)
    assert not list((tmp_path / "plan/traces").glob("0000-*.jsonl"))
    assert not plan["collection"]["cases"][1]["attempts"]


def test_deadline_drain_does_not_hide_partner_storage_failure(synthetic_collection):
    import errno
    import time

    run, execute = synthetic_collection

    def worker(scratch, environment, allowance, prefix, publish):
        if environment["MALLOC_PERTURB_"] == "85":
            return execute([sys.executable, "-c", "import time; time.sleep(10)"],
                           scratch, environment, allowance, prefix)
        # Model an outstanding host I/O operation reporting its failure after
        # the main thread has already entered deadline cancellation/draining.
        time.sleep(.55)
        raise OSError(errno.EIO, "storage failure during deadline drain")

    started = time.monotonic()
    status, plan, admitted = run(worker, timeout=.5)
    assert time.monotonic() - started < 1.2
    assert status == 1 and not admitted
    assert plan["analysis_status"] == "execution_error"
    assert "storage failure during deadline drain" in plan["diagnostics"][-1]["detail"]


@pytest.mark.parametrize("seed", [85, 170])
@pytest.mark.parametrize("changed_file", [None, "original-identity.json", "minimizer.sbsv"])
def test_concrete_retry_preserves_source_identity(
        tmp_path, synthetic_collection, seed, changed_file):
    run, _ = synthetic_collection
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        if prefix.name == f"0000-{seed:03d}":
            raise subprocess.TimeoutExpired("synthetic first pass", allowance)
        if changed_file is not None and prefix.name == f"0000-retry-{seed:03d}":
            with (tmp_path / "corpus" / changed_file).open("a") as stream:
                stream.write("\n")
        return publish()

    status, plan, admitted = run(worker, concrete=True)
    recovered = plan["collection"]["cases"][0]
    kept = 170 if seed == 85 else 85
    assert recovered["status"] == "complete" and recovered["reused_seeds"] == [kept]
    assert recovered["retry_history"] == [{"pass": 1, "reason": "timeout"}]
    assert launches.count(f"0000-{kept:03d}") == 1
    assert f"0000-retry-{kept:03d}" not in launches
    assert launches.count(f"0000-retry-{seed:03d}") == 1
    kept_attempt, = [attempt for attempt in recovered["attempts"] if attempt["perturb"] == kept]
    assert kept_attempt["reused_in_pass"] == 2
    assert plan["corpus_counts"]["completed"] == 2
    if changed_file is None:
        from binradar.plan_observations import _concrete_source

        assert status == 0 and plan["analysis_status"] == "ok", plan
        assert plan["concrete_source"] == _concrete_source(tmp_path / "corpus")
        assert admitted == [(f"corpus:{case}", perturb) for case in (0, 1) for perturb in (85, 170)]
    else:
        assert status == 1 and plan["analysis_status"] == "execution_error", plan
        assert not admitted and not plan["slots"]
        assert "concrete producer changed during observation planning" in plan["diagnostics"][-1]["detail"]


@pytest.mark.parametrize("workers", [1, 2, 3, 4])
@pytest.mark.parametrize("seed", [85, 170])
def test_timeout_retry_recovers_only_after_all_fresh_pairs(
        tmp_path, synthetic_collection, monkeypatch, workers, seed):
    from binradar import plan_observations as planner

    run, _ = synthetic_collection
    monkeypatch.setattr(planner, "_FIRST_PASS_SECONDS", .1)
    monkeypatch.setattr(planner, "_RETRY_PASS_SECONDS", .3)
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        if prefix.name == f"0000-{seed:03d}":
            raise subprocess.TimeoutExpired("synthetic first pass", allowance)
        result = publish()
        if prefix.name.startswith("0000"):
            path = scratch / "trace.jsonl"
            records = _trace_records(path)
            for row in records:
                if row["kind"] in ("patch", "fault"):
                    row["hit_id"] = 10094
            path.write_text("".join(json.dumps(row) + "\n" for row in records))
        return result

    status, plan, admitted = run(worker, workers=workers, extra=1)
    assert status == 0 and plan["corpus_counts"]["completed"] == 4, plan
    assert len(admitted) == len(set(admitted)) == 8
    first_retry = next(index for index, name in enumerate(launches) if "-retry-" in name)
    assert not any("-retry-" not in name for name in launches[first_retry:])
    recovered = plan["collection"]["cases"][0]
    assert recovered["status"] == "complete" and "reason" not in recovered
    assert recovered["retry_history"] == [{"pass": 1, "reason": "timeout"}]
    kept = [] if workers == 1 and seed == 85 else [170 if seed == 85 else 85]
    assert recovered["reused_seeds"] == kept
    assert recovered["stability_alignment"] == {"status": "aligned", "hit_id": 10094}
    retry_seeds = [attempt["perturb"] for attempt in recovered["attempts"] if attempt["pass"] == 2]
    assert retry_seeds == [value for value in (85, 170) if value not in kept]
    retry_started = min(attempt["started_seconds"] for attempt in recovered["attempts"] if attempt["pass"] == 2)
    fresh_finished = max(attempt["started_seconds"] + attempt["elapsed_seconds"]
                         for case in plan["collection"]["cases"] for attempt in case["attempts"]
                         if attempt["pass"] == 1)
    assert retry_started >= fresh_finished
    assert all(0 < attempt["allowance_seconds"] <= .3 for attempt in recovered["attempts"] if attempt["pass"] == 2)
    assert recovered["elapsed_seconds"] >= sum(
        max(row["started_seconds"] + row["elapsed_seconds"] for row in recovered["attempts"] if row["pass"] == number)
        - min(row["started_seconds"] for row in recovered["attempts"] if row["pass"] == number)
        for number in (1, 2))
    assert plan.get("analysis_completeness") != "partial" and plan.get("discovery_complete") is not False
    assert (tmp_path / f"plan/traces/0000-{seed:03d}.summary.json").is_file()
    for value in kept:
        assert (tmp_path / f"plan/traces/0000-{value:03d}.jsonl").is_file()
        assert f"0000-retry-{value:03d}" not in launches
    for value in retry_seeds:
        assert (tmp_path / f"plan/traces/0000-retry-{value:03d}.jsonl").is_file()


@pytest.mark.parametrize("workers", [2, 3, 4])
def test_two_slow_normals_cannot_starve_pending_fast_targets(
        tmp_path, synthetic_collection, monkeypatch, workers):
    import threading
    import time
    from binradar import plan_observations as planner

    run, execute = synthetic_collection
    monkeypatch.setattr(planner, "_FIRST_PASS_SECONDS", .08)
    monkeypatch.setattr(planner, "_RETRY_PASS_SECONDS", .12)
    lock = threading.Lock()
    completed_targets = 0
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        nonlocal completed_targets
        with lock:
            launches.append(prefix.name)
        if (scratch / "input").read_bytes() == b"\0":
            if environment["MALLOC_PERTURB_"] == "85":
                time.sleep(.01)
                with lock:
                    completed_targets += 1
            return publish()
        if prefix.name[:4] in ("0001", "0003"):
            return execute([sys.executable, "-c", "import time; time.sleep(10)"],
                           scratch, environment, allowance, prefix)
        return publish()

    status, plan, admitted = run(worker, workers=workers, extra=3)
    assert status == 0 and completed_targets == 4, plan
    assert plan["corpus_counts"]["completed"] == 6
    assert all(case["status"] == "complete" for case in plan["collection"]["cases"]
               if case["outcome"] == "target_crash")
    assert all((f"target_crash:{index}", seed) in admitted for index in range(4) for seed in (85, 170))
    excluded = [case for case in plan["collection"]["cases"] if case["status"] == "excluded"]
    assert len(excluded) == 2 and all(case["reason"] == "timeout" for case in excluded)
    assert all([row["pass"] for row in case["retry_history"]] == [1, 2] for case in excluded)
    first_retry = next(index for index, name in enumerate(launches) if "-retry-" in name)
    assert all("-retry-" in name for name in launches[first_retry:])
    assert not any((tmp_path / f"plan/traces/{index:04d}-{seed:03d}.jsonl").exists()
                   for index in (1, 3) for seed in (85, 170))


@pytest.mark.parametrize("case_timeout", [None, .1])
def test_default_first_pass_does_not_cap_representative_oracle(
        synthetic_collection, monkeypatch, case_timeout):
    from binradar import plan_observations as planner

    run, _ = synthetic_collection
    monkeypatch.setattr(planner, "_FIRST_PASS_SECONDS", .1)
    allowances = []

    def probe(scratch, environment, allowance, prefix, publish):
        allowances.append(allowance)
        if case_timeout is None:
            assert allowance > 1
        else:
            assert 0 < allowance <= case_timeout
        return publish()

    status, plan, admitted = run(lambda scratch, environment, allowance, prefix, publish: publish(),
                                 case_timeout=case_timeout, probe=probe)
    assert status == 0 and len(allowances) == 1 and len(admitted) == 4
    assert plan["collection"]["representative_probe"]["status"] == "complete"


@pytest.mark.parametrize("defect,reason", [("capture", "unsupported_process"),
                                             ("process", "process_error"),
                                             ("fault", "fault_reference_mismatch")])
def test_non_timeout_failures_never_enter_retry_pass(
        tmp_path, synthetic_collection, defect, reason):
    run, _ = synthetic_collection

    def worker(scratch, environment, allowance, prefix, publish):
        result = publish()
        if prefix.name != "0000-085":
            return result
        if defect == "process":
            return -9  # No native signal record: process/evidence disagreement.
        path = scratch / "trace.jsonl"
        records = _trace_records(path)
        if defect == "capture":
            records[-1]["status"] = "unsupported-process"
        else:
            next(row for row in records if row["kind"] == "fault")["pc"] += 16
        path.write_text("".join(json.dumps(row) + "\n" for row in records))
        return result

    status, plan, _ = run(worker)
    case = plan["collection"]["cases"][0]
    assert status == 0 and case["status"] == "excluded" and case["reason"] == reason, plan
    assert all(attempt["pass"] == 1 for attempt in case["attempts"])
    assert not list((tmp_path / "plan/traces").glob("*-retry-*"))


def test_retry_storage_failure_invalidates_other_completed_pairs(tmp_path, synthetic_collection):
    import errno

    run, _ = synthetic_collection

    def worker(scratch, environment, allowance, prefix, publish):
        if prefix.name == "0000-085":
            raise subprocess.TimeoutExpired("synthetic first pass", allowance)
        if prefix.name == "0000-retry-085":
            raise OSError(errno.EIO, "retry storage failure")
        return publish()

    status, plan, admitted = run(worker, extra=1)
    assert status == 1 and not admitted and not plan["slots"], plan
    assert plan["analysis_status"] == "execution_error"
    assert "retry storage failure" in plan["diagnostics"][-1]["detail"]
    assert plan["collection"]["cases"][0]["reason"] == "storage_error"
    assert not list((tmp_path / "plan/traces").glob("0000*.jsonl"))
    assert (tmp_path / "plan/traces/0000-085.summary.json").is_file()


@pytest.mark.parametrize("workers", [1, 3])
def test_retry_exhaustion_rolls_back_successful_primary_without_renewing_budget(
        tmp_path, synthetic_collection, monkeypatch, workers):
    import time
    from binradar import plan_observations as planner

    run, execute = synthetic_collection
    monkeypatch.setattr(planner, "_FIRST_PASS_SECONDS", .05)
    monkeypatch.setattr(planner, "_RETRY_PASS_SECONDS", .5)

    def worker(scratch, environment, allowance, prefix, publish):
        if environment["MALLOC_PERTURB_"] == "85":
            return publish()
        return execute([sys.executable, "-c", "import time; time.sleep(10)"],
                       scratch, environment, allowance, prefix)

    started = time.monotonic()
    status, plan, admitted = run(worker, workers=workers, timeout=.6)
    assert time.monotonic() - started < 1.2
    assert status == 0 and not admitted and plan["corpus_counts"]["completed"] == 0, plan
    assert plan["collection"]["status"] == "budget_exhausted"
    assert all(case["status"] == "excluded" for case in plan["collection"]["cases"])
    assert all(case["reason"] in ("timeout", "collection_budget_exhausted")
               for case in plan["collection"]["cases"])
    assert any(attempt["pass"] == 2 for case in plan["collection"]["cases"] for attempt in case["attempts"])
    assert not list((tmp_path / "plan/traces").glob("000*.jsonl"))
    summary = json.loads((tmp_path / "plan/traces/0000-085.summary.json").read_text())
    assert summary["attempt"]["status"] == "complete" and summary["attempt"]["pair_status"] == "incomplete"


def test_failed_summary_retains_each_diagnostic_record_once(tmp_path):
    from binradar import plan_observations as planner

    path = tmp_path / "failed.jsonl"
    records = [{"kind": "header", "schema_version": 2}, {"kind": "fault", "pc": 1},
               {"kind": "end", "status": "window_overflow"}]
    path.write_text("".join(json.dumps(row) + "\n" for row in records))
    planner._discard_trace(path, {"status": "unavailable"}, records)
    assert json.loads(path.with_suffix(".summary.json").read_text())["records"] == records


@pytest.mark.parametrize("workers", [1, 2, 3])
def test_serial_normal_44_plus_44_keeps_independent_60_second_seed_caps(
        synthetic_collection, monkeypatch, workers):
    import time
    from binradar import plan_observations as planner

    run, _ = synthetic_collection
    scale = .002
    monkeypatch.setattr(planner, "_FIRST_PASS_SECONDS", 60 * scale)
    allowances = []

    def worker(scratch, environment, allowance, prefix, publish):
        if (scratch / "input").read_bytes() != b"\0":
            allowances.append(allowance)
            time.sleep(44 * scale)
        return publish()

    status, plan, admitted = run(worker, workers=workers)
    assert status == 0 and plan["corpus_counts"]["completed"] == 2, plan
    assert ("normal:0", 85) in admitted and ("normal:0", 170) in admitted
    assert len(allowances) == 2 and all(50 * scale < value <= 60 * scale for value in allowances)
    normal = plan["collection"]["cases"][1]
    assert normal["elapsed_seconds"] >= 88 * scale
    assert all(row["pass"] == 1 for row in normal["attempts"])


@pytest.mark.parametrize("workers", [1, 2, 3, 4, 5])
def test_retry_fairness_protects_normal_progress_from_slow_target_pairs(
        synthetic_collection, monkeypatch, workers):
    import threading
    from binradar import plan_observations as planner

    run, _ = synthetic_collection
    monkeypatch.setattr(planner, "_FIRST_PASS_SECONDS", .2)
    monkeypatch.setattr(planner, "_RETRY_PASS_SECONDS", .6)
    normal_started = threading.Event()
    launches, lock = [], threading.Lock()

    def worker(scratch, environment, allowance, prefix, publish):
        with lock:
            launches.append(prefix.name)
        if "-retry-" not in prefix.name:
            raise subprocess.TimeoutExpired("first-pass synthetic timeout", allowance)
        target = (scratch / "input").read_bytes() == b"\0"
        if not target:
            normal_started.set()
        elif workers >= 3:
            assert normal_started.wait(.4), "target retry pairs starved all normal replay progress"
        return publish()

    status, plan, admitted = run(worker, workers=workers, extra=2)
    assert status == 0 and plan["corpus_counts"]["completed"] == 6, plan
    assert len(admitted) == 12 and normal_started.is_set()
    normal_position = launches.index("0001-retry-085")
    assert normal_position < launches.index("0002-retry-085")
    first_retry = next(index for index, name in enumerate(launches) if "-retry-" in name)
    assert all("-retry-" in name for name in launches[first_retry:])
    assert plan.get("discovery_complete") is not False


@pytest.mark.parametrize("defect", ["mutation", "storage"])
def test_queued_completed_seed_authentication_is_fatal_and_releases_ownership(
        tmp_path, synthetic_collection, monkeypatch, defect):
    import errno

    run, _ = synthetic_collection
    kept = tmp_path / "plan/traces/0000-170.jsonl"
    stat = Path.stat
    armed, failures = False, []

    def checked_stat(path, *args, **kwargs):
        nonlocal armed
        if armed and path == kept:
            armed = False
            failures.append(path)
            raise OSError(errno.EIO, "queued retained trace storage failure")
        return stat(path, *args, **kwargs)

    if defect == "storage":
        monkeypatch.setattr(Path, "stat", checked_stat)

    def worker(scratch, environment, allowance, prefix, publish):
        nonlocal armed
        if prefix.name == "0000-085":
            raise subprocess.TimeoutExpired("first-pass synthetic timeout", allowance)
        if prefix.name == "0001-085":
            assert kept.is_file()
            if defect == "mutation":
                kept.write_bytes(b"mutated previously validated seed170")
            else:
                armed = True
        return publish()

    status, plan, admitted = run(worker, workers=2)
    assert status == 1 and not admitted and not plan["slots"], plan
    assert plan["analysis_status"] == "execution_error"
    expected = "retained analysis trace changed" if defect == "mutation" else "queued retained trace storage failure"
    assert expected in plan["diagnostics"][-1]["detail"]
    assert not list((tmp_path / "plan/traces").glob("0000*.jsonl"))
    if defect == "storage":
        assert failures == [kept]


@pytest.mark.parametrize("diagnostic", ["exact", "different", "invalid"])
def test_admitted_finding_without_actual_termination_skips_timeout_retry(
        tmp_path, synthetic_collection, diagnostic):
    run, _ = synthetic_collection
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        if prefix.name == "0000-085":
            pc = int(environment["BINRADAR_OBS_FAULT_PC"], 16)
            rows = [
                {"schema_version": 1, "kind": "start", "elapsed_us": 0, "clock": "monotonic",
                 "monotonic_start_us": 1, "mode": "full"},
                {"schema_version": 1, "kind": "finding_candidate", "elapsed_us": 1, "pc": pc},
                {"schema_version": 1, "kind": "finding_admitted", "elapsed_us": 2,
                 "pc": pc if diagnostic == "exact" else pc + 1},
            ]
            payload = "".join(json.dumps(row) + "\n" for row in rows)
            (scratch / "diagnostics.jsonl").write_text("invalid\n" if diagnostic == "invalid" else payload)
            raise subprocess.TimeoutExpired("still running after admitted finding", allowance)
        return publish()

    status, plan, admitted = run(worker, workers=2, extra=1)
    case = plan["collection"]["cases"][0]
    assert status == 0, plan
    if diagnostic == "exact":
        assert case["status"] == "excluded" and case["reason"] == "post_finding_timeout"
        assert not any(name.startswith("0000-retry") for name in launches)
        assert not any(case_id == "target_crash:0" for case_id, _ in admitted)
        assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False
        assert not list((tmp_path / "plan/traces").glob("0000*.jsonl"))
    else:
        assert case["status"] == "complete" and "0000-retry-085" in launches
        assert plan.get("discovery_complete") is not False


@pytest.mark.parametrize("fallback", ["complete", "timeout", "incomplete"])
def test_same_pc_signal_fallback_is_once_within_original_seed_deadline(
        tmp_path, synthetic_collection, monkeypatch, fallback):
    import time
    from binradar import plan_observations as planner

    run, execute = synthetic_collection
    monkeypatch.setattr(planner, "_FIRST_PASS_SECONDS", .2)
    launches, allowances = [], {}

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append((prefix.name, environment["BINRADAR_OBS_STOP_AT_FINDING"]))
        allowances[prefix.name] = allowance
        assert len(environment["BINRADAR_OBS_REQUIRED_HIT"]) == 20
        if prefix.name == "0000-085":
            assert environment["BINRADAR_OBS_STOP_AT_FINDING"] == "1"
            time.sleep(.04)
            records = [{"kind": "header", "schema_version": 2},
                       {"kind": "terminal_signal", "pc": int(environment["BINRADAR_OBS_FAULT_PC"], 16),
                        "fault_kind": "signal-6"},
                       {"kind": "end", "status": "continuation-signal-window"}]
            (scratch / "trace.jsonl").write_text("".join(json.dumps(row) + "\n" for row in records))
            return 134
        if prefix.name == "0000-fallback-085":
            assert environment["BINRADAR_OBS_STOP_AT_FINDING"] == "0"
            assert (tmp_path / "plan/traces/0000-085.summary.json").is_file()
            if fallback == "timeout":
                return execute([sys.executable, "-c", "import time; time.sleep(10)"],
                               scratch, environment, allowance, prefix)
            result = publish()
            path = scratch / "trace.jsonl"
            records = _trace_records(path)
            if fallback == "complete":
                next(row for row in records if row["kind"] == "fault")["fault_kind"] = "signal-6"
            else:
                records[-1]["status"] = "continuation-signal-window"
            path.write_text("".join(json.dumps(row) + "\n" for row in records))
            return 134 if fallback == "complete" else result
        expected = "1" if environment["BINRADAR_OBS_MODE"] == "full" else "0"
        assert environment["BINRADAR_OBS_STOP_AT_FINDING"] == expected
        return publish()

    status, plan, admitted = run(worker, workers=2, extra=1)
    assert status == 0, plan
    case = plan["collection"]["cases"][0]
    assert [name for name, _ in launches if name.startswith("0000") and name.endswith("085")] == [
        "0000-085", "0000-fallback-085"]
    assert 0 < allowances["0000-fallback-085"] < allowances["0000-085"] - .025
    assert not any("retry" in name and name.startswith("0000") for name, _ in launches)
    if fallback == "complete":
        assert case["status"] == "complete" and case["attempts"][1]["fault_kind"] == "signal-6"
        assert ("target_crash:0", 85) in admitted
        assert (tmp_path / "plan/traces/0000-fallback-085.jsonl").is_file()
    else:
        assert case["status"] == "excluded"
        assert not any(case_id == "target_crash:0" for case_id, _ in admitted)
        assert not list((tmp_path / "plan/traces").glob("0000*.jsonl"))
        if fallback == "timeout":
            assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False


@pytest.mark.parametrize("replacement", ["hit", "missing", "capacity", "timeout"])
def test_forced_alignment_uses_actual_primary_hit_and_preserves_old_until_valid(
        tmp_path, synthetic_collection, replacement):
    run, _ = synthetic_collection
    launches, first_allowance = [], []
    primary_hit = 10094

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        required = environment["BINRADAR_OBS_REQUIRED_HIT"]
        assert len(required) == 20
        result = publish()
        if not prefix.name.startswith("0000"):
            assert int(required) == 2**64 - 1
            return result
        path = scratch / "trace.jsonl"
        records = _trace_records(path)
        if prefix.name == "0000-085":
            first_allowance.append(allowance)
            records.insert(2, {"kind": "patch", "pc": records[1]["pc"], "hit_id": primary_hit})
            next(row for row in records if row["kind"] == "fault")["hit_id"] = primary_hit
        elif prefix.name == "0000-align-170":
            assert required == f"{primary_hit:020d}"
            assert environment["BINRADAR_OBS_STOP_AT_FINDING"] == "0"
            assert (tmp_path / "plan/traces/0000-170.jsonl").is_file()
            assert (tmp_path / "plan/traces/0000-085.jsonl").is_file()
            assert allowance <= first_allowance[0]
            if replacement == "timeout":
                raise subprocess.TimeoutExpired("alignment cannot reach required hit", allowance)
            if replacement == "hit":
                records.insert(2, {"kind": "patch", "pc": records[1]["pc"], "hit_id": primary_hit})
            elif replacement == "capacity":
                records[-1]["status"] = "snapshot-capacity"
        else:
            assert prefix.name == "0000-170" and int(required) == 2**64 - 1
        path.write_text("".join(json.dumps(row) + "\n" for row in records))
        return result

    status, plan, admitted = run(worker, workers=2, case_timeout=.8)
    case = plan["collection"]["cases"][0]
    assert status == 0 and case["status"] == "complete" and len(admitted) == 4, plan
    assert launches.count("0000-085") == launches.count("0000-align-170") == 1
    assert case["stability_alignment"]["hit_id"] == primary_hit
    if replacement == "hit":
        assert case["stability_alignment"]["status"] == "aligned"
        assert not (tmp_path / "plan/traces/0000-170.jsonl").exists()
        records = _trace_records(tmp_path / "plan/traces/0000-align-170.jsonl")
        assert any(row.get("kind") == "patch" and row.get("hit_id") == primary_hit for row in records)
        assert plan.get("discovery_complete") is not False
    else:
        assert case["stability_alignment"]["status"] == "partial"
        assert (tmp_path / "plan/traces/0000-170.jsonl").is_file()
        assert not (tmp_path / "plan/traces/0000-align-170.jsonl").exists()
        assert any(row.get("code") == "stability_alignment_partial" for row in plan["diagnostics"])
        assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False


def test_missing_primary_hit_reports_partial_without_inventing_alignment(synthetic_collection):
    run, _ = synthetic_collection
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        result = publish()
        if prefix.name == "0000-085":
            path = scratch / "trace.jsonl"
            records = _trace_records(path)
            for row in records:
                row.pop("hit_id", None)
            path.write_text("".join(json.dumps(row) + "\n" for row in records))
        return result

    status, plan, admitted = run(worker)
    assert status == 0 and len(admitted) == 4
    alignment = plan["collection"]["cases"][0]["stability_alignment"]
    assert alignment == {"status": "partial", "reason": "primary_hit_unavailable", "hit_id": None}
    assert not any("align" in name for name in launches)
    assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False


@pytest.mark.parametrize("status", [0, 23])
def test_worker_flood_logs_keep_bounded_head_tail_without_pipe_deadlock_or_fake_exit(
        tmp_path, monkeypatch, status):
    from binradar import plan_observations as planner

    monkeypatch.setattr(planner, "_MAX_LOG_BYTES", 4096)
    code = ("import os; "
            "os.write(1,b'HEADOUT'); os.write(2,b'HEADERR'); "
            "[(os.write(1,b'o'*8192),os.write(2,b'e'*8192)) for _ in range(64)]; "
            f"os.write(1,b'TAILOUT'); os.write(2,b'TAILERR'); raise SystemExit({status})")
    prefix = tmp_path / "flood"
    assert planner._run_worker([sys.executable, "-c", code], tmp_path, planner._environment(tmp_path, 85),
                               2, prefix) == status
    metadata = json.loads(prefix.with_suffix(".logs.json").read_text())
    for name, head, tail in (("stdout", b"HEADOUT", b"TAILOUT"), ("stderr", b"HEADERR", b"TAILERR")):
        payload = prefix.with_suffix(f".{name}").read_bytes()
        assert len(payload) == 4096 and payload.startswith(head) and payload.endswith(tail)
        assert metadata[name] == {"total_bytes": 64 * 8192 + 14, "retained_bytes": 4096,
                                  "dropped_bytes": 64 * 8192 + 14 - 4096}


def test_bounded_log_storage_error_still_reaps_process(tmp_path, monkeypatch):
    import errno
    from binradar import plan_observations as planner

    pidfile = tmp_path / "pid"
    prefix = tmp_path / "logs"
    original = Path.open

    def opened(path, *args, **kwargs):
        if path == prefix.with_suffix(".stdout"):
            raise OSError(errno.EIO, "bounded log write failure")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", opened)
    code = ("import os,time; from pathlib import Path; "
            f"Path({str(pidfile)!r}).write_text(str(os.getpid())); "
            "os.write(1,b'x'*65536); time.sleep(10)")
    with pytest.raises(OSError, match="bounded log write failure"):
        planner._run_worker([sys.executable, "-c", code], tmp_path, planner._environment(tmp_path, 85), .2, prefix)
    with pytest.raises(ProcessLookupError):
        os.kill(int(pidfile.read_text()), 0)


def test_flooding_timeout_drains_bounded_logs_and_reaps_actual_process(tmp_path, monkeypatch):
    from binradar import plan_observations as planner

    monkeypatch.setattr(planner, "_MAX_LOG_BYTES", 1024)
    pidfile, prefix = tmp_path / "pid", tmp_path / "flood-timeout"
    code = ("import os; from pathlib import Path; "
            f"Path({str(pidfile)!r}).write_text(str(os.getpid()))\n"
            "while True:\n os.write(1,b'o'*8192); os.write(2,b'e'*8192)\n")
    with pytest.raises(subprocess.TimeoutExpired):
        planner._run_worker([sys.executable, "-c", code], tmp_path, planner._environment(tmp_path, 85), .3, prefix)
    with pytest.raises(ProcessLookupError):
        os.kill(int(pidfile.read_text()), 0)
    logs = json.loads(prefix.with_suffix(".logs.json").read_text())
    for name in ("stdout", "stderr"):
        assert prefix.with_suffix(f".{name}").stat().st_size == 1024
        assert logs[name]["dropped_bytes"] > 0
        assert logs[name]["retained_bytes"] + logs[name]["dropped_bytes"] == logs[name]["total_bytes"]


@pytest.mark.parametrize("defect", [None, "missing", "mixed", "size"])
def test_trace_reader_normalizes_snapshot_payloads_before_consumers(tmp_path, defect):
    region = {"kind": "heap", "state": "live", "base": 4096, "size": 8, "payload_id": 1}
    definition = {"kind": "snapshot_payload", "id": 1, "size": 8, "data": "ab" * 8, "init": "ff"}
    if defect == "missing":
        region["payload_id"] = 2
    elif defect == "mixed":
        region["data"] = "ab" * 8
    elif defect == "size":
        region["size"] = 9
    records = [{"kind": "header", "schema_version": 2, "snapshot_payloads": 1}, definition,
               {"kind": "patch", "pc": 0x401000, "hit_id": 0, "regions": [region]},
               {"kind": "end", "status": "ok"}]
    path = tmp_path / "trace.jsonl"
    payload = "".join(json.dumps(row) + "\n" for row in records)
    path.write_text(payload)
    if defect is not None:
        with pytest.raises(AnalysisError, match="invalid snapshot payloads"):
            _read_trace(path, len(payload))
    else:
        decoded, remaining = _read_trace(path, len(payload))
        assert remaining == 0 and [row["kind"] for row in decoded] == ["header", "patch", "end"]
        resolved = decoded[1]["regions"][0]
        assert resolved["data"] == "ab" * 8 and resolved["init"] == "ff" and "payload_id" not in resolved


@pytest.mark.parametrize("mode", [None, "full", "snapshot"])
def test_trace_reader_snapshot_branch_framing_preserves_terminal_signal(tmp_path, monkeypatch, mode):
    from binradar import observation_analysis as analysis

    monkeypatch.setattr(analysis, "_MAX_SNAPSHOT_PAYLOADS", 1)
    header = {"kind": "header", "schema_version": 2, "snapshot_payloads": 1}
    if mode is not None:
        header["capture_mode"] = mode
    definition = {"kind": "snapshot_payload", "id": 1, "size": 1, "data": "ab", "init": "01"}
    region = {"kind": "heap", "base": 4096, "size": 1, "payload_id": 1}
    patches = [{"kind": "patch", "pc": 0x401000, "hit_id": hit, "regions": [region]}
               for hit in range(1024)]
    branches = [{"kind": "branch", "pc": 0x401008, "src": [], "taken": True}] * 1024
    fault = {"kind": "fault", "pc": 0x402000, "fault_kind": "heap-buffer-overflow",
             "regs": [], "mem": []}
    terminal = {"kind": "terminal_signal", "pc": 0x403000, "actual_pc": 0x403000,
                "fault_kind": "signal-11"}
    end = {"kind": "end", "status": "ok", "sampling": {
        "total_visits": 2048, "retained_visits": 1024, "policy": "geometric"}}
    records = [header, definition, *patches, *branches, fault, terminal, end]
    path = tmp_path / "trace.jsonl"
    payload = "".join(json.dumps(row) + "\n" for row in records)
    path.write_text(payload)
    if mode != "snapshot":
        with pytest.raises(AnalysisError, match="window_overflow"):
            _read_trace(path, len(payload), max_events=1)
        return
    decoded, remaining = _read_trace(path, len(payload), max_events=1)
    assert remaining == 0
    assert decoded[-3:] == [fault, terminal, end]
    assert decoded[1]["regions"][0]["data"] == "ab"
    records.insert(-3, branches[0])
    path.write_text("".join(json.dumps(row) + "\n" for row in records))
    with pytest.raises(AnalysisError, match="window_overflow"):
        _read_trace(path, path.stat().st_size, max_events=1)


def test_queued_seed_releases_buffer_capacity_without_losing_retained_charge(tmp_path, monkeypatch):
    from binradar import plan_observations as planner

    monkeypatch.setattr(planner, "_MAX_TRACE_BYTES", 512 * 1024)
    budget = planner._TraceBudget([tmp_path])
    lease = budget.acquire()
    source, kept = tmp_path / "source", tmp_path / "kept.jsonl"
    source.write_bytes(b"validated primary")
    lease.retain(source, kept, lease.primary)
    assert budget.reserved > 0 and budget.retained == kept.stat().st_size
    lease.release_reservation()
    retry = budget.acquire(seed=170)
    assert retry is not None and retry.primary == 0 and retry.partner >= planner._MIN_NATIVE_TRACE_BYTES
    assert kept.read_bytes() == b"validated primary" and budget.retained == len(b"validated primary")
    retry.close()
    lease.close()
    assert budget.reserved == budget.retained == 0 and not kept.exists()


def _publish_site_miss(scratch):
    records = [{"kind": "header", "schema_version": 2, "capture_mode": "snapshot"},
               {"kind": "end", "status": "patch-not-reached"}]
    (scratch / "trace.jsonl").write_text("".join(json.dumps(row) + "\n" for row in records))
    return 0


@pytest.mark.parametrize("workers", [2, 4])
@pytest.mark.parametrize("failure", ["primary_timeout", "alternate_timeout", "stability_deadline"])
def test_site_miss_retry_tracks_missing_seeds_not_display_reason(
        tmp_path, synthetic_collection, monkeypatch, workers, failure):
    import time
    from binradar import plan_observations as planner

    run, _ = synthetic_collection
    monkeypatch.setattr(planner, "_FIRST_PASS_SECONDS", .1)
    monkeypatch.setattr(planner, "_RETRY_PASS_SECONDS", .25)
    launches, allowances = [], {}

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        allowances[prefix.name] = allowance
        if prefix.name == "0000-085" and failure == "primary_timeout":
            raise subprocess.TimeoutExpired("first primary", allowance)
        if prefix.name == "0000-170":
            if failure == "stability_deadline":
                time.sleep(allowance + .01)
            return _publish_site_miss(scratch)
        if prefix.name == "0000-alternate-051" and failure == "alternate_timeout":
            raise subprocess.TimeoutExpired("first alternate", allowance)
        if prefix.name == "0000-retry-085":
            time.sleep(.03)
        result = publish()
        if prefix.name.startswith("0000"):
            path = scratch / "trace.jsonl"
            rows = _trace_records(path)
            for row in rows:
                if row["kind"] in ("patch", "fault"):
                    row["hit_id"] = 7
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            if prefix.name.endswith("051"):
                assert int(environment["BINRADAR_OBS_REQUIRED_HIT"]) == 7
        return result

    status, plan, admitted = run(worker, workers=workers, extra=1)
    assert status == 0 and plan["corpus_counts"]["completed"] == 4, plan
    case = plan["collection"]["cases"][0]
    assert case["status"] == "complete" and case["stability_fallback"]["status"] == "complete"
    assert case["retry_history"] == [{"pass": 1, "reason": "patch_not_reached"}]
    assert [(identity, seed) for identity, seed in admitted if identity == "target_crash:0"] == [
        ("target_crash:0", 85), ("target_crash:0", 51)]
    assert launches.count("0000-170") == 1 and "0000-retry-170" not in launches
    assert launches.count("0000-retry-alternate-051") == 1
    assert ("0000-retry-085" in launches) == (failure == "primary_timeout")
    assert case["reused_seeds"] == ([] if failure == "primary_timeout" else [85])
    assert sum(row["perturb"] == 85 for row in case["attempts"]) == (2 if failure == "primary_timeout" else 1)
    assert sum(row["perturb"] == 170 for row in case["attempts"]) == 1
    assert all(row["pass"] <= 2 for row in case["attempts"])
    assert 0 < allowances["0000-retry-alternate-051"] <= .25
    if failure == "primary_timeout":
        primary, = [row for row in case["attempts"] if row["perturb"] == 85 and row["pass"] == 2]
        assert allowances["0000-retry-alternate-051"] <= primary["allowance_seconds"] - primary["elapsed_seconds"]
    if failure == "alternate_timeout":
        assert allowances["0000-alternate-051"] <= allowances["0000-170"]
    assert plan["analysis_completeness"] == "partial" and not plan["discovery_complete"]
    assert (tmp_path / "plan/traces/0000-170.summary.json").is_file()
    assert not (tmp_path / "plan/traces/0000-170.jsonl").exists()


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("signal_result", [None, -6, 134])
def test_primary_target_and_normal_can_replace_authenticated_snapshot_miss(
        synthetic_collection, index, signal_result):
    run, _ = synthetic_collection
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        if prefix.name == f"{index:04d}-170":
            result = _publish_site_miss(scratch)
            if signal_result is not None:
                path = scratch / "trace.jsonl"
                rows = _trace_records(path)
                rows.insert(1, {"kind": "terminal_signal", "pc": 0x401100,
                                "actual_pc": 0x401101, "fault_kind": "signal-6"})
                path.write_text("".join(json.dumps(row) + "\n" for row in rows))
                return signal_result
            return result
        return publish()

    status, plan, admitted = run(worker, workers=2)
    assert status == 0 and plan["corpus_counts"]["completed"] == 2, plan
    case = plan["collection"]["cases"][index]
    assert case["status"] == "complete" and case["stability_fallback"]["status"] == "complete"
    assert launches.count(f"{index:04d}-085") == 1 and launches.count(f"{index:04d}-alternate-051") == 1
    assert [seed for identity, seed in admitted if identity == case["case_id"]] == [85, 51]
    miss, = [row for row in case["attempts"] if row["perturb"] == 170]
    assert miss["completed_site_miss"] is True
    assert ("terminal_signal" in miss) == (signal_result is not None)
    assert plan["analysis_completeness"] == "partial" and not plan["discovery_complete"]


@pytest.mark.parametrize("defect", ["exit_mismatch", "signal", "pc", "actual_pc", "extra",
                                    "duplicate", "patch", "header", "unsupported", "timeout", "storage"])
def test_malformed_signalled_miss_and_infrastructure_failure_never_select_alternate(
        synthetic_collection, defect):
    import errno

    run, _ = synthetic_collection
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        if prefix.name != "0000-170":
            return publish()
        if defect == "storage":
            raise OSError(errno.EIO, "snapshot miss storage failure")
        if defect == "timeout":
            raise subprocess.TimeoutExpired("snapshot incomplete", allowance)
        _publish_site_miss(scratch)
        path = scratch / "trace.jsonl"
        rows = _trace_records(path)
        terminal = {"kind": "terminal_signal", "pc": 0x401100,
                    "actual_pc": 0x401101, "fault_kind": "signal-6"}
        rows.insert(1, terminal)
        if defect == "signal":
            terminal["fault_kind"] = "signal-invalid"
        elif defect == "pc":
            terminal["pc"] = True
        elif defect == "actual_pc":
            terminal["actual_pc"] = -1
        elif defect == "extra":
            terminal["infrastructure_failure"] = True
        elif defect == "duplicate":
            rows.insert(1, dict(terminal))
        elif defect == "patch":
            rows.insert(1, {"kind": "patch", "pc": 0x401100})
        elif defect == "header":
            rows[0]["architecture"] = {"scratch_base": 16}
        elif defect == "unsupported":
            rows[-1]["status"] = "unsupported-process"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return 0 if defect == "exit_mismatch" else 134

    status, plan, admitted = run(worker, workers=2, extra=1, case_timeout=.5)
    assert status == (1 if defect == "storage" else 0), plan
    assert not any(name.endswith("051") for name in launches)
    assert not any(identity == "target_crash:0" for identity, _ in admitted)
    assert "stability_fallback" not in plan["collection"]["cases"][0]
    if defect != "storage":
        assert plan["corpus_counts"]["completed"] == 3
        assert ("target_crash:1", 85) in admitted and ("target_crash:1", 170) in admitted
    else:
        assert plan["analysis_status"] == "execution_error" and not plan["slots"]


@pytest.mark.parametrize("failure", ["timeout", "incomplete"])
def test_alternate_retry_stops_after_second_pass_and_keeps_other_pairs(synthetic_collection, failure):
    run, _ = synthetic_collection
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        if prefix.name == "0000-170":
            return _publish_site_miss(scratch)
        if prefix.name == "0000-alternate-051" or prefix.name == "0000-retry-alternate-051" and failure == "timeout":
            raise subprocess.TimeoutExpired("alternate seed timeout", allowance)
        if prefix.name == "0000-retry-alternate-051":
            return _publish_site_miss(scratch)
        return publish()

    status, plan, admitted = run(worker, workers=2, extra=1)
    assert status == 0 and plan["corpus_counts"]["completed"] == 3, plan
    assert not any(identity == "target_crash:0" for identity, _ in admitted)
    assert launches.count("0000-085") == launches.count("0000-170") == 1
    assert launches.count("0000-alternate-051") == launches.count("0000-retry-alternate-051") == 1
    case = plan["collection"]["cases"][0]
    assert case["status"] == "excluded" and [row["pass"] for row in case["retry_history"]] == [1, 2]
    assert plan["analysis_completeness"] == "partial" and not plan["discovery_complete"]


@pytest.mark.parametrize("workers,retry", [(1, False), (2, False), (4, False), (2, True)])
def test_target_site_miss_retries_actual_same_msb_partner_without_recapturing_primary(
        tmp_path, synthetic_collection, workers, retry):
    run, _ = synthetic_collection
    launches, allowances = [], {}

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        allowances[prefix.name] = allowance
        if prefix.name == "0000-170" and retry:
            raise subprocess.TimeoutExpired("first stability attempt", allowance)
        if prefix.name.startswith("0000") and prefix.name.endswith("170"):
            return _publish_site_miss(scratch)
        if prefix.name.startswith("0000") and prefix.name.endswith("051"):
            assert environment["MALLOC_PERTURB_"] == "51"
            assert environment["BINRADAR_OBS_MODE"] == "snapshot"
            assert int(environment["BINRADAR_OBS_REQUIRED_HIT"]) == 7
            assert (tmp_path / "plan/traces/0000-085.jsonl").is_file()
        result = publish()
        if prefix.name.startswith("0000"):
            path = scratch / "trace.jsonl"
            records = _trace_records(path)
            for row in records:
                if row["kind"] in ("patch", "fault"):
                    row["hit_id"] = 7
            path.write_text("".join(json.dumps(row) + "\n" for row in records))
        return result

    status, plan, admitted = run(worker, workers=workers, concrete=retry,
                                 case_timeout=None if retry else .8)
    assert status == 0 and plan["corpus_counts"]["completed"] == 2, plan
    case = plan["collection"]["cases"][0]
    assert case["status"] == "complete" and case["stability_alignment"] == {"status": "aligned", "hit_id": 7}
    assert case["stability_fallback"] == {
        "from_perturb": 170, "perturb": 51, "status": "complete", "reason": "patch_not_reached"}
    case_id = "corpus:0" if retry else "target_crash:0"
    assert [seed for identity, seed in admitted if identity == case_id] == [85, 51]
    assert launches.count("0000-085") == 1
    alternate = "0000-retry-alternate-051" if retry else "0000-alternate-051"
    missed = "0000-retry-170" if retry else "0000-170"
    assert launches.count(alternate) == 1 and allowances[alternate] <= allowances[missed]
    assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False
    assert any(row["code"] == "perturb_dependent_reachability" for row in plan["diagnostics"])
    assert (tmp_path / f"plan/traces/{alternate}.jsonl").is_file()
    assert (tmp_path / f"plan/traces/{missed}.summary.json").is_file()
    assert not (tmp_path / f"plan/traces/{missed}.jsonl").exists()
    failed = next(row for row in case["attempts"] if row.get("completed_site_miss"))
    assert failed["perturb"] == 170 and failed["capture_status"] == "patch-not-reached"
    if retry:
        assert case["reused_seeds"] == [85]
        assert next(row for row in case["attempts"] if row["perturb"] == 85)["reused_in_pass"] == 2


@pytest.mark.parametrize("failure", ["miss", "malformed", "timeout", "deadline", "capacity", "storage"])
def test_failed_same_msb_fallback_never_admits_unpaired_target_or_diagnostic_k0(
        tmp_path, synthetic_collection, failure):
    import errno
    import time

    run, _ = synthetic_collection
    launches = []

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        if prefix.name == "0000-170":
            if failure == "deadline":
                time.sleep(allowance + .01)
            return _publish_site_miss(scratch)
        if prefix.name == "0000-alternate-051":
            if failure == "storage":
                raise OSError(errno.EIO, "alternate storage failure")
            if failure == "timeout":
                raise subprocess.TimeoutExpired("alternate deadline", allowance)
            if failure == "malformed":
                (scratch / "trace.jsonl").write_text("not JSON\n")
                return 0
            if failure == "capacity":
                result = publish()
                path = scratch / "trace.jsonl"
                records = _trace_records(path)
                records[-1]["status"] = "snapshot-capacity"
                path.write_text("".join(json.dumps(row) + "\n" for row in records))
                return result
            return _publish_site_miss(scratch)
        return publish()

    status, plan, admitted = run(worker, workers=2, case_timeout=.05 if failure == "deadline" else .8)
    assert status == (1 if failure == "storage" else 0), plan
    assert not any(case_id == "target_crash:0" for case_id, _ in admitted)
    assert not plan["slots"] and plan["analysis_status"] not in ("ok", "no_additional_separating_slot")
    assert plan["collection"]["cases"][0]["status"] == "excluded"
    assert not list((tmp_path / "plan/traces").glob("0000*.jsonl"))
    assert launches.count("0000-alternate-051") == (0 if failure == "deadline" else 1)
    assert not any("retry" in name for name in launches)
    if failure == "storage":
        assert plan["analysis_status"] == "execution_error"
        assert "alternate storage failure" in plan["diagnostics"][-1]["detail"]
    else:
        fallback = plan["collection"]["cases"][0]["stability_fallback"]
        assert fallback["status"] == "unavailable"
        assert fallback["reason"] == {
            "miss": "patch_not_reached", "malformed": "capture_error", "timeout": "timeout",
            "deadline": "budget_exhausted", "capacity": "snapshot_capacity"}[failure]


def test_failed_alternate_preserves_other_complete_pairs_as_partial(synthetic_collection):
    run, _ = synthetic_collection

    def worker(scratch, environment, allowance, prefix, publish):
        if prefix.name in ("0000-170", "0000-alternate-051"):
            return _publish_site_miss(scratch)
        return publish()

    status, plan, admitted = run(worker, workers=2, extra=1)
    assert status == 0 and plan["analysis_status"] == "ok", plan
    assert plan["corpus_counts"]["completed"] == 3
    assert not any(case_id == "target_crash:0" for case_id, _ in admitted)
    assert ("target_crash:1", 85) in admitted and ("target_crash:1", 170) in admitted
    assert plan["analysis_completeness"] == "partial" and not plan["discovery_complete"]


@pytest.mark.parametrize("defect", ["primary_mismatch", "no_oracle_target",
                                   "malformed_miss", "signalled_miss", "unexpected_patch"])
def test_same_msb_retry_requires_completed_primary_and_authenticated_partner_miss(
        tmp_path, synthetic_collection, defect):
    run, _ = synthetic_collection
    launches = []

    def without_fault(scratch, environment, allowance, prefix, publish):
        result = publish()
        path = scratch / "trace.jsonl"
        records = [row for row in _trace_records(path) if row["kind"] != "fault"]
        path.write_text("".join(json.dumps(row) + "\n" for row in records))
        return result

    def worker(scratch, environment, allowance, prefix, publish):
        launches.append(prefix.name)
        if prefix.name == "0000-085" and defect == "primary_mismatch":
            return without_fault(scratch, environment, allowance, prefix, publish)
        if prefix.name == "0000-170":
            result = _publish_site_miss(scratch)
            path = scratch / "trace.jsonl"
            if defect == "malformed_miss":
                path.write_text(path.read_text()[:-1])
            elif defect == "unexpected_patch":
                rows = _trace_records(path)
                rows.insert(1, {"kind": "patch", "pc": int(environment["BINRADAR_OBS_PATCH_LOC"], 16), "hit_id": 0})
                path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            return -9 if defect == "signalled_miss" else result
        return publish()

    status, plan, admitted = run(worker, probe=without_fault if defect == "no_oracle_target" else None)
    assert status == 0, plan
    assert not any(name.endswith("051") for name in launches)
    assert not any("stability_fallback" in case for case in plan["collection"]["cases"])
    assert not any(case_id == "target_crash:0" for case_id, _ in admitted)
    assert not plan["slots"] and plan["analysis_status"] not in ("ok", "no_additional_separating_slot")
    if defect == "signalled_miss":
        assert plan["collection"]["cases"][0]["reason"] == "process_error"


def test_real_seed_dependent_fixture_captures_alternate_without_relabelling(tmp_path, observation_guests):
    original, _ = observation_guests[False]
    source = tmp_path / "seed-gate.S"
    # Deterministic, harmless environment gate, not undefined C reads or a PoC.
    gate = f"""
    cmpb $0, value(%rip)
    jne env_done
    mov (%rsp), %rax
    lea 16(%rsp,%rax,8), %rsi
 env_next:
    mov (%rsi), %rdi
    test %rdi, %rdi
    jz env_done
    add $8, %rsi
    movabs ${int.from_bytes(b'MALLOC_P', 'little')}, %rax
    cmp %rax, (%rdi)
    jne env_next
    movabs ${int.from_bytes(b'ERTURB_=', 'little')}, %rax
    cmp %rax, 8(%rdi)
    jne env_next
    cmpl $0x00303731, 16(%rdi)
    jne env_done
    xor %edi, %edi
    mov $60, %eax
    syscall
 env_done:
"""
    source.write_text(original.with_suffix(".S").read_text().replace(
        "    xor %eax, %eax\n    xor %ebx, %ebx\n", gate + "    xor %eax, %eax\n    xor %ebx, %ebx\n"))
    guest = tmp_path / "seed-gate"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(source)],
                   check=True, capture_output=True, timeout=10)
    symbols = {parts[2]: int(parts[0], 16)
               for line in subprocess.check_output(["nm", "-n", str(guest)], text=True).splitlines()
               if len(parts := line.split()) == 3}
    result = subprocess.run(_command(tmp_path, guest, symbols) + ["--workers", "2"],
                            cwd=ROOT, capture_output=True, text=True, timeout=10)
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert result.returncode == 0 and plan["analysis_status"] == "ok", (plan, result.stderr)
    assert plan["corpus_counts"]["completed"] == 2
    assert plan["collection"]["cases"][0]["stability_fallback"]["status"] == "complete"
    assert plan["analysis_completeness"] == "partial" and not plan["discovery_complete"]
    assert any(slot["kind"] == "global" and int(slot["rva"], 16) == symbols["value"] for slot in plan["slots"])
    alternate = _trace_records(tmp_path / "plan/traces/0000-alternate-051.jsonl")
    assert alternate[0]["capture_mode"] == "snapshot" and alternate[-1]["status"] == "ok"
    assert any(row["kind"] == "patch" for row in alternate)
    assert not (tmp_path / "plan/traces/0000-170.jsonl").exists()
    assert (tmp_path / "plan/traces/0000-170.summary.json").is_file()


def test_retention_copy_eio_removes_partial_destination_and_releases_capacity(tmp_path, monkeypatch):
    import errno
    from binradar import plan_observations as planner

    monkeypatch.setattr(planner, "_MAX_TRACE_BYTES", 512 * 1024)
    budget = planner._TraceBudget([tmp_path])
    lease = budget.acquire()
    source, destination = tmp_path / "source", tmp_path / "kept.jsonl"
    source.write_bytes(b"complete evidence")

    def failed_move(source, target):
        Path(target).write_bytes(b"partial destination")
        raise OSError(errno.EIO, "retention copy failure")

    monkeypatch.setattr(planner.shutil, "move", failed_move)
    try:
        with pytest.raises(OSError, match="retention copy failure"):
            lease.retain(source, destination, lease.primary)
    finally:
        lease.close()
    assert source.read_bytes() == b"complete evidence" and not destination.exists()
    assert budget.reserved == budget.retained == 0


class _ConcretePlanningProducer:
    """Real committed files for planner scheduling and native replay tests."""

    def __init__(self, root, binary, site, fault, *, age=0, binary_name=None):
        import hashlib
        import time
        from binradar.concrete_stream import ConcreteWriter, HEADER

        self.run, self.site, self.fault = root, site, fault
        self.sequence = 0
        (root / "minimized").mkdir(parents=True)
        self.identity = {"schema_version": 1, "kind": "original-only-minimizer",
                         "binary": binary_name or str(binary), "original_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                         "patch_location": hex(site), "invocation": ["@@"],
                         "poc": {"path": "representative.input", "sha256": hashlib.sha256(b"\0").hexdigest()}}
        (root / "original-identity.json").write_text(json.dumps(self.identity))
        (root / "minimizer.sbsv").write_bytes(HEADER)
        self.writer = ConcreteWriter(root, self.identity, started_at=time.time() - age)

    def add(self, data, *, normal=False, fault=None, time_ms=0):
        import hashlib
        from binradar import binradar_verifier as verifier

        case_id = self.sequence
        digest = hashlib.sha256(data).hexdigest()
        (self.run / "minimized" / str(case_id)).write_bytes(data)
        observation = verifier.BinRadarProbeResult(
            self.site, self.site, [], "ok" if normal else "crash", 1, 1,
            0 if normal else self.fault if fault is None else fault, [],
            concrete_oracle=verifier.CONCRETE_ORACLE, concrete_fault_valid=not normal,
            concrete_fault_source="unavailable" if normal else "native")
        raw = (f"[testcase] [original-result] [id {case_id}] [file {case_id}] "
               f"[input-sha256 {digest}] {observation.serialize()} [time {time_ms}]\n").encode()
        with (self.run / "minimizer.sbsv").open("ab") as stream:
            stream.write(raw)
        self.writer.append(raw)
        self.writer.commit(digest)
        self.sequence += 1

    def close(self):
        raw = b"[minimizer] [done]\n"
        with (self.run / "minimizer.sbsv").open("ab") as stream:
            stream.write(raw)
        self.writer.append(raw)
        self.writer.close("done")


@pytest.mark.parametrize('cutoff_ms,expected', [(125, ['corpus:0']), (900, ['corpus:0', 'corpus:1'])])
@pytest.mark.parametrize('suffix_state', ['unchanged', 'changed', 'missing',
                                         'selected-corrupt', 'copy-corrupt'])
def test_frozen_plan_uses_only_selected_rows_without_waiting(
        tmp_path, synthetic_collection, monkeypatch, cutoff_ms, expected, suffix_state):
    import shutil
    from binradar import binradar_setup as setup, plan_observations as planner
    from binradar.frozen_corpus import create_view

    run, _ = synthetic_collection
    source = tmp_path / 'source'
    source.mkdir()
    shutil.copyfile(run.binary, source / 'fixture.orig')
    (source / 'representative.input').write_bytes(b'\0')
    (source / 'patch-location').write_text(hex(run.symbols['patch_site']))
    (source / 'destinations').write_text('0\n')
    setup.save_env({'BINARY': 'fixture', 'PATCH_LOC': hex(run.symbols['patch_site']),
                    'TEST_CMD': '@@', 'POC_INPUT': 'representative.input'},
                   source / 'generate-concrete.env')
    producer = _ConcretePlanningProducer(source / 'out/br-gen-con', source / 'fixture.orig',
        run.symbols['patch_site'], run.symbols['fault_site'], binary_name='fixture')
    producer.add(b'\0', time_ms=125)
    producer.add(b'\1', normal=True, time_ms=900)
    producer.add(b'distinct excluded normal', normal=True, time_ms=1201)
    producer.close()
    suffix = producer.run / 'minimized/2'
    if suffix_state == 'changed':
        suffix.write_bytes(b'changed excluded payload')
    elif suffix_state == 'missing':
        suffix.unlink()
    opened, stated = Path.open, Path.stat

    def selected_open(path, *args, **kwargs):
        assert path != suffix, 'excluded suffix payload was opened'
        return opened(path, *args, **kwargs)

    def selected_stat(path, *args, **kwargs):
        assert path != suffix, 'excluded suffix payload was inspected'
        return stated(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'open', selected_open)
    monkeypatch.setattr(Path, 'stat', selected_stat)
    receipt = tmp_path / 'consumer' / 'frozen-view.json'
    view = create_view(source, receipt, cutoff_ms=cutoff_ms)
    from binradar import frozen_corpus
    frozen_corpus._CACHE.clear()
    checks, staged_hashes = [], []
    check, sha256, copyfile = frozen_corpus._check_payload, planner._sha256, planner.shutil.copyfile
    def checked(row, **kwargs):
        checks.append(f"corpus:{row['id']}")
        return check(row, **kwargs)
    def staged_digest(path):
        if path.parent.name == 'inputs':
            staged_hashes.append(path)
        return sha256(path)
    def copied(source_path, destination, *args, **kwargs):
        result = copyfile(source_path, destination, *args, **kwargs)
        if suffix_state == 'copy-corrupt' and Path(source_path) == producer.run / 'minimized/0':
            Path(destination).write_bytes(b'corrupt staged bytes')
        return result
    if suffix_state == 'selected-corrupt':
        (producer.run / 'minimized/0').write_bytes(b'never authenticated selected bytes')
    monkeypatch.setattr(frozen_corpus, '_check_payload', checked)
    monkeypatch.setattr(planner, '_sha256', staged_digest)
    monkeypatch.setattr(planner.shutil, 'copyfile', copied)

    def forbidden(*args, **kwargs):
        raise AssertionError('frozen planning used unrestricted/live corpus admission')

    monkeypatch.setattr(planner, '_corpus', forbidden)
    monkeypatch.setattr(planner, '_wait_for_snapshot', forbidden)
    status, plan, admitted = run(lambda *args: args[-1](), require_stability=False,
        extra_args=['--frozen-view', str(receipt), '--subject-timeout', '20'])
    if suffix_state in ('selected-corrupt', 'copy-corrupt'):
        assert status == 1 and plan['analysis_status'] == 'execution_error', plan
        assert any('corpus input changed during snapshot' in row.get('detail', '')
                   for row in plan['diagnostics'])
        assert admitted == [] and checks == [] and len(staged_hashes) == 1
        return
    assert status == 0 and plan['analysis_status'] == 'ok', plan
    assert plan['corpus_inventory'] == {key: expected for key in
                                      ('available_ids', 'sampled_ids', 'usable_ids')}
    assert plan['concrete_snapshot']['available_ids'] == expected
    assert plan['concrete_snapshot']['frozen_view'] == plan['frozen_inputs'] == view.binding
    assert plan['frozen_view']['view_id'] == view.binding['view_id']
    assert 'planning_wait' not in plan
    assert checks == []
    assert len(staged_hashes) == len(set(staged_hashes)) == len(expected)
    assert plan['concrete_snapshot']['target_only'] == (cutoff_ms == 125)
    assert {case for case, seed in admitted} == set(expected)
    assert plan['corpus_counts']['available_by_outcome']['normal'] == (cutoff_ms == 900)


def _planning_wait_args(tmp_path, producer):
    from types import SimpleNamespace

    return SimpleNamespace(binary=tmp_path / "binary", concrete_run=producer.run,
                           patch_location=producer.site, test_cmd=None,
                           wait_timeout=30, subject_timeout=None)


def _planning_producer(tmp_path, *, age=0):
    binary = tmp_path / "binary"
    binary.write_bytes(b"original")
    return _ConcretePlanningProducer(tmp_path / "concrete", binary, 0x401000, 0x401010, age=age)


def test_stream_timer_waits_for_first_reproduced_target(tmp_path, monkeypatch):
    import time
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path, age=301)
    plan = {"diagnostics": [], "collection": {"cases": []}}
    ticks = []

    def arrive(delay):
        ticks.append(delay)
        producer.add(b"\0")

    monkeypatch.setattr(planner.time, "sleep", arrive)
    reader, snapshot = planner._wait_for_snapshot(_planning_wait_args(tmp_path, producer), plan, time.monotonic())
    assert ticks and not reader.closed
    assert plan["planning_wait"]["trigger"] == "timer"
    assert [case["case_id"] for case in snapshot["cases"]] == ["corpus:0"]
    assert plan["concrete_snapshot"]["boundary"]["sequence"] == 1


@pytest.mark.parametrize('target_at', [0, 301])
def test_stream_long_wait_ceiling_starts_at_timer_or_late_target(tmp_path, monkeypatch, target_at):
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path)
    if target_at == 0:
        producer.add(b'\0')
    clock = [0.0]
    monkeypatch.setattr(planner.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(planner.time, 'time', lambda: producer.writer.started_at + clock[0])

    def advance(delay):
        clock[0] += delay
        if target_at and clock[0] == target_at:
            producer.add(b'\0')

    monkeypatch.setattr(planner.time, 'sleep', advance)
    args = _planning_wait_args(tmp_path, producer)
    args.wait_timeout = args.subject_timeout = 6300
    plan = {'diagnostics': [], 'collection': {'cases': []}}
    reader, snapshot = planner._wait_for_snapshot(args, plan, 0)
    assert clock[0] == max(300, target_at)
    assert not reader.closed and plan['planning_wait']['trigger'] == 'timer'
    assert plan['planning_wait']['normals'] == 0
    assert snapshot['selected'][0]['representative']


def test_stream_closed_without_target_reports_missing_not_empty_success(tmp_path):
    import time
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path, age=301)
    producer.close()
    plan = {"diagnostics": [], "collection": {"cases": []}}
    assert planner._wait_for_snapshot(_planning_wait_args(tmp_path, producer), plan, time.monotonic()) is None
    assert plan["analysis_status"] == "missing_target_crash"
    assert plan["planning_wait"]["status"] == "missing_target"
    assert plan["diagnostics"][-1]["reason"] == "concrete_closed"
    assert plan["concrete_snapshot"]["sampled_ids"] == []


def test_stream_count_trigger_distinct_inputs_and_bounded_sample(tmp_path):
    import time
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path)
    for index in range(40):
        producer.add(b"\0" if index == 0 else b"\0" + bytes([index]))
        producer.add(b"\1" + bytes([index]), normal=True)
    producer.add(b"different crash", fault=0x401020)
    producer.writer.publish()
    plan = {"diagnostics": [], "collection": {"cases": []}}
    reader, snapshot = planner._wait_for_snapshot(_planning_wait_args(tmp_path, producer), plan, time.monotonic())
    assert not reader.closed and plan["planning_wait"]["trigger"] == "counts"
    assert (plan["planning_wait"]["targets"], plan["planning_wait"]["normals"]) == (40, 40)
    groups, selected = planner._sample_cases(list(reversed(snapshot["cases"])))
    assert [case["case_id"] for case in selected] == [f"corpus:{index}" for index in range(64)]
    assert [len(group) for group in groups] == [32, 32]
    assert groups[0][0]["representative"]
    corpus = planner._PlanningCorpus(reader.identity)
    row = reader.snapshot()["rows"][0]
    corpus.admit([row, {**row, "id": 100}])
    assert corpus.targets == 1 and len(corpus.cases) == 1
    with pytest.raises(AnalysisError, match="consistent concrete target"):
        corpus.admit([{**row, "original": {**row["original"], "fault-addr": 0x401020,
                                            "raw-fault-addr": 0x401020}}])


def test_stream_closure_starts_target_only_before_timer(tmp_path):
    import time
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path)
    producer.add(b"\0")
    producer.close()
    plan = {"diagnostics": [], "collection": {"cases": []}}
    reader, snapshot = planner._wait_for_snapshot(_planning_wait_args(tmp_path, producer), plan, time.monotonic())
    assert reader.closed and plan["planning_wait"]["trigger"] == "closed"
    assert plan["planning_wait"]["normals"] == 0
    assert snapshot["cases"][0]["outcome"] == "target_crash"


@pytest.mark.parametrize("has_target", [False, True])
def test_stream_wait_timeout_does_not_start_analyzer(tmp_path, monkeypatch, has_target):
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path, age=0 if has_target else 301)
    if has_target:
        producer.add(b"\0")
    plan = {"diagnostics": [], "collection": {"cases": []}}
    args = _planning_wait_args(tmp_path, producer)
    args.wait_timeout = 0.5
    clock = [100.0]
    monkeypatch.setattr(planner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(planner.time, "sleep", lambda delay: clock.__setitem__(0, clock[0] + delay))
    assert planner._wait_for_snapshot(args, plan, clock[0]) is None
    assert plan["planning_wait"]["status"] == "timeout"
    assert plan["analysis_status"] == ("planning_wait_timeout" if has_target else "missing_target_crash")
    assert plan["diagnostics"][-1]["reason"] == "wait_timeout"
    assert plan["collection"]["status"] == "not_started"


@pytest.mark.parametrize("invalidate", [None, "invalidated", "identity"])
@pytest.mark.parametrize("supplied_reference", [False, True])
def test_stream_native_plan_pins_sample_across_appends(
        tmp_path, observation_guests, monkeypatch, invalidate, supplied_reference):
    from binradar import plan_observations as planner

    guest, symbols = observation_guests[False]
    producer = _ConcretePlanningProducer(tmp_path / "concrete", guest, symbols["patch_site"],
                                         symbols["fault_site"], age=301)
    producer.add(b"\0")
    execute = planner._run_worker
    appended = []

    def worker(command, scratch, environment, timeout, prefix):
        if not appended:
            appended.append(True)
            producer.add(b"\1", normal=True)
            producer.writer.publish()
            if invalidate == "invalidated":
                producer.writer.close("failed", invalidated=True)
            elif invalidate == "identity":
                changed = {**producer.identity, "invocation": ["--different", "@@"]}
                (producer.run / "original-identity.json").write_text(json.dumps(changed))
        return execute(command, scratch, environment, timeout, prefix)

    monkeypatch.setattr(planner, "_run_worker", worker)
    reference = ["--fault-reference", hex(symbols["fault_site"])] if supplied_reference else []
    result = planner.main(["--binary", str(guest), "--patch-location", hex(symbols["patch_site"]),
                           *reference, "--concrete-run", str(producer.run),
                           "--stream", "--timeout", "3600", "--subject-timeout", "40",
                           "--output-dir", str(tmp_path / "plan")])
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert 0 < plan["collection"]["timeout_seconds"] <= 40
    assert plan["supplied_fault_reference"] == (hex(symbols["fault_site"]) if supplied_reference else None)
    assert plan["concrete_snapshot"]["boundary"]["sequence"] == 1
    assert plan["concrete_source"]["sequence"] == 1
    assert "minimizer_sha256" not in plan["concrete_source"]
    assert plan["concrete_snapshot"]["available_ids"] == ["corpus:0"]
    assert plan["concrete_snapshot"]["sampled_ids"] == ["corpus:0"]
    assert plan["concrete_snapshot"]["target_only"]
    if invalidate:
        assert result == 1 and plan["analysis_status"] == "execution_error"
        assert plan["slots"] == [] and plan["concrete_snapshot"]["usable_ids"] == []
        assert any(item.get("code") == "concrete_source_invalidated" for item in plan["diagnostics"])
    else:
        assert result == 0 and plan["analysis_status"] == "ok", plan
        assert plan["slots"] and plan["native_fault_reference"] == hex(symbols["fault_site"])
        assert plan["concrete_snapshot"]["usable_ids"] == ["corpus:0"]
        assert plan["concrete_snapshot"]["target_reproduced_at_site"]
        assert plan["corpus_counts"]["available"] == plan["corpus_counts"]["completed"] == 1


@pytest.mark.parametrize("closed,has_target", [(True, False), (False, False), (False, True)])
def test_stream_cli_wait_failure_never_claims_target_only(tmp_path, monkeypatch, closed, has_target):
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path)
    if has_target:
        producer.add(b"\0")
    if closed:
        producer.close()
    clock = [100.0]
    monkeypatch.setattr(planner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(planner.time, "time", lambda: producer.writer.started_at)
    monkeypatch.setattr(planner.time, "sleep", lambda delay: clock.__setitem__(0, clock[0] + delay))

    def unexpected_collection(*args):
        pytest.fail("a failed planning wait must not start collection or analysis")

    monkeypatch.setattr(planner, "_collect", unexpected_collection)
    result = planner.main([
        "--binary", str(tmp_path / "binary"), "--patch-location", hex(producer.site),
        "--fault-reference", hex(producer.fault), "--concrete-run", str(producer.run),
        "--stream", "--wait-timeout", "1", "--output-dir", str(tmp_path / "plan")])
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert result == 0
    assert plan["analysis_status"] == ("planning_wait_timeout" if has_target else "missing_target_crash")
    assert plan["planning_wait"]["targets"] == int(has_target)
    assert plan["collection"]["status"] == "not_started"
    assert plan["collection"]["elapsed_seconds"] == 0 and not plan["collection"]["cases"]
    assert plan["concrete_snapshot"]["sampled_ids"] == []
    assert not plan["concrete_snapshot"]["target_only"]
    assert not plan["concrete_snapshot"]["target_reproduced_at_site"]
    assert not plan["slots"]


@pytest.mark.parametrize("state", ["failed", "cancelled", "done"])
def test_stream_cli_pre_minimizer_failure_is_prompt_and_has_no_input_evidence(tmp_path, monkeypatch, state):
    from binradar import plan_observations as planner
    from binradar.concrete_stream import PRODUCER_STATUS

    binary = tmp_path / "binary"
    binary.write_bytes(b"original")
    run = tmp_path / "concrete"
    run.mkdir()
    (run / PRODUCER_STATUS).write_text(json.dumps({
        "schema_version": 1, "state": state, "started_at": 100.0,
        "reason": "fixture producer stopped before minimizer"}))

    def unexpected_work(*args):
        pytest.fail("terminal startup status must fail without sleeping or analyzing")

    monkeypatch.setattr(planner.time, "sleep", unexpected_work)
    monkeypatch.setattr(planner, "_collect", unexpected_work)
    result = planner.main([
        "--binary", str(binary), "--patch-location", "0x401000", "--fault-reference", "0x401010",
        "--concrete-run", str(run), "--stream", "--output-dir", str(tmp_path / "plan")])
    plan = json.loads((tmp_path / "plan/observation-plan.json").read_text())
    assert result == 1 and plan["analysis_status"] == "execution_error"
    assert plan["planning_wait"]["status"] == "failed"
    assert plan["planning_wait"]["targets"] == plan["planning_wait"]["normals"] == 0
    assert plan["collection"]["status"] == "failed" and plan["collection"]["cases"] == []
    assert plan["collection"]["elapsed_seconds"] == 0
    assert not plan["slots"] and plan["native_fault_reference"] is None
    assert "concrete_snapshot" not in plan and "concrete_source" not in plan
    assert any(item.get("code") == "concrete_producer_failed" and item["phase"] == "planning_wait"
               for item in plan["diagnostics"])
    assert not (run / "original-identity.json").exists() and not (run / "minimizer.sbsv").exists()


@pytest.mark.parametrize("changes", [
    {"schema_version": True}, {"schema_version": 1.0}, {"binary": None},
    {"invocation": "@@"}, {"invocation": [1]},
    {"original_sha256": "not-a-digest"}, {"original_sha256": int("1" * 64)},
    {"poc": {"path": "representative", "sha256": int("1" * 64)}},
    {"patch_location": "401000"},
    {"patch_location": "0x0"}, {"patch_location": "0x10000000000000000"},
    {"poc": {"sha256": "a" * 64}},
    {"poc": {"path": "representative", "sha256": "not-a-digest"}},
])
def test_planner_rejects_shared_identity_shape(tmp_path, changes):
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path)
    identity = {**producer.identity, **changes}
    (producer.run / "original-identity.json").write_text(json.dumps(identity))
    digest = producer.identity["original_sha256"]
    with pytest.raises(AnalysisError, match="invalid producer original-only execution identity"):
        planner._concrete_identity(identity, digest, producer.site)
    with pytest.raises(AnalysisError, match="invalid producer original-only execution identity"):
        planner._corpus(producer.run, digest, producer.site)


@pytest.mark.parametrize("options", [["--stream"], ["--subject-timeout", "100"],
                                     ["--wait-timeout", "1"], ["--wait-timeout", "7200"]])
def test_stream_cli_rejects_unbound_or_nonstream_budgets(tmp_path, options):
    from binradar import plan_observations as planner

    with pytest.raises(SystemExit) as error:
        planner.main(["--binary", "unused", "--patch-location", "0x401000", "--fault-reference", "0x401010",
                      "--crash-input", "unused", "--output-dir", str(tmp_path / "plan"), *options])
    assert error.value.code == 2 and not (tmp_path / "plan").exists()


@pytest.mark.parametrize("wall_jump", [-3600, 3600])
def test_stream_quiet_timer_uses_monotonic_elapsed_after_binding(tmp_path, monkeypatch, wall_jump):
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path)
    producer.add(b"\0")
    clock = [100.0]
    wall = [producer.writer.started_at + 299]
    sleeps = []
    monkeypatch.setattr(planner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(planner.time, "time", lambda: wall[0])

    def advance(delay):
        sleeps.append(delay)
        clock[0] += delay
        wall[0] += delay + wall_jump

    monkeypatch.setattr(planner.time, "sleep", advance)
    plan = {"diagnostics": [], "collection": {"cases": []}}
    reader, snapshot = planner._wait_for_snapshot(_planning_wait_args(tmp_path, producer), plan, clock[0])
    assert sleeps == [1.0] and not reader.closed
    assert plan["planning_wait"]["trigger"] == "timer"
    assert plan["planning_wait"]["concrete_elapsed_seconds"] == 300
    assert plan["concrete_snapshot"]["boundary"]["sequence"] == 1
    assert plan["concrete_snapshot"]["sampled_ids"] == ["corpus:0"]
    assert snapshot["selected"][0]["representative"]


def test_stream_late_normals_trigger_counts_before_timer(tmp_path, monkeypatch):
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path)
    for index in range(8):
        producer.add(b"\0" if index == 0 else b"\0" + bytes([index]))
    producer.writer.publish()
    clock = [100.0]
    monkeypatch.setattr(planner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(planner.time, "time", lambda: producer.writer.started_at)
    sleeps = []

    def arrive(delay):
        sleeps.append(delay)
        clock[0] += delay
        for index in range(8):
            producer.add(b"\1" + bytes([index]), normal=True)
        producer.writer.publish()

    monkeypatch.setattr(planner.time, "sleep", arrive)
    plan = {"diagnostics": [], "collection": {"cases": []}}
    reader, snapshot = planner._wait_for_snapshot(_planning_wait_args(tmp_path, producer), plan, clock[0])
    assert sleeps == [1.0] and not reader.closed
    assert plan["planning_wait"]["trigger"] == "counts"
    assert plan["planning_wait"]["concrete_elapsed_seconds"] == 1
    assert (plan["planning_wait"]["targets"], plan["planning_wait"]["normals"]) == (8, 8)
    assert plan["concrete_snapshot"]["sampled_ids"] == [
        f"corpus:{index + offset}" for index in range(8) for offset in (0, 8)]
    assert len(snapshot["cases"]) == 16


@pytest.mark.parametrize("budget", ["wait", "subject"])
@pytest.mark.parametrize("trigger", ["timer", "counts", "closed"])
def test_stream_deadline_precedes_newly_due_evidence(tmp_path, monkeypatch, budget, trigger):
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path)
    producer.add(b"\0")
    if trigger == "counts":
        for index in range(1, 8):
            producer.add(b"\0" + bytes([index]))
        for index in range(7):
            producer.add(b"\1" + bytes([index]), normal=True)
        producer.writer.publish()
    args = _planning_wait_args(tmp_path, producer)
    if budget == "wait":
        args.wait_timeout = 1
    else:
        args.subject_timeout = 1
    clock = [100.0]
    monkeypatch.setattr(planner.time, "monotonic", lambda: clock[0])
    timer = 300 if args.subject_timeout is None else min(300, .75 * min(args.wait_timeout, args.subject_timeout))
    monkeypatch.setattr(planner.time, "time", lambda: producer.writer.started_at + (timer - .5 if trigger == "timer" else 0))

    def arrive(delay):
        # Scheduling can resume at the hard bound even if a timer was earlier.
        clock[0] = 101
        if trigger == "counts":
            producer.add(b"last normal", normal=True)
            producer.writer.publish()
        elif trigger == "closed":
            producer.close()

    monkeypatch.setattr(planner.time, "sleep", arrive)
    plan = {"diagnostics": [], "collection": {"cases": []}}
    assert planner._wait_for_snapshot(args, plan, clock[0]) is None
    assert clock[0] == 101
    assert plan["analysis_status"] == "planning_wait_timeout"
    assert plan["planning_wait"]["status"] == "timeout"
    assert plan["collection"]["status"] == "not_started"
    assert plan["concrete_snapshot"]["sampled_ids"] == []


def test_stream_deadline_also_bounds_prefix_admission(tmp_path, monkeypatch):
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path, age=301)
    producer.add(b"\0")
    args = _planning_wait_args(tmp_path, producer)
    args.wait_timeout = 1
    clock = [100.0]
    poll = planner.ConcreteReader.poll

    def delayed(reader):
        rows = poll(reader)
        clock[0] += 1
        return rows

    monkeypatch.setattr(planner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(planner.ConcreteReader, "poll", delayed)
    plan = {"diagnostics": [], "collection": {"cases": []}}
    assert planner._wait_for_snapshot(args, plan, clock[0]) is None
    assert plan["analysis_status"] == "planning_wait_timeout"
    assert plan["planning_wait"]["status"] == "timeout"
    assert plan["collection"]["status"] == "not_started"


@pytest.mark.parametrize("invalidate", [None, "invalidated", "identity", "restart"])
def test_stream_synthetic_plan_ignores_late_inputs_but_not_identity(
        tmp_path, synthetic_collection, invalidate):
    from binradar.concrete_stream import WATERMARK

    run, _ = synthetic_collection
    producer = _ConcretePlanningProducer(tmp_path / "concrete", run.binary,
                                         run.symbols["patch_site"], run.symbols["fault_site"], age=301)
    producer.add(b"\0")
    appended = []

    def worker(scratch, environment, allowance, prefix, publish):
        if not appended:
            appended.append(True)
            producer.add(b"\1", normal=True)
            producer.writer.publish()
            # This later committed member is deliberately unavailable. The
            # sealed planner must not admit or authenticate the unsampled tail.
            (producer.run / "minimized/1").unlink()
            if invalidate == "invalidated":
                producer.writer.close("failed", invalidated=True)
            elif invalidate == "identity":
                (producer.run / "original-identity.json").write_text(json.dumps({
                    **producer.identity, "invocation": ["--different", "@@"]}))
            elif invalidate == "restart":
                path = producer.run / WATERMARK
                boundary = json.loads(path.read_text())
                boundary["run_id"] = "different-run"
                path.write_text(json.dumps(boundary))
        return publish()

    status, plan, admitted = run(worker, concrete=producer, require_stability=False)
    assert plan["concrete_snapshot"]["boundary"]["sequence"] == 1
    assert plan["concrete_source"]["sequence"] == 1
    assert plan["concrete_snapshot"]["available_ids"] == ["corpus:0"]
    assert plan["concrete_snapshot"]["sampled_ids"] == ["corpus:0"]
    assert plan["corpus_counts"]["available"] == plan["corpus_counts"]["selected"] == 1
    assert plan["corpus_counts"]["available_by_outcome"]["normal"] == 0
    assert plan["concrete_snapshot"]["target_only"]
    assert admitted == [("corpus:0", 85)]
    if invalidate is None:
        assert status == 0 and plan["analysis_status"] == "ok", plan
        assert plan["concrete_snapshot"]["usable_ids"] == ["corpus:0"]
        assert plan["concrete_snapshot"]["target_reproduced_at_site"]
    else:
        assert status == 1 and plan["analysis_status"] == "execution_error", plan
        assert plan["concrete_snapshot"]["usable_ids"] == []
        assert not plan["concrete_snapshot"]["target_reproduced_at_site"]
        assert any(row.get("code") == "concrete_source_invalidated" for row in plan["diagnostics"])


@pytest.mark.parametrize("timeout,subject_timeout,expected", [
    (3, None, 3), (3600, None, 3600), (None, None, 1800),
    (3600, 50, 40), (3, 50, 3), (None, 50, 10),
])
def test_stream_waiting_does_not_spend_analyzer_or_subject_share(
        tmp_path, synthetic_collection, monkeypatch, timeout, subject_timeout, expected):
    from binradar import plan_observations as planner

    run, _ = synthetic_collection
    producer = _ConcretePlanningProducer(tmp_path / "concrete", run.binary,
                                         run.symbols["patch_site"], run.symbols["fault_site"])
    producer.add(b"\0")
    clock = [100.0]
    monkeypatch.setattr(planner.time, "monotonic", lambda: clock[0])
    timer = 300 if subject_timeout is None else min(300, .75 * subject_timeout)
    monkeypatch.setattr(planner.time, "time", lambda: producer.writer.started_at + timer - 1)
    monkeypatch.setattr(planner.time, "sleep", lambda delay: clock.__setitem__(0, clock[0] + 10))
    options = [] if subject_timeout is None else ["--subject-timeout", str(subject_timeout)]
    status, plan, admitted = run(lambda *args: args[-1](), concrete=producer, timeout=timeout,
                                 require_stability=False, extra_args=options)
    assert status == 0 and plan["analysis_status"] == "ok", plan
    assert plan["planning_wait"]["elapsed_seconds"] == 10
    assert plan["collection"]["timeout_seconds"] == expected
    assert plan["collection"]["elapsed_seconds"] == 0
    assert admitted == [("corpus:0", 85)]
    assert run.analyzed[0]["deadline"] <= clock[0] + expected


def test_stream_concrete_target_does_not_replace_native_reproduction(tmp_path, synthetic_collection):
    run, _ = synthetic_collection
    producer = _ConcretePlanningProducer(tmp_path / "concrete", run.binary,
                                         run.symbols["patch_site"], run.symbols["fault_site"], age=301)
    producer.add(b"\0")

    def refused(scratch, environment, allowance, prefix, publish):
        rows = [{"kind": "header", "schema_version": 2},
                {"kind": "end", "status": "unsupported-process"}]
        (scratch / "trace.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
        return 0

    status, plan, admitted = run(lambda *args: args[-1](), concrete=producer,
                                 require_stability=False, probe=refused)
    assert status == 0 and plan["analysis_status"] == "unsupported-process", plan
    assert not admitted and not run.analyzed and not plan["slots"]
    assert plan["concrete_snapshot"]["sampled_ids"] == ["corpus:0"]
    assert plan["concrete_snapshot"]["usable_ids"] == []
    assert not plan["concrete_snapshot"]["target_reproduced_at_site"]
    assert plan["native_fault_reference"] is None


@pytest.mark.parametrize("option", ["--wait-timeout", "--subject-timeout"])
@pytest.mark.parametrize("seconds", ["0", "-1", "nan", "inf"])
def test_stream_cli_rejects_invalid_wait_and_subject_budget(tmp_path, option, seconds):
    from binradar import plan_observations as planner

    with pytest.raises(SystemExit) as error:
        planner.main(["--binary", "unused", "--patch-location", "0x401000", "--fault-reference", "0x401010",
                      "--concrete-run", "unused", "--stream", option, seconds,
                      "--output-dir", str(tmp_path / "plan")])
    assert error.value.code == 2 and not (tmp_path / "plan").exists()


def test_non_stream_requires_explicit_fault_reference(tmp_path, capsys):
    from binradar import plan_observations as planner
    with pytest.raises(SystemExit) as error:
        planner.main(['--binary', 'unused', '--patch-location', '0x401000',
                      '--concrete-run', 'unused', '--output-dir', str(tmp_path / 'plan')])
    assert error.value.code == 2
    assert '--fault-reference is required without --stream' in capsys.readouterr().err
    assert not (tmp_path / 'plan').exists()


@pytest.mark.parametrize("collect,subject,trigger", [
    pytest.param(300, 300, 225, id="short300"),
    pytest.param(262.5, 600, 196.875, id="paired262.5"),
])
@pytest.mark.parametrize("late", [False, True], ids=["ready-target", "timerlate-target"])
def test_stream_short_window_preserves_analyzer_allowance(
        tmp_path, synthetic_collection, monkeypatch, collect, subject, trigger, late):
    from binradar import plan_observations as planner

    run, _ = synthetic_collection
    producer = _ConcretePlanningProducer(tmp_path / "concrete", run.binary,
                                         run.symbols["patch_site"], run.symbols["fault_site"])
    if not late:
        producer.add(b"\0")
    clock = [0.0]
    monkeypatch.setattr(planner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(planner.time, "time", lambda: producer.writer.started_at + clock[0])
    target_at = trigger + 1

    def advance(delay):
        clock[0] += delay
        if late and clock[0] >= target_at and producer.sequence == 0:
            producer.add(b"\0")

    monkeypatch.setattr(planner.time, "sleep", advance)
    status, plan, admitted = run(lambda *args: args[-1](), concrete=producer, timeout=1800,
                                 require_stability=False,
                                 extra_args=["--wait-timeout", str(collect),
                                             "--subject-timeout", str(subject)])
    expected_start = target_at if late else trigger
    assert status == 0 and admitted == [("corpus:0", 85)], plan
    assert plan["planning_wait"]["trigger"] == "timer"
    assert plan["planning_wait"]["trigger_seconds"] == trigger
    assert plan["planning_wait"]["elapsed_seconds"] == expected_start
    assert plan["collection"]["timeout_seconds"] == subject - expected_start
    assert plan["concrete_snapshot"]["target_reproduced_at_site"]
    assert plan["concrete_snapshot"]["sampled_ids"] == ["corpus:0"]
    assert not plan.get("k0_fallback", False)


def test_stream_short300_missing_target_timeout_remains_gap(tmp_path, monkeypatch):
    from binradar import plan_observations as planner

    producer = _planning_producer(tmp_path)
    clock = [0.0]
    monkeypatch.setattr(planner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(planner.time, "time", lambda: producer.writer.started_at + clock[0])
    monkeypatch.setattr(planner.time, "sleep", lambda delay: clock.__setitem__(0, clock[0] + delay))
    args = _planning_wait_args(tmp_path, producer)
    args.wait_timeout = args.subject_timeout = 300
    plan = {"diagnostics": [], "collection": {"cases": []}}
    assert planner._wait_for_snapshot(args, plan, 0) is None
    assert clock[0] == 300 and plan["analysis_status"] == "missing_target_crash"
    assert plan["collection"]["status"] == "not_started"
    assert plan["concrete_snapshot"]["sampled_ids"] == []
    assert not plan.get("k0_fallback", False)


def test_representative_probe_budget_is_solo_not_worker_share(tmp_path, synthetic_collection):
    run, _ = synthetic_collection
    observed = []

    def probe(scratch, environment, allowance, prefix, publish):
        observed.append(int(environment["BINRADAR_OBS_MAX_TRACE_BYTES"]))
        return publish()

    status, plan, admitted = run(lambda *args: args[-1](), workers=4, extra=1,
                                 require_stability=False, probe=probe)
    assert status == 0 and len(admitted) == 4, plan
    assert observed == [run.budgets[0].limit]
    assert run.budgets[0].worker_limit == run.budgets[0].limit // 4


def test_worker_executable_copy_count_and_replay_input_isolation(
        tmp_path, synthetic_collection, monkeypatch):
    from binradar import plan_observations as planner

    run, _ = synthetic_collection
    copied, hashed, versions, executed = [], [], {}, []
    copyfile, sha256 = planner.shutil.copyfile, planner._sha256

    def copy(source, destination, *args, **kwargs):
        if Path(destination).name == "subject.orig":
            copied.append(Path(destination))
        return copyfile(source, destination, *args, **kwargs)

    def digest(path):
        if Path(path).name == "subject.orig":
            hashed.append(path)
        return sha256(path)

    def replay(scratch, environment, allowance, prefix, publish):
        assert not (scratch / "previous-replay").exists()
        executable = scratch / "subject.orig"
        inode = executable.stat().st_ino
        assert versions.setdefault(scratch, inode) == inode
        (scratch / "previous-replay").mkdir()
        (scratch / "previous-replay" / "mutable-output").write_bytes(b"discard me")
        executed.append(prefix.name)
        return publish()

    monkeypatch.setattr(planner.shutil, "copyfile", copy)
    monkeypatch.setattr(planner, "_sha256", digest)
    status, plan, admitted = run(replay, probe=replay, workers=4, extra=31, timeout=30)
    assert status == 0 and len(admitted) == 128, plan
    assert len(executed) == 129
    assert len(copied) == len(set(copied)) == 4
    assert hashed == []


@pytest.mark.parametrize("change", ["chmod", "hardlink", "touch", "bytes"])
def test_frozen_copy_admits_actual_bytes_not_metadata_veto(tmp_path, monkeypatch, change):
    from binradar import plan_observations as planner

    source, destination = tmp_path / "source", tmp_path / "frozen"
    source.write_bytes(b"original input")
    copyfile = planner.shutil.copyfile

    def copy_and_change(original, frozen):
        result = copyfile(original, frozen)
        if change == "chmod":
            source.chmod(0o600)
        elif change == "hardlink":
            os.link(source, tmp_path / "linked-source")
        elif change == "touch":
            state = source.stat()
            os.utime(source, ns=(state.st_atime_ns, state.st_mtime_ns + 1_000_000_000))
        else:
            source.write_bytes(b"modified input")
        return result

    monkeypatch.setattr(planner.shutil, "copyfile", copy_and_change)
    if change == "bytes":
        with pytest.raises(AnalysisError, match="input changed during capture"):
            planner._copy_frozen(source, destination)
    else:
        assert planner._copy_frozen(source, destination) == planner._sha256(source)
        assert destination.read_bytes() == b"original input"


@pytest.mark.parametrize("change", ["chmod", "hardlink", "touch", "replacement", "bytes"])
def test_retained_trace_versions_check_content_not_ctime(tmp_path, monkeypatch, change):
    from binradar import plan_observations as planner

    path = tmp_path / "retained.jsonl"
    payload = (b'{"kind":"header","schema_version":2}\n'
               b'{"kind":"patch","pc":4096}\n'
               b'{"kind":"end","status":"ok"}\n')
    path.write_bytes(payload)
    loader = planner._records_loader(path, len(payload), result=0, patch_location=4096,
                                     target_pc=4097, outcome="normal", stability_only=False,
                                     excluded_global_ranges=[])
    hashed = []
    sha256 = planner._sha256
    monkeypatch.setattr(planner, "_sha256", lambda source: (hashed.append(source), sha256(source))[1])
    if change == "chmod":
        path.chmod(0o400)
    elif change == "hardlink":
        os.link(path, tmp_path / "linked")
    elif change == "touch":
        state = path.stat()
        os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns + 1_000_000_000))
    elif change == "replacement":
        replacement = tmp_path / "replacement"
        replacement.write_bytes(payload)
        replacement.replace(path)
    else:
        state = path.stat()
        path.write_bytes(payload.replace(b"4096", b"4095"))
        # A rapid same-size write may share the filesystem's mtime tick.
        # Exercise the changed-content-version contract deterministically.
        os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns + 1_000_000_000))
    if change == "bytes":
        with pytest.raises(AnalysisError, match="retained analysis trace changed"):
            loader.verify()
        assert hashed == [path]
    else:
        loader.verify()
        assert loader()[1]["pc"] == 4096
        assert hashed == ([path] if change in ("touch", "replacement") else [])
