#!/usr/bin/env python3
"""P1 regression coverage: patch-0 baseline validation and E9 identity.

The validator decides whether the BINRADAR phase's unmutated baseline
reproduces the POC under the selected artifact.  These tests pin the
observable contract:

- artifact comparisons consume canonical tracer identities directly, without
  reinterpreting call triples or trampoline ranges;
- a clean normal exit is `normal`, not an unidentified crash;
- a crash at a provably different original instruction is `different-fault`;
- a missing validated reference or a timeout is `unusable`;
- the run environment is stripped of every phase descriptor while keeping
  the phase's crash-detection policy, and the run uses the phase tracer
  configuration.
"""

import hashlib
import json
import signal
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest



from binradar import binradar_baseline
from binradar import binradar_verifier


REFERENCE = binradar_verifier.TracerFaultReference(0x44eced, "provenance-access")
STOP_ROW = "[snapshot] [finding-stop] [version 1] [process-outcome unknown] [entrypoint-hit 1]"
def _identity_runner(tmp_path, *, entry=0x400100):
    original = tmp_path / "guest.orig"
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", header, 24, entry)
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HH", header, 54, 56, 1)
    original.write_bytes(bytes(header) + struct.pack(
        "<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 0, 0x100000, 0x1000))
    metadata = {}
    for suffix, base in (("brpatched", 0x600000), ("brcached", 0x700000)):
        artifact = tmp_path / f"guest.{suffix}"
        if not artifact.exists():
            continue
        artifact.write_bytes(suffix.encode())
        from binradar.observation_plan import publish_artifact_observations
        publish_artifact_observations(artifact, original)
        artifact.with_name(artifact.name + ".e9map.json").write_text(json.dumps({
            "version": 1,
            "artifact-sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            "original-sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
            "instructions": [{"relocated": base + 0x20, "original": 0x4585dd},
                             {"relocated": base + 0x10, "original": 0x401000}],
        }))
        metadata[suffix] = (f"{base:#x}-{base + 0x1000:#x}", [])
    return binradar_verifier.BinRadarQemuRunner(
        str(tmp_path), "guest", "@@", "0x401000", e9_metadata=metadata)


def _log(*rows: str) -> str:
    return f"[memcheck] [policy {binradar_verifier.MEMCHECK_POLICY}]\n" + "\n".join(rows) + "\n"


def _reference_row(address: int, source: str = "provenance-access",
                   valid: str = "true") -> str:
    row = (f"[snapshot] [fault-reference] [version 4] [valid {valid}] "
           f"[source {source}] [address {address:x}] [image none] [image-offset 0] "
           f"[signal {11 if source == 'guest-signal' and valid == 'true' else 0}] [callee-image none] [callee-offset 0]")
    if valid == "true" and source in ("provenance-access", "syscall-request"):
        row += "\n" + STOP_ROW
    return row


NORMAL_ROW = "[snapshot] [exit] [normal] [entrypoint-hit 1]"
CRASH_ROW = ("[snapshot] [crash] [hit-count 1] [reason memcheck] "
             "[guest_pc 401000] [guest_cs_base 0] [fault_addr 401000] "
             "[host_fault_addr 0]")


def _result(success=True, timed_out=False, exit_code=0, stderr=""):
    return SimpleNamespace(success=success, timed_out=timed_out,
                           exit_code=exit_code, stderr=stderr,
                           decode_status=lambda: str(exit_code))


def _classify(log, *, reference=REFERENCE, result=None):
    return binradar_baseline._classify(
        ".brpatched", result if result is not None else _result(stderr=log),
        reference)


@pytest.mark.parametrize("ack", [
    "", "[memcheck] [policy old]\n", "[memcheck] [policy coverage-v1]\n",
    "[memcheck] [policy coverage-v2]\n", "[memcheck] [policy coverage-v3]\n",
    "[memcheck] [policy coverage-v4]\n", "[memcheck] [policy coverage-v5]\n",
    "[memcheck] [policy coverage-v6]\n", "[memcheck] [policy coverage-v7]\n"])
@pytest.mark.parametrize("outcome", [NORMAL_ROW, _reference_row(REFERENCE.address)])
def test_missing_or_mismatched_policy_ack_is_unusable(ack, outcome):
    check = _classify(ack + outcome + "\n")
    assert check.status is binradar_baseline.BaselineStatus.UNUSABLE
    assert check.reference is None


@pytest.mark.parametrize("policy", [None, "old", "unavailable", "coverage-v1", "coverage-v2", "coverage-v3", "coverage-v4", "coverage-v5", "coverage-v6", "coverage-v7"])
def test_stale_probe_policy_prevents_baseline_execution(tmp_path, monkeypatch, policy):
    calls = []
    monkeypatch.setattr(binradar_baseline, "_run_tracer", lambda *a: calls.append(a))
    with pytest.raises(ValueError, match="--run-id n"):
        binradar_baseline.validate_patch_zero_baseline(
            str(tmp_path), {}, original="guest.orig", probe_reference=REFERENCE,
            selected_binary="guest.brpatched", test_cmd="@@",
            testcase="poc", timeout=1, rundir=str(tmp_path), identity_runner=_identity_runner(tmp_path),
            probe_policy=policy)
    assert calls == []


@pytest.mark.parametrize("address", [0, REFERENCE.address])
def test_matching_identity_is_reproduced(address):
    reference = binradar_verifier.TracerFaultReference(address, "provenance-access")
    check = _classify(_log(_reference_row(address), CRASH_ROW), reference=reference)
    assert check.status is binradar_baseline.BaselineStatus.REPRODUCED


def test_canonical_non_call_identity_is_compared_without_remapping():
    reference = binradar_verifier.TracerFaultReference(0x4585dd, "provenance-access")
    check = _classify(_log(_reference_row(0x4585dd), CRASH_ROW),
                      reference=reference)
    assert check.status is binradar_baseline.BaselineStatus.REPRODUCED
    # The classifier cannot authorize a raw trampoline PC; canonicalization
    # belongs to the tracer, and the raw PC is never a fallback equality key.
    raw = _classify(_log(_reference_row(0x2aca9573), CRASH_ROW),
                    reference=reference)
    assert raw.status is binradar_baseline.BaselineStatus.DIFFERENT_FAULT


def test_provably_different_instruction_is_different_fault():
    check = _classify(_log(_reference_row(0x403510, "guest-signal"), CRASH_ROW))
    assert check.status is binradar_baseline.BaselineStatus.DIFFERENT_FAULT
    assert "0x44eced" in check.detail


@pytest.mark.parametrize("source", ["provenance-access", "syscall-request"])
@pytest.mark.parametrize("defect", [None, "missing", "truncated", "version", "outcome", "negative-hit",
                                    "duplicate", "guest-exit", "extra-field", "host-fault"])
def test_current_finding_requires_completed_unknown_outcome_stop(source, defect):
    reference = binradar_verifier.TracerFaultReference(0x1234, source)
    row = _reference_row(reference.address, source).split("\n")[0]
    stop = STOP_ROW
    if defect == "missing":
        stop = "[prov] [pending-finding] [version 1]"
    elif defect == "version":
        stop = stop.replace("version 1", "version 2")
    elif defect == "outcome":
        stop = stop.replace("process-outcome unknown", "process-outcome normal")
    elif defect == "negative-hit":
        stop = stop.replace("entrypoint-hit 1", "entrypoint-hit -1")
    elif defect == "duplicate":
        stop += "\n" + STOP_ROW
    elif defect == "guest-exit":
        stop += "\n" + NORMAL_ROW
    elif defect == "extra-field":
        stop += " [signal 11]"
    elif defect == "host-fault":
        stop += "\n[tracer] [host-fault] [signal 11]"
    log = _log(row, stop)
    if defect == "truncated":
        log = log.rstrip("\n")
    check = _classify(log, reference=reference)
    assert check.status is (binradar_baseline.BaselineStatus.REPRODUCED if defect is None
                            else binradar_baseline.BaselineStatus.UNUSABLE)


@pytest.mark.parametrize("exit_code,timed_out", [(0, True), (-11, False), (127, False)])
def test_completed_stop_does_not_override_interrupted_execution(exit_code, timed_out):
    log = _log(_reference_row(REFERENCE.address))
    result = _result(stderr=log, exit_code=exit_code, timed_out=timed_out)
    check = _classify(log, result=result)
    assert check.status is binradar_baseline.BaselineStatus.UNUSABLE
    assert check.reference is None


def test_clean_normal_exit_is_normal_not_unusable():
    check = _classify(_log(NORMAL_ROW))
    assert check.status is binradar_baseline.BaselineStatus.NORMAL


def test_missing_reference_makes_crash_unusable():
    check = _classify(_log(_reference_row(0x44eced), CRASH_ROW), reference=None)
    assert check.status is binradar_baseline.BaselineStatus.UNUSABLE


def test_invalid_reference_row_is_not_promoted():
    """A legacy/invalid published row must not become a fault identity."""
    invalid = _reference_row(0x1234, "unavailable", valid="false")
    check = _classify(_log(invalid, CRASH_ROW))
    assert check.status is binradar_baseline.BaselineStatus.UNUSABLE


def test_timeout_is_unusable():
    check = _classify(NORMAL_ROW, result=_result(
        success=False, timed_out=True, exit_code=-9))
    assert check.status is binradar_baseline.BaselineStatus.UNUSABLE
    assert "timeout" in check.detail


def test_external_termination_signal_never_validates_a_baseline():
    """`execute_await` reports success for a process killed by an external
    termination signal, and the tracer can salvage the interrupted guest pc
    as a valid-looking fault reference (or emit a normal row) at its kill PC.
    Neither is this artifact's baseline identity, so both must be `unusable`
    even though the run reports `success`."""
    crash_log = _log(_reference_row(0x44eced), CRASH_ROW)
    for signal_number in sorted(binradar_verifier.TRACER_CANCELLATION_SIGNALS):
        killed = _result(exit_code=-int(signal_number), stderr=crash_log)
        check = _classify(crash_log, result=killed)
        assert check.status is binradar_baseline.BaselineStatus.UNUSABLE
        normal_killed = _result(exit_code=-int(signal_number),
                                stderr=_log(NORMAL_ROW))
        assert _classify(_log(NORMAL_ROW), result=normal_killed).status \
            is binradar_baseline.BaselineStatus.UNUSABLE


def test_genuine_guest_fault_signal_is_not_a_cancellation():
    """QEMU re-raises a genuine guest fault as a negative return code. Those
    must stay usable; only the external termination signals are rejected."""
    for signal_number in (signal.SIGSEGV, signal.SIGBUS, signal.SIGABRT):
        assert not binradar_verifier.tracer_execution_cancelled(-signal_number)
    crash_log = _log(_reference_row(0x44eced, "guest-signal"), CRASH_ROW)
    check = _classify(
        crash_log,
        reference=binradar_verifier.TracerFaultReference(0x44eced, "guest-signal", signal=11),
        result=_result(exit_code=-int(signal.SIGSEGV), stderr=crash_log))
    assert check.status is binradar_baseline.BaselineStatus.REPRODUCED


def test_controlled_environment_keeps_policy_and_drops_descriptors():
    phase = {
        "BINRADAR_MEMCHECK_ENABLE": "0",
        "BINRADAR_MEMCHECK_POLICY": "wrong",
        "PLT_INFO_FILE": "/w/plt_info.txt",
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "SYMBOLIC_TESTCASE_NAME": "/w/poc",
        # phase descriptors and destinations that must not leak
        "BINRADAR_FORKSERVER_CTRL_R": "7",
        "BINRADAR_FORKSERVER_STAT_W": "8",
        "BINRADAR_FORKSERVER_BASELINE_TIMEOUT": "900",
        "QEMU_RAND_SEED": "",
        "PATCH_FD": "9",
        "BINRADAR_PATCH_FD_R": "10",
        "PATCH_CACHED_FD": "11",
        "BRCACHE_MAX_BYTES": "67108864",
        "BINRADAR_PATCH_CACHE_ENABLE": "1",
        "BINRADAR_PATCH_SHM_KEY": "0x1234",
        "BINRADAR_PATCH_CNT": "30",
        "BINRADAR_REPLAY_NO_OBSERVATION_LIMIT": "65",
        "BINRADAR_REPLAY_STRICT_AUDIT": "1",
        "BINRADAR_EVIDENCE_FILE": "/w/binradar.br",
        "BINRADAR_TRACER_LOG_FILE": "/w/binradar-tracer-msg.log",
        "BINRADAR_PROBE_FILE": "/w/probe.sbsv",
        "AFL_QEMU_INST_RANGES": "0x1-0x2",
        "TAOSC_PRED": "p0",
    }
    env = binradar_baseline._controlled_environment(
        phase, e9_ranges="0x6ffff000-0x70005000",
        relocated_calls="0x6ffffff6:0x4d60a5:0x4d60aa")

    # Checker policy is pinned even when inherited configuration disagrees.
    assert env["BINRADAR_MEMCHECK_ENABLE"] == "1"
    assert env["PLT_INFO_FILE"] == "/w/plt_info.txt"
    assert env["QEMU_RAND_SEED"] == ""
    assert "BINRADAR_FORKSERVER_BASELINE_TIMEOUT" not in env
    assert env["SYMBOLIC_INJECT_INPUT_MODE"] == "FROM_FILE"
    assert env["E9_EXCLUDE_RANGES"] == "0x6ffff000-0x70005000"
    assert env["E9_RELOCATED_CALL_JUMPS"] == "0x6ffffff6:0x4d60a5:0x4d60aa"
    # descriptors and destinations stripped
    for key in ("BINRADAR_FORKSERVER_CTRL_R", "BINRADAR_FORKSERVER_STAT_W",
                "BINRADAR_PATCH_FD_R", "PATCH_CACHED_FD", "BRCACHE_MAX_BYTES",
                "BINRADAR_PATCH_CACHE_ENABLE", "BINRADAR_PATCH_SHM_KEY",
                "BINRADAR_PATCH_CNT", "BINRADAR_EVIDENCE_FILE",
                "BINRADAR_REPLAY_NO_OBSERVATION_LIMIT", "BINRADAR_REPLAY_STRICT_AUDIT",
                "BINRADAR_TRACER_LOG_FILE", "BINRADAR_PROBE_FILE",
                "AFL_QEMU_INST_RANGES", "TAOSC_PRED"):
        assert key not in env, key
    assert env["BINRADAR_FORKSERVER_ENABLE"] == "0"
    assert env["PATCH_ID"] == "0"
    assert "PATCH_FD" not in env  # only added when a drained pipe is passed


def test_controlled_environment_adds_patch_fd_only_when_requested():
    env = binradar_baseline._controlled_environment({}, patch_fd=-1)
    assert env["PATCH_FD"] == "-1"


def test_clean_original_is_normal_not_unusable(tmp_path, monkeypatch):
    original = tmp_path / "guest.orig"
    patched = tmp_path / "guest.brpatched"
    original.touch()
    patched.touch()
    monkeypatch.setattr(
        binradar_baseline, "_run_tracer",
        lambda *args, **kwargs: _result(exit_code=1, stderr=_log(NORMAL_ROW)))

    result = binradar_baseline.validate_patch_zero_baseline(
        str(tmp_path), {}, original=str(original), probe_reference=None,
        selected_binary=str(patched),
        test_cmd="@@", testcase=str(tmp_path / "poc"), timeout=1,
        rundir=str(tmp_path), identity_runner=_identity_runner(tmp_path),
        probe_policy=binradar_verifier.MEMCHECK_POLICY)
    assert result.check(".orig").status is binradar_baseline.BaselineStatus.NORMAL


def test_matching_artifacts_do_not_override_a_different_probe(tmp_path, monkeypatch):
    original = tmp_path / "guest.orig"
    patched = tmp_path / "guest.brpatched"
    original.touch()
    patched.touch()
    observed = _log(_reference_row(0x402000), CRASH_ROW)
    monkeypatch.setattr(
        binradar_baseline, "_run_tracer",
        lambda *args, **kwargs: _result(stderr=observed))
    result = binradar_baseline.validate_patch_zero_baseline(
        str(tmp_path), {}, original=str(original), probe_reference=REFERENCE,
        selected_binary=str(patched),
        test_cmd="@@", testcase=str(tmp_path / "poc"), timeout=1,
        rundir=str(tmp_path), identity_runner=_identity_runner(tmp_path),
        probe_policy=binradar_verifier.MEMCHECK_POLICY)
    assert result.reference == REFERENCE
    assert result.check(".orig").status is binradar_baseline.BaselineStatus.DIFFERENT_FAULT
    assert result.selected.status is binradar_baseline.BaselineStatus.DIFFERENT_FAULT


def test_artifact_match_cannot_hide_normal_original(tmp_path, monkeypatch):
    original = tmp_path / "guest.orig"
    patched = tmp_path / "guest.brpatched"
    original.touch()
    patched.touch()
    monkeypatch.setattr(
        binradar_baseline, "_run_tracer",
        lambda _w, binary, *_args: _result(stderr=(
            _log(NORMAL_ROW) if binary == str(original)
            else _log(_reference_row(REFERENCE.address), CRASH_ROW))))
    result = binradar_baseline.validate_patch_zero_baseline(
        str(tmp_path), {}, original=str(original), probe_reference=REFERENCE,
        selected_binary=str(patched),
        test_cmd="@@", testcase=str(tmp_path / "poc"), timeout=1,
        rundir=str(tmp_path), identity_runner=_identity_runner(tmp_path),
        probe_policy=binradar_verifier.MEMCHECK_POLICY)
    assert result.check(".orig").status is binradar_baseline.BaselineStatus.NORMAL
    assert result.selected.status is binradar_baseline.BaselineStatus.UNUSABLE


def test_preflight_deadline_skips_later_artifact(tmp_path, monkeypatch):
    original = tmp_path / "guest.orig"
    patched = tmp_path / "guest.brpatched"
    original.touch()
    patched.touch()
    calls = []
    def run(_w, binary, _env, _cmd, _poc, remaining, _stderr_path):
        calls.append((binary, remaining))
        return _result(stderr=_log(_reference_row(REFERENCE.address), CRASH_ROW))
    ticks = iter((0.0, 2.0))
    monkeypatch.setattr(binradar_baseline, "_run_tracer", run)
    monkeypatch.setattr(binradar_baseline.time, "monotonic", lambda: next(ticks))
    result = binradar_baseline.validate_patch_zero_baseline(
        str(tmp_path), {}, original=str(original), probe_reference=REFERENCE,
        selected_binary=str(patched),
        test_cmd="@@", testcase=str(tmp_path / "poc"), timeout=10,
        phase_deadline=1.0,
        rundir=str(tmp_path), identity_runner=_identity_runner(tmp_path),
        probe_policy=binradar_verifier.MEMCHECK_POLICY)
    assert calls == [(str(original), 1.0)]
    assert result.check(".orig").status is binradar_baseline.BaselineStatus.REPRODUCED
    assert result.selected.status is binradar_baseline.BaselineStatus.UNUSABLE


def test_preflight_uses_each_executed_artifacts_exact_map(tmp_path, monkeypatch):
    for suffix in ("orig", "brpatched", "brcached"):
        (tmp_path / f"guest.{suffix}").touch()
    runner = _identity_runner(tmp_path)
    environments = {}

    def run(_workdir, binary, environment, *_args):
        environments[Path(binary).suffix] = environment
        return _result(stderr=_log(_reference_row(REFERENCE.address), CRASH_ROW))

    monkeypatch.setattr(binradar_baseline, "_run_tracer", run)
    binradar_baseline.validate_patch_zero_baseline(
        str(tmp_path), {"E9_RELOCATED_INSTRUCTIONS": "dead:beef",
                        "E9_ORIGINAL_ENTRYPOINT": "deadbeef"},
        original=str(tmp_path / "guest.orig"), probe_reference=REFERENCE,
        selected_binary=str(tmp_path / "guest.brcached"), test_cmd="@@",
        testcase="poc", timeout=1, rundir=str(tmp_path), identity_runner=runner,
        probe_policy=binradar_verifier.MEMCHECK_POLICY)
    assert environments[".orig"]["E9_RELOCATED_INSTRUCTIONS"] == ""
    assert environments[".orig"]["E9_ORIGINAL_ENTRYPOINT"] == ""
    assert environments[".brpatched"]["E9_ORIGINAL_ENTRYPOINT"] == "400100"
    assert environments[".brcached"]["E9_ORIGINAL_ENTRYPOINT"] == "400100"
    assert environments[".brpatched"]["E9_RELOCATED_INSTRUCTIONS"] == (
        "600010:401000,600020:4585dd")
    assert environments[".brcached"]["E9_RELOCATED_INSTRUCTIONS"] == (
        "700010:401000,700020:4585dd")
    assert runner.tracer_instruction_pairs(str(tmp_path / "guest.brcached")) == (
        environments[".brcached"]["E9_RELOCATED_INSTRUCTIONS"])
    assert runner.concrete_fault_identity(0x700020, str(tmp_path / "guest.brcached")) == (
        0x4585dd, "relocated")


def test_selected_only_preflight_ignores_stale_patched_artifact(tmp_path, monkeypatch):
    for suffix in ("orig", "brpatched", "brcached"):
        (tmp_path / f"guest.{suffix}").touch()
    runner = _identity_runner(tmp_path)
    (tmp_path / "guest.brpatched.e9map.json").unlink()
    monkeypatch.setattr(
        binradar_baseline, "_run_tracer",
        lambda *args: _result(stderr=_log(_reference_row(REFERENCE.address), CRASH_ROW)))

    result = binradar_baseline.validate_patch_zero_baseline(
        str(tmp_path), {}, original=str(tmp_path / "guest.orig"),
        probe_reference=REFERENCE, selected_binary=str(tmp_path / "guest.brcached"),
        test_cmd="@@", testcase="poc", timeout=1, rundir=str(tmp_path), identity_runner=runner,
        probe_policy=binradar_verifier.MEMCHECK_POLICY, selected_only=True)
    assert result.selected.status is binradar_baseline.BaselineStatus.REPRODUCED
    assert [check.artifact for check in result.checks] == [".orig", ".brcached"]


@pytest.mark.parametrize("corruption", ["missing", "artifact", "original", "duplicate",
                                        "conflicting", "range", "native", "uint64",
                                        "duplicate-field"])
def test_bad_artifact_map_rejects_before_any_preflight_launch(
        tmp_path, monkeypatch, corruption):
    for suffix in ("orig", "brpatched", "brcached"):
        (tmp_path / f"guest.{suffix}").touch()
    runner = _identity_runner(tmp_path)
    sidecar = tmp_path / "guest.brcached.e9map.json"
    data = json.loads(sidecar.read_text())
    if corruption == "missing":
        sidecar.unlink()
    elif corruption == "duplicate-field":
        sidecar.write_text('{"version":1,"version":1}')
    else:
        if corruption in ("artifact", "original"):
            data[f"{corruption}-sha256"] = "0" * 64
        elif corruption in ("duplicate", "conflicting"):
            copy = dict(data["instructions"][0])
            if corruption == "conflicting":
                copy["original"] = 0x401000
            data["instructions"].append(copy)
        elif corruption == "range":
            data["instructions"][0]["relocated"] = 0x600020
        elif corruption == "native":
            data["instructions"][0]["original"] = 0x500000
        elif corruption == "uint64":
            data["instructions"][0]["relocated"] = 1 << 64
        sidecar.write_text(json.dumps(data))
    calls = []
    monkeypatch.setattr(binradar_baseline, "_run_tracer", lambda *args: calls.append(args))
    with pytest.raises(ValueError, match="rerun binradar-setup"):
        binradar_baseline.validate_patch_zero_baseline(
            str(tmp_path), {}, original=str(tmp_path / "guest.orig"),
            probe_reference=REFERENCE, selected_binary=str(tmp_path / "guest.brpatched"),
            test_cmd="@@", testcase="poc", timeout=1, rundir=str(tmp_path), identity_runner=runner,
            probe_policy=binradar_verifier.MEMCHECK_POLICY)
    assert calls == []


def test_signal_root_uses_authenticated_original_entry_not_patch_site(tmp_path):
    cached = tmp_path / "guest.brcached"
    cached.touch()
    runner = _identity_runner(tmp_path, entry=0x402345)
    assert runner.tracer_original_entrypoint(str(cached)) == "402345"
    assert runner.tracer_original_entrypoint(str(tmp_path / "guest.orig")) == ""

    # Changing e_entry without regenerating the bound map cannot redirect the root.
    original = tmp_path / "guest.orig"
    data = bytearray(original.read_bytes())
    struct.pack_into("<Q", data, 24, 0x403456)
    original.write_bytes(data)
    fresh = binradar_verifier.BinRadarQemuRunner(
        str(tmp_path), "guest", "@@", "0x401000", e9_metadata=runner.e9_metadata)
    with pytest.raises(ValueError, match="original-sha256 mismatch"):
        fresh.tracer_original_entrypoint(str(cached))
    with pytest.raises(ValueError, match="original-sha256 mismatch"):
        fresh.get_qemu_stacktrace_command_for_binary(str(cached), "poc")


@pytest.mark.parametrize("entry,extra_ranges", [
    (0, ""), (0x300000, ""), (0x500000, ""),
    (0x404000, ",0x404000-0x405000"),
])
def test_unusable_original_signal_root_rejects_before_preflight(
        tmp_path, monkeypatch, entry, extra_ranges):
    cached = tmp_path / "guest.brcached"
    cached.touch()
    runner = _identity_runner(tmp_path, entry=entry)
    ranges, calls = runner.e9_metadata["brcached"]
    runner.e9_metadata["brcached"] = (ranges + extra_ranges, calls)
    launches = []
    monkeypatch.setattr(binradar_baseline, "_run_tracer", lambda *args: launches.append(args))
    with pytest.raises(ValueError, match="original ELF entrypoint is not executable"):
        binradar_baseline.validate_patch_zero_baseline(
            str(tmp_path), {}, original=str(tmp_path / "guest.orig"),
            probe_reference=REFERENCE, selected_binary=str(cached),
            test_cmd="@@", testcase="poc", timeout=1, rundir=str(tmp_path), identity_runner=runner,
            probe_policy=binradar_verifier.MEMCHECK_POLICY, selected_only=True)
    assert launches == []


def test_selected_check_tracks_the_artifact_the_phase_executes():
    checks = (
        binradar_baseline.BaselineCheck(
            ".orig", binradar_baseline.BaselineStatus.REPRODUCED, REFERENCE, ""),
        binradar_baseline.BaselineCheck(
            ".brpatched", binradar_baseline.BaselineStatus.NORMAL, None, ""),
        binradar_baseline.BaselineCheck(
            ".brcached", binradar_baseline.BaselineStatus.REPRODUCED,
            REFERENCE, ""),
    )
    result = binradar_baseline.BaselineResult(REFERENCE, ".brcached", checks)
    assert result.selected.artifact == ".brcached"
    assert result.check(".brpatched").status is binradar_baseline.BaselineStatus.NORMAL
    assert "[.brpatched normal]" in result.summary()


@pytest.mark.parametrize("version", [2, 3])
def test_live_baseline_rejects_noncurrent_snapshot_ack(version):
    row = _reference_row(0, "syscall-request").replace("[version 4]", f"[version {version}]")
    if version == 2:
        row = row.replace(" [image none] [image-offset 0]", "")
    check = _classify(_log(row), reference=binradar_verifier.TracerFaultReference(0, "syscall-request"))
    assert check.status is binradar_baseline.BaselineStatus.UNUSABLE
    assert check.reference is None


@pytest.mark.parametrize("source", ["guest-signal", "provenance-access", "syscall-request"])
def test_baseline_source_is_part_of_same_fault(source):
    reference = binradar_verifier.TracerFaultReference(0, source, signal=11 if source == "guest-signal" else 0)
    check = _classify(_log(_reference_row(0, "syscall-request")), reference=reference)
    assert check.status is (binradar_baseline.BaselineStatus.REPRODUCED if source == "syscall-request"
                            else binradar_baseline.BaselineStatus.DIFFERENT_FAULT)
    assert check.reference.source == "syscall-request"
    cancelled = _result(exit_code=-15, stderr=_log(_reference_row(0, "syscall-request")))
    check = _classify(cancelled.stderr, reference=reference, result=cancelled)
    assert check.status is binradar_baseline.BaselineStatus.UNUSABLE
    assert check.reference is None


@pytest.mark.parametrize("guest_fault", [False, True])
def test_real_baseline_signal_retains_host_stderr_and_guest_evidence(
        tmp_path, monkeypatch, guest_fault):
    import sys

    workdir = tmp_path / "work"
    rundir = tmp_path / "run"
    workdir.mkdir()
    rundir.mkdir()
    tracer = tmp_path / "tracer"
    assertion = "symbolic.c:7804: Assertion `jump_table_finder_curr_instr.addr != to' failed."
    output = (_log(_reference_row(REFERENCE.address, "guest-signal"), CRASH_ROW) if guest_fault
              else _log(assertion))
    tracer.write_text(
        f"#!{sys.executable}\n"
        "import os, resource, signal\n"
        "resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n"
        f"os.write(2, {output.encode()!r})\n"
        f"os.kill(os.getpid(), {int(signal.SIGSEGV if guest_fault else signal.SIGABRT)})\n")
    tracer.chmod(0o700)
    monkeypatch.setattr(binradar_baseline.paths, "TRACER_BIN", str(tracer))
    diagnostic = rundir / "baseline-guest.orig-tracer-stderr.log"
    result = binradar_baseline._run_tracer(
        str(workdir), "guest.orig", {}, "", "poc", 5, str(diagnostic))
    assert result.exit_code == -int(signal.SIGSEGV if guest_fault else signal.SIGABRT)
    assert diagnostic.read_text() == output == result.stderr
    check = binradar_baseline._classify(
        ".orig", result, REFERENCE, stderr_path=str(diagnostic))
    if guest_fault:
        assert check.status is binradar_baseline.BaselineStatus.DIFFERENT_FAULT
        assert check.reference.identity_key == REFERENCE.identity_key
    else:
        assert check.status is binradar_baseline.BaselineStatus.UNUSABLE
        assert check.reference is None
        assert str(diagnostic) in check.detail
        assert str(int(signal.SIGABRT)) in check.detail
        assert "SIGABRT" in check.detail


def test_baseline_validation_saves_each_artifact_in_actual_run(tmp_path, monkeypatch):
    import sys

    workdir = tmp_path / "work"
    rundir = tmp_path / "run"
    workdir.mkdir()
    rundir.mkdir()
    for suffix in ("orig", "brpatched", "brcached"):
        (workdir / f"guest.{suffix}").touch()
    from binradar.observation_plan import publish_artifact_observations
    for suffix in ("brpatched", "brcached"):
        publish_artifact_observations(workdir / f"guest.{suffix}", workdir / "guest.orig")
    tracer = tmp_path / "tracer"
    tracer.write_text(
        f"#!{sys.executable}\nimport os, sys\n"
        "path = os.environ['SYMBOLIC_TESTCASE_NAME']\n"
        "assert sys.argv[5:] == ['two words', path, '--input=' + path]\n"
        f"os.write(2, {_log(NORMAL_ROW).encode()!r})\n"
        "os.write(2, sys.argv[4].encode())\n")
    tracer.chmod(0o700)
    monkeypatch.setattr(binradar_baseline.paths, "TRACER_BIN", str(tracer))
    runner = SimpleNamespace(
        tracer_instruction_pairs=lambda _path: "",
        tracer_original_entrypoint=lambda _path: "",
        e9_metadata_for_binary=lambda _path: ("", []))
    testcase = str(workdir / "guest's input")
    result = binradar_baseline.validate_patch_zero_baseline(
        str(workdir), {"SYMBOLIC_TESTCASE_NAME": testcase},
        rundir=str(rundir), original=str(workdir / "guest.orig"),
        probe_reference=REFERENCE, selected_binary=str(workdir / "guest.brcached"),
        test_cmd='"two words" @@ --input="@@"', testcase=testcase, timeout=5, identity_runner=runner,
        probe_policy=binradar_verifier.MEMCHECK_POLICY)
    for suffix in ("orig", "brpatched", "brcached"):
        assert result.check(f".{suffix}").status is binradar_baseline.BaselineStatus.NORMAL
        diagnostic = rundir / f"baseline-guest.{suffix}-tracer-stderr.log"
        assert diagnostic.read_text().endswith(str(workdir / f"guest.{suffix}"))
    assert not list(workdir.glob("*stderr*"))


def test_baseline_spawn_failure_closes_diagnostics_and_patch_fds(tmp_path, monkeypatch):
    import os

    monkeypatch.setattr(binradar_baseline.paths, "TRACER_BIN", str(tmp_path / "missing"))
    diagnostic = tmp_path / "baseline-stderr.log"
    before = set(os.listdir("/proc/self/fd"))
    with pytest.raises(RuntimeError) as failure:
        binradar_baseline._run_tracer(
            str(tmp_path), "guest", {"PATCH_FD": "-1"}, "", "poc", 5,
            str(diagnostic))
    assert str(diagnostic) in str(failure.value)
    assert set(os.listdir("/proc/self/fd")) == before
    assert diagnostic.read_bytes() == b""
