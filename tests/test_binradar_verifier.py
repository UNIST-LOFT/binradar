#!/usr/bin/env python3
"""Regression tests for typed BinRadar tracer fault references."""

from pathlib import Path

import pytest



from binradar import binradar_verifier


def _probe(reference):
    return binradar_verifier.BinRadarProbeResult(
        patch_loc=0x1000,
        patch_func_entry=0x2000,
        stacktrace=[(0x30, "frame")],
        exit_info="crash",
        patch_hit_cnt=1,
        patch_func_hit_cnt=1,
        fault_addr=0,
        patch_func_candidates=[],
        tracer_fault_reference=reference,
    )


@pytest.mark.parametrize("source", ["guest-signal", "provenance-access", "syscall-request"])
def test_valid_pc_zero_reference_round_trips(source):
    original = _probe(
        binradar_verifier.TracerFaultReference(0, source))
    restored = binradar_verifier.BinRadarProbeResult.deserialize(
        "[probe-info] " + original.serialize())

    assert restored is not None
    assert restored.tracer_fault_reference == \
        binradar_verifier.TracerFaultReference(0, source)
    assert restored.tracer_fault_reference.valid
    assert restored.stacktrace == [(0x30, "frame")]


def test_invalid_v2_reference_discards_address():
    restored = binradar_verifier.BinRadarProbeResult.deserialize(
        "[probe-info] [version 2] [exit crash] [patch-loc 1000] "
        "[func-entry 2000] [patch-hit 1] [func-hit 1] [fault-addr 0] "
        "[tracer-fault-valid false] [tracer-fault-source unavailable] "
        "[tracer-fault-addr 0] [patch-func-candidates []] "
        "[stacktrace []]")

    assert restored is not None
    assert restored.tracer_fault_reference is None


def test_legacy_zero_is_unavailable_and_nonzero_unvalidated(tmp_path):
    def load(address):
        return binradar_verifier.BinRadarProbeResult.from_sbsv(
            str(_write_legacy_probe(tmp_path, address)))

    zero = load(0)
    assert zero is not None
    assert zero.tracer_fault_reference is None
    with pytest.raises(ValueError):
        zero.serialize()

    legacy = load(0xDEAD)
    assert legacy is not None
    assert legacy.tracer_fault_reference is not None
    assert legacy.tracer_fault_reference.address == 0xDEAD
    assert legacy.tracer_fault_reference.source == "legacy-unvalidated"
    assert not legacy.tracer_fault_reference.valid
    with pytest.raises(ValueError):
        legacy.serialize()


def _write_legacy_probe(tmp_path: Path, address: int) -> Path:
    path = tmp_path / f"probe-{address:x}.sbsv"
    path.write_text(
        "[probe-info] [exit crash] [patch-loc 1000] [func-entry 2000] "
        "[patch-hit 1] [func-hit 1] [fault-addr 0] "
        f"[tracer-fault-addr {address:x}] [patch-func-candidates []] "
        "[stacktrace []]\n[file-trace] [need-file-hook false]\n",
        encoding="utf-8",
    )
    return path


def test_new_policy_restoration_preserves_valid_pc_zero(tmp_path):
    original = _probe(binradar_verifier.TracerFaultReference(
        0, "guest-signal", signal=11, callee_image_id="ab" * 32, callee_image_offset=123))
    original.memcheck_policy = binradar_verifier.MEMCHECK_POLICY
    path = tmp_path / "current.sbsv"
    path.write_text("[probe-info] " + original.serialize()
                    + "\n[file-trace] [need-file-hook false]\n")
    restored = binradar_verifier.BinRadarProbeResult.from_sbsv(str(path))
    restored.require_current_memcheck_policy()
    assert restored.memcheck_policy == binradar_verifier.MEMCHECK_POLICY
    assert restored.tracer_fault_reference == original.tracer_fault_reference
    assert restored._probe_serialization_version == 4


@pytest.mark.parametrize("policy", [None, "coverage-v1", "coverage-v2", "coverage-v3", "coverage-v4", "coverage-v5", "coverage-v6", "older-policy", "unavailable"])
def test_freshness_rejects_unacknowledged_or_mismatched_policy(policy):
    probe = _probe(binradar_verifier.TracerFaultReference(0, "guest-signal"))
    probe.memcheck_policy = policy
    restored = binradar_verifier.BinRadarProbeResult.deserialize(
        "[probe-info] " + probe.serialize())
    with pytest.raises(ValueError, match="--run-id n"):
        restored.require_current_memcheck_policy()


@pytest.mark.parametrize("policy", ["coverage-v5", "coverage-v6"])
@pytest.mark.parametrize("source", ["guest-signal", "provenance-access", "syscall-request"])
def test_prior_source_bearing_probe_is_readable_but_not_live(tmp_path, policy, source):
    original = _probe(binradar_verifier.TracerFaultReference(0, source))
    original.memcheck_policy = policy
    row = "[probe-info] " + original.serialize()
    path = tmp_path / "historical.sbsv"
    path.write_text(row + "\n[file-trace] [need-file-hook false]\n")
    for restored in (
            binradar_verifier.BinRadarProbeResult.from_sbsv(str(path)),
            binradar_verifier.BinRadarProbeResult.deserialize(row)):
        assert restored.memcheck_policy == policy
        assert restored.tracer_fault_reference == original.tracer_fault_reference
        with pytest.raises(ValueError, match="--run-id n"):
            restored.require_current_memcheck_policy()
    assert path.read_text() == row + "\n[file-trace] [need-file-hook false]\n"


def test_v2_valid_reference_is_historical_read_only(tmp_path):
    original = _probe(binradar_verifier.TracerFaultReference(0, "guest-signal"))
    row = original.serialize().replace("[version 4]", "[version 2]").replace(
        "[memcheck-policy unavailable] ", "").replace(
        "[tracer-fault-image none] [tracer-fault-image-offset 0] ", "")
    path = tmp_path / "historical.sbsv"
    path.write_text("[probe-info] " + row
                    + "\n[file-trace] [need-file-hook false]\n")
    for restored in (
            binradar_verifier.BinRadarProbeResult.from_sbsv(str(path)),
            binradar_verifier.BinRadarProbeResult.deserialize("[probe-info] " + row)):
        assert restored.tracer_fault_reference == original.tracer_fault_reference
        assert restored.memcheck_policy is None
        with pytest.raises(ValueError, match="--run-id n"):
            restored.require_current_memcheck_policy()
        with pytest.raises(ValueError, match="fresh data"):
            restored.serialize()


def _identity_runner(tmp_path, entries=None, *, artifact="brpatched"):
    import hashlib
    import json
    original = tmp_path / "target.orig"
    binary = tmp_path / ("target." + artifact)
    import struct
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", header, 24, 0x1100)
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HH", header, 54, 56, 1)
    original.write_bytes(bytes(header) + struct.pack("<IIQQQQQQ", 1, 5, 0, 0x1000, 0x1000, 0, 0x3000, 0x1000))
    binary.write_bytes(artifact.encode())
    from binradar.observation_plan import publish_artifact_observations
    from binradar.binradar_taosc_predicates import write_runtime_predicates, PredicateFamily
    publish_artifact_observations(binary, original)
    if artifact == "brcached":
        write_runtime_predicates(tmp_path / "brpatches.sbsv", PredicateFamily.GENERIC_ERM, [])
    data = {"version": 1,
            "artifact-sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "original-sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
            "instructions": entries if entries is not None else
            [{"relocated": 0x9000, "original": 0x1000}]}
    sidecar = Path(str(binary) + ".e9map.json")
    sidecar.write_text(json.dumps(data))
    runner = binradar_verifier.BinRadarQemuRunner(
        str(tmp_path), "target", "", "0x1000",
        e9_metadata={artifact: ("0x9000-0xa000", ["0x9010:0x1000:0x1003"])})
    return runner, str(binary), sidecar, data


def _concrete_probe(pc, outcome="crash"):
    return binradar_verifier.BinRadarProbeResult.from_log(
        "[patch-info] [set true] [location 1000]\n"
        "[patch-cov] [location 1000] [covered true] [hits 1]\n"
        f"[qemu-exit] [kind {'crash' if outcome == 'crash' else 'end'}] [detail target]\n"
        f"[exit] [result {outcome}]\n"
        + (f"[fault-addr] [idx 0] [addr {pc:x}] [symbol target]\n" if pc is not None else ""))


@pytest.mark.parametrize("raw,canonical,source", [
    (0, 0, "native"), (0x1000, 0x1000, "native"),
    (0x9000, 0x1000, "relocated"), (0x9010, None, "unavailable"),
    (0x9001, None, "unavailable"), (0xb000, None, "unavailable")])
@pytest.mark.parametrize('artifact', ['brpatched', 'brgpatched'])
def test_exact_concrete_normalization_roundtrip(tmp_path, raw, canonical, source, artifact):
    runner, binary, _, _ = _identity_runner(tmp_path, artifact=artifact)
    probe = _concrete_probe(raw)
    runner._normalize_probe(probe, binary)
    restored = binradar_verifier.BinRadarProbeResult.deserialize("[probe-info] " + probe.serialize())
    assert restored.raw_fault_addr == raw
    assert restored.concrete_fault_source == source
    assert restored.concrete_fault_addr == canonical
    # Call triples are not an instruction-identity fallback at helper PC 9010.
    assert restored.fault_addr == (raw if canonical is None else canonical)


@pytest.mark.parametrize('artifact', ['brpatched', 'brcached', 'brgpatched'])
def test_rewritten_qasan_command_uses_authenticated_original_entrypoint(tmp_path, artifact, monkeypatch):
    from binradar import qasan_compat
    monkeypatch.setattr(qasan_compat, 'require_options', lambda *args: None)
    runner, binary, _, _ = _identity_runner(tmp_path, artifact=artifact)
    command = runner.get_qemu_stacktrace_command_for_binary(binary, 'input')
    assert command[command.index('--e9-original-entrypoint') + 1] == '0x1100'
    assert runner.tracer_instruction_pairs(binary) == '9000:1000'
    original = runner.get_qemu_stacktrace_command_for_binary(runner.original_binary(), 'input')
    assert '--e9-original-entrypoint' not in original


@pytest.mark.parametrize('raw,expected,status,rejection', [
    (0x1000, 'target', 'evaluated', 'same-crash'),
    (0x9000, 'target', 'evaluated', 'same-crash'),
    (0x2000, 'other-crash', 'evaluated', None),
    (0x9010, None, 'gap', None),
    (0xb000, None, 'gap', None),
])
def test_gpe_final_never_counts_unmapped_crash_as_repair(tmp_path, raw, expected, status, rejection):
    import hashlib
    from binradar import gpe_evaluation, gpe_verification
    from binradar.general_patch import Plan, compile_patch

    runner, binary, _, _ = _identity_runner(tmp_path, artifact='brgpatched')
    probe = _concrete_probe(raw)
    runner._normalize_probe(probe, binary)
    # Exercise the FINAL boundary even if a runner returns an unclassified
    # completed crash without its own error, alongside a complete fired branch.
    runner.probe = lambda *args, **kwargs: (probe, b'[patch] [id 1] [br 1] [v 0]\n', None)
    testcase = tmp_path / 'input'
    testcase.write_bytes(b'inert case')
    case = gpe_verification._ConcreteCase('case', testcase, hashlib.sha256(testcase.read_bytes()).hexdigest(), 'target')
    selection = gpe_evaluation.Selection(compile_patch('if (true) goto error_handling;', Plan()), id=1)
    row = gpe_verification._run_qasan_case(runner, case, selection, '', 0x1000,
                                          tmp_path, None, 64, 1)
    assert row['outcome'] == expected and row['status'] == status
    assert row.get('rejection') == rejection
    summary = gpe_verification._summarize_concrete('qasan', {'valid': True}, [row], [])
    assert summary['counts']['repairs'] == 0
    assert summary['status'] == ('rejected' if rejection else 'unavailable' if status == 'gap' else 'not_rejected')


@pytest.mark.parametrize("defect", ["missing", "artifact", "original", "cross-artifact", "conflict", "bool", "outside"])
def test_concrete_map_rejects_missing_stale_and_malformed(tmp_path, defect):
    import json
    runner, binary, sidecar, data = _identity_runner(tmp_path)
    if defect == "missing":
        sidecar.unlink()
    elif defect == "artifact":
        Path(binary).write_bytes(b"changed")
    elif defect == "original":
        (tmp_path / "target.orig").write_bytes(b"changed")
    elif defect == "cross-artifact":
        binary = str(tmp_path / "target.brcached")
        Path(binary).write_bytes(b"cached")
        Path(binary + ".e9map.json").write_text(json.dumps(data))
    else:
        data["instructions"] = {
            "conflict": [{"relocated": 0x9000, "original": 0x1000}, {"relocated": 0x9000, "original": 0x2000}],
            "bool": [{"relocated": True, "original": 0x1000}],
            "outside": [{"relocated": 0x1000, "original": 0x2000}],
        }[defect]
        sidecar.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="rerun binradar-setup"):
        runner.concrete_fault_identity(0x9000, binary)


def test_original_does_not_require_map_and_loaded_artifact_is_cached(tmp_path):
    runner, binary, sidecar, _ = _identity_runner(tmp_path)
    assert runner.concrete_fault_identity(0, runner.original_binary()) == (0, "native")
    assert runner.concrete_fault_identity(0x9000, binary) == (0x1000, "relocated")
    sidecar.unlink()
    assert runner.concrete_fault_identity(0x9000, binary) == (0x1000, "relocated")


@pytest.mark.parametrize("raw,outcome,rejected", [(0x9000, "crash", True), (0x9010, "crash", False), (0x9000, "ok", False)])
def test_verifier_requires_proved_same_fault(tmp_path, raw, outcome, rejected):
    import logging
    runner, binary, _, _ = _identity_runner(tmp_path)
    verifier = binradar_verifier.BinRadarConcreteVerifier.__new__(binradar_verifier.BinRadarConcreteVerifier)
    verifier.probe_result = _concrete_probe(0x1000)
    verifier.logger = logging.getLogger("concrete-identity-test")
    verifier.observation_counts = {}
    verifier.accept_evidences = {}
    verifier.total_evidences = {}
    verifier.security_rejected = set()
    verifier.feedback_hard_rejected = set()
    verifier.feedback_mode = False
    probe = _concrete_probe(raw, outcome)
    runner._normalize_probe(probe, binary)
    testcase = binradar_verifier.Testcase(0, "poc", "crash", 0x1000, [0])
    assert verifier._test_result(1, testcase, probe, binradar_verifier.BinRadarPatchResult(1, [0])) is rejected
    assert (1 in verifier.security_rejected) is rejected
    assert (verifier._testcase_from_result_row({"id": 0, "file": "poc", "exit": "crash", "fault-addr": 0x1000, "br": [0]}) is None)


@pytest.mark.parametrize("patch,hits,branch", [(1, 4097, 2), (0, 4097, 0), (1, 4098, 0), (1, 4097, 3)])
def test_individual_patch_requires_exact_run_identity_and_hits(tmp_path, monkeypatch, patch, hits, branch):
    runner = binradar_verifier.BinRadarQemuRunner(str(tmp_path), "demo", "@@", "0x1000")
    probe = _concrete_probe(None, "ok")
    probe.patch_hit_cnt = 4097
    text = f"[patch-rle] [id {patch}] [br {branch}] [v 0] [n {hits}]\n".encode()
    monkeypatch.setattr(runner, "_test_with_capture", lambda *args: (probe, text, None))
    actual, result = runner.test_with_patched("1", "input")
    if branch == 2:
        assert actual is probe and result.crashed()
    else:
        assert actual is result is None


def test_large_patch_vectors_compare_by_order_length_and_trap():
    result = binradar_verifier.BinRadarPatchResult
    run = "[patch-rle] [id 7] [br 0] [v 0] [n 4096]\n"
    small = result.from_log(run)
    assert isinstance(small.br_selection, list) and small.br_selection == [0] * 4096
    tail = "[patch] [id 7] [br 1] [v 0]\n"
    mixed = result.from_log(run + tail)
    assert mixed.br_selection == [0] * 4096 + [1]
    assert [0] * 4096 + [1] == mixed.br_selection
    assert mixed.br_selection != result.from_log(tail + run).br_selection
    assert mixed.br_selection != small.br_selection
    assert mixed.br_selection[-2:] == [0, 1] and not mixed.crashed()
    merged = result.from_log(run + "[patch] [id 7] [br 0]\n")
    assert merged.br_selection == result.from_log(run.replace("4096", "4097")).br_selection
    trap = result.from_log(run + "[patch] [id 7] [br 2]\n")
    assert trap.crashed() and trap.br_selection != mixed.br_selection
    for obs in (small, mixed, merged, trap):
        restored = result.deserialize("[patch-res] " + obs.serialize())
        assert restored.patch_id == 7 and restored.br_selection == obs.br_selection


@pytest.mark.parametrize("suffix", ["0:0", "0:4096,0:1", "0:4097,", "3:4097", "0:04097",
                                     "0:9223372036854775808", "0:4098", "0:4097] [br [0]"])
def test_minimizer_rejects_invalid_compact_evidence(suffix):
    probe = _concrete_probe(None, "ok")
    probe.patch_hit_cnt = 4097
    line = f"[testcase] [result] [id 0] [file case] {probe.serialize()} [pid 0] [br-rle {suffix}]"
    with pytest.raises(ValueError):
        binradar_verifier.parse_concrete_result_row(line, binradar_verifier.concrete_result_parsers())


@pytest.mark.parametrize("version", [2, 3])
def test_historical_probe_cannot_claim_current_concrete_oracle(version):
    probe = _concrete_probe(0)
    row = "[probe-info] " + probe.serialize().replace("[version 4]", f"[version {version}]")
    if version == 2:
        row = row.replace("[tracer-fault-image none] [tracer-fault-image-offset 0] ", "").replace("[memcheck-policy unavailable] ", "")
    restored = binradar_verifier.BinRadarProbeResult.deserialize(row)
    assert restored.concrete_fault_addr is None
    with pytest.raises(ValueError, match="fresh data"):
        restored.serialize()


@pytest.mark.parametrize("defect", ["raw-id", "family", "partial", "hit-count", "text-id", "stack-size"])
def test_cached_runner_rejects_incomplete_or_wrong_identity_capture(tmp_path, monkeypatch, defect):
    from binradar import binradar_taosc_predicates as predicates

    runner = binradar_verifier.BinRadarQemuRunner(
        str(tmp_path), "target", "@@", "0x1000", patch_kind="generic-erm",
        brcache_stack_size=8 if defect == "stack-size" else 0)
    flags = predicates.CACHED_SNAPSHOT_FLAG_CWE805 if defect == "family" else 0
    raw = predicates.CACHED_SNAPSHOT_HEADER.pack(
        predicates.CACHED_SNAPSHOT_MAGIC, predicates.CACHED_SNAPSHOT_VERSION,
        9 if defect == "raw-id" else 0, 0, 0, flags, 0, 0)
    if flags:
        raw += bytes(4)
    raw += predicates.CACHED_SNAPSHOT_REGS.pack(*([0] * 16))
    if defect == "partial":
        raw = raw[:-1]
    observed = _concrete_probe(None, "ok")
    if defect == "hit-count":
        observed.patch_hit_cnt = 2
    text_id = 1 if defect == "text-id" else 0
    monkeypatch.setattr(runner, "_test_with_capture", lambda *args, **kwargs: (
        observed, f"[patch] [id {text_id}] [br 0]\n".encode(), raw))
    predicates.write_runtime_predicates(tmp_path / "brpatches.sbsv", predicates.PredicateFamily.GENERIC_ERM, [])
    actual, cached = runner.test_with_cached(5, "=p0p0", "input")
    assert actual is observed
    assert cached is None


def _sleeping_runner(tmp_path, monkeypatch, timeout=None):
    import sys

    env = {"BINARY": "target", "TEST_CMD": "", "PATCH_LOC": "0x1000"}
    if timeout is not None:
        env["BINRADAR_QEMU_EXEC_TIMEOUT"] = str(timeout)
    runner = binradar_verifier.BinRadarQemuRunner.from_env(str(tmp_path), env)
    script = (
        "import pathlib, sys, time; time.sleep(0.4); "
        "pathlib.Path('completed').touch(); "
        "sys.stderr.write('[patch-info] [set true] [location 1000]\\n'"
        " + '[exit] [result ok]\\n')")
    monkeypatch.setattr(
        runner, "get_qemu_stacktrace_command_for_binary",
        lambda *args, **kwargs: [sys.executable, "-c", script])
    return runner


@pytest.mark.parametrize("mode", ["original", "file-trace", "patched", "cached"])
def test_configured_qemu_cap_terminates_real_child(tmp_path, monkeypatch, mode):
    runner = _sleeping_runner(tmp_path, monkeypatch, timeout=0.1)
    if mode in ("patched", "cached"):
        identity, _, _, _ = _identity_runner(
            tmp_path, artifact="brpatched" if mode == "patched" else "brcached")
        runner.e9_metadata = identity.e9_metadata
    if mode == "original":
        assert runner.test_with_original("input", verbose=False) is None
    elif mode == "file-trace":
        assert runner.test_with_file_trace("input", 0, verbose=False) is None
    elif mode == "patched":
        assert runner.test_with_patched("1", "input") == (None, None)
        assert runner.run_results.timed_out
    else:
        assert runner.test_with_cached(1, "=p0p0", "input") == (None, None)
        assert runner.run_results.timed_out
    assert not (tmp_path / "completed").exists()


@pytest.mark.parametrize("override", [False, True])
def test_qemu_default_and_explicit_diagnostic_cap_allow_completion(
        tmp_path, monkeypatch, override):
    runner = _sleeping_runner(
        tmp_path, monkeypatch, timeout=0.1 if override else None)
    if override:
        result = runner.test_with_file_trace("input", 0, verbose=False, timeout=3)
    else:
        result = runner.test_with_original("input", verbose=False)
    assert result is not None
    assert result.is_normal_exit()
    assert (tmp_path / "completed").exists()


@pytest.mark.parametrize("value", ["nan", "inf", "-inf", "0", "-1", "bad", ""])
def test_runner_rejects_invalid_configured_duration(tmp_path, value):
    with pytest.raises(ValueError, match="BINRADAR_QEMU_EXEC_TIMEOUT"):
        binradar_verifier.BinRadarQemuRunner.from_env(str(tmp_path), {
            "BINARY": "target", "TEST_CMD": "", "PATCH_LOC": "0x1000",
            "BINRADAR_QEMU_EXEC_TIMEOUT": value})


@pytest.mark.parametrize("value", [float("nan"), float("inf"), 0, -1, "bad"])
def test_file_trace_rejects_invalid_override_before_launch(tmp_path, monkeypatch, value):
    runner = _sleeping_runner(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="file-trace timeout"):
        runner.test_with_file_trace("input", 0, verbose=False, timeout=value)
    assert not (tmp_path / "completed").exists()


def test_concrete_only_probe_does_not_claim_tracer_policy():
    probe = binradar_verifier.BinRadarProbeResult.from_log(
        "[patch-info] [set true] [location 1000]\n[exit] [result crash]\n")
    restored = binradar_verifier.BinRadarProbeResult.deserialize(
        "[probe-info] " + probe.serialize())
    assert restored.memcheck_policy == "unavailable"
    assert restored.tracer_fault_reference is None
    with pytest.raises(ValueError, match="--run-id n"):
        restored.require_current_memcheck_policy()
