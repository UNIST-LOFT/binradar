#!/usr/bin/env python3
"""Behavioral coverage for compact BinRadar evidence and its text renderer."""

import struct
import subprocess
import sys
import threading
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


from binradar import cli as binradar
from binradar import binradar_evidence
from binradar import binradar_results
from binradar import binradar_verifier


def _uleb(value: int) -> bytes:
    encoded = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        encoded.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(encoded)


def _frame(record_type: int, payload: bytes, *, flags: int = 0) -> bytes:
    checksum = zlib.crc32(
        payload, zlib.crc32(struct.pack("<HH", record_type, flags)))
    return (struct.pack("<IHH", len(payload), record_type, flags)
            + payload + struct.pack("<I", checksum & 0xFFFFFFFF))


def _group(representative: int, outcome: int, fault_addr: int,
           branches, members, *, source=None, finding_stopped=False) -> bytes:
    flags = (0 if branches is not None else 1) | (4 if finding_stopped else 0)
    branches = [] if branches is None else branches
    packed = bytearray((len(branches) + 3) // 4)
    for index, branch in enumerate(branches):
        packed[index // 4] |= branch << ((index % 4) * 2)
    member_bytes = bytearray()
    previous = 0
    for index, member in enumerate(members):
        member_bytes.extend(_uleb(member if index == 0 else member - previous))
        previous = member
    return (struct.pack("<IBBHQII", representative, outcome, flags,
                        {None: 0, "guest-signal": 1, "provenance-access": 2, "syscall-request": 3}[source],
                        fault_addr, len(branches), len(members))
            + packed + member_bytes)


def _write_binradar(path: Path, *, truncated_tail: bool = False,
                    version: int = 2, attempts=(1, 2),
                    original_outcome: int = 1) -> None:
    source = "guest-signal" if version >= 4 else None
    baseline = (struct.pack("<II", attempts[0], 1)
                + _group(0, 2 if version >= 4 else 1,
                         0x1234 if version >= 4 else 0, [0], [0], source=source))
    payload = (struct.pack("<II", attempts[1], 2)
               + _group(0, original_outcome,
                        0x1234 if original_outcome == 2 else 0,
                        [0, 1, 2, 1], [0],
                        source=source if original_outcome == 2 else None)
               + _group(2, 2, 0x1234, [2, 0], [1, 2, 300], source=source))
    data = (struct.pack("<8sHHI", b"BRDATAB1", version, 3, 0)
            + _frame(4, baseline) + _frame(4, payload))
    if truncated_tail:
        data += struct.pack("<IHH", 50, 4, 0) + b"partial"
    path.write_bytes(data)


@pytest.mark.parametrize("outcome,source,stopped", [
    (1, None, False), (2, "guest-signal", False),
    (2, "provenance-access", True), (2, "syscall-request", True),
])
def test_v5_preserves_explicit_oracle_stop_without_relabelling(tmp_path, outcome, source, stopped):
    path = tmp_path / "stop.br"
    group = _group(0, outcome, 0, [0], [0], source=source, finding_stopped=stopped)
    path.write_bytes(binradar_evidence.HEADER_STRUCT.pack(
        binradar_evidence.MAGIC, 5, 3, 0)
        + _frame(4, struct.pack("<II", 1, 1) + group, flags=1))
    frame, = binradar_evidence.read_binradar(path)
    assert frame.groups[0].finding_stopped is stopped
    assert frame.groups[0].outcome == ("normal" if outcome == 1 else "crash")
    assert frame.timeout_excluded
    assert binradar_evidence.evidence_version(path, binradar_evidence.EvidenceKind.BINRADAR) == 5


@pytest.mark.parametrize("version,outcome,source,flags", [
    (5, 1, None, 4), (5, 2, "guest-signal", 4),
    (5, 2, "provenance-access", 0), (5, 2, "syscall-request", 0),
    (5, 2, "provenance-access", 12), (4, 2, "provenance-access", 4),
])
def test_compact_stop_rejects_invalid_flags_sources_and_outcomes(tmp_path, version, outcome, source, flags):
    path = tmp_path / "invalid-stop.br"
    group = bytearray(_group(0, outcome, 0, [], [0], source=source))
    group[5] = flags
    path.write_bytes(binradar_evidence.HEADER_STRUCT.pack(
        binradar_evidence.MAGIC, version, 3, 0)
        + _frame(4, struct.pack("<II", 1, 1) + group))
    with pytest.raises(binradar_evidence.EvidenceError, match="flags|finding-stop"):
        list(binradar_evidence.read_binradar(path))


def test_filter_and_verifier_round_trip_and_detect_corruption(tmp_path):
    filter_path = tmp_path / "filter.br"
    binradar_evidence.write_filter(filter_path, 10, [1, 3, 10])
    assert binradar_evidence.read_filter(filter_path).passed == [1, 3, 10]

    corrupt = bytearray(filter_path.read_bytes())
    corrupt[-5] ^= 0x40
    corrupt_path = tmp_path / "filter-corrupt.br"
    corrupt_path.write_bytes(corrupt)
    with pytest.raises(binradar_evidence.EvidenceError, match="checksum"):
        binradar_evidence.read_filter(corrupt_path)

    verifier_path = tmp_path / "verifier.br"
    binradar_evidence.write_verifier(
        verifier_path,
        [binradar_evidence.VerifierPatchResult(
            patch=3, verified=False, accept_evidences=1,
            total_evidences=2,
            observations={"patch-crashed": 1, "crash-pass": 1},
            testcase="case.dat", has_feedback=True,
            feedback_accepted=False, security_rejected=True)],
        stop_reason="wall-time-reached")
    verifier = binradar_evidence.read_verifier(verifier_path)
    assert verifier.stop_reason == "wall-time-reached"
    assert verifier.patches[3].observations["patch-crashed"] == 1
    assert verifier.patches[3].security_rejected


def test_binradar_reader_expands_groups_and_ignores_truncated_tail(tmp_path):
    path = tmp_path / "binradar.br"
    _write_binradar(path, truncated_tail=True)

    iterations = list(binradar_evidence.read_binradar(path))
    assert len(iterations) == 2
    assert iterations[0].iteration == 1
    assert iterations[1].iteration == 2
    assert iterations[1].groups[0].branches == [0, 1, 2, 1]
    assert iterations[1].groups[1].members == [1, 2, 300]
    assert iterations[1].groups[1].fault_addr == 0x1234


@pytest.mark.parametrize("flags,certified", [(0, False), (1, True)])
def test_v4_timeout_exclusion_is_authenticated_not_inferred_from_crash(tmp_path, flags, certified):
    path = tmp_path / "proof.br"
    payload = (struct.pack("<II", 1, 1)
               + _group(0, 2, 0x1234, [0], [0], source="provenance-access"))
    path.write_bytes(struct.pack("<8sHHI", b"BRDATAB1", 4, 3, 0)
                     + _frame(4, payload, flags=flags))
    frame, = binradar_evidence.read_binradar(path)
    assert frame.timeout_excluded is certified
    assert frame.groups[0].outcome == "crash"
    tampered = bytearray(path.read_bytes())
    tampered[22] ^= 1  # Change only the frame flag, without its CRC.
    path.write_bytes(tampered)
    with pytest.raises(binradar_evidence.EvidenceError, match="checksum"):
        list(binradar_evidence.read_binradar(path))


@pytest.mark.parametrize("version,flags", [(4, 2), (4, 3), (4, 4), (3, 1), (2, 1), (1, 1)])
def test_timeout_exclusion_flag_rejects_unknown_or_historical_semantics(tmp_path, version, flags):
    path = tmp_path / "bad-proof.br"
    payload = struct.pack("<II", 1, 1) + _group(0, 1, 0, [0], [0])
    path.write_bytes(struct.pack("<8sHHI", b"BRDATAB1", version, 3, 0)
                     + _frame(4, payload, flags=flags))
    with pytest.raises(binradar_evidence.EvidenceError, match="unexpected BINRADAR"):
        list(binradar_evidence.read_binradar(path))


def test_binradar_v2_accepts_gaps_but_rejects_bad_ids(tmp_path):
    """Attempt 2 was discarded, so committed attempts are 1 and 3."""
    gapped = tmp_path / "gapped.br"
    _write_binradar(gapped, attempts=(1, 3))
    assert [row.iteration
            for row in binradar_evidence.read_binradar(gapped)] == [1, 3]

    for name, attempts in (("backward", (1, 1)), ("missing-baseline", (2, 3))):
        path = tmp_path / f"{name}.br"
        _write_binradar(path, attempts=attempts)
        with pytest.raises(binradar_evidence.EvidenceError):
            list(binradar_evidence.read_binradar(path))

    # A version-1 BINRADAR file keeps the historical contiguity requirement.
    legacy = tmp_path / "legacy.br"
    _write_binradar(legacy, version=1, attempts=(1, 3))
    with pytest.raises(binradar_evidence.EvidenceError, match="contiguous"):
        list(binradar_evidence.read_binradar(legacy))
    assert binradar_evidence.evidence_kind(legacy) == \
        binradar_evidence.EvidenceKind.BINRADAR


@pytest.mark.parametrize("original_outcome", [1, 2])
@pytest.mark.parametrize("policy", ["coverage-v2", "coverage-v5", "coverage-v6", "coverage-v7", binradar_verifier.MEMCHECK_POLICY])
def test_final_analysis_consumes_compact_equivalence_groups(tmp_path, policy, original_outcome):
    _write_binradar(tmp_path / "binradar.br",
                    version=5 if policy == binradar_verifier.MEMCHECK_POLICY else 4,
                    original_outcome=original_outcome)
    binradar_evidence.write_verifier(
        tmp_path / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=patch, verified=True, accept_evidences=0,
            total_evidences=0, observations={})
         for patch in (1, 2, 300)])

    executor = binradar.BinRadarExecutor.__new__(binradar.BinRadarExecutor)
    executor.run_dir = str(tmp_path)
    executor.progress_filename = str(tmp_path / "progress.sbsv")
    executor.run_prefix = "run"
    executor.run_id = 0
    executor.filter_result = [1, 2, 300]
    saved_probe = binradar_verifier.BinRadarProbeResult(
        0, 0, [], "crash", 1, 1, 0, [],
        binradar_verifier.TracerFaultReference(0xDEAD, "guest-signal"), policy)
    probe_row = "[probe-info] " + saved_probe.serialize()
    (tmp_path / "probe-results.sbsv").write_text(probe_row + "\n")
    executor.probe_result = binradar_verifier.BinRadarProbeResult.deserialize(probe_row)
    executor.disable_binradar = False
    executor.binradar_failed = False
    executor.wall_time_reached = False
    executor.phase_failures = {}
    executor.phase_failure_lock = threading.Lock()
    executor.save_progress = lambda _row: None

    executor.run_final()

    final = (tmp_path / "final.sbsv").read_text()
    assert "[verifier verifier.br] [evidence binradar.br]" in final
    for patch in (1, 2, 300):
        assert (f"[final] [binradar] [patch {patch}] [res rejected] "
                f"[reason {'same-crash' if original_outcome == 2 else 'introduced-crash'}] [iter 2]") in final


@pytest.mark.parametrize("source", ["provenance-access", "syscall-request"])
@pytest.mark.parametrize("candidate_finding", [False, True])
def test_current_final_uses_completed_finding_stop_only_as_oracle_rejection(tmp_path, source, candidate_finding):
    import dataclasses
    baseline = _group(0, 2, 0x1234, [0], [0], source=source, finding_stopped=True)
    candidate = _group(1, 2 if candidate_finding else 1, 0x1234 if candidate_finding else 0,
                       [1], [1], source=source if candidate_finding else None,
                       finding_stopped=candidate_finding)
    (tmp_path / "binradar.br").write_bytes(binradar_evidence.HEADER_STRUCT.pack(
        binradar_evidence.MAGIC, 5, 3, 0)
        + _frame(4, struct.pack("<II", 1, 1) + baseline, flags=1)
        + _frame(4, struct.pack("<II", 2, 2) + baseline + candidate, flags=1))
    binradar_evidence.write_verifier(tmp_path / "verifier.br", [
        binradar_evidence.VerifierPatchResult(1, True, 0, 0, {})])
    request = dataclasses.replace(_final_request(tmp_path, [1]),
                                  probe_memcheck_policy=binradar_verifier.MEMCHECK_POLICY)
    binradar_results.write_final_result(request)
    text = (tmp_path / "final.sbsv").read_text()
    assert "[fault-reference-valid true]" in text
    assert ("[reason same-crash]" in text) is candidate_finding
    assert f"[source {source}]" in text


@pytest.mark.parametrize("policy,version,required", [
    (binradar_verifier.MEMCHECK_POLICY, 1, 5),
    (binradar_verifier.MEMCHECK_POLICY, 2, 5),
    (binradar_verifier.MEMCHECK_POLICY, 3, 5),
    (binradar_verifier.MEMCHECK_POLICY, 4, 5),
    ("coverage-v7", 5, 4),
])
def test_final_rejects_mixed_live_and_historical_evidence(tmp_path, policy, version, required):
    import dataclasses
    _write_binradar(tmp_path / "binradar.br", version=version)
    binradar_evidence.write_verifier(tmp_path / "verifier.br", [
        binradar_evidence.VerifierPatchResult(patch, True, 0, 0, {})
        for patch in (1, 2, 300)])
    request = dataclasses.replace(_final_request(tmp_path, [1, 2, 300]),
                                  probe_memcheck_policy=policy)
    with pytest.raises(ValueError, match=f"canonical BINRADAR v{required}"):
        binradar_results.write_final_result(request)
    assert not (tmp_path / "final.sbsv").exists()


@pytest.mark.parametrize("source,address,hard_rejection", [
    (None, 0, False),
    ("legacy-unvalidated", 0x1234, False),
    ("guest-signal", 0, True),
    ("provenance-access", 0x1234, True),
])
@pytest.mark.parametrize("original_outcome,reason", [
    (2, "same-crash"), (1, "introduced-crash"),
])
def test_final_requires_valid_fault_identity(tmp_path, source, address,
                                             hard_rejection, original_outcome,
                                             reason):
    typed_source = source if hard_rejection else None
    version = 4 if hard_rejection else 2
    # Baseline, one crash-classification transition, then confidence evidence.
    frames = [struct.pack("<II", 1, 1)
              + _group(0, 2, address, [0], [0], source=typed_source)]
    frames.append(
        struct.pack("<II", 2, 4)
        + _group(0, original_outcome, address, [0], [0],
                 source=typed_source if original_outcome == 2 else None)
        + _group(1, 2, address, [1], [1], source=typed_source)
        + _group(2, 2, address + 1, [1], [2], source=typed_source)
        + _group(3, 1, 0, [0], [3, 4]))
    frames.append(
        struct.pack("<II", 3, 3)
        + _group(0, 1, 0, [0], [0, 2])
        + _group(1, 1, 0, [1], [1, 3])
        + _group(4, 1, 0, [0], [4]))
    (tmp_path / "binradar.br").write_bytes(
        struct.pack("<8sHHI", b"BRDATAB1", version, 3, 0)
        + b"".join(_frame(4, payload) for payload in frames))
    binradar_evidence.write_verifier(
        tmp_path / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=patch, verified=patch != 4, accept_evidences=0,
            total_evidences=1 if patch == 4 else 0, observations={})
         for patch in (1, 2, 3, 4)])
    binradar_results.write_final_result(binradar_results.FinalResultRequest(
        run_dir=str(tmp_path), run_prefix="regression", run_id=0,
        probe_memcheck_policy="coverage-v1",
        candidates=[1, 2, 3, 4],
        disable_binradar=False, binradar_failed=False, wall_time_reached=False,
        failed_phases=[], save_progress=lambda _: None,
        record_wall_time_reached=lambda: None))
    report = (tmp_path / "final.sbsv").read_text()
    expected = "rejected" if hard_rejection else "verified"
    assert f"[binradar] [patch 1] [res {expected}]" in report
    assert "[binradar] [patch 2] [res verified]" in report
    assert "[binradar] [patch 3] [res verified]" in report
    assert "[verifier] [patch 4] [res rejected]" in report
    assert "[binradar] [patch 4]" not in report
    # A differing normal/normal branch contributes confidence, never rejection.
    assert ("[confidence] [patch 3] [score 0.500000] "
            "[accept-evidences 1] [total-evidences 2]") in report
    if hard_rejection:
        assert f"[res rejected] [reason {reason}] [iter 2]" in report
    else:
        assert "[hard-crash-classification unavailable]" in report
        assert "[reason same-crash]" not in report
        assert "[reason introduced-crash]" not in report


def test_final_reports_overlap_null_baseline_and_partial_queue(tmp_path):
    frames = [
        struct.pack("<II", 1, 1) + _group(0, 2, 0x1234, [0], [0], source="guest-signal"),
        struct.pack("<II", 2, 2)
        + _group(0, 1, 0, None, [0])
        + _group(1, 1, 0, [0], [1, 2, 3]),
        struct.pack("<II", 4, 4)
        + _group(0, 1, 0, [0], [0])
        + _group(1, 2, 0x1234, [1], [1], source="guest-signal")
        + _group(2, 2, 0x1234, [1], [2], source="guest-signal")
        + _group(3, 1, 0, [1], [3]),
    ]
    (tmp_path / "binradar.br").write_bytes(
        struct.pack("<8sHHI", b"BRDATAB1", 4, 3, 0)
        + b"".join(_frame(4, frame) for frame in frames))
    binradar_evidence.write_verifier(
        tmp_path / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=patch, verified=patch != 1, accept_evidences=0,
            total_evidences=0, observations={}) for patch in (1, 2, 3)])
    out = tmp_path / "out"
    out.mkdir()
    run_dir = out / "trial-00000"
    run_dir.mkdir()
    for file in ("binradar.br", "verifier.br"):
        (run_dir / file).write_bytes((tmp_path / file).read_bytes())
    (out / "progress.sbsv").write_text(
        "[binradar] [stop] [prefix trial] [id 0] [reason failure-limit] "
        "[attempt 4] [remaining 5] [committed 3] [discarded 1]\n")
    binradar_results.write_final_result(binradar_results.FinalResultRequest(
        run_dir=str(run_dir), run_prefix="trial", run_id=0,
        probe_memcheck_policy="coverage-v4",
        candidates=[1, 2, 3],
        disable_binradar=False, binradar_failed=False,
        wall_time_reached=False, failed_phases=[],
        save_progress=lambda _: None, record_wall_time_reached=lambda: None))
    report = (run_dir / "final.sbsv").read_text()
    assert "[binradar-coverage partial] [raw-committed 3] [processed 2]" in report
    assert "[patch0-no-observation 1]" in report
    assert "[original-normal 1] [original-poc-crash 1]" in report
    assert "[normal-branch-differences 1]" in report
    assert ("[standalone-rejected 2] [overlap-rejected 1] "
            "[incremental-rejected 1] [final-survivors 1]") in report
    assert "[final] [binradar] [patch 2] [res rejected]" in report
    assert "[final] [binradar] [patch 1]" not in report
    (out / "progress.sbsv").write_text(
        "[binradar] [stop] [prefix trial] [id 0] [reason exhausted] "
        "[attempt 4] [remaining 0] [committed 3] [discarded 0]\n")
    binradar_results.write_final_result(binradar_results.FinalResultRequest(
        run_dir=str(run_dir), run_prefix="trial", run_id=0,
        probe_memcheck_policy="coverage-v4",
        candidates=[1, 2, 3],
        disable_binradar=False, binradar_failed=False,
        wall_time_reached=False, failed_phases=[],
        save_progress=lambda _: None, record_wall_time_reached=lambda: None))
    assert "[binradar-coverage partial]" in (run_dir / "final.sbsv").read_text()


@pytest.mark.parametrize("other_phase_cutoff", [False, True])
@pytest.mark.parametrize("collection_complete", ["true", "false", "unknown"])
def test_exhausted_queue_with_full_evidence_is_complete(
        tmp_path, other_phase_cutoff, collection_complete):
    run_dir = tmp_path / "trial-00000"
    run_dir.mkdir()
    _write_binradar(run_dir / "binradar.br")
    binradar_evidence.write_verifier(
        run_dir / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=patch, verified=True, accept_evidences=0,
            total_evidences=0, observations={}) for patch in (1, 2, 300)])
    request = binradar_results.FinalResultRequest(
        run_dir=str(run_dir), run_prefix="trial", run_id=0,
        probe_memcheck_policy="coverage-v4",
        candidates=[1, 2, 300],
        disable_binradar=False, binradar_failed=False,
        wall_time_reached=other_phase_cutoff, failed_phases=[],
        save_progress=lambda _: None, record_wall_time_reached=lambda: None)

    # A historical P2 stop row cannot prove that all scheduled work was
    # accounted for, even when its four scalar counters happen to match.
    (tmp_path / "progress.sbsv").write_text(
        "[binradar] [stop] [prefix trial] [id 0] [reason exhausted] "
        "[attempt 2] [remaining 0] [committed 2] [discarded 0]\n")
    binradar_results.write_final_result(request)
    assert "[binradar-coverage partial]" in (
        run_dir / "final.sbsv").read_text()

    (tmp_path / "progress.sbsv").write_text(
        "[binradar] [stop] [prefix trial] [id 0] [reason exhausted] "
        "[attempt 2] [remaining 0] [committed 2] [discarded 0] "
        "[representative-runs 4] [representative-runs-partial false] "
        "[planned 1] [attempted 2] [mutation-attempted 1] "
        "[mutation-discarded 0] [mutation-committed 1] "
        "[mutation-pending 0] [queued 0] "
        f"[collection-complete {collection_complete}] "
        f"[collection-reason {'query-capacity' if collection_complete == 'false' else 'none' if collection_complete == 'true' else 'unknown'}]\n")
    binradar_results.write_final_result(request)
    report = (run_dir / "final.sbsv").read_text()
    expected = "complete" if collection_complete == "true" else "partial"
    assert f"[final] [coverage] [binradar-coverage {expected}]" in report
    assert (f"[wall-time-reached {str(other_phase_cutoff).lower()}] "
            f"[binradar-coverage {expected}]") in report
    assert f"[collection-complete {collection_complete}]" in report


def _single_run(root, *, baseline=True, pairs=((2, 1),), stop="exhausted"):
    run = root / "verification"
    run.mkdir()

    def group(patch, outcome):
        return _group(patch, outcome or 1, 0x1234 if outcome == 2 else 0,
                      [patch] if outcome else None, [patch], source="guest-signal" if outcome == 2 else None)

    frames = [struct.pack("<II", 1, 1) + group(0, 2 if baseline else 1)]
    for attempt, (original, candidate) in enumerate(pairs, 2):
        frames.append(struct.pack("<II", attempt, 2) + group(0, original) + group(1, candidate))
    (run / "binradar.br").write_bytes(struct.pack("<8sHHI", b"BRDATAB1", 5, 3, 0)
                                     + b"".join(_frame(4, frame, flags=1) for frame in frames))
    n = len(pairs)
    (run / "progress.sbsv").write_text(
        f"[binradar] [stop] [prefix run] [id 0] [reason {stop}] [attempt {n+1}] [remaining 0] "
        f"[committed {n+1}] [discarded 0] [representative-runs {2*n+1}] [representative-runs-partial false] "
        f"[planned {n}] [attempted {n+1}] [mutation-attempted {n}] [mutation-discarded 0] "
        f"[mutation-committed {n}] [mutation-pending 0] [queued 0] [collection-complete true]\n")
    return run


def test_exact_output_final_uses_own_progress_not_parent(tmp_path):
    import dataclasses
    run = _single_run(tmp_path)
    binradar_evidence.write_verifier(run / "verifier.br", [
        binradar_evidence.VerifierPatchResult(1, True, 1, 1, {})])
    request = dataclasses.replace(_final_request(run, [1]), run_prefix="run",
        probe_memcheck_policy=binradar_verifier.MEMCHECK_POLICY, progress_filename=str(run / "progress.sbsv"))
    binradar_results.write_final_result(request)
    assert "[binradar-coverage complete]" in (run / "final.sbsv").read_text()
    (run / "progress.sbsv").rename(tmp_path / "progress.sbsv")
    binradar_results.write_final_result(request)
    assert "[binradar-coverage partial]" in (run / "final.sbsv").read_text()


@pytest.mark.parametrize("baseline,pairs,stop,status,reason", [
    (True, [(2, 1), (1, 1)], "exhausted", "not_rejected", None),
    (True, [(2, 2)], "wall-time-reached", "rejected", "same-crash"),
    (True, [(1, 2)], "exhausted", "rejected", "introduced-crash"),
    (True, [(2, 1)], "representative-budget-reached", "unavailable", "incomplete-coverage"),
    (True, [], "exhausted", "unavailable", "no-observation"),
    (True, [(2, None)], "exhausted", "unavailable", "no-observation"),
    (True, [(1, 1), (2, None)], "exhausted", "unavailable", "unclassified-outcome"),
    (False, [(1, 1)], "exhausted", "unavailable", "no-fault-reference"),
])
def test_single_mutation_distinguishes_rejection_from_gaps(tmp_path, baseline, pairs, stop, status, reason):
    run = _single_run(tmp_path, baseline=baseline, pairs=pairs, stop=stop)
    result = binradar_results.single_mutation_result(str(run))
    assert (result["status"], result["reason"]) == (status, reason)
    assert result["iteration"] == (2 if status == "rejected" else None)
    assert result["coverage"]["mutation-committed"] == len(pairs)
    assert not (run / "final.sbsv").exists()


def test_single_mutation_rejects_torn_exhausted_evidence(tmp_path):
    run = _single_run(tmp_path)
    with (run / "binradar.br").open("ab") as stream:
        stream.write(b"partial")
    with pytest.raises(binradar_evidence.EvidenceError, match="truncated"):
        binradar_results.single_mutation_result(str(run))


def test_single_mutation_preflight_budget_exhaustion_is_not_a_pass(tmp_path):
    (tmp_path / "progress.sbsv").write_text(
        "[binradar] [stop] [prefix run] [id 0] [reason representative-budget-unavailable] [committed 0]\n")
    result = binradar_results.single_mutation_result(str(tmp_path))
    assert result["status"] == "unavailable" and result["coverage"]["observed"] == 0
    assert result["coverage"]["stop-reason"] == "representative-budget-unavailable"


def test_single_mutation_requires_committed_candidate_and_local_stop(tmp_path):
    run = _single_run(tmp_path)
    path = run / "binradar.br"
    baseline = struct.pack("<II", 1, 1) + _group(0, 2, 1, [0], [0], source="guest-signal")
    patch_zero = struct.pack("<II", 2, 1) + _group(0, 1, 0, [0], [0])
    path.write_bytes(struct.pack("<8sHHI", b"BRDATAB1", 5, 3, 0) + _frame(4, baseline) + _frame(4, patch_zero))
    with pytest.raises(ValueError, match="coverage mismatch"):
        binradar_results.single_mutation_result(str(run))
    (run / "progress.sbsv").rename(tmp_path / "progress.sbsv")
    with pytest.raises(ValueError, match="stop record"):
        binradar_results.single_mutation_result(str(run))


def test_single_mutation_allows_no_observation_discards_and_other_crashes(tmp_path):
    run = tmp_path / "verification"
    run.mkdir()
    baseline = _group(0, 2, 0x1234, [0], [0], source="guest-signal")
    # Attempt 2 was discarded (no-observation), creating an iteration gap (1, 3, 4).
    repaired = (struct.pack("<II", 3, 2)
                + _group(0, 2, 0x1234, [0], [0], source="guest-signal")
                + _group(1, 1, 0, [1], [1], source=None))
    other_crash = (struct.pack("<II", 4, 2)
                   + _group(0, 2, 0x1234, [0], [0], source="guest-signal")
                   + _group(1, 2, 0x5678, [1], [1], source="guest-signal"))
    (run / "binradar.br").write_bytes(
        struct.pack("<8sHHI", b"BRDATAB1", 5, 3, 0)
        + _frame(4, struct.pack("<II", 1, 1) + baseline, flags=1)
        + _frame(4, repaired, flags=1)
        + _frame(4, other_crash, flags=1))
    (run / "progress.sbsv").write_text(
        "[binradar] [plan-attempt] [attempt 2] [attempt-result no-observation] [prefix run] [id 0]\n"
        "[binradar] [plan-attempt] [attempt 3] [attempt-result completed] [prefix run] [id 0]\n"
        "[binradar] [plan-attempt] [attempt 4] [attempt-result completed] [prefix run] [id 0]\n"
        "[binradar] [stop] [prefix run] [id 0] [reason exhausted] [attempt 4] [remaining 0] "
        "[committed 3] [discarded 1] [representative-runs 5] [representative-runs-partial false] "
        "[planned 3] [attempted 4] [mutation-attempted 3] [mutation-discarded 1] "
        "[mutation-committed 2] [mutation-pending 0] [queued 0] [collection-complete true]\n")

    result = binradar_results.single_mutation_result(str(run))
    assert result["status"] == "not_rejected"
    assert result["reason"] is None
    assert result["coverage"]["binradar-coverage"] == "complete"
    assert result["coverage"]["mutation-committed"] == 2
    assert result["coverage"]["mutation-discarded"] == 1
    assert result["coverage"]["observed"] == 1
    assert result["coverage"]["other-crashes"] == 1
    assert result["coverage"]["introduced-other-crashes"] == 0

    # A capacity cutoff still keeps coverage partial and status unavailable.
    (run / "progress.sbsv").write_text(
        (run / "progress.sbsv").read_text().replace("[collection-complete true]", "[collection-complete false]"))
    cutoff = binradar_results.single_mutation_result(str(run))
    assert (cutoff["status"], cutoff["reason"]) == ("unavailable", "incomplete-coverage")
    assert cutoff["coverage"]["binradar-coverage"] == "partial"


def test_converter_renders_each_evidence_kind_and_filters_patch(tmp_path):
    filter_path = tmp_path / "filter.br"
    binradar_evidence.write_filter(filter_path, 3, [2])
    verifier_path = tmp_path / "verifier.br"
    binradar_evidence.write_verifier(
        verifier_path,
        [binradar_evidence.VerifierPatchResult(
            patch=2, verified=True, accept_evidences=4,
            total_evidences=5, observations={"crash-pass": 4})])
    binradar_path = tmp_path / "binradar.br"
    _write_binradar(binradar_path)

    converter = ROOT / "binradar-evidence-to-text.py"

    def convert(path: Path, *arguments: str) -> str:
        result = subprocess.run(
            [sys.executable, str(converter), str(path), *arguments],
            check=True, capture_output=True, text=True)
        return result.stdout

    filter_text = convert(filter_path)
    assert "[patch] [id 1] [pass false]" in filter_text
    assert "[patch] [id 2] [pass true]" in filter_text

    verifier_text = convert(verifier_path)
    assert "[verifier-result] [res verified] [patch 2]" in verifier_text
    assert "[accept-evidences 4] [total-evidences 5]" in verifier_text

    binradar_text = convert(binradar_path, "--iteration", "2",
                            "--patch", "300")
    assert "[binradar] [crash] [iter 2] [patch 300]" in binradar_text
    assert "[binradar] [commit] [iter 2] [patch 300] [br 20]" in binradar_text
    assert "[patch 2]" not in binradar_text


def _write_binradar_frames(path: Path, *, frames=()) -> None:
    """Write v4 BINRADAR evidence from caller-built frame payloads."""
    data = (struct.pack("<8sHHI", b"BRDATAB1", 4, 3, 0)
            + b"".join(_frame(4, frame) for frame in frames))
    path.write_bytes(data)


def _final_request(run_dir: Path, candidates):
    return binradar_results.FinalResultRequest(
        run_dir=str(run_dir), run_prefix="trial", run_id=0,
        probe_memcheck_policy="coverage-v4",
        candidates=list(candidates),
        disable_binradar=False, binradar_failed=False,
        wall_time_reached=False, failed_phases=[],
        save_progress=lambda _: None, record_wall_time_reached=lambda: None)


@pytest.mark.parametrize("reference,expected", [
    (binradar_verifier.TracerFaultReference(0x1234, "guest-signal"),
     "[original-other-crash 1] [original-unclassified-crash 0]"),
    (None, "[original-other-crash 0] [original-unclassified-crash 1]"),
])
def test_final_classifies_original_crash_by_reference_validity(
        tmp_path, reference, expected):
    """A crash at another address is only `other` with a valid reference.

    Without one, the baseline crash cannot be typed at all: counting it as
    `other` would silently turn a missing identity into a real comparison.
    """
    frames = [
        struct.pack("<II", 1, 1) + (_group(0, 2, 0x1234, [0], [0], source="guest-signal")
           if reference else _group(0, 1, 0, [0], [0])),
        struct.pack("<II", 2, 2)
        + _group(0, 2, 0x9999, [0], [0], source="guest-signal")
        + _group(1, 2, 0x9999, [1], [1], source="guest-signal"),
    ]
    _write_binradar_frames(tmp_path / "binradar.br", frames=frames)
    binradar_evidence.write_verifier(
        tmp_path / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=1, verified=True, accept_evidences=0, total_evidences=0,
            observations={})])
    binradar_results.write_final_result(
        _final_request(tmp_path, [1]))
    report = (tmp_path / "final.sbsv").read_text()
    assert expected in report
    # Neither form may hard-reject: the addresses differ from the POC.
    assert "[reason same-crash]" not in report


@pytest.mark.parametrize("disable,binradar_failed,stop_row", [
    (True, False, None),
    (False, True, None),
    (False, False,
     "[binradar] [stop] [prefix trial] [id 0] "
     "[reason baseline-unavailable] [attempt 1] [remaining 0] "
     "[committed 0] [discarded 1]\n"),
])
def test_final_reports_unavailable_coverage(tmp_path, disable,
                                            binradar_failed, stop_row):
    """Disabled, failed, and baseline-unavailable BinRadar are `unavailable`."""
    run_dir = tmp_path / "trial-00000"
    run_dir.mkdir()
    frames = [struct.pack("<II", 1, 1) + _group(0, 1, 0, [0], [0])]
    _write_binradar_frames(run_dir / "binradar.br", frames=frames)
    binradar_evidence.write_verifier(
        run_dir / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=1, verified=True, accept_evidences=0, total_evidences=0,
            observations={})])
    if stop_row is not None:
        # _run_stop reads the sibling progress file of the run directory.
        (tmp_path / "progress.sbsv").write_text(stop_row)
    request = binradar_results.FinalResultRequest(
        run_dir=str(run_dir), run_prefix="trial", run_id=0,
        probe_memcheck_policy="coverage-v4",
        candidates=[1],
        disable_binradar=disable, binradar_failed=binradar_failed,
        wall_time_reached=False, failed_phases=[],
        save_progress=lambda _: None, record_wall_time_reached=lambda: None)
    binradar_results.write_final_result(request)
    report = (run_dir / "final.sbsv").read_text()
    assert "[binradar-coverage unavailable]" in report


def test_final_reports_singleton_subject_kind(tmp_path):
    """One candidate is reported as a singleton, not as a multi-candidate set."""
    frames = [struct.pack("<II", 1, 1) + _group(0, 1, 0, [0], [0])]
    _write_binradar_frames(tmp_path / "binradar.br", frames=frames)
    binradar_evidence.write_verifier(
        tmp_path / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=7, verified=True, accept_evidences=0, total_evidences=0,
            observations={})])
    binradar_results.write_final_result(_final_request(tmp_path, [7]))
    report = (tmp_path / "final.sbsv").read_text()
    assert "[subject-kind singleton]" in report
    assert "[subject-kind multi]" not in report


def test_binradar_frame_corruption_is_rejected(tmp_path):
    """A corrupted complete BINRADAR frame is fatal, not a discarded attempt."""
    frames = [
        struct.pack("<II", 1, 1) + _group(0, 1, 0, [0], [0]),
        struct.pack("<II", 2, 2)
        + _group(0, 1, 0, [0], [0])
        + _group(1, 1, 0, [1], [1]),
    ]
    path = tmp_path / "binradar.br"
    _write_binradar_frames(path, frames=frames)
    assert len(list(binradar_evidence.read_binradar(path))) == 2

    corrupt = bytearray(path.read_bytes())
    corrupt[-9] ^= 0x20          # payload byte of the final complete frame
    corrupt_path = tmp_path / "binradar-corrupt.br"
    corrupt_path.write_bytes(corrupt)
    with pytest.raises(binradar_evidence.EvidenceError, match="checksum"):
        list(binradar_evidence.read_binradar(corrupt_path))


def test_final_rejects_incomplete_candidate_coverage(tmp_path):
    """A complete mutation frame must cover every candidate exactly once."""
    frames = [
        struct.pack("<II", 1, 1) + _group(0, 1, 0, [0], [0]),
        struct.pack("<II", 2, 2)
        + _group(0, 1, 0, [0], [0])
        + _group(1, 1, 0, [1], [1, 2]),
    ]
    _write_binradar_frames(tmp_path / "binradar.br", frames=frames)
    binradar_evidence.write_verifier(
        tmp_path / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=patch, verified=True, accept_evidences=0, total_evidences=0,
            observations={}) for patch in (1, 2, 3)])
    with pytest.raises(ValueError, match="coverage mismatch"):
        binradar_results.write_final_result(_final_request(tmp_path, [1, 2, 3]))


def test_final_publishes_exact_rejection_id_sets(tmp_path):
    """FINAL publishes membership, not only counts, for every rejection set.

    The standalone set intentionally includes patches the concrete verifier
    already rejected, so the recorded intersection is the genuine overlap and
    the coverage row's scalar counts must agree with the emitted IDs.
    """
    frames = [
        struct.pack("<II", 1, 1) + _group(0, 2, 0x1234, [0], [0], source="guest-signal"),
        struct.pack("<II", 2, 5)
        + _group(0, 2, 0x1234, [0], [0], source="guest-signal")
        + _group(1, 2, 0x1234, [1], [1], source="guest-signal")
        + _group(2, 1, 0, [1], [2])
        + _group(3, 2, 0x1234, [1], [3], source="guest-signal")
        + _group(4, 1, 0, [1], [4]),
    ]
    _write_binradar_frames(tmp_path / "binradar.br", frames=frames)
    # Patch 3 is both a standalone tracer rejection and a concrete rejection,
    # so the recorded intersection is the genuine, non-empty overlap.
    binradar_evidence.write_verifier(
        tmp_path / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=patch, verified=patch not in (3, 4), accept_evidences=0,
            total_evidences=0, observations={})
         for patch in (1, 2, 3, 4)])
    binradar_results.write_final_result(_final_request(tmp_path, [1, 2, 3, 4]))
    report = (tmp_path / "final.sbsv").read_text()
    assert ("[final] [rejection-sets] [standalone 1,3] [overlap 3] "
            "[incremental 1] [final-survivors 2] "
            "[truncated-sets ]") in report
    assert ("[standalone-rejected 2] [overlap-rejected 1] "
            "[incremental-rejected 1]") in report


@pytest.mark.parametrize("prior", ["none", "baseline", "rejection"])
def test_capacity_coverage_never_fabricates_candidate_verification(tmp_path, prior):
    run_dir = tmp_path / "trial-00000"
    run_dir.mkdir()
    frames = []
    if prior != "none":
        frames.append(struct.pack("<II", 1, 1) + _group(0, 2, 0x1234, [0], [0], source="guest-signal"))
    if prior == "rejection":
        frames.append(struct.pack("<II", 2, 2)
            + _group(0, 2, 0x1234, [0], [0], source="guest-signal")
            + _group(1, 2, 0x1234, [1], [1], source="guest-signal"))
    _write_binradar_frames(run_dir / "binradar.br", frames=frames)
    binradar_evidence.write_verifier(run_dir / "verifier.br", [
        binradar_evidence.VerifierPatchResult(
            patch=1, verified=True, accept_evidences=1,
            total_evidences=1, observations={})])
    (tmp_path / "progress.sbsv").write_text(
        "[binradar] [stop] [prefix trial] [id 0] [reason capacity] "
        "[collection-complete false] [collection-reason query-capacity]\n")
    binradar_results.write_final_result(_final_request(run_dir, [1]))
    report = (run_dir / "final.sbsv").read_text()
    assert "[verifier] [patch 1] [res verified]" in report
    assert "[binradar] [patch 1] [res verified]" not in report
    assert "[collection-complete false] [collection-reason query-capacity]" in report
    if prior == "rejection":
        assert "[binradar] [patch 1] [res rejected] [reason same-crash] [iter 2]" in report
        assert "[score 0.500000] [accept-evidences 1] [total-evidences 2]" in report
    else:
        assert "[binradar] [patch 1] [res unavailable] [reason no-observation]" in report
        assert "[score 1.000000] [accept-evidences 1] [total-evidences 1]" in report
    assert f"[binradar-coverage {'unavailable' if prior == 'none' else 'partial'}]" in report


def test_rejection_set_serialization_is_bounded(tmp_path, monkeypatch):
    """A set past the cap is shortened only in its serialization."""
    monkeypatch.setattr(binradar_results, "REJECTION_ID_LIMIT", 2)
    frames = [
        struct.pack("<II", 1, 1) + _group(0, 2, 0x1234, [0], [0], source="guest-signal"),
        struct.pack("<II", 2, 2)
        + _group(0, 2, 0x1234, [0], [0], source="guest-signal")
        + _group(5, 2, 0x1234, [1], [1, 2, 3, 4, 5], source="guest-signal"),
    ]
    _write_binradar_frames(tmp_path / "binradar.br", frames=frames)
    binradar_evidence.write_verifier(
        tmp_path / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=patch, verified=True, accept_evidences=0, total_evidences=0,
            observations={}) for patch in (1, 2, 3, 4, 5)])
    binradar_results.write_final_result(_final_request(tmp_path, [1, 2, 3, 4, 5]))
    report = (tmp_path / "final.sbsv").read_text()
    # The exact count survives in the coverage row; the ID row is marked.
    assert "[standalone-rejected 5]" in report
    assert "[standalone 1,2] " in report
    assert "[truncated-sets standalone,incremental]" in report


@pytest.mark.parametrize("reason,expected", [
    ("exhausted", "partial"),
    ("failure-limit", "partial"),
])
def test_discarded_attempt_never_reports_complete_coverage(tmp_path, reason,
                                                           expected):
    """A discarded attempt keeps coverage partial even at `remaining 0`.

    The terminal plan being discarded is the dangerous case: the queue looks
    exhausted and `remaining`/`queued` are zero, but a discarded attempt
    published no evidence, so the run is not the complete finite-queue sweep.
    """
    frames = [
        struct.pack("<II", 1, 1) + _group(0, 1, 0, [0], [0]),
        struct.pack("<II", 3, 2)
        + _group(0, 1, 0, [0], [0])
        + _group(1, 1, 0, [1], [1]),
    ]
    _write_binradar_frames(tmp_path / "binradar.br", frames=frames)
    binradar_evidence.write_verifier(
        tmp_path / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=1, verified=True, accept_evidences=0, total_evidences=0,
            observations={})])
    (tmp_path / "progress.sbsv").write_text(
        f"[binradar] [stop] [prefix trial] [id 0] [reason {reason}] "
        "[attempt 3] [remaining 0] [committed 2] [discarded 1] "
        "[representative-runs 4] [representative-runs-partial false] "
        "[planned 2] [attempted 3] [mutation-attempted 2] "
        "[mutation-discarded 1] [mutation-committed 1] "
        "[mutation-pending 0] [queued 0]\n")
    binradar_results.write_final_result(_final_request(tmp_path, [1]))
    report = (tmp_path / "final.sbsv").read_text()
    assert f"[binradar-coverage {expected}]" in report
    assert "[binradar-coverage complete]" not in report


@pytest.mark.parametrize("reason,expected", [
    ("representative-budget-unavailable", "unavailable"),
    ("representative-budget-reached", "partial"),
])
def test_representative_budget_cutoff_is_never_complete_coverage(tmp_path,
                                                                 reason,
                                                                 expected):
    """A C1 budget stop never reports complete coverage.

    `unavailable` and `partial` are different claims: an unavailable stop
    happens before the first attempt, so the phase published no BinRadar
    evidence, while a reached stop ends a sweep that already ran real
    attempts with a known remaining count. Neither is a drained queue.
    """
    run_dir = tmp_path / "trial-00000"
    run_dir.mkdir()
    frames = [
        struct.pack("<II", 1, 1) + _group(0, 1, 0, [0], [0]),
        struct.pack("<II", 3, 2)
        + _group(0, 1, 0, [0], [0])
        + _group(1, 1, 0, [1], [1]),
    ]
    _write_binradar_frames(run_dir / "binradar.br", frames=frames)
    binradar_evidence.write_verifier(
        run_dir / "verifier.br",
        [binradar_evidence.VerifierPatchResult(
            patch=1, verified=True, accept_evidences=0, total_evidences=0,
            observations={})])
    (tmp_path / "progress.sbsv").write_text(
        f"[binradar] [stop] [prefix trial] [id 0] [reason {reason}] "
        "[attempt 2] [remaining 0] [committed 2] [discarded 0] "
        "[representative-runs 4] [representative-runs-partial false] "
        "[representative-budget 4] [representative-budget-remaining 0] "
        "[representative-reservation 2] [mutation-portfolio mixed] "
        "[planned 1] [attempted 2] [mutation-attempted 1] "
        "[mutation-discarded 0] [mutation-committed 1] "
        "[mutation-pending 0] [queued 0]\n")
    binradar_results.write_final_result(_final_request(run_dir, [1]))
    report = (run_dir / "final.sbsv").read_text()
    assert f"[binradar-coverage {expected}]" in report
    assert "[binradar-coverage complete]" not in report


@pytest.mark.parametrize("policy", ["coverage-v5", "coverage-v6", "coverage-v7"])
@pytest.mark.parametrize("reference_source", ["guest-signal", "provenance-access", "syscall-request"])
def test_source_bearing_policy_never_uses_text_as_canonical(tmp_path, policy, reference_source):
    import dataclasses
    (tmp_path / "binradar-tracer-msg.log").write_text(
        "[binradar] [crash] [iter 1] [patch 0] [guest_pc 0] [guest_cs_base 0] "
        f"[fault_addr 0] [host_fault_addr 0] [source {reference_source}] "
        "[image none] [image-offset 0]\n[binradar] [commit] [iter 1] [patch 0] [br 0]\n")
    binradar_evidence.write_verifier(tmp_path / "verifier.br", [
        binradar_evidence.VerifierPatchResult(1, True, 0, 0, {})])
    request = dataclasses.replace(_final_request(tmp_path, [1]),
        probe_memcheck_policy=policy)
    with pytest.raises(ValueError, match="canonical BINRADAR v4"):
        binradar_results.write_final_result(request)
    assert not (tmp_path / "final.sbsv").exists()


@pytest.mark.parametrize("version", [1, 2, 3, 4])
@pytest.mark.parametrize("source", ["guest-signal", "provenance-access", "syscall-request"])
def test_source_wire_history_and_rendering(tmp_path, version, source):
    path = tmp_path / "source.br"
    payload = struct.pack("<II", 1, 1) + _group(
        0, 2, 0, [1], [0], source=source if version >= 4 else None)
    path.write_bytes(binradar_evidence.HEADER_STRUCT.pack(
        binradar_evidence.MAGIC, version, 3, 0) + _frame(4, payload))
    assert binradar_evidence.evidence_kind(path) == binradar_evidence.EvidenceKind.BINRADAR
    assert binradar_evidence.evidence_version(path, binradar_evidence.EvidenceKind.BINRADAR) == version
    group = next(binradar_evidence.read_binradar(path)).groups[0]
    assert group.fault_addr == 0
    assert group.source == (source if version >= 4 else None)
    assert not group.finding_stopped
    output = subprocess.run(
        [sys.executable, str(ROOT / "binradar-evidence-to-text.py"), str(path)],
        check=True, capture_output=True, text=True).stdout
    assert f"[source {source if version >= 4 else 'unknown'}]" in output


@pytest.mark.parametrize("version,outcome,source", [
    (4, 1, 1), (4, 1, 2), (4, 1, 3), (4, 2, 0), (4, 2, 4), (4, 2, 65535),
    (1, 2, 1), (2, 2, 2), (3, 2, 3),
])
def test_invalid_source_outcome_pairs_with_valid_crc(tmp_path, version, outcome, source):
    group = bytearray(_group(0, outcome, 0, [], [0]))
    struct.pack_into("<H", group, 6, source)
    path = tmp_path / "invalid.br"
    path.write_bytes(binradar_evidence.HEADER_STRUCT.pack(
        binradar_evidence.MAGIC, version, 3, 0)
        + _frame(4, struct.pack("<II", 1, 1) + group))
    with pytest.raises(binradar_evidence.EvidenceError, match="source|flags"):
        list(binradar_evidence.read_binradar(path))


@pytest.mark.parametrize("version", [1, 2, 3])
@pytest.mark.parametrize("policy", ["coverage-v5", "coverage-v6", "coverage-v7"])
def test_source_bearing_policy_rejects_source_less_canonical_evidence(tmp_path, version, policy):
    import dataclasses
    _write_binradar(tmp_path / "binradar.br", version=version)
    binradar_evidence.write_verifier(tmp_path / "verifier.br", [
        binradar_evidence.VerifierPatchResult(patch, True, 0, 0, {})
        for patch in (1, 2, 300)])
    request = dataclasses.replace(_final_request(tmp_path, [1, 2, 300]),
                                  probe_memcheck_policy=policy)
    with pytest.raises(ValueError, match="canonical BINRADAR v4"):
        binradar_results.write_final_result(request)
    assert not (tmp_path / "final.sbsv").exists()
    historical = dataclasses.replace(request, probe_memcheck_policy="coverage-v4")
    binradar_results.write_final_result(historical)
    report = (tmp_path / "final.sbsv").read_text()
    assert "[fault-reference-valid false]" in report
    assert "[reason introduced-crash]" not in report

@pytest.mark.parametrize("reference_source", ["guest-signal", "provenance-access", "syscall-request"])
@pytest.mark.parametrize("policy", ["coverage-v4", "coverage-v5", "coverage-v6", "coverage-v7"])
def test_source_bearing_final_site_equality_remains_source_independent(tmp_path, reference_source, policy):
    import dataclasses
    frames = [struct.pack("<II", 1, 1) + _group(
        0, 2, 0, [0], [0], source=reference_source),
        struct.pack("<II", 2, 2)
        + _group(0, 2, 0, [0], [0], source="provenance-access")
        + _group(1, 2, 0, [1], [1], source="guest-signal")]
    (tmp_path / "binradar.br").write_bytes(binradar_evidence.HEADER_STRUCT.pack(
        binradar_evidence.MAGIC, 4, 3, 0) + b"".join(_frame(4, frame) for frame in frames))
    binradar_evidence.write_verifier(tmp_path / "verifier.br", [
        binradar_evidence.VerifierPatchResult(1, True, 0, 0, {})])
    request = dataclasses.replace(_final_request(tmp_path, [1]),
        probe_memcheck_policy=policy)
    if policy == "coverage-v4" and reference_source == "syscall-request":
        with pytest.raises(ValueError):
            binradar_results.write_final_result(request)
        assert not (tmp_path / "final.sbsv").exists()
        return
    binradar_results.write_final_result(request)
    report = (tmp_path / "final.sbsv").read_text()
    assert "[reason same-crash]" in report
    assert f"[source {reference_source}]" in report


@pytest.mark.parametrize("baseline_kind", ["normal", "legacy", "no-hit"])
def test_final_never_promotes_later_patch_zero_to_oracle(tmp_path, baseline_kind):
    version = 2 if baseline_kind == "legacy" else 4
    source = None if version == 2 else "guest-signal"
    baseline = _group(0, 1, 0, [0], [0])
    if baseline_kind == "legacy":
        baseline = _group(0, 2, 0x9999, [0], [0])
    elif baseline_kind == "no-hit":
        baseline = _group(0, 2, 0x1234, None, [0], source=source)
    frames = [struct.pack("<II", 1, 1) + baseline,
              struct.pack("<II", 2, 2)
              + _group(0, 2, 0x9999, [0], [0], source=source)
              + _group(1, 2, 0x9999, [1], [1], source=source),
              struct.pack("<II", 3, 2)
              + _group(0, 1, 0, [0], [0])
              + _group(1, 2, 0x9999, [1], [1], source=source)]
    (tmp_path / "binradar.br").write_bytes(
        binradar_evidence.HEADER_STRUCT.pack(binradar_evidence.MAGIC, version, 3, 0)
        + b"".join(_frame(4, frame) for frame in frames))
    binradar_evidence.write_verifier(tmp_path / "verifier.br", [
        binradar_evidence.VerifierPatchResult(1, True, 1, 1, {})])
    binradar_results.write_final_result(_final_request(tmp_path, [1]))
    report = (tmp_path / "final.sbsv").read_text()
    assert "[reason same-crash]" not in report
    assert "[reason introduced-crash]" not in report
    assert "[verifier] [patch 1] [res verified]" in report
    assert "[score 1.000000] [accept-evidences 1] [total-evidences 1]" in report
    assert f"[fault-reference-valid {str(baseline_kind == 'no-hit').lower()}]" in report
    if baseline_kind == "no-hit":
        assert "[source guest-signal] [address 1234]" in report
        assert "[patch0-no-observation 1]" in report


@pytest.mark.parametrize("tail", [b"", struct.pack("<IHH", 50, 4, 0) + b"partial"])
def test_final_without_committed_baseline_has_no_oracle(tmp_path, tail):
    (tmp_path / "binradar.br").write_bytes(
        binradar_evidence.HEADER_STRUCT.pack(binradar_evidence.MAGIC, 4, 3, 0) + tail)
    binradar_evidence.write_verifier(tmp_path / "verifier.br", [
        binradar_evidence.VerifierPatchResult(1, True, 1, 1, {})])
    binradar_results.write_final_result(_final_request(tmp_path, [1]))
    report = (tmp_path / "final.sbsv").read_text()
    assert "[fault-reference-valid false]" in report
    assert "[binradar-coverage unavailable]" in report
    assert "[hard-crash-classification unavailable]" in report
    assert "[score 1.000000] [accept-evidences 1] [total-evidences 1]" in report


def test_historical_typed_text_cannot_grant_current_oracle(tmp_path):
    (tmp_path / "binradar-tracer-msg.log").write_text(
        "".join(
            f"[binradar] [crash] [iter {iteration}] [patch {patch}] "
            "[guest_pc 0] [guest_cs_base 0] [fault_addr 1234] [host_fault_addr 0] "
            "[source guest-signal] [image none] [image-offset 0]\n"
            f"[binradar] [commit] [iter {iteration}] [patch {patch}] [br 0]\n"
            for iteration, patch in [(1, 0), (2, 0), (2, 1)]))
    binradar_evidence.write_verifier(tmp_path / "verifier.br", [
        binradar_evidence.VerifierPatchResult(1, True, 0, 0, {})])
    binradar_results.write_final_result(_final_request(tmp_path, [1]))
    report = (tmp_path / "final.sbsv").read_text()
    assert "[fault-reference-valid false]" in report
    assert "[reason same-crash]" not in report
