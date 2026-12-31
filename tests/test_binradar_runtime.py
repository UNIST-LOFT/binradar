import os
import time
from types import SimpleNamespace

import pytest



from binradar import binradar_config
from binradar import binradar_runtime

from binradar import cli as binradar


def test_generation_requires_valid_cache_even_with_stale_patched_binary(tmp_path):
    from binradar.binradar_artifacts import ArtifactSet, ArtifactUnavailableError

    (tmp_path / "guest.orig").write_bytes(b"original")
    (tmp_path / "guest.brpatched").write_bytes(b"stale patched")
    executor = binradar.BinRadarExecutor.__new__(binradar.BinRadarExecutor)
    executor.generate_binradar = True
    executor.disable_binradar = False
    executor.feedback_mode = True
    executor.filter_result = []
    executor.workdir = str(tmp_path)
    executor.poc_input = "poc"
    executor.artifacts = ArtifactSet(str(tmp_path), "guest", "generic-erm", 0, 0)
    with pytest.raises(ArtifactUnavailableError):
        executor.run_binradar()
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "guest.brpatched", "guest.orig"]


@pytest.mark.parametrize("disabled,feedback,candidates", [
    (True, True, []), (False, False, []), (False, True, [1]),
])
def test_generation_runtime_rejects_mutated_invariants_before_capture(
        disabled, feedback, candidates):
    executor = binradar.BinRadarExecutor.__new__(binradar.BinRadarExecutor)
    executor.generate_binradar = True
    executor.disable_binradar = disabled
    executor.feedback_mode = feedback
    executor.filter_result = candidates
    with pytest.raises(ValueError, match="requires enabled feedback and patch 0 only"):
        executor.run_binradar()


def test_shared_memory_keys_are_named_distinct_and_fixed_width(monkeypatch):
    generated = iter((0, 0xA, 0xA, 0xFFFFFFFF, 1, 2))
    monkeypatch.setattr(
        binradar_runtime.random, "getrandbits", lambda _width: next(generated))
    environment = {}
    manager = binradar_runtime.SharedMemoryManager(environment)

    manager.assign_random_keys()
    manager.assign_random_key_for_binradar()

    values = [environment[key] for key in binradar_runtime.SHM_KEYS]
    values.append(environment["BINRADAR_PATCH_SHM_KEY"])
    assert values == ["0x0000000a", "0xffffffff", "0x00000001",
                      "0x00000002"]
    assert {len(value) for value in values} == {10}
    assert [int(value, 0) for value in values] == manager.shm_keys
    assert 0 not in manager.shm_keys
    assert len(set(manager.shm_keys)) == len(manager.shm_keys)


def test_shared_memory_key_seed_is_private_and_reproducible():
    def generated_keys(seed):
        environment = {binradar_runtime.SHM_KEY_SEED_ENV: seed}
        manager = binradar_runtime.SharedMemoryManager(environment)
        manager.assign_random_keys()
        manager.assign_random_key_for_binradar()
        return environment, manager.shm_keys

    first_environment, first_keys = generated_keys("0x0123456789abcdef")
    second_environment, second_keys = generated_keys("0x0123456789abcdef")
    other_environment, other_keys = generated_keys("0x0123456789abcdee")

    assert binradar_runtime.SHM_KEY_SEED_ENV not in first_environment
    assert binradar_runtime.SHM_KEY_SEED_ENV not in second_environment
    assert binradar_runtime.SHM_KEY_SEED_ENV not in other_environment
    assert first_keys == second_keys
    assert first_keys != other_keys
    assert all(0 < key <= 0xFFFFFFFF for key in first_keys)
    assert len(set(first_keys)) == len(first_keys)


def test_shared_memory_key_seed_rejects_invalid_values():
    environment = {binradar_runtime.SHM_KEY_SEED_ENV: "0xnot-a-seed"}
    with pytest.raises(ValueError, match="must be 16 lowercase hex digits"):
        binradar_runtime.SharedMemoryManager(environment)
    assert environment == {}


def test_seeded_keys_are_distinct_across_concurrent_phases():
    # One driver seed reaches every producer phase, which run concurrently and
    # each open their own expression pool, query queue and bitmaps.  Aliasing a
    # key between two live phases makes the solver attach another phase's
    # segments, corrupting the query stream.
    def keys_for(mode):
        environment = {binradar_runtime.SHM_KEY_SEED_ENV: "0x0123456789abcdef"}
        manager = binradar_runtime.SharedMemoryManager(
            environment, identity=mode)
        manager.assign_random_keys()
        manager.assign_random_key_for_binradar()
        return manager.shm_keys

    by_mode = {mode: keys_for(mode)
               for mode in ("fuzzolic", "directed", "binradar")}
    for mode, keys in by_mode.items():
        assert keys, mode
        assert len(set(keys)) == len(keys), mode
        assert all(0 < key <= 0xFFFFFFFF for key in keys), mode
        assert binradar_runtime.SHM_KEY_SEED_ENV not in keys, mode
    combined = [key for keys in by_mode.values() for key in keys]
    assert len(set(combined)) == len(combined)
    assert keys_for("directed") == by_mode["directed"]


def test_advisor_report_counts_applied_children_not_only_proposals(tmp_path):
    log = tmp_path / "tracer.log"
    log.write_text(
        "[symbolic-advisor] [summary] [mode boundary] [sources 2] "
        "[valid-roots 2] [consumers 3] [candidates 8] [families 2] "
        "[unsupported 1] [budget 0] [work 20] [bytes 40] [time-ms 2] "
        "[candidates-generated 4] [families-generated 3] "
        "[families-accepted 2]\n"
        "[binradar] [advisor-attempt] [attempt 2] [advisor-id 2] "
        "[family 11] [source 11] [child-uses 2]\n"
        "[binradar] [advisor-attempt] [attempt 3] [advisor-id 2] "
        "[family 11] [source 11] [child-uses 1]\n"
        "[binradar] [advisor-attempt] [attempt 4] [advisor-id 2] "
        "[family 12] [source 12] [child-uses 0]\n")
    metrics = binradar._read_binradar_advisor_metrics(str(log), "boundary")
    assert metrics["candidates_generated"] == 4
    assert metrics["families_generated"] == 3
    assert metrics["families_accepted"] == 2
    assert metrics["families_executed"] == 1
    assert metrics["child_uses"] == 3
    assert metrics["unsupported_abstentions"] == 1


def _plan_attempt(attempt=2, advisor="2", source_kind="primitive", **overrides):
    row = {
        "version": "1", "epoch": "9", "attempt": str(attempt),
        "advisor-id": advisor, "family-id": "7", "source-ordinal": "11",
        "source-kind": source_kind, "seed-semantics": "observed-read",
        "write-count": "1", "patch0-applied": "true",
        "patch0-read-witness": "matched-value", "patch0-site": "yes",
        "patch0-exit": "normal", "patch0-fault-valid": "false",
        "patch0-fault-source": "unavailable", "patch0-fault-addr": "unknown",
        "source-retained": "true", "attempt-result": "completed",
        "committed": "true",
    }
    row.update(overrides)
    return row


def _funnel_attempt(row, *, outcome="normal", result="completed",
                    representative_runs=2, elapsed_ms=3,
                    available=True, pending=False):
    return {
        "row": row, "outcome": outcome, "protocol-result": result,
        "representative-runs": representative_runs,
        "elapsed-ms": elapsed_ms, "diagnostic-available": available,
        "pending": pending,
    }


def test_plan_attempt_crash_classification_requires_typed_valid_probe_reference():
    reference = binradar.binradar_verifier.TracerFaultReference(
        0x401234, "guest-signal")
    tracer_row = _plan_attempt(
        **{"patch0-exit": "crash", "patch0-fault-valid": "true",
           "patch0-fault-source": "guest-signal",
           "patch0-fault-addr": "401234"})
    row = binradar._normalize_plan_attempt(tracer_row)
    assert row is not None
    assert row["patch0-fault-addr"] == "401234"

    assert binradar._classify_plan_attempt_outcome(row, reference) == "poc-crash"
    assert binradar._classify_plan_attempt_outcome(
        {**row, "patch0-fault-source": "provenance-access"}, reference
    ) == "poc-crash"
    assert binradar._classify_plan_attempt_outcome(
        row, binradar.binradar_verifier.TracerFaultReference(
            0x401234, "unavailable")) == "unclassified-crash"
    assert binradar._classify_plan_attempt_outcome(
        row, None) == "unclassified-crash"
    assert binradar._classify_plan_attempt_outcome(
        {**row, "patch0-fault-valid": "false"}, reference
    ) == "unclassified-crash"
    assert binradar._classify_plan_attempt_outcome(
        {**row, "patch0-fault-addr": "401235"}, reference
    ) == "other-crash"


@pytest.mark.parametrize("signal,offset,expected", [(11, "10", "poc-crash"), (6, "10", "other-crash"),
                                                     (11, "20", "other-crash"), (0, "10", "unclassified-crash")])
def test_v3_plan_attempt_requires_signal_and_callee(signal, offset, expected):
    reference = binradar.binradar_verifier.TracerFaultReference(
        0x401234, "guest-signal", signal=11, callee_image_id="ab" * 32, callee_image_offset=16)
    row = binradar._normalize_plan_attempt(_plan_attempt(**{
        "version": "3", "patch0-exit": "crash", "patch0-fault-valid": "true",
        "patch0-fault-source": "guest-signal", "patch0-fault-addr": "401234",
        "patch0-fault-image": "none", "patch0-fault-image-offset": "0",
        "patch0-fault-signal": str(signal), "patch0-fault-callee-image": "ab" * 32,
        "patch0-fault-callee-offset": offset}))
    assert binradar._classify_plan_attempt_outcome(row, reference) == expected


def test_not_applicable_read_witness_is_not_reported_as_unknown():
    row = _plan_attempt(
        advisor="0", source_kind="argument-pointer",
        **{"patch0-read-witness": "not-applicable"})
    funnel = binradar._build_plan_funnel(
        [_funnel_attempt(row)], None, "0", False)
    argument = next(
        item for item in funnel
        if item["advisor"] == "generic" and
        item["source-kind"] == "argument-pointer")

    assert row["patch0-read-witness"] == "not-applicable"
    assert argument["matched-witness"] == "0"
    assert argument["witness-unknown"] == "0"


def test_discarded_plan_diagnostic_does_not_count_as_committed_useful():
    row = _plan_attempt(**{"committed": "false"})
    funnel = binradar._build_plan_funnel(
        [_funnel_attempt(row, result="unusable-exit")], None, "0", False)
    primitive = next(
        item for item in funnel
        if item["advisor"] == "symbolic" and
        item["source-kind"] == "primitive")

    assert primitive["attempted"] == "1"
    assert primitive["applied"] == "1"
    assert primitive["normal"] == "1"
    assert primitive["discarded"] == "1"
    assert primitive["committed-useful"] == "0"
    assert primitive["scheduled"] == "unknown"


def test_interrupted_attempt_keeps_outcomes_unknown_and_pending():
    row = binradar._empty_plan_attempt(3, "unknown")
    funnel = binradar._build_plan_funnel(
        [_funnel_attempt(row, outcome="unknown", result="unknown",
                         representative_runs=None, elapsed_ms=None,
                         available=False, pending=True)],
        None, "unknown", True)
    unknown = next(
        item for item in funnel
        if item["advisor"] == "unknown" and item["source-kind"] == "unknown")

    assert unknown["attempted"] == "1"
    assert unknown["unknown"] == "1"
    assert unknown["pending"] == "unknown"
    assert unknown["representative-runs"] == "unknown"
    assert unknown["time-ms"] == "unknown"
    assert unknown["scheduled"] == "unknown"


def test_plan_attempt_reader_retries_partial_tracer_rows(tmp_path):
    log = tmp_path / "tracer.log"
    line = binradar._render_plan_attempt_progress(
        _plan_attempt(), outcome="normal", diagnostic_available=True,
        representative_runs="2", elapsed_ms="3", prefix="run", run_id=0)
    split = len(line) // 2
    log.write_text(line[:split])

    events, queue_row, offset = binradar._read_new_plan_attempt_rows(
        str(log), 0)
    assert events == []
    assert queue_row is None
    assert offset == 0

    with log.open("a") as stream:
        stream.write(line[split:] + "\n")
    events, queue_row, offset = binradar._read_new_plan_attempt_rows(
        str(log), offset)
    assert [event["attempt"] for event in events] == ["2"]
    assert queue_row is None
    assert offset == log.stat().st_size


def test_queue_bins_and_attempts_preserve_mixed_advisor_source_counts(tmp_path):
    log = tmp_path / "tracer.log"
    log.write_text(
        "[binradar] [queue-bins] [version 1] [total 2] "
        "[generic-primitive 1] [generic-primitive-retained 1] "
        "[generic-pointer 0] [generic-pointer-retained 0] "
        "[generic-argument-primitive 0] "
        "[generic-argument-primitive-retained 0] "
        "[generic-argument-pointer 0] "
        "[generic-argument-pointer-retained 0] "
        "[osprey-primitive 0] [osprey-primitive-retained 0] "
        "[osprey-pointer 0] [osprey-pointer-retained 0] "
        "[symbolic-primitive 0] [symbolic-primitive-retained 0] "
        "[symbolic-pointer 1] [symbolic-pointer-retained 0] [unknown 0]\n")
    attempt_line = binradar._render_plan_attempt_progress(
        _plan_attempt(advisor="0"), outcome="normal",
        diagnostic_available=True, representative_runs="2", elapsed_ms="3",
        prefix="run", run_id=0)
    with log.open("a") as stream:
        stream.write(attempt_line + "\n")
    events, queue_row, _ = binradar._read_new_plan_attempt_rows(str(log), 0)
    assert events[0]["attempt"] == "2"
    assert events[0]["source-retained"] == "true"
    scheduled = binradar._scheduled_plan_bins(queue_row)
    assert scheduled is not None
    assert scheduled[("generic", "primitive")] == {
        "scheduled": 1, "retained": 1}
    assert scheduled[("generic", "argument-primitive")] == {
        "scheduled": 0, "retained": 0}
    assert scheduled[("generic", "argument-pointer")] == {
        "scheduled": 0, "retained": 0}
    assert scheduled[("symbolic", "pointer")] == {
        "scheduled": 1, "retained": 0}

    records = [
        _funnel_attempt(_plan_attempt(advisor="0")),
        _funnel_attempt(_plan_attempt(
            attempt=3, advisor="2", source_kind="pointer",
            **{"source-retained": "false"}), outcome="other-crash",
            result="completed", representative_runs=4, elapsed_ms=7),
    ]
    # A clean between-attempt cutoff retains exact per-bin pending counts,
    # including zero for bins absent from the compact queue-row spelling.
    partial = binradar._build_plan_funnel(records[:1], scheduled, "1", False)
    partial_by_key = {
        (item["advisor"], item["source-kind"]): item for item in partial}
    assert partial_by_key[("generic", "primitive")]["pending"] == "0"
    assert partial_by_key[("symbolic", "pointer")]["pending"] == "1"
    assert sum(int(item["pending"]) for item in partial) == 1

    # In-flight work and a mismatched queue depth cannot use that subtraction.
    for remaining, pending in (("unknown", True), ("2", False)):
        uncertain = binradar._build_plan_funnel(
            records[:1], scheduled, remaining, pending)
        assert all(item["pending"] == "unknown" for item in uncertain)

    funnel = binradar._build_plan_funnel(records, scheduled, "0", False)
    by_key = {(item["advisor"], item["source-kind"]): item for item in funnel}

    assert by_key[("generic", "primitive")]["scheduled"] == "1"
    assert by_key[("generic", "primitive")]["scheduled-retained"] == "1"
    assert by_key[("generic", "primitive")]["committed-useful"] == "1"
    assert by_key[("symbolic", "pointer")]["scheduled"] == "1"
    assert by_key[("symbolic", "pointer")]["scheduled-not-retained"] == "1"
    assert by_key[("symbolic", "pointer")]["other-crash"] == "1"
    assert by_key[("symbolic", "pointer")]["representative-runs"] == "4"
    assert by_key[("symbolic", "pointer")]["time-ms"] == "7"


def test_unlimited_deadline_stays_unlimited():
    deadline = binradar_runtime.Deadline.from_timeout(0)

    assert deadline.expires_at is None
    assert deadline.remaining() is None
    assert deadline.remaining(3) == 3
    assert deadline.worker_timeout() is None
    assert not deadline.expired()


def test_phase_session_attempts_every_cleanup_and_preserves_primary_error():
    released = []
    session = binradar_runtime.PhaseSession("test", 1)
    session.own("first", lambda: released.append("first"))

    def fail_cleanup():
        released.append("second")
        raise RuntimeError("cleanup failed")

    session.own("second", fail_cleanup)

    with pytest.raises(ValueError, match="primary"):
        with session:
            raise ValueError("primary")

    assert released == ["second", "first"]


def test_phase_session_attempts_every_cleanup_without_primary_error():
    released = []
    session = binradar_runtime.PhaseSession("test", 1)
    session.own("first", lambda: released.append("first"))

    def fail_cleanup():
        released.append("second")
        raise OSError("cleanup failed")

    session.own("second", fail_cleanup)

    with pytest.raises(RuntimeError, match="Failed to release second"):
        session.close()

    assert released == ["second", "first"]


def test_transport_closes_partial_pipe_setup(monkeypatch):
    real_pipe = os.pipe
    acquired = real_pipe()
    calls = 0

    def fail_second_pipe():
        nonlocal calls
        calls += 1
        if calls == 1:
            return acquired
        raise OSError("pipe allocation failed")

    monkeypatch.setattr(binradar_runtime.os, "pipe", fail_second_pipe)
    transport = binradar_runtime.ForkserverTransport({}, "fuzzolic")

    with pytest.raises(OSError, match="pipe allocation failed"):
        transport.setup()

    for fd in acquired:
        with pytest.raises(OSError):
            os.fstat(fd)


def test_transport_treats_fd_zero_as_owned(monkeypatch):
    closed = []
    monkeypatch.setattr(binradar_runtime.os, "close", closed.append)
    transport = binradar_runtime.ForkserverTransport({}, "fuzzolic")
    transport.ctrl_w = 0

    transport.cleanup()

    assert closed == [0]
    assert transport.ctrl_w is None


def _binradar_executor(tmp_path, timeout):
    executor = binradar.BinRadarExecutor.__new__(binradar.BinRadarExecutor)
    executor.disable_binradar = False
    executor.resolved_poc_input = lambda: "poc"
    executor.check_requirements = lambda **kwargs: None
    executor.probe_result = SimpleNamespace(fault_addr=0)
    executor.artifacts = SimpleNamespace(
        manifest=str(tmp_path / "manifest.json"),
        select_tracer=lambda active: SimpleNamespace(
            path="target", cache_requested=False, cache_enabled=False,
            reason="", metadata_prefix="brpatched"),
    )
    executor.filter_result = [1]
    executor.run_dir = str(tmp_path)
    executor.workdir = str(tmp_path)
    executor.test_cmd = "@@"
    executor.fuzzy = False
    executor.timeout = timeout
    executor.wall_time_reached = False
    executor.forkserver_child_timeout = 900
    executor.symbolic_schedule = binradar_config.SYMBOLIC_SCHEDULE_DEFAULT
    executor.mutation_portfolio = binradar_config.MUTATION_PORTFOLIO_DEFAULT
    executor.representative_budget = 0
    executor.symbolic_budgets = binradar_config.SymbolicBudgets(
        max_work=binradar_config.SYMBOLIC_MAX_WORK_DEFAULT,
        max_bytes=binradar_config.SYMBOLIC_MAX_BYTES_DEFAULT,
        deadline_ms=binradar_config.SYMBOLIC_DEADLINE_MS_DEFAULT)
    executor.start_time = time.time() - 3600
    executor.feedback_mode = False
    executor.run_prefix = "run"
    executor.run_id = 0
    executor._phase_environment = lambda *args: {}
    # The pre-flight baseline validation spawns real tracer processes and is
    # covered by its own tests; these cases pin phase-deadline behavior.
    executor._validate_baseline = lambda *args, **kwargs: None
    executor.progress = []
    executor.save_progress = executor.progress.append
    return executor


def _install_runtime_fakes(monkeypatch, solver_start_delay=0):
    deadlines = []

    class FakeShm:
        def __init__(self, env, identity=""):
            del env, identity

        def assign_random_keys(self):
            pass

        def assign_random_key_for_binradar(self):
            pass

        def cleanup(self):
            pass

    class FakeSolver:
        def __init__(self, *args, deadline, **kwargs):
            del args
            del kwargs
            self.deadline = deadline
            self.timed_out = False
            self.process = SimpleNamespace(returncode=0)
            deadlines.append(deadline)

        def start(self):
            time.sleep(solver_start_delay)

        def create_inputs(self):
            pass

        def wait(self):
            return 1, True

        def stop(self):
            pass

    class FakeTracer:
        runs = 0

        def __init__(self, *args, deadline, **kwargs):
            del args
            del kwargs
            self.deadline = deadline
            self.forkserver_mode = True
            self.iter = 0
            self.representative_runs = 0
            self.run_result = None
            deadlines.append(deadline)

        def start(self):
            pass

        def run(self):
            type(self).runs += 1
            self.iter += 1
            self.representative_runs = 1
            return binradar_runtime.RunSummary(
                elapsed_ms=0, success=True, attempt=self.iter,
                representative_runs=1, remaining_plans=0,
                attempt_result=binradar_runtime.AttemptResult.COMPLETED,
                stop_reason=binradar_runtime.StopReason.EXHAUSTED)

        def stop(self):
            pass

    monkeypatch.setattr(binradar_runtime, "SharedMemoryManager", FakeShm)
    monkeypatch.setattr(binradar_runtime, "SolverExecutor", FakeSolver)
    monkeypatch.setattr(binradar_runtime, "TracerExecutor", FakeTracer)
    return FakeTracer, deadlines


@pytest.mark.parametrize("timeout", [0, 60])
def test_binradar_uses_phase_local_deadline_after_prior_work(
        tmp_path, monkeypatch, timeout):
    tracer, deadlines = _install_runtime_fakes(monkeypatch)
    executor = _binradar_executor(tmp_path, timeout)

    executor.run_binradar()

    assert tracer.runs == 1
    assert len(deadlines) == 2
    assert deadlines[0] is deadlines[1]
    assert executor.wall_time_reached is False
    assert not any("wall-time-reached" in row for row in executor.progress)


def test_binradar_startup_expiry_is_graceful(tmp_path, monkeypatch):
    tracer, _ = _install_runtime_fakes(monkeypatch, solver_start_delay=0.02)
    executor = _binradar_executor(tmp_path, 0.001)

    executor.run_binradar()

    assert tracer.runs == 0
    assert executor.wall_time_reached is True
    assert [row for row in executor.progress
            if "[binradar] [wall-time-reached]" in row] == [
        "[binradar] [wall-time-reached] [prefix run] [id 0]"]
    assert any("[binradar] [stop]" in row and
               "[reason wall-time-reached]" in row and
               "[attempt 0]" in row and "[remaining unknown]" in row and
               "[planned unknown]" in row and "[attempted 0]" in row
               for row in executor.progress)
    assert any("[binradar] [done]" in row for row in executor.progress)


class _RecordingTracer:
    """Minimal v4 executor double replaying a fixed summary sequence."""

    def __init__(self, summaries):
        self.summaries = list(summaries)
        self.forkserver_mode = True
        self.iter = 0
        self.representative_runs = 0
        self.started = False

    def run(self):
        summary = self.summaries.pop(0)
        self.iter = summary.attempt
        self.representative_runs = summary.representative_runs
        return summary


def _summary(attempt, remaining, result, stop, runs=1, success=True):
    return binradar_runtime.RunSummary(
        elapsed_ms=1, success=success, attempt=attempt,
        representative_runs=runs, remaining_plans=remaining,
        attempt_result=result, stop_reason=stop)


def _install_binradar_loop_fakes(monkeypatch, tracer, *, deadline=None):
    class _Session:
        def __init__(self, mode, timeout):
            del mode, timeout
            self.deadline = (
                binradar_runtime.Deadline.from_timeout(60)
                if deadline is None else deadline)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def shared_memory(self, *args, **kwargs):
            del args, kwargs

        def start_solver(self, *args, **kwargs):
            del args, kwargs
            return None

        def start_tracer(self, *args, **kwargs):
            del args, kwargs
            tracer.started = True
            return tracer

    monkeypatch.setattr(binradar_runtime, "PhaseSession", _Session)


def _binradar_loop_executor(tmp_path):
    executor = binradar.BinRadarExecutor.__new__(binradar.BinRadarExecutor)
    executor.run_prefix = "run"
    executor.run_id = 7
    executor.save_progress = lambda _row: None
    executor.workdir = str(tmp_path)
    executor.run_dir = str(tmp_path)
    executor.test_cmd = "-i @@ out"
    executor.probe_result = SimpleNamespace(poc_input="poc", fault_addr=0)
    executor.feedback_mode = False
    executor.disable_binradar = False
    executor.timeout = 60
    executor.wall_time_reached = False
    executor.fuzzy = False
    executor.reverse_directed = False
    executor.filter_result = [1, 2]
    executor.artifacts = SimpleNamespace(
        original="orig",
        manifest="manifest.json",
        select_tracer=lambda _: SimpleNamespace(
            path="bin", cache_requested=False, cache_enabled=False,
            reason="none", original="orig"))
    executor._phase_environment = lambda *a, **k: {}
    executor._validate_baseline = lambda *a, **k: None
    executor.resolved_poc_input = lambda: "poc"
    executor.check_requirements = lambda **kwargs: None
    executor.forkserver_child_timeout = (
        binradar_config.FORKSERVER_CHILD_TIMEOUT_DEFAULT)
    executor.symbolic_schedule = binradar_config.SYMBOLIC_SCHEDULE_DEFAULT
    executor.mutation_portfolio = binradar_config.MUTATION_PORTFOLIO_DEFAULT
    executor.representative_budget = 0
    executor.symbolic_budgets = binradar_config.SymbolicBudgets(
        max_work=binradar_config.SYMBOLIC_MAX_WORK_DEFAULT,
        max_bytes=binradar_config.SYMBOLIC_MAX_BYTES_DEFAULT,
        deadline_ms=binradar_config.SYMBOLIC_DEADLINE_MS_DEFAULT)
    return executor


@pytest.mark.parametrize("mode", ["fuzzolic", "directed"])
@pytest.mark.parametrize("stage", ["startup", "tracer", "solver", "exception"])
@pytest.mark.parametrize("prior_cutoff", [False, True])
def test_concolic_deadline_preserves_verification_state(
        tmp_path, monkeypatch, mode, stage, prior_cutoff):
    tracer, _ = _install_runtime_fakes(monkeypatch)
    executor = _binradar_loop_executor(tmp_path)
    executor.wall_time_reached = prior_cutoff
    rows = []
    executor.save_progress = rows.append
    reached = False
    monkeypatch.setattr(
        binradar_runtime.Deadline, "expired", lambda self: reached)

    if stage == "startup":
        def start_solver(self):
            nonlocal reached
            reached = True

        monkeypatch.setattr(
            binradar_runtime.SolverExecutor, "start", start_solver)
    elif stage in {"tracer", "exception"}:
        def run_tracer(self):
            nonlocal reached
            if stage == "exception":
                reached = True
                raise TimeoutError("phase deadline")
            self.run_result = SimpleNamespace(timed_out=True)
            return _summary(
                1, 0, binradar_runtime.AttemptResult.TIMEOUT,
                binradar_runtime.StopReason.EXHAUSTED, success=False)

        monkeypatch.setattr(tracer, "run", run_tracer)
    else:
        def wait_solver(self):
            self.timed_out = True
            return 1, False

        monkeypatch.setattr(
            binradar_runtime.SolverExecutor, "wait", wait_solver)

    getattr(executor, f"run_{mode}")()

    assert executor.wall_time_reached is prior_cutoff
    assert [row for row in rows if f"[{mode}] [wall-time-reached]" in row] == [
        f"[{mode}] [wall-time-reached] [prefix run] [id 7]"]
    assert any(f"[{mode}] [done]" in row for row in rows)


@pytest.mark.parametrize("mode", ["fuzzolic", "directed"])
@pytest.mark.parametrize("outcome", [
    "completed", "tracer-failed", "solver-failed", "early-timeout",
])
def test_concolic_non_cutoff_does_not_set_wall_state(
        tmp_path, monkeypatch, mode, outcome):
    tracer, _ = _install_runtime_fakes(monkeypatch)
    executor = _binradar_loop_executor(tmp_path)
    rows = []
    executor.save_progress = rows.append

    if outcome in {"tracer-failed", "early-timeout"}:
        def run_tracer(self):
            if outcome == "early-timeout":
                raise TimeoutError("tracer wait expired before deadline")
            return _summary(
                1, 0, binradar_runtime.AttemptResult.UNUSABLE_EXIT,
                binradar_runtime.StopReason.RESOURCE_FAILURE, success=False)

        monkeypatch.setattr(tracer, "run", run_tracer)
    elif outcome == "solver-failed":
        def wait_solver(self):
            self.process.returncode = 7
            return 1, False

        monkeypatch.setattr(
            binradar_runtime.SolverExecutor, "wait", wait_solver)

    run_phase = getattr(executor, f"run_{mode}")
    if outcome == "completed":
        run_phase()
    elif outcome == "early-timeout":
        with pytest.raises(TimeoutError, match="before deadline"):
            run_phase()
    else:
        message = "tracer failed" if outcome == "tracer-failed" else "status 7"
        with pytest.raises(RuntimeError, match=message):
            run_phase()

    assert executor.wall_time_reached is False
    assert not any("wall-time-reached" in row for row in rows)
    assert any(f"[{mode}] [done]" in row for row in rows) == (
        outcome == "completed")


def _install_fuzzer_result(monkeypatch, outcome):
    process = SimpleNamespace(
        pid=2 ** 30, returncode=0,
        communicate=lambda timeout=None: (b"", b""))
    result = binradar.binradar_utils.ExecutionResult(
        outcome != "wall-cutoff",
        -15 if outcome == "wall-cutoff" else 7 if outcome == "failed" else 0,
        "", "", timed_out=outcome == "wall-cutoff")
    fuzzer = SimpleNamespace(
        process=process, start=lambda: process, wait=lambda timeout: result)
    monkeypatch.setattr(
        binradar.binradar_fuzzer.AFLppFuzzer, "from_env",
        staticmethod(lambda workdir, outdir, config: fuzzer))
    return process


@pytest.mark.parametrize("outcome", ["completed", "wall-cutoff", "failed"])
@pytest.mark.parametrize("prior_cutoff", [False, True])
def test_fuzzer_budget_does_not_cut_off_verification(
        tmp_path, monkeypatch, outcome, prior_cutoff):
    executor = _binradar_loop_executor(tmp_path)
    executor._worker_environment = lambda: {}
    executor.wall_time_reached = prior_cutoff
    rows = []
    executor.save_progress = rows.append
    process = _install_fuzzer_result(monkeypatch, outcome)

    if outcome == "failed":
        with pytest.raises(RuntimeError, match="status 7"):
            executor.run_fuzzer()
    else:
        executor.run_fuzzer()

    assert executor.wall_time_reached is prior_cutoff
    assert [row for row in rows if "[fuzzer] [wall-time-reached]" in row] == (
        ["[fuzzer] [wall-time-reached] [prefix run] [id 7]"]
        if outcome == "wall-cutoff" else [])
    assert any("[fuzzer] [done]" in row for row in rows) == (outcome != "failed")
    assert not binradar_runtime.PROCESS_REGISTRY.contains(process)


@pytest.mark.parametrize("sequential", [False, True])
@pytest.mark.parametrize("minimizer_cutoff", [False, True])
def test_generate_concrete_reports_minimizer_not_producer_cutoff(
        tmp_path, monkeypatch, sequential, minimizer_cutoff):
    _install_fuzzer_result(monkeypatch, "wall-cutoff")
    executor = _binradar_loop_executor(tmp_path)
    executor.generate_concrete = True
    executor.less_strict = False
    executor.phase_failure_lock = None
    executor._worker_environment = lambda: {}
    executor.set_run_dir = lambda **kwargs: None
    executor.write_run_settings = lambda mode: None
    executor.run_probe = lambda: None
    executor.done = lambda: None
    executor._concrete_producers = lambda: [
        binradar.binradar_pipeline.Producer("fuzzer", executor.run_fuzzer)]
    executor.run_minimizer = lambda **kwargs: (
        executor._record_wall_time_reached(["minimizer"]) if minimizer_cutoff else None)
    rows = []
    executor.save_progress = rows.append
    monkeypatch.setattr(binradar.logger, "set_file", lambda path: None)

    executor.run_generate_concrete(sequential=sequential)

    done = next(row for row in rows if "[generate-concrete] [done]" in row)
    assert f"[wall-time-reached {str(minimizer_cutoff).lower()}]" in done
    assert "[issues false]" in done
    assert sum("[fuzzer] [wall-time-reached]" in row for row in rows) == 1


def test_binradar_preflight_deadline_sets_state_once(tmp_path, monkeypatch):
    reached = False
    tracer = _RecordingTracer([])
    deadline = SimpleNamespace(expired=lambda: reached)
    _install_binradar_loop_fakes(monkeypatch, tracer, deadline=deadline)
    executor = _binradar_loop_executor(tmp_path)
    rows = []
    executor.save_progress = rows.append

    def validate_baseline(*args):
        nonlocal reached
        reached = True

    executor._validate_baseline = validate_baseline

    executor.run_binradar()

    assert tracer.started is False
    assert executor.wall_time_reached is True
    assert [row for row in rows if "[binradar] [wall-time-reached]" in row] == [
        "[binradar] [wall-time-reached] [prefix run] [id 7]"]
    stop = next(row for row in rows if "[binradar] [stop]" in row)
    assert "[reason wall-time-reached]" in stop
    assert "[attempt 0] [remaining unknown]" in stop
    assert "[planned unknown] [attempted 0]" in stop
    assert any("[binradar] [done]" in row for row in rows)


@pytest.mark.parametrize("stage", ["preflight", "attempt1"])
@pytest.mark.parametrize("wall_cutoff", [False, True])
def test_binradar_timeout_sets_wall_state_only_at_phase_deadline(
        tmp_path, monkeypatch, stage, wall_cutoff):
    reached = False

    def timeout(*args):
        nonlocal reached
        reached = wall_cutoff
        raise TimeoutError("phase wait expired")

    tracer = _RecordingTracer([])
    if stage == "attempt1":
        tracer.run = timeout
    deadline = SimpleNamespace(expired=lambda: reached)
    _install_binradar_loop_fakes(monkeypatch, tracer, deadline=deadline)
    executor = _binradar_loop_executor(tmp_path)
    rows = []
    executor.save_progress = rows.append
    if stage == "preflight":
        executor._validate_baseline = timeout

    if wall_cutoff:
        executor.run_binradar()
    else:
        with pytest.raises(TimeoutError, match="phase wait expired"):
            executor.run_binradar()

    assert executor.wall_time_reached is wall_cutoff
    assert [row for row in rows if "[binradar] [wall-time-reached]" in row] == (
        ["[binradar] [wall-time-reached] [prefix run] [id 7]"]
        if wall_cutoff else [])
    assert any("[binradar] [done]" in row for row in rows) is wall_cutoff
    if wall_cutoff:
        stop = next(row for row in rows if "[binradar] [stop]" in row)
        assert "[reason wall-time-reached]" in stop
        assert "[attempt 0] [remaining unknown]" in stop
        assert f"[attempted {int(stage == 'attempt1')}]" in stop
        assert "[committed 0] [discarded 0]" in stop
        assert f"[representative-runs-partial {str(stage == 'attempt1').lower()}]" in stop


@pytest.mark.parametrize("complete,expected_collection", [
    (True, "unknown"),
    (False, "false"),
])
def test_binradar_inflight_deadline_does_not_reuse_stale_queue_count(
        tmp_path, monkeypatch, complete, expected_collection):
    class _Deadline:
        reached = False

        def expired(self):
            return self.reached

    class _TimeoutTracer:
        forkserver_mode = True
        iter = 0
        representative_runs = 0
        deadline = None

        def run(self):
            if self.iter == 0:
                self.iter = 1
                return binradar_runtime.RunSummary(
                    elapsed_ms=1, success=True, attempt=1,
                    representative_runs=3, remaining_plans=2,
                    attempt_result=binradar_runtime.AttemptResult.COMPLETED,
                    stop_reason=binradar_runtime.StopReason.CONTINUE,
                    collection=binradar_runtime.CollectionStatus(
                        complete, "none" if complete else "expr-capacity",
                        2, 128, 8, 128))
            self.deadline.reached = True
            raise TimeoutError("phase deadline")

    tracer = _TimeoutTracer()

    class _Session:
        def __init__(self, mode, timeout):
            del mode, timeout
            self.deadline = _Deadline()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def shared_memory(self, *args, **kwargs):
            del args, kwargs

        def start_solver(self, *args, **kwargs):
            del args, kwargs

        def start_tracer(self, *args, **kwargs):
            del args, kwargs
            tracer.deadline = self.deadline
            return tracer

    monkeypatch.setattr(binradar_runtime, "PhaseSession", _Session)
    executor = _binradar_loop_executor(tmp_path)
    rows: list[str] = []
    executor.save_progress = rows.append

    executor.run_binradar()

    stop = next(row for row in rows if "[binradar] [stop]" in row)
    assert "[reason wall-time-reached]" in stop
    assert "[attempt 1] [remaining unknown]" in stop
    assert "[representative-runs 3] [representative-runs-partial true]" in stop
    assert "[planned 2] [attempted 2]" in stop
    assert "[mutation-attempted 1]" in stop
    assert "[mutation-pending 1] [queued unknown]" in stop
    assert executor.wall_time_reached is True
    assert [row for row in rows if "[binradar] [wall-time-reached]" in row] == [
        "[binradar] [wall-time-reached] [prefix run] [id 7]"]
    assert any("[binradar] [done]" in row for row in rows)
    assert f"[collection-complete {expected_collection}]" in stop
    if not complete:
        assert "[collection-reason expr-capacity]" in stop


def test_replay_turn_deadline_does_not_count_an_unstarted_generation_attempt(tmp_path, monkeypatch):
    from binradar.binradar_replay import GenerationAdmissionClosed
    tracer = _RecordingTracer([
        _summary(1, 2, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.CONTINUE),
    ])
    expired = False
    deadline = SimpleNamespace(expired=lambda: expired)
    _install_binradar_loop_fakes(monkeypatch, tracer, deadline=deadline)
    executor = _binradar_loop_executor(tmp_path)
    rows = []
    executor.save_progress = rows.append

    def generation_turn(attached):
        nonlocal expired
        assert attached is tracer
        if tracer.iter == 0:
            return tracer.run()
        expired = True
        raise GenerationAdmissionClosed('deadline while replay owned execution')

    executor._replay_service = SimpleNamespace(
        shutdown_requested=SimpleNamespace(is_set=lambda: False),
        attach_tracer=lambda attached: None, run_generation_attempt=generation_turn)
    executor._run_binradar_generation()
    stop = next(row for row in rows if '[binradar] [stop]' in row)
    assert '[reason wall-time-reached]' in stop
    assert '[planned 2] [attempted 1]' in stop
    assert '[mutation-attempted 0]' in stop and '[mutation-pending 0]' in stop
    assert '[attempt 1] [remaining 2]' in stop
    assert tracer.iter == 1


def test_binradar_loop_continues_after_a_discarded_attempt(
        tmp_path, monkeypatch):
    """P2 regression: one unusable attempt must not end the queued sweep."""
    tracer = _RecordingTracer([
        _summary(1, 3, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.CONTINUE),
        _summary(2, 2, binradar_runtime.AttemptResult.UNUSABLE_EXIT,
                 binradar_runtime.StopReason.CONTINUE),
        _summary(3, 1, binradar_runtime.AttemptResult.TIMEOUT,
                 binradar_runtime.StopReason.CONTINUE),
        _summary(4, 0, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.EXHAUSTED),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    rows: list[str] = []
    executor.save_progress = rows.append

    executor.run_binradar()

    assert tracer.summaries == []
    attempt_rows = [row for row in rows if "[binradar] [tracer]" in row]
    assert len(attempt_rows) == 4
    assert "[attempt-result unusable-exit]" in attempt_rows[1]
    assert "[discarded true]" in attempt_rows[1]
    stop_rows = [row for row in rows if "[binradar] [stop]" in row]
    assert len(stop_rows) == 1
    assert "[reason exhausted]" in stop_rows[0]
    assert "[attempt 4]" in stop_rows[0]
    assert "[remaining 0]" in stop_rows[0]
    assert "[committed 2]" in stop_rows[0]
    assert "[discarded 2]" in stop_rows[0]
    assert "[planned 3] [attempted 4]" in stop_rows[0]
    assert "[representative-runs 4]" in stop_rows[0]
    assert "[mutation-attempted 3] [mutation-discarded 2] " \
           "[mutation-committed 1] [mutation-pending 0]" in stop_rows[0]


def test_binradar_loop_preserves_baseline_collection_complete_across_mutations(
        tmp_path, monkeypatch):
    """Mutation attempts (>1) retire symbolic collection and emit unknown status."""
    tracer = _RecordingTracer([
        binradar_runtime.RunSummary(
            elapsed_ms=1, success=True, attempt=1, representative_runs=1,
            remaining_plans=2,
            attempt_result=binradar_runtime.AttemptResult.COMPLETED,
            stop_reason=binradar_runtime.StopReason.CONTINUE,
            collection=binradar_runtime.CollectionStatus(True, "none", 4, 64, 16, 1024)),
        binradar_runtime.RunSummary(
            elapsed_ms=1, success=True, attempt=2, representative_runs=2,
            remaining_plans=1,
            attempt_result=binradar_runtime.AttemptResult.NO_OBSERVATION,
            stop_reason=binradar_runtime.StopReason.CONTINUE,
            collection=binradar_runtime.CollectionStatus()),
        binradar_runtime.RunSummary(
            elapsed_ms=1, success=True, attempt=3, representative_runs=2,
            remaining_plans=0,
            attempt_result=binradar_runtime.AttemptResult.COMPLETED,
            stop_reason=binradar_runtime.StopReason.EXHAUSTED,
            collection=binradar_runtime.CollectionStatus()),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    rows: list[str] = []
    executor.save_progress = rows.append

    executor.run_binradar()

    stop = next(row for row in rows if "[binradar] [stop]" in row)
    assert "[reason exhausted]" in stop
    assert "[collection-complete true]" in stop
    assert "[collection-reason none]" in stop


def test_binradar_representative_budget_unavailable_before_baseline(
        tmp_path, monkeypatch):
    tracer = _RecordingTracer([
        _summary(1, 2, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.CONTINUE, runs=2),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    executor.representative_budget = 2
    rows: list[str] = []
    executor.save_progress = rows.append

    executor.run_binradar()

    assert len(tracer.summaries) == 1
    assert tracer.started is False
    stop = next(row for row in rows if "[binradar] [stop]" in row)
    assert "[reason representative-budget-unavailable]" in stop
    assert "[attempt 0] [remaining unknown]" in stop
    assert "[representative-runs 0]" in stop
    assert "[representative-runs-partial false]" in stop
    assert "[representative-budget 2]" in stop
    assert "[representative-budget-remaining 2]" in stop
    assert "[representative-reservation 3]" in stop
    assert "[mutation-portfolio replacement]" in stop
    assert executor.wall_time_reached is False
    assert not any("wall-time-reached" in row for row in rows)


def test_binradar_rejects_reply_above_complete_attempt_reservation(
        tmp_path, monkeypatch):
    tracer = _RecordingTracer([
        _summary(1, 2, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.CONTINUE, runs=4),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    executor.representative_budget = 10

    with pytest.raises(RuntimeError, match="more representative runs"):
        executor.run_binradar()


def test_binradar_representative_budget_stops_between_complete_attempts(
        tmp_path, monkeypatch):
    tracer = _RecordingTracer([
        _summary(1, 2, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.CONTINUE, runs=2),
        _summary(2, 1, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.CONTINUE, runs=2),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    executor.representative_budget = 4
    rows: list[str] = []
    executor.save_progress = rows.append

    executor.run_binradar()

    assert len(tracer.summaries) == 1
    stop = next(row for row in rows if "[binradar] [stop]" in row)
    assert "[reason representative-budget-reached]" in stop
    assert "[attempt 1] [remaining 2]" in stop
    assert "[representative-runs 2]" in stop
    assert "[representative-runs-partial false]" in stop
    assert "[representative-budget 4]" in stop
    assert "[representative-budget-remaining 2]" in stop
    assert "[planned 2] [attempted 1]" in stop
    assert "[mutation-attempted 0]" in stop
    assert executor.wall_time_reached is False
    assert not any("wall-time-reached" in row for row in rows)


def test_binradar_loop_reports_baseline_unavailable(tmp_path, monkeypatch):
    tracer = _RecordingTracer([
        _summary(1, 0, binradar_runtime.AttemptResult.TIMEOUT,
                 binradar_runtime.StopReason.BASELINE_UNAVAILABLE),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    rows: list[str] = []
    executor.save_progress = rows.append

    executor.run_binradar()

    stop_rows = [row for row in rows if "[binradar] [stop]" in row]
    assert len(stop_rows) == 1
    assert "[reason baseline-unavailable]" in stop_rows[0]
    assert "[remaining 0]" in stop_rows[0]
    assert "[discarded 1]" in stop_rows[0]
    assert executor.wall_time_reached is False
    assert not any("wall-time-reached" in row for row in rows)


def test_binradar_capacity_discards_current_attempt_and_retains_prior_count(
        tmp_path, monkeypatch):
    cutoff = binradar_runtime.RunSummary(
        elapsed_ms=1, success=True, attempt=2, representative_runs=1,
        remaining_plans=2, attempt_result=binradar_runtime.AttemptResult.CAPACITY,
        stop_reason=binradar_runtime.StopReason.CAPACITY,
        collection=binradar_runtime.CollectionStatus(
            False, "query-capacity", 2, 64, 4, 128))
    tracer = _RecordingTracer([
        _summary(1, 3, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.CONTINUE), cutoff,
        _summary(3, 1, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.CONTINUE),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    rows = []
    executor.save_progress = rows.append
    executor.run_binradar()
    assert len(tracer.summaries) == 1
    stop = next(row for row in rows if "[binradar] [stop]" in row)
    assert "[reason capacity]" in stop
    assert "[committed 1] [discarded 1]" in stop
    assert "[collection-complete false]" in stop
    assert "[collection-reason query-capacity]" in stop
    done = next(row for row in rows if "[binradar] [done]" in row)
    assert "[collection-complete false]" in done


def test_completed_capacity_then_complete_preserves_first_cutoff(tmp_path, monkeypatch):
    cutoff = binradar_runtime.CollectionStatus(False, "expr-capacity", 2, 64, 4, 128)
    complete = binradar_runtime.CollectionStatus(True, "none", 1, 32, 4, 128)
    tracer = _RecordingTracer([
        binradar_runtime.RunSummary(1, True, 1, 1, 1,
            binradar_runtime.AttemptResult.COMPLETED,
            binradar_runtime.StopReason.CONTINUE, cutoff),
        binradar_runtime.RunSummary(1, True, 2, 1, 0,
            binradar_runtime.AttemptResult.COMPLETED,
            binradar_runtime.StopReason.EXHAUSTED, complete),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    rows = []
    executor.save_progress = rows.append
    executor.run_binradar()
    assert not tracer.summaries
    stop = next(row for row in rows if "[binradar] [stop]" in row)
    assert "[reason exhausted]" in stop
    assert "[committed 2] [discarded 0]" in stop
    for action in ("stop", "done"):
        row = next(row for row in rows if f"[binradar] [{action}]" in row)
        assert "[collection-complete false]" in row
        assert "[collection-reason expr-capacity]" in row
        assert "[collection-expr-bytes 64]" in row


def test_pre_banner_capacity_has_no_attempted_or_discarded_child(tmp_path, monkeypatch):
    tracer = _RecordingTracer([binradar_runtime.RunSummary(
        0, True, 0, 0, 0, binradar_runtime.AttemptResult.CAPACITY,
        binradar_runtime.StopReason.CAPACITY,
        binradar_runtime.CollectionStatus(False, "query-capacity", 2, 64, 4, 128))])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    rows = []
    executor.save_progress = rows.append
    executor.run_binradar()
    stop = next(row for row in rows if "[binradar] [stop]" in row)
    assert "[committed 0] [discarded 0]" in stop
    assert "[attempted 0]" in stop
    assert "[representative-runs 0]" in stop
    assert not any("[discarded true]" in row for row in rows)


def test_binradar_loop_records_resource_failure_before_raising(
        tmp_path, monkeypatch):
    tracer = _RecordingTracer([
        _summary(1, 7, binradar_runtime.AttemptResult.UNUSABLE_EXIT,
                 binradar_runtime.StopReason.RESOURCE_FAILURE,
                 success=False),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    rows: list[str] = []
    executor.save_progress = rows.append

    with pytest.raises(RuntimeError, match="resource-failure"):
        executor.run_binradar()

    stop_rows = [row for row in rows if "[binradar] [stop]" in row]
    assert len(stop_rows) == 1
    assert "[reason resource-failure]" in stop_rows[0]
    assert "[attempt 1]" in stop_rows[0]
    assert "[remaining 7]" in stop_rows[0]
    assert "[discarded 1]" in stop_rows[0]
    assert executor.wall_time_reached is False
    assert not any("wall-time-reached" in row for row in rows)
    assert not any("[binradar] [done]" in row for row in rows)


def test_advisor_profile_metrics_and_budget_traceability(tmp_path):
    """Preserve the tracer's independently reported profile for trial joins.

    Settings v3 records the orchestrator's effective request; `[config]` and
    `[profile]` independently show what the tracer configured and measured. A
    missing profile row is reported as unknown, never as a zero.
    """
    log = tmp_path / "binradar-tracer-msg.log"
    log.write_text(
        "[symbolic-advisor] [config] [mode shadow] [max-work 500000] "
        "[max-bytes 16777216] [deadline-ms 500]\n"
        "[symbolic-advisor] [profile] [version 1] [mode shadow] "
        "[max-work 500000] [max-bytes 16777216] [deadline-ms 500] "
        "[stop-stage consumers] [stop-reason work] "
        "[would-submit-families 4] [would-submit-variants 9] "
        "[analysis-complete 0] [digest 00000000000000ff]\n")

    metrics = binradar._read_binradar_advisor_metrics(str(log), "shadow")
    profile = metrics["profile"]

    assert profile["max-work"] == "500000"
    assert profile["deadline-ms"] == "500"
    assert profile["stop-stage"] == "consumers"
    assert profile["stop-reason"] == "work"
    assert profile["would-submit-families"] == "4"
    assert profile["would-submit-variants"] == "9"
    assert profile["analysis-complete"] == "0"
    assert profile["digest"] == "00000000000000ff"

    # A tracer without the profile row leaves the attribution unknown.
    summary_only = tmp_path / "summary-only.log"
    summary_only.write_text(
        "[symbolic-advisor] [summary] [mode boundary] [sources 2] "
        "[valid-roots 2] [consumers 3] [candidates 8] [families 2] "
        "[unsupported 1] [budget 0] [work 20] [bytes 40] [time-ms 2] "
        "[candidates-generated 4] [families-generated 3] "
        "[families-accepted 2]\n")
    legacy = binradar._read_binradar_advisor_metrics(
        str(summary_only), "boundary")
    assert legacy["families_accepted"] == 2
    assert legacy["profile"] == {}


@pytest.mark.parametrize("baseline", [None, 900])
def test_stop_row_reports_effective_budgets_and_forkserver_margin(
        tmp_path, monkeypatch, baseline):
    """The terminal row carries the trial telemetry P4a requires.

    Latency, honest child RSS, configured budgets, effective child timeout and
    forkserver margin must appear on the row a trial reads. Profile attribution
    comes from the tracer's own row; missing or process-global-only values are
    `unknown`, never fabricated measurements.
    """
    tracer = _RecordingTracer([
        _summary(1, 1, binradar_runtime.AttemptResult.COMPLETED,
                 binradar_runtime.StopReason.EXHAUSTED),
    ])
    _install_binradar_loop_fakes(monkeypatch, tracer)
    executor = _binradar_loop_executor(tmp_path)
    executor.symbolic_budgets = binradar_config.SymbolicBudgets(
        max_work=500000, max_bytes=1048576, deadline_ms=500)
    # Ordinary phase-clamped children and generation mutations both use 60;
    # a separate full baseline must also be reflected in the margin.
    phase = {"BINRADAR_FORKSERVER_CHILD_TIMEOUT": "60"}
    if baseline is not None:
        phase["BINRADAR_FORKSERVER_BASELINE_TIMEOUT"] = str(baseline)
    executor._phase_environment = lambda *a, **k: phase
    child_usage = iter([
        SimpleNamespace(ru_maxrss=4096),
        SimpleNamespace(ru_maxrss=4096),
    ])
    monkeypatch.setattr(
        binradar.resource, "getrusage", lambda _scope: next(child_usage))
    rows: list[str] = []
    executor.save_progress = rows.append

    executor.run_binradar()

    stop_rows = [row for row in rows if "[binradar] [stop]" in row]
    assert len(stop_rows) == 1
    row = stop_rows[0]
    assert "[advisor-max-work 500000]" in row
    assert "[advisor-max-bytes 1048576]" in row
    assert "[advisor-deadline-ms 500]" in row
    assert "[phase-ms " in row
    # The phase did not raise the process-wide child high-water mark, so the
    # phase-local peak is not knowable and must not reuse 4096 as if measured.
    assert "[child-peak-rss-kib unknown]" in row
    assert "[forkserver-child-timeout 60]" in row
    assert f"[forkserver-baseline-timeout {baseline or 60}]" in row
    assert f"[forkserver-margin {1800 - (baseline or 60)}]" in row
    # No tracer log was written, so the profile attribution is unknown.
    assert "[advisor-stop-reason unknown]" in row
    assert "[advisor-would-submit-families unknown]" in row
    assert "[advisor-digest unknown]" in row


def _host_stderr_executor(tmp_path, *, forkserver, source, replay=False):
    import sys

    workdir = tmp_path / "work"
    rundir = tmp_path / "run"
    workdir.mkdir()
    rundir.mkdir()
    executor = binradar_runtime.TracerExecutor(
        "binradar" if forkserver else "fuzzolic",
        {"BINRADAR_FORKSERVER_ENABLE": "1" if forkserver else "0"},
        str(workdir), str(rundir), "guest", "", "poc",
        binradar_runtime.Deadline.from_timeout(5),
        registry=binradar_runtime.ProcessRegistry(), replay_mode=replay)
    executor.command = [sys.executable, "-c",
                        "import os\n"
                        "diagnostic = int(os.environ['BINRADAR_TRACER_STDERR_FD'])\n"
                        "assert diagnostic > 2\n" + source]
    return executor


@pytest.mark.parametrize("forkserver", [False, True])
def test_real_tracer_stderr_survives_host_abort(tmp_path, forkserver):
    import signal
    from pathlib import Path

    assertion = "symbolic.c:7804: Assertion `jump_table_finder_curr_instr.addr != to' failed."
    # More than a pipe buffer, with the diagnostic at the end, exercises both
    # non-blocking retention and bounded startup error reporting.
    source = (
        "import os, resource, signal\n"
        "resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n"
        "os.write(diagnostic, b'x' * (256 * 1024))\n"
        f"os.write(diagnostic, {assertion.encode()!r})\n"
        "os.kill(os.getpid(), signal.SIGABRT)\n")
    executor = _host_stderr_executor(tmp_path, forkserver=forkserver, source=source)
    try:
        if forkserver:
            with pytest.raises(EOFError) as failure:
                executor.start()
            message = str(failure.value)
            assert assertion in message
            assert executor.stderr_path in message
            assert str(int(signal.SIGABRT)) in message
            assert len(message) < 12000
        else:
            executor.start()
            executor.run()
            assert executor.run_result.exit_code == -signal.SIGABRT
        if forkserver:
            assert executor.process is None
        else:
            assert executor.process.wait(timeout=1) == -signal.SIGABRT
            assert executor.process.stderr is None
        diagnostic = Path(executor.stderr_path)
        assert diagnostic.parent == tmp_path / "run"
        assert diagnostic.read_bytes() == b'x' * (256 * 1024) + assertion.encode()
    finally:
        executor.stop()
    assert not executor.registry.snapshot()
    assert not list((tmp_path / "work").glob("*stderr*"))


@pytest.mark.parametrize("forkserver", [False, True])
def test_guest_stderr_seek_cannot_move_host_log(tmp_path, forkserver):
    from pathlib import Path

    source = (
        "os.write(diagnostic, b'HEAD\\n')\n"
        "assert os.path.samestat(os.fstat(2), os.stat('/dev/null'))\n"
        "assert os.lseek(2, 1 << 38, os.SEEK_SET) == 0\n"
        "os.write(2, b'guest output')\n"
        "os.close(2)\n"
        "os.write(diagnostic, b'TAIL\\n')\n")
    executor = _host_stderr_executor(tmp_path, forkserver=forkserver, source=source)
    try:
        if forkserver:
            with pytest.raises(EOFError, match="TAIL"):
                executor.start()
        else:
            executor.start()
            executor.run()
            assert executor.run_result.exit_code == 0
    finally:
        executor.stop()
    log = Path(executor.stderr_path)
    assert log.read_bytes() == b"HEAD\nTAIL\n"
    assert "BINRADAR_TRACER_STDERR_FD" not in executor.env


@pytest.mark.parametrize("configured,inherited,expected", [
    (None, None, "1"), (None, "7", "7"), ("37", "7", "37"),
    (None, "", ""), ("", "7", ""),
])
def test_tracer_seed_and_diagnostic_authority(tmp_path, configured, inherited, expected):
    settings = {
        "BINRADAR_OUTDIR": str(tmp_path), "BINRADAR_TIMEOUT": "120",
        "BINARY": "bin", "POC_INPUT": "poc", "TEST_CMD": "@@",
        "PATCH_LOC": "0x1234", "TOTAL_PATCHES": "0",
    }
    if configured is not None:
        settings["QEMU_RAND_SEED"] = configured
    config = binradar_config.RunConfig.from_environment(str(tmp_path), settings)
    ambient = {"BINRADAR_TRACER_STDERR_FD": "2"}
    if inherited is not None:
        ambient["QEMU_RAND_SEED"] = inherited
    phase = binradar_config.build_phase_environment(
        "fuzzolic", str(tmp_path), binradar_config.build_base_environment(config, "plt"),
        binradar_config.PhaseEnvironmentConfig(120, 60, False, 0),
        inherited_environment=ambient)
    assert phase["QEMU_RAND_SEED"] == expected
    assert "BINRADAR_TRACER_STDERR_FD" not in phase
    executor = _host_stderr_executor(
        tmp_path, forkserver=False,
        source="os.write(diagnostic, b'seed:' + os.environ['QEMU_RAND_SEED'].encode())\n")
    if configured is not None or inherited is not None:
        executor.env.update(phase)
    executor.env["BINRADAR_TRACER_STDERR_FD"] = "2"
    try:
        executor.start()
        executor.run()
    finally:
        executor.stop()
    assert executor._stderr_log.diagnostics()[0] == b"seed:" + expected.encode()
    assert "BINRADAR_TRACER_STDERR_FD" not in executor.env


@pytest.mark.parametrize("forkserver,replay", [(False, False), (True, False), (True, True)])
def test_tracer_stderr_flood_retains_bounded_head_and_error_tail(
        tmp_path, monkeypatch, forkserver, replay):
    from pathlib import Path

    monkeypatch.setattr(binradar_runtime._BoundedStderr, "retained_bytes", 8192)
    payload = b"START\n" + b"h" * 8192 + b"m" * (256 * 1024) + b"t" * 8192 + b"ERROR-END\n"
    source = (
        "import os\n"
        "data = b'START\\n' + b'h' * 8192 + b'm' * (256 * 1024) + b't' * 8192 + b'ERROR-END\\n'\n"
        "while data:\n"
        " data = data[os.write(diagnostic, data):]\n"
        "raise SystemExit(7)\n")
    executor = _host_stderr_executor(
        tmp_path, forkserver=forkserver, replay=replay, source=source)
    before = set(os.listdir("/proc/self/fd"))
    try:
        if forkserver:
            with pytest.raises(EOFError, match="ERROR-END"):
                executor.start()
        else:
            executor.start()
            executor.run()
            assert executor.run_result.exit_code == 7
    finally:
        executor.stop()
    capture = executor._stderr_log
    assert not capture._thread.is_alive()
    assert len(capture._head) + capture._tail_bytes <= capture.retained_bytes
    assert set(os.listdir("/proc/self/fd")) == before
    expected = payload[:4096] + capture.marker + payload[-4096:]
    assert Path(executor.stderr_path).read_bytes() == expected
    assert capture.diagnostics()[0] == expected[-8192:]


@pytest.mark.parametrize("interrupt", [False, True], ids=["timeout", "cancellation"])
def test_tracer_startup_interruption_closes_drain_and_descendants(
        tmp_path, monkeypatch, interrupt):
    from pathlib import Path

    source = (
        "import os, signal, time\n"
        "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
        "if os.fork() == 0:\n"
        " os.write(diagnostic, b'DESCENDANT-READY\\n')\n"
        " time.sleep(60)\n"
        "else:\n"
        " os.write(diagnostic, b'STARTUP-PARTIAL\\n')\n"
        " time.sleep(60)\n")
    executor = _host_stderr_executor(tmp_path, forkserver=True, source=source)
    executor.forkserver_init_timeout = 0.1
    if interrupt:
        original = binradar_runtime.ForkserverTransport.read_u32

        def cancelled(transport, timeout):
            try:
                return original(transport, timeout)
            except TimeoutError:
                raise KeyboardInterrupt from None

        monkeypatch.setattr(binradar_runtime.ForkserverTransport, "read_u32", cancelled)
    before = set(os.listdir("/proc/self/fd"))
    error = KeyboardInterrupt if interrupt else TimeoutError
    with pytest.raises(error):
        executor.start()
    assert executor.process is None and executor.transport is None
    assert not executor.registry.snapshot()
    assert not executor._stderr_log._thread.is_alive()
    assert set(os.listdir("/proc/self/fd")) == before
    data = Path(executor.stderr_path).read_bytes()
    assert b"STARTUP-PARTIAL" in data and b"DESCENDANT-READY" in data
    executor.stop()


class _StderrFileProbe:
    def __init__(self, stream, failure=None):
        import threading

        self.stream = stream
        self.failure = failure
        self.written = 0
        self.snapshots = []
        self.persisted = threading.Event()

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def _fail(self, operation):
        if self.failure == operation:
            raise OSError(f"stderr {operation} failed")

    def write(self, data):
        self._fail("write")
        size = self.stream.write(data)
        self.written += size
        return size

    def truncate(self):
        self._fail("truncate")
        return self.stream.truncate()

    def flush(self):
        self._fail("flush")
        self.stream.flush()
        self.snapshots.append(self.written)
        self.persisted.set()

    def close(self):
        self.stream.close()
        self._fail("close")


def _write_stderr_payload(capture, data):
    remaining = memoryview(data)
    while remaining:
        remaining = remaining[os.write(capture.writer, remaining):]


def test_stderr_sustained_flood_bounds_actual_snapshot_writes(tmp_path, monkeypatch):
    # Advance only the drain's clock: exercise twelve seconds of sustained
    # output without a slow benchmark, counting real file writes and flushes.
    now = [0.0]
    monkeypatch.setattr(
        binradar_runtime, "time", SimpleNamespace(monotonic=lambda: now[0]))
    capture = binradar_runtime._BoundedStderr(str(tmp_path / "stderr.log"))
    with capture._lock:
        probe = _StderrFileProbe(capture._file)
        capture._file = probe
    try:
        for second in range(1, 13):
            now[0] = float(second)
            _write_stderr_payload(capture, f"{second:02d}".encode() * (512 * 1024))
            if second < 5:
                assert probe.written == 0
            if second in (5, 10):
                assert probe.persisted.wait(1)
                probe.persisted.clear()
    finally:
        capture.close()
    assert len(probe.snapshots) == 3  # Two periodic snapshots and final flush.
    bound = capture.retained_bytes + len(capture.marker)
    assert probe.written <= 3 * bound
    assert (tmp_path / "stderr.log").read_bytes() == (
        b"01" * (256 * 1024) + capture.marker + b"12" * (256 * 1024))


def test_stderr_diagnostics_capture_pending_bytes_before_periodic_flush(tmp_path):
    executor = _host_stderr_executor(tmp_path, forkserver=False, source="")
    capture = binradar_runtime._BoundedStderr(executor.stderr_path)
    executor._stderr_log = capture
    try:
        # Holding the lock keeps the drain from consuming the pending error.
        with capture._lock:
            os.write(capture.writer, b"FAST-STARTUP-ERROR\n")
            assert os.stat(executor.stderr_path).st_size == 0
        assert "FAST-STARTUP-ERROR" in executor._stderr_diagnostics()
        with open(executor.stderr_path, "rb") as stream:
            assert stream.read() == b"FAST-STARTUP-ERROR\n"
    finally:
        capture.close()
    os.unlink(executor.stderr_path)
    assert "FAST-STARTUP-ERROR" in executor._stderr_diagnostics()


def test_stderr_diagnostics_are_consistent_during_rewrite_and_close(tmp_path):
    import threading

    capture = binradar_runtime._BoundedStderr(str(tmp_path / "stderr.log"))
    payload = b"HEAD\n" + b"x" * (1024 * 1024) + b"ERROR-TAIL\n"
    failures = []
    entered = threading.Event()
    resume = threading.Event()
    diagnosed = threading.Event()

    class PausedSnapshot(_StderrFileProbe):
        def write(self, data):
            size = super().write(data)
            if not entered.is_set():
                entered.set()
                assert resume.wait(2)
            return size

    try:
        _write_stderr_payload(capture, payload)
        expected = payload[-8192:]
        assert capture.diagnostics()[0] == expected
        with capture._lock:
            capture._file = PausedSnapshot(capture._file)

        def reader():
            try:
                for _ in range(64):
                    assert capture.diagnostics() == (expected, None)
                diagnosed.set()
            except BaseException as exc:
                failures.append(exc)

        def persist():
            try:
                with capture._lock:
                    capture._dirty = True
                    capture._snapshot()
            except BaseException as exc:
                failures.append(exc)

        writer = threading.Thread(target=persist)
        writer.start()
        assert entered.wait(1)
        readers = [threading.Thread(target=reader) for _ in range(2)]
        for thread in readers:
            thread.start()
        assert not diagnosed.wait(0.02)
        closer = threading.Thread(target=capture.close)
        closer.start()
        resume.set()
        for thread in [*readers, writer, closer]:
            thread.join(timeout=2)
            assert not thread.is_alive()
        assert failures == []
        assert diagnosed.is_set()
        assert capture.diagnostics() == (expected, None)
    finally:
        resume.set()
        capture.close()


@pytest.mark.parametrize("operation", ["write", "truncate", "flush", "close"])
def test_stderr_persistence_errors_keep_draining_and_memory_diagnostics(
        tmp_path, operation):
    executor = _host_stderr_executor(tmp_path, forkserver=False, source="")
    capture = binradar_runtime._BoundedStderr(executor.stderr_path)
    executor._stderr_log = capture
    with capture._lock:
        capture._file = _StderrFileProbe(capture._file, failure=operation)
    try:
        _write_stderr_payload(capture, b"INITIAL-ERROR\n")
        capture.flush()
        # More than pipe capacity must still drain after persistence failed.
        _write_stderr_payload(capture, b"x" * (2 * 1024 * 1024) + b"FINAL-ERROR\n")
        message = executor._stderr_diagnostics()
        assert "FINAL-ERROR" in message
        if operation != "close":
            assert f"log persistence failed: stderr {operation} failed" in message
        assert capture._thread.is_alive()
    finally:
        capture.close()
    assert not capture._thread.is_alive()
    message = executor._stderr_diagnostics()
    assert "FINAL-ERROR" in message
    assert f"log persistence failed: stderr {operation} failed" in message


def test_stderr_drain_shutdown_does_not_wait_for_inherited_writer(tmp_path):
    capture = binradar_runtime._BoundedStderr(str(tmp_path / "stderr.log"))
    inherited = os.dup(capture.writer)
    try:
        os.write(inherited, b"retained descendant diagnostic")
        capture.close()
        assert not capture._thread.is_alive()
        assert (tmp_path / "stderr.log").read_bytes() == b"retained descendant diagnostic"
    finally:
        os.close(inherited)
        capture.close()


def test_resident_replay_cancellation_keeps_stderr_drain_owned(tmp_path, monkeypatch):
    from pathlib import Path

    monkeypatch.setattr(binradar_runtime._BoundedStderr, "retained_bytes", 8192)
    source = (
        "import os, signal, struct, time\n"
        "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
        "ctrl = int(os.environ['BINRADAR_FORKSERVER_CTRL_R'])\n"
        "stat = int(os.environ['BINRADAR_FORKSERVER_STAT_W'])\n"
        "os.write(diagnostic, b'REPLAY-START\\n' + b'x' * 65536 + b'REPLAY-TAIL\\n')\n"
        f"banner = struct.pack('<I', {binradar_runtime.REPLAY_HANDSHAKE_EXPECTED})\n"
        "os.write(stat, banner)\n"
        "assert len(os.read(ctrl, 4)) == 4\n"
        "os.write(stat, banner)\n"
        "time.sleep(60)\n")
    executor = _host_stderr_executor(tmp_path, forkserver=True, replay=True, source=source)
    before = set(os.listdir("/proc/self/fd"))
    try:
        executor.start()
        executor.cancel_replay_child()
        assert "REPLAY-TAIL" in executor._stderr_diagnostics()
        assert executor._stderr_log._thread.is_alive()
    finally:
        executor.stop()
    assert not executor.registry.snapshot()
    assert not executor._stderr_log._thread.is_alive()
    assert set(os.listdir("/proc/self/fd")) == before
    data = Path(executor.stderr_path).read_bytes()
    assert data.startswith(b"REPLAY-START\n") and data.endswith(b"REPLAY-TAIL\n")


@pytest.mark.parametrize("forkserver", [False, True])
def test_tracer_spawn_failure_releases_stderr_and_transport(tmp_path, forkserver):
    executor = _host_stderr_executor(tmp_path, forkserver=forkserver, source="")
    executor.command = [str(tmp_path / "missing-tracer")]
    before = set(os.listdir("/proc/self/fd"))
    try:
        with pytest.raises(RuntimeError) as failure:
            executor.start()
        assert executor.stderr_path in str(failure.value)
        assert "BINRADAR_TRACER_STDERR_FD" not in executor.env
        assert set(os.listdir("/proc/self/fd")) == before
        assert executor.transport is None
        assert not executor._stderr_log._thread.is_alive()
    finally:
        executor.stop()
    assert set(os.listdir("/proc/self/fd")) == before
    assert not executor.registry.snapshot()
