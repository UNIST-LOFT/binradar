"""Committed concrete evidence admission; no native execution or sleeps."""
import hashlib
import json
from pathlib import Path

import pytest

from binradar import concrete_stream as concrete


POC = b"representative"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _case(case_id, payload, *, filename=None, exit_info="crash", hits=1):
    filename = filename or f"{case_id}_input"
    crash = exit_info == "crash"
    return (f"[testcase] [original-result] [id {case_id}] [file {filename}] "
            f"[input-sha256 {_sha(payload)}] [version 4] [exit {exit_info}] "
            f"[patch-loc 401a82] [func-entry 4018c0] [patch-hit {hits}] [func-hit 1] "
            f"[fault-addr {'401c30' if crash else '0'}] "
            "[tracer-fault-valid false] [tracer-fault-source unavailable] "
            "[tracer-fault-addr 0] [tracer-fault-image none] [tracer-fault-image-offset 0] "
            "[memcheck-policy unavailable] [patch-func-candidates [4018c0:1]] "
            "[stacktrace []] [concrete-oracle qasan-main-v2] "
            f"[concrete-fault-valid {'true' if crash else 'false'}] "
            f"[raw-fault-addr {'401c30' if crash else '0'}] "
            f"[concrete-fault-source {'native' if crash else 'unavailable'}] [time 1]\n").encode()


def _create(run, monkeypatch, **writer_options):
    run.mkdir(exist_ok=True)
    (run / "minimized").mkdir()
    identity = {"schema_version": 1, "kind": "original-only-minimizer", "binary": "fixture",
                "original_sha256": _sha(b"original"), "invocation": ["@@"],
                "patch_location": "0x401a82", "poc": {"path": "poc", "sha256": _sha(POC)}}
    (run / "original-identity.json").write_text(json.dumps(identity))
    (run / "minimizer.sbsv").write_bytes(concrete.HEADER)
    clock = [0.0]
    monkeypatch.setattr(concrete.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(concrete.time, "time", lambda: 1000.0 + clock[0])
    return concrete.ConcreteWriter(run, identity, started_at=900.0, **writer_options), clock


def _append(writer, data):
    with (writer.run / "minimizer.sbsv").open("ab") as stream:
        stream.write(data)
    writer.append(data)


def _force_boundary(writer):
    """Publish corrupt fixtures without the writer's staged-row protection."""
    writer.publish()
    path = writer.run / concrete.WATERMARK
    value = json.loads(path.read_text())
    value.update(sequence=writer.sequence, offset=writer.offset,
                 prefix_sha256=writer.digest.hexdigest())
    path.write_text(json.dumps(value))


def _commit(writer, case_id=0, payload=POC, *, publish=False, exit_info="crash"):
    (writer.run / "minimized" / f"{case_id}_input").write_bytes(payload)
    _append(writer, _case(case_id, payload, exit_info=exit_info))
    writer.commit(_sha(payload))
    if publish:
        writer.publish()


def test_starting_reader_waits_and_initial_clock_includes_probe(tmp_path, monkeypatch):
    reader = concrete.ConcreteReader(tmp_path)
    assert reader.poll() == []
    assert reader.identity is None and reader.boundary is None
    writer, clock = _create(tmp_path, monkeypatch)
    assert reader.poll() == []
    assert reader.elapsed == 100.0 and not reader.closed
    clock[0] = 12.0
    assert reader.elapsed == 112.0
    assert concrete.stream_metadata(tmp_path) == (reader.identity, reader.boundary)
    writer.close("failed")
    assert reader.poll() == [] and reader.closed


def test_poc_immediate_batch_and_idle_watermarks(tmp_path, monkeypatch):
    writer, clock = _create(tmp_path, monkeypatch)
    reader = concrete.ConcreteReader(tmp_path)
    _commit(writer)
    assert [row["id"] for row in reader.poll()] == [0]
    assert reader.boundary["sequence"] == 1
    for index in range(1, 16):
        _commit(writer, index, f"case-{index}".encode())
    assert reader.poll() == []
    _commit(writer, 16, b"batch-sixteen")
    assert [row["id"] for row in reader.poll()] == list(range(1, 17))
    _commit(writer, 17, b"pending")
    clock[0] = 4.99
    writer.tick()
    assert reader.poll() == []
    clock[0] = 5.0
    writer.tick()
    assert [row["id"] for row in reader.poll()] == [17]
    clock[0] = 10.0
    writer.tick()
    assert reader.poll() == []
    assert reader.boundary["published_at"] == 1005.0


def test_orphans_torn_and_uncommitted_bytes_stay_invisible(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    assert [row["id"] for row in reader.poll()] == [0]
    (tmp_path / "minimized" / "orphan").write_bytes(b"orphan")
    (tmp_path / "minimized" / "1_input").write_bytes(b"uncommitted")
    with (tmp_path / "minimizer.sbsv").open("ab") as stream:
        stream.write(_case(1, b"uncommitted"))
        stream.write(b"[testcase] [original-result] [id 2]")
    assert reader.poll() == []
    restarted = concrete.ConcreteReader.from_snapshot(tmp_path, reader.snapshot())
    assert restarted.poll() == []
    assert restarted.boundary["sequence"] == 1


def test_complete_staged_result_is_not_admitted_on_failure(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    (tmp_path / "minimized/1_input").write_bytes(b"staged")
    _append(writer, _case(1, b"staged"))
    writer.close("failed")
    assert reader.poll() == [] and reader.closed
    assert reader.boundary["sequence"] == 1
    assert reader.boundary["offset"] < (tmp_path / "minimizer.sbsv").stat().st_size


@pytest.mark.parametrize("reason,marker", [
    ("done", b"[minimizer] [done]\n"),
    ("wall-time-reached", b"[minimizer] [stopped] [reason wall-time-reached]\n"),
])
def test_sealed_stream_matches_completed_and_legacy(tmp_path, monkeypatch, reason, marker):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    _commit(writer, 1, b"normal", exit_info="ok")
    _append(writer, marker)
    writer.close(reason)
    reader = concrete.ConcreteReader(tmp_path)
    rows = reader.poll()
    assert reader.closed
    assert concrete.completed_rows(tmp_path, 0x401a82, check_inputs=True) == (rows, reason)
    (tmp_path / concrete.WATERMARK).unlink()
    assert concrete.completed_rows(tmp_path, 0x401a82, check_inputs=True) == (rows, reason)


@pytest.mark.parametrize("reason", ["failed", "cancelled"])
def test_partial_failure_retains_committed_prefix_but_is_not_completed(tmp_path, monkeypatch, reason):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    _commit(writer, 1, b"last-complete")
    writer.close(reason)
    reader = concrete.ConcreteReader(tmp_path)
    assert [row["id"] for row in reader.poll()] == [0, 1]
    assert reader.closed and reader.boundary["terminal_reason"] == reason
    with pytest.raises(concrete.ConcreteError, match="completed minimizer marker"):
        concrete.completed_rows(tmp_path, 0x401a82, check_inputs=True)


def test_completed_cannot_admit_results_after_last_publication(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    _append(writer, b"[minimizer] [done]\n")
    with pytest.raises(concrete.ConcreteError, match="completed committed boundary"):
        concrete.completed_rows(tmp_path, 0x401a82, check_inputs=True)


@pytest.mark.parametrize("damage", ["identity", "invalidation", "run", "delete-boundary"])
def test_every_poll_rechecks_identity_even_after_closed(tmp_path, monkeypatch, damage):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    _append(writer, b"[minimizer] [done]\n")
    writer.close("done")
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    if damage == "identity":
        path = tmp_path / "original-identity.json"
        value = json.loads(path.read_text())
        value["invocation"] = ["--changed", "@@"]
        path.write_text(json.dumps(value))
    elif damage == "invalidation":
        writer.close("failed", invalidated=True)
    elif damage == "run":
        writer.run_id = "replacement-run"
        writer.publish()
    else:
        (tmp_path / concrete.WATERMARK).unlink()
    with pytest.raises(concrete.ConcreteError):
        reader.poll()


def test_identical_duplicate_is_idempotent_but_legacy_remains_strict(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    _append(writer, _case(0, POC))
    _force_boundary(writer)
    assert reader.poll() == []
    _append(writer, b"[minimizer] [done]\n")
    writer.close("done")
    with pytest.raises(concrete.ConcreteError, match="duplicate concrete case"):
        concrete.completed_rows(tmp_path, 0x401a82, check_inputs=True)


@pytest.mark.parametrize("damage,match", [
    ("conflict", "conflicting"), ("gap", "gap"), ("duplicate-bytes", "duplicate committed"),
    ("torn", "incomplete"), ("sequence", "sequence"), ("digest", "digest"),
    ("first-not-poc", "representative PoC"), ("no-hit", "no hit"),
])
def test_committed_corruption_is_rejected(tmp_path, monkeypatch, damage, match):
    writer, _ = _create(tmp_path, monkeypatch)
    if damage != "first-not-poc":
        _commit(writer)
    if damage == "conflict":
        _append(writer, _case(0, POC, exit_info="ok"))
    elif damage == "gap":
        (tmp_path / "minimized/2_input").write_bytes(b"gap")
        _append(writer, _case(2, b"gap"))
        writer.sequence = 2
    elif damage == "duplicate-bytes":
        (tmp_path / "minimized/1_input").write_bytes(POC)
        _append(writer, _case(1, POC))
        writer.sequence = 2
    elif damage == "torn":
        # Simulate a corrupt writer publishing an offset inside a row.
        raw = b"[testcase] [original-result] [id 1]"
        with (tmp_path / "minimizer.sbsv").open("ab") as stream:
            stream.write(raw)
        writer.digest.update(raw)
        writer.offset += len(raw)
    elif damage == "sequence":
        writer.sequence += 1
    elif damage == "digest":
        writer.digest.update(b"not in manifest")
    elif damage == "first-not-poc":
        (tmp_path / "minimized/0_input").write_bytes(b"other")
        _append(writer, _case(0, b"other"))
        writer.sequence = 1
    else:
        (tmp_path / "minimized/1_input").write_bytes(b"miss")
        _append(writer, _case(1, b"miss", hits=0))
        writer.sequence = 2
    _force_boundary(writer)
    with pytest.raises(concrete.ConcreteError, match=match):
        concrete.ConcreteReader(tmp_path).poll()


def test_inputs_hash_once_and_restart_reuses_evidence(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    hashed = []
    original = concrete._sha256
    monkeypatch.setattr(concrete, "_sha256", lambda path: (hashed.append(path.name), original(path))[1])
    reader = concrete.ConcreteReader(tmp_path)
    assert [row["id"] for row in reader.poll()] == [0]
    snapshot = reader.snapshot()
    assert reader.poll() == []
    _commit(writer, 1, b"new", publish=True)
    restored = concrete.ConcreteReader.from_snapshot(tmp_path, snapshot)
    assert [row["id"] for row in restored.poll()] == [1]
    assert restored.poll() == []
    assert hashed == ["0_input", "1_input"]
    assert snapshot["boundary"]["sequence"] == 1
    assert snapshot["rows"][0]["path"] == "0_input"


@pytest.mark.parametrize("damage", ["input", "prefix", "run", "evidence", "gap"])
def test_restart_rejects_changed_evidence_and_discontinuity(tmp_path, monkeypatch, damage):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    snapshot = reader.snapshot()
    if damage == "input":
        (tmp_path / "minimized/0_input").write_bytes(b"changed")
    elif damage == "prefix":
        path = tmp_path / "minimizer.sbsv"
        path.write_bytes(path.read_bytes().replace(b"[time 1]", b"[time 2]"))
    elif damage == "run":
        writer.run_id = "new-run"
        writer.publish()
    elif damage == "evidence":
        snapshot["rows"][0]["original"]["patch-hit"] = 2
    else:
        snapshot["boundary"]["sequence"] = 2
    with pytest.raises(concrete.ConcreteError):
        concrete.ConcreteReader.from_snapshot(tmp_path, snapshot)


def test_new_input_digest_change_is_rejected(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    (tmp_path / "minimized/0_input").write_bytes(b"replaced")
    with pytest.raises(concrete.ConcreteError, match="input identity changed"):
        concrete.ConcreteReader(tmp_path).poll()


def test_live_manifest_replacement_and_regression_are_rejected(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    path = tmp_path / "minimizer.sbsv"
    replacement = tmp_path / "replacement"
    replacement.write_bytes(path.read_bytes())
    replacement.replace(path)
    with pytest.raises(concrete.ConcreteError, match="replaced"):
        reader.poll()
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    # Regress the actual published receipt. The writer's committed prefix is
    # immutable between commits, independent of its internal append counter.
    watermark = tmp_path / concrete.WATERMARK
    boundary = json.loads(watermark.read_text())
    boundary["sequence"] = 0
    watermark.write_text(json.dumps(boundary))
    with pytest.raises(concrete.ConcreteError, match="continuity"):
        reader.poll()


def test_lightweight_metadata_does_not_read_corpus(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    (tmp_path / "minimizer.sbsv").unlink()
    (tmp_path / "minimized/0_input").unlink()
    identity, boundary = concrete.stream_metadata(tmp_path)
    assert identity == writer.identity and boundary["run_id"] == writer.run_id
    writer.close("failed", invalidated=True)
    with pytest.raises(concrete.ConcreteError, match="invalidated"):
        concrete.stream_metadata(tmp_path)


def _producer(tmp_path, monkeypatch, observe):
    from types import SimpleNamespace
    from binradar import binradar_config, binradar_minimizer, binradar_verifier
    work, run, inputs = (tmp_path / name for name in ("work", "run", "inputs"))
    for directory in (work, run, inputs):
        directory.mkdir()
    (work / "fixture.orig").write_bytes(b"original")
    (work / "poc").write_bytes(POC)
    runner = SimpleNamespace(binary="fixture", test_cmd="@@", patch_loc="0x401a82",
                             original_binary=lambda: str(work / "fixture.orig"),
                             test_with_original=observe)
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda *args: runner))
    minimizer = binradar_minimizer.BinRadarMinimizer(
        str(work), str(run), None, [str(inputs)],
        {"POC_INPUT": "poc", "BINRADAR_CONCRETE_STARTED_AT": "900"},
        baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    return minimizer, runner, inputs


def _observation(*, hit=True):
    from binradar import binradar_verifier
    return binradar_verifier.BinRadarProbeResult(
        patch_loc=0x401a82, patch_func_entry=0x4018c0, stacktrace=[],
        exit_info="crash", patch_hit_cnt=int(hit), patch_func_hit_cnt=1,
        fault_addr=0x401c30, patch_func_candidates=[], tracer_fault_reference=None,
        concrete_oracle=binradar_verifier.CONCRETE_ORACLE, concrete_fault_valid=True,
        raw_fault_addr=0x401c30, concrete_fault_source="native")


@pytest.mark.parametrize("missing", ["unavailable", "miss"])
def test_representative_gap_keeps_legacy_collection_but_seals_stream(tmp_path, monkeypatch, missing):
    observed = []
    def observe(path, **kwargs):
        payload = Path(path).read_bytes()
        observed.append(payload)
        return (None if missing == "unavailable" else _observation(hit=False)) if payload == POC else _observation()
    minimizer, _, inputs = _producer(tmp_path, monkeypatch, observe)
    (inputs / "other").write_bytes(b"other-case")
    assert minimizer.run_testcases() is False
    assert observed == [POC, b"other-case"]
    run = Path(minimizer.run_dir)
    assert (run / "minimized/0_other").read_bytes() == b"other-case"
    assert "[minimizer] [done]" in (run / "minimizer.sbsv").read_text()
    reader = concrete.ConcreteReader(run)
    assert reader.poll() == [] and reader.closed
    assert reader.boundary["terminal_reason"] == "failed"
    assert reader.boundary["terminal_detail"] == "missing-representative"
    assert not reader.boundary["invalidated"]


def test_identity_failure_overrides_missing_representative_closure(tmp_path, monkeypatch):
    def observe(path, **kwargs):
        if Path(path).read_bytes() == POC:
            return None
        runner.test_cmd = "--changed @@"
        return _observation()
    minimizer, runner, inputs = _producer(tmp_path, monkeypatch, observe)
    (inputs / "other").write_bytes(b"other-case")
    with pytest.raises(RuntimeError, match="identity changed"):
        minimizer.run_testcases()
    value = json.loads((Path(minimizer.run_dir) / concrete.WATERMARK).read_text())
    assert value["invalidated"] and value["terminal_reason"] == "failed"
    with pytest.raises(concrete.ConcreteError, match="invalidated"):
        concrete.ConcreteReader(Path(minimizer.run_dir)).poll()


def test_producer_publishes_poc_before_processing_duplicate_queue(tmp_path, monkeypatch):
    first_boundary = []
    def observe(path, **kwargs):
        if Path(path).read_bytes() != POC:
            reader = concrete.ConcreteReader(Path(minimizer.run_dir))
            first_boundary.extend(reader.poll())
            assert not reader.closed
        return _observation()
    minimizer, _, inputs = _producer(tmp_path, monkeypatch, observe)
    (inputs / "a-copy").write_bytes(POC)
    (inputs / "b-next").write_bytes(b"next")
    assert minimizer.run_testcases() is False
    assert [row["id"] for row in first_boundary] == [0]
    reader = concrete.ConcreteReader(Path(minimizer.run_dir))
    rows = reader.poll()
    assert [row["id"] for row in rows] == [0, 1]
    assert rows[0]["path"].name == "0_poc"
    assert reader.closed and reader.boundary["started_at"] == 900.0
    assert concrete.completed_rows(Path(minimizer.run_dir), 0x401a82, check_inputs=True)[0] == rows


def test_original_producer_failure_closes_partial_prefix(tmp_path, monkeypatch):
    def observe(path, **kwargs):
        if Path(path).read_bytes() != POC:
            raise RuntimeError("producer observation failed")
        return _observation()
    minimizer, _, inputs = _producer(tmp_path, monkeypatch, observe)
    (inputs / "next").write_bytes(b"next")
    with pytest.raises(RuntimeError, match="observation failed"):
        minimizer.run_testcases()
    reader = concrete.ConcreteReader(Path(minimizer.run_dir))
    assert [row["id"] for row in reader.poll()] == [0]
    assert reader.closed and reader.boundary["terminal_reason"] == "failed"


def test_metadata_validation_never_ingests_late_tail(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    pinned = reader.snapshot()
    _commit(writer, 1, b"late", publish=True)
    monkeypatch.setattr(concrete, "_sha256", lambda path: pytest.fail("late input hashed"))
    identity, boundary = reader.stream_metadata()
    assert identity == writer.identity and boundary["sequence"] == 2
    assert reader.snapshot() == pinned
    # A metadata check must still reject a replaced pinned manifest.
    replacement = tmp_path / "replacement"
    replacement.write_bytes((tmp_path / "minimizer.sbsv").read_bytes())
    replacement.replace(tmp_path / "minimizer.sbsv")
    with pytest.raises(concrete.ConcreteError, match="replaced"):
        reader.stream_metadata()
    with pytest.raises(concrete.ConcreteError, match="replaced"):
        reader.poll()
    with pytest.raises(concrete.ConcreteError, match="replaced"):
        reader.snapshot()


def test_execution_metadata_is_bound_to_live_and_restored_cursor(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    writer.execution = {"schema_version": 1, "oracle": "fixture", "engine": {"sha256": _sha(b"engine")}}
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    snapshot = reader.snapshot()
    writer.execution["engine"]["sha256"] = _sha(b"replacement-engine")
    writer.publish()
    with pytest.raises(concrete.ConcreteError, match="continuity"):
        reader.stream_metadata()
    with pytest.raises(concrete.ConcreteError, match="continuity"):
        concrete.ConcreteReader.from_snapshot(tmp_path, snapshot)


def test_failed_terminal_publication_excludes_success_marker(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    _append(writer, b"[minimizer] [done]\n")
    publish = concrete._atomic_json
    failed = []
    def fail_success(path, boundary):
        if boundary["terminal_reason"] == "done":
            failed.append(boundary["sequence"])
            raise OSError("terminal publication failed")
        publish(path, boundary)
    monkeypatch.setattr(concrete, "_atomic_json", fail_success)
    with pytest.raises(OSError, match="terminal publication"):
        writer.close("done")
    writer.close("failed")
    reader = concrete.ConcreteReader(tmp_path)
    assert [row["id"] for row in reader.poll()] == [0]
    assert reader.closed and reader.boundary["terminal_reason"] == "failed"
    assert failed == [1]
    assert reader.boundary["offset"] < (tmp_path / "minimizer.sbsv").stat().st_size


@pytest.mark.parametrize("failure", ["final-log", "final-identity", "publication", "cancelled"])
def test_producer_finalization_errors_seal_committed_prefix(tmp_path, monkeypatch, failure):
    from binradar import binradar_minimizer
    minimizer, _, _ = _producer(tmp_path, monkeypatch, lambda *args, **kwargs: _observation())
    original_log = minimizer.log
    def final_log(message):
        original_log(message)
        if message == "[minimizer] [done]" and failure == "final-log":
            raise OSError("final log failed")
    monkeypatch.setattr(minimizer, "log", final_log)
    if failure == "final-identity":
        check_identity = minimizer._check_original_identity
        def change_at_final(runner, *, final=False):
            if final:
                (Path(minimizer.work_dir) / "poc").write_bytes(b"changed")
            check_identity(runner, final=final)
        monkeypatch.setattr(minimizer, "_check_original_identity", change_at_final)
    elif failure == "publication":
        publish = concrete._atomic_json
        def fail_success(path, boundary):
            if boundary["terminal_reason"] == "done":
                raise OSError("terminal publication failed")
            publish(path, boundary)
        monkeypatch.setattr(concrete, "_atomic_json", fail_success)
    elif failure == "cancelled":
        def cancel_after_poc(**kwargs):
            if minimizer._concrete_stream.sequence:
                raise binradar_minimizer._MinimizerCancelled()
        monkeypatch.setattr(minimizer, "scan_testcases", cancel_after_poc)
        # Keep discovery live until the representative has completed.
        from types import SimpleNamespace
        producer_threads = [SimpleNamespace(is_alive=lambda: True)]
    expected_error = (binradar_minimizer._MinimizerCancelled if failure == "cancelled"
                      else RuntimeError if failure == "final-identity" else OSError)
    with pytest.raises(expected_error):
        minimizer.run_testcases(**({"producer_threads": producer_threads, "scan_interval": 0}
                                  if failure == "cancelled" else {}))
    value = json.loads((Path(minimizer.run_dir) / concrete.WATERMARK).read_text())
    assert value["terminal_reason"] == ("cancelled" if failure == "cancelled" else "failed")
    assert value["invalidated"] is (failure == "final-identity")
    if failure != "final-identity":
        reader = concrete.ConcreteReader(Path(minimizer.run_dir))
        assert [row["id"] for row in reader.poll()] == [0]
        assert reader.closed
    assert not minimizer._concrete_stream._publisher.is_alive()


def test_normal_representative_is_not_stream_success(tmp_path, monkeypatch):
    def normal(*args, **kwargs):
        result = _observation()
        result.exit_info = "ok"
        result.fault_addr = 0
        result.concrete_fault_valid = False
        return result
    minimizer, _, inputs = _producer(tmp_path, monkeypatch, normal)
    (inputs / "other").write_bytes(b"normal-control")
    assert minimizer.run_testcases() is False
    run = Path(minimizer.run_dir)
    assert len(list((run / "minimized").iterdir())) == 2
    reader = concrete.ConcreteReader(run)
    assert reader.poll() == [] and reader.closed
    assert reader.boundary["terminal_reason"] == "failed"
    assert reader.boundary["terminal_detail"] == "unusable-representative"


@pytest.mark.parametrize("mode", ["publish", "identity", "publication-error"])
def test_timer_publishes_completed_prefix_during_slow_execution(tmp_path, monkeypatch, mode):
    import threading
    drift = mode == "identity"
    clock = [0.0]
    monkeypatch.setattr(concrete.time, "monotonic", lambda: clock[0])
    wake, stopped, waiting, published = (threading.Event() for _ in range(4))
    class ControlledTimer:
        def wait(self, delay):
            waiting.set()
            if not wake.wait(3):
                raise AssertionError("publisher never received controlled timer event")
            wake.clear()
            return stopped.is_set()
        def set(self):
            stopped.set()
            wake.set()
    start = concrete.ConcreteWriter._start_publisher
    def start_controlled(writer):
        writer._publisher_stop = ControlledTimer()
        start(writer)
    monkeypatch.setattr(concrete.ConcreteWriter, "_start_publisher", start_controlled)
    publish = concrete._atomic_json
    def record_boundary(path, boundary):
        if (mode == "publication-error" and boundary["sequence"] == 2
                and boundary["terminal_reason"] is None):
            published.set()
            raise OSError("timer publication failed")
        publish(path, boundary)
        if boundary["sequence"] == 2 or boundary["invalidated"]:
            published.set()
    monkeypatch.setattr(concrete, "_atomic_json", record_boundary)
    observed_prefix = []
    def observe(path, **kwargs):
        if Path(path).read_bytes() == b"slow":
            assert waiting.wait(3)
            if drift:
                runner.test_cmd = "--changed @@"
            clock[0] = 5.0
            wake.set()
            assert published.wait(3), "completed case was not published while execution blocked"
            reader = concrete.ConcreteReader(Path(minimizer.run_dir))
            if drift:
                with pytest.raises(concrete.ConcreteError, match="invalidated"):
                    reader.poll()
            elif mode != "publication-error":
                observed_prefix.extend(reader.poll())
                assert not reader.closed
        return _observation()
    minimizer, runner, inputs = _producer(tmp_path, monkeypatch, observe)
    from binradar.binradar_minimizer import TestcaseInfo

    # Establish the timer's prerequisite explicitly: the ready case commits
    # before the slow execution blocks. Directory enumeration is not ordered.
    minimizer._enqueue(TestcaseInfo(b"ready", str(inputs / "a-ready")))
    minimizer._enqueue(TestcaseInfo(b"slow", str(inputs / "b-slow")))
    if drift:
        with pytest.raises(RuntimeError, match="identity changed"):
            minimizer.run_testcases()
    elif mode == "publication-error":
        with pytest.raises(OSError, match="timer publication failed"):
            minimizer.run_testcases()
        reader = concrete.ConcreteReader(Path(minimizer.run_dir))
        assert [row["id"] for row in reader.poll()] == [0, 1]
        assert reader.closed and reader.boundary["terminal_reason"] == "failed"
    else:
        assert minimizer.run_testcases() is False
        assert [row["id"] for row in observed_prefix] == [0, 1]
        reader = concrete.ConcreteReader(Path(minimizer.run_dir))
        assert [row["id"] for row in reader.poll()] == [0, 1, 2]
        assert reader.closed
    assert not minimizer._concrete_stream._publisher.is_alive()


def test_timer_cannot_publish_a_staged_original_result(tmp_path, monkeypatch):
    writer, clock = _create(tmp_path, monkeypatch)
    _commit(writer)
    (tmp_path / "minimized/1_input").write_bytes(b"pending")
    _append(writer, _case(1, b"pending"))
    clock[0] = 5.0
    writer.tick()
    reader = concrete.ConcreteReader(tmp_path)
    assert [row["id"] for row in reader.poll()] == [0]
    writer.close("failed")
    assert reader.poll() == [] and reader.closed


@pytest.mark.parametrize("operation", ["poll", "stream_metadata"])
def test_append_mtime_visible_before_size_keeps_committed_prefix(tmp_path, monkeypatch, operation):
    import os
    from types import SimpleNamespace

    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    pinned = reader.snapshot()
    path = tmp_path / "minimizer.sbsv"
    prefix = path.read_bytes()
    before = path.stat()
    _commit(writer, 1, b"pending")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
    after = path.stat()
    # Model append's timestamp update becoming visible before its size update.
    # The next result exists on disk but its watermark has not been published.
    mixed = SimpleNamespace(st_mode=after.st_mode, st_dev=after.st_dev,
                            st_ino=after.st_ino, st_size=before.st_size,
                            st_mtime_ns=after.st_mtime_ns)
    opened = Path.open
    reads = []

    class TrackedManifest:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def __getattr__(self, name):
            return getattr(self.stream, name)

        def read(self, size=-1):
            value = self.stream.read(size)
            reads.append(value)
            return value

        def readline(self, size=-1):
            value = self.stream.readline(size)
            reads.append(value)
            return value

    def track_open(source, *args, **kwargs):
        stream = opened(source, *args, **kwargs)
        return TrackedManifest(stream) if source == path else stream

    monkeypatch.setattr(Path, "open", track_open)
    with monkeypatch.context() as timing:
        if operation == "poll":
            fstat = os.fstat
            sampled = False

            def append_fstat(fd):
                nonlocal sampled
                stat = fstat(fd)
                if not sampled and (stat.st_dev, stat.st_ino) == (after.st_dev, after.st_ino):
                    sampled = True
                    return mixed
                return stat

            timing.setattr(os, "fstat", append_fstat)
            assert reader.poll() == []
        else:
            stat = Path.stat
            timing.setattr(Path, "stat", lambda source, *args, **kwargs:
                           mixed if source == path else stat(source, *args, **kwargs))
            assert reader.stream_metadata()[1] == pinned["boundary"]
    assert reader.snapshot() == pinned
    assert b"".join(reads) == prefix
    reads.clear()
    for _ in range(3):
        assert reader.poll() == []
        assert reader.stream_metadata()[1] == pinned["boundary"]
    assert reads == []  # Stable idle versions never replay the committed log.

    restored = concrete.ConcreteReader.from_snapshot(tmp_path, pinned)
    assert restored.poll() == []
    writer.publish()
    assert [row["id"] for row in reader.poll()] == [1]
    assert [row["id"] for row in restored.poll()] == [1]
    _append(writer, b"[minimizer] [done]\n")
    writer.close("done")
    assert reader.poll() == [] and reader.closed
    assert restored.poll() == [] and restored.closed


@pytest.mark.parametrize("operation", ["poll", "stream_metadata"])
def test_published_append_uses_audited_size_after_mixed_stat(tmp_path, monkeypatch, operation):
    import os
    from types import SimpleNamespace

    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    pinned = reader.snapshot()
    path = tmp_path / "minimizer.sbsv"
    before = path.stat()
    _commit(writer, 1, b"published", publish=True)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
    after = path.stat()
    mixed = SimpleNamespace(st_mode=after.st_mode, st_dev=after.st_dev,
                            st_ino=after.st_ino, st_size=before.st_size,
                            st_mtime_ns=after.st_mtime_ns)
    with monkeypatch.context() as timing:
        if operation == "poll":
            fstat = os.fstat
            sampled = False

            def append_fstat(fd):
                nonlocal sampled
                stat = fstat(fd)
                if not sampled and (stat.st_dev, stat.st_ino) == (after.st_dev, after.st_ino):
                    sampled = True
                    return mixed
                return stat

            timing.setattr(os, "fstat", append_fstat)
            assert [row["id"] for row in reader.poll()] == [1]
        else:
            stat = Path.stat
            timing.setattr(Path, "stat", lambda source, *args, **kwargs:
                           mixed if source == path else stat(source, *args, **kwargs))
            assert reader.stream_metadata()[1]["sequence"] == 2
            assert reader.snapshot() == pinned
    if operation == "stream_metadata":
        assert [row["id"] for row in reader.poll()] == [1]
    assert reader.poll() == []
    assert [row["id"] for row in reader.snapshot()["rows"]] == [0, 1]


@pytest.mark.parametrize("operation", ["poll", "stream_metadata"])
@pytest.mark.parametrize("change", ["touch", "uncommitted-tail", "committed-prefix"])
def test_mtime_change_audits_only_committed_bytes(tmp_path, monkeypatch, operation, change):
    import os

    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    path = tmp_path / "minimizer.sbsv"
    with path.open("ab") as stream:
        stream.write(b"[testcase] [try] [file pending] [time 1]\n")
    assert reader.poll() == []
    pinned = reader.snapshot()
    before = path.stat()
    if change != "touch":
        raw = path.read_bytes()
        changed = (raw.replace(b"pending", b"changed") if change == "uncommitted-tail"
                   else raw.replace(b"[time 1]", b"[time 2]", 1))
        path.write_bytes(changed)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
    monkeypatch.setattr(concrete, "_sha256", lambda source: pytest.fail("admitted input rehashed"))
    if change == "committed-prefix":
        with pytest.raises(concrete.ConcreteError, match="changed in place"):
            getattr(reader, operation)()
        with pytest.raises(concrete.ConcreteError, match="changed in place"):
            reader.snapshot()
    else:
        getattr(reader, operation)()
        assert reader.snapshot() == pinned
        writer.close("failed")
        assert reader.poll() == [] and reader.closed
        restored = concrete.ConcreteReader.from_snapshot(tmp_path, pinned)
        assert restored.poll() == [] and restored.closed


@pytest.mark.parametrize("damage", ["same-size-edit", "truncate"])
def test_metadata_checks_pinned_manifest_edits_and_truncation(tmp_path, monkeypatch, damage):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    path = tmp_path / "minimizer.sbsv"
    raw = path.read_bytes()
    before = path.stat()
    path.write_bytes(raw.replace(b"[time 1]", b"[time 2]") if damage == "same-size-edit" else raw[:-1])
    if damage == "same-size-edit":
        # A metadata-only check cannot detect a write that shares the same
        # filesystem timestamp tick. Make the changed stat version explicit.
        import os
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
    with pytest.raises(concrete.ConcreteError, match="changed in place|truncated"):
        reader.stream_metadata()
    path.write_bytes(raw)
    with pytest.raises(concrete.ConcreteError):
        reader.poll()


@pytest.mark.parametrize("gap", ["exit", "oracle", "fault", "site", "normal-fault"])
def test_unsupported_case_remains_a_gap_without_poisoning_stream(tmp_path, monkeypatch, gap):
    observed = []
    def observe(path, **kwargs):
        payload = Path(path).read_bytes()
        observed.append(payload)
        result = _observation()
        if payload == b"gap":
            if gap == "exit":
                result.exit_info = "timeout"
            elif gap == "oracle":
                result.concrete_oracle = None
            elif gap == "fault":
                result.concrete_fault_valid = False
            elif gap == "site":
                result.patch_loc += 1
            else:
                result.exit_info = "ok"
        elif payload == b"normal":
            result.exit_info = "ok"
            result.fault_addr = result.raw_fault_addr = 0
            result.concrete_fault_valid = False
            result.concrete_fault_source = "unavailable"
        return result
    minimizer, _, inputs = _producer(tmp_path, monkeypatch, observe)
    (inputs / "a-gap").write_bytes(b"gap")
    (inputs / "b-next").write_bytes(b"normal")
    assert minimizer.run_testcases() is False
    assert observed == [POC, b"gap", b"normal"]
    run = Path(minimizer.run_dir)
    reader = concrete.ConcreteReader(run)
    rows = reader.poll()
    assert [(row["id"], row["original"]["exit"]) for row in rows] == [(0, "crash"), (1, "ok")]
    assert {path.name for path in (run / "minimized").iterdir()} == {"0_poc", "1_b-next"}
    assert "[reason unavailable-observation]" in (run / "minimizer.sbsv").read_text()
    assert reader.closed and reader.boundary["terminal_reason"] == "done"
    assert concrete.completed_rows(run, 0x401a82, check_inputs=True) == (rows, "done")


def test_completed_reads_and_parses_manifest_once_without_comparing_rows(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    _append(writer, b"[minimizer] [done]\n")
    writer.close("done")
    opened, parsed = [], []
    original_open, original_line = Path.open, concrete._Admission.line
    class NoComparison(dict):
        def __eq__(self, other):
            pytest.fail("completed admission compared parsed evidence twice")
        def __ne__(self, other):
            pytest.fail("completed admission compared parsed evidence twice")
    def open_once(path, mode="r", *args, **kwargs):
        if path == tmp_path / "minimizer.sbsv":
            opened.append(mode)
        return original_open(path, mode, *args, **kwargs)
    def parse_once(admission, line, **kwargs):
        parsed.append(line)
        row = original_line(admission, line, **kwargs)
        if row is not None:
            row["original"] = NoComparison(row["original"])
        return row
    monkeypatch.setattr(Path, "open", open_once)
    monkeypatch.setattr(concrete._Admission, "line", parse_once)
    monkeypatch.setattr(concrete.ConcreteReader, "_poll",
                        lambda *args, **kwargs: pytest.fail("second manifest ingestion"))
    rows, reason = concrete.completed_rows(tmp_path, 0x401a82, check_inputs=False)
    assert [row["id"] for row in rows] == [0] and reason == "done"
    assert opened == ["rb"] and len(parsed) == 2


@pytest.mark.parametrize("detail", ["missing-representative", "unusable-representative"])
@pytest.mark.parametrize("tail", [b"", b"[testcase] [original-result] broken\n[minimizer] [done]\n"])
def test_completed_preserves_representative_failure_before_legacy_rows(tmp_path, monkeypatch, detail, tail):
    writer, _ = _create(tmp_path, monkeypatch)
    writer.unavailable(detail)
    (tmp_path / "minimizer.sbsv").write_bytes(concrete.HEADER + tail)
    with pytest.raises(concrete.ConcreteError, match=detail + ": representative PoC"):
        concrete.completed_rows(tmp_path, 0x401a82, check_inputs=True)


@pytest.mark.parametrize("timestamp", [b"", b"2026-12-30 01:02:03,004 - "])
def test_marker_text_in_filenames_and_diagnostics_is_not_an_event(tmp_path, monkeypatch, timestamp):
    writer, _ = _create(tmp_path, monkeypatch)
    diagnostic = timestamp + b"[testcase] [try] [file x[minimizer] [done][original-result]] [time 1]\n"
    _append(writer, diagnostic)
    # Diagnostics neither stage a result nor publish an empty transaction.
    writer.publish()
    reader = concrete.ConcreteReader(tmp_path)
    assert reader.poll() == [] and not reader.closed
    assert reader.boundary["offset"] == len(concrete.HEADER)
    filename = "0_[minimizer] [done]_[original-result]"
    (tmp_path / "minimized" / filename).write_bytes(POC)
    _append(writer, timestamp + _case(0, POC, filename=filename))
    writer.commit(_sha(POC))
    _append(writer, timestamp + b"[minimizer] [done] [time 2]\n")
    writer.close("done")
    rows = reader.poll()
    assert [row["path"].name for row in rows] == [filename]
    assert concrete.completed_rows(tmp_path, 0x401a82, check_inputs=True) == (rows, "done")


@pytest.mark.parametrize("raw,match", [
    (b"[testcase] [original-result] broken\n", "malformed concrete original-result"),
    (b"[testcase] [original-result\n", "malformed concrete original-result"),
    (b"[minimizer] [done] trailing\n", "malformed concrete terminal"),
    (b"[minimizer] [stopped] [reason unknown]\n", "malformed concrete terminal"),
])
@pytest.mark.parametrize("timestamp", [b"", b"2026-12-30 01:02:03,004 - "])
def test_actual_malformed_records_are_rejected(tmp_path, monkeypatch, raw, match, timestamp):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    # Corruption bypasses the writer and is visible only at a forged boundary.
    with (tmp_path / "minimizer.sbsv").open("ab") as stream:
        stream.write(timestamp + raw)
    writer.digest.update(timestamp + raw)
    writer.offset += len(timestamp + raw)
    _force_boundary(writer)
    with pytest.raises(concrete.ConcreteError, match=match):
        concrete.ConcreteReader(tmp_path).poll()
    with pytest.raises(concrete.ConcreteError, match=match):
        concrete.completed_rows(tmp_path, 0x401a82, check_inputs=False)


@pytest.mark.parametrize("second", [b"[minimizer] [done]\n", b"[minimizer] [stopped] [reason wall-time-reached]\n"])
def test_duplicate_terminal_markers_are_rejected_by_reader_and_writer(tmp_path, monkeypatch, second):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    _append(writer, b"[minimizer] [done]\n")
    with pytest.raises(concrete.ConcreteError, match="duplicate or conflicting concrete terminal"):
        writer.append(second)
    path = tmp_path / "minimizer.sbsv"
    with path.open("ab") as stream:
        stream.write(second)
    writer.digest.update(second)
    writer.offset += len(second)
    writer.close("done")
    with pytest.raises(concrete.ConcreteError, match="duplicate or conflicting concrete terminal"):
        concrete.ConcreteReader(tmp_path).poll()
    with pytest.raises(concrete.ConcreteError, match="duplicate or conflicting concrete terminal"):
        concrete.completed_rows(tmp_path, 0x401a82, check_inputs=True)


def test_failed_boundary_never_certifies_a_successful_legacy_tail(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    writer.close("failed")
    with (tmp_path / "minimizer.sbsv").open("ab") as stream:
        stream.write(b"[minimizer] [done]\n")
    with pytest.raises(concrete.ConcreteError, match="matching completed committed boundary"):
        concrete.completed_rows(tmp_path, 0x401a82, check_inputs=True)


@pytest.mark.parametrize("change", ["chmod", "hardlink", "replacement", "touch", "old-version"])
def test_snapshot_accepts_metadata_and_same_content_changes(tmp_path, monkeypatch, change):
    import os
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    snapshot = reader.snapshot()
    path = tmp_path / "minimized/0_input"
    if change == "chmod":
        path.chmod(0o400)
    elif change == "hardlink":
        os.link(path, tmp_path / "linked-input")
    elif change == "replacement":
        replacement = tmp_path / "replacement"
        replacement.write_bytes(POC)
        replacement.replace(path)
    elif change == "touch":
        stat = path.stat()
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    else:
        snapshot["rows"][0]["input_version"].append(123)
    hashed, original_hash = [], concrete._sha256
    monkeypatch.setattr(concrete, "_sha256", lambda source: (hashed.append(source), original_hash(source))[1])
    restored = concrete.ConcreteReader.from_snapshot(tmp_path, snapshot)
    assert restored.poll() == [] and restored.boundary["sequence"] == 1
    assert hashed == ([path] if change in ("replacement", "touch") else [])


@pytest.mark.parametrize("replacement", [False, True])
def test_restore_rejects_changed_bytes_even_at_original_size(tmp_path, monkeypatch, replacement):
    import os
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    snapshot = reader.snapshot()
    path = tmp_path / "minimized/0_input"
    before = path.stat()
    changed = bytes([POC[0] ^ 1]) + POC[1:]
    if replacement:
        other = tmp_path / "replacement"
        other.write_bytes(changed)
        other.replace(path)
    else:
        path.write_bytes(changed)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
    with pytest.raises(concrete.ConcreteError, match="admitted input identity changed"):
        concrete.ConcreteReader.from_snapshot(tmp_path, snapshot)


def test_metadata_changes_to_pinned_log_do_not_invalidate_evidence(tmp_path, monkeypatch):
    import os
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    snapshot = reader.snapshot()
    log = tmp_path / "minimizer.sbsv"
    log.chmod(0o600)
    os.link(log, tmp_path / "linked-log")
    assert reader.stream_metadata()[1] == reader.boundary
    assert reader.poll() == []
    assert concrete.ConcreteReader.from_snapshot(tmp_path, snapshot).poll() == []


def test_identity_checks_and_writes_only_happen_for_publication(tmp_path, monkeypatch):
    checked, published = [], []
    atomic = concrete._atomic_json
    monkeypatch.setattr(concrete, "_atomic_json",
                        lambda path, value: (published.append(value.copy()), atomic(path, value))[1])
    writer, clock = _create(tmp_path, monkeypatch, check_identity=lambda: checked.append(True))
    _commit(writer)
    assert len(checked) == len(published) == 2
    clock[0] = 100.0
    writer.tick()
    writer.publish()
    assert len(checked) == len(published) == 2
    (tmp_path / "minimized/1_input").write_bytes(b"pending")
    _append(writer, _case(1, b"pending"))
    writer.tick()
    assert len(checked) == len(published) == 2
    writer.commit(_sha(b"pending"))
    assert len(checked) == len(published) == 3
    writer.close("failed")
    writer.close("failed")
    assert len(checked) == len(published) == 4
    writer.close("failed", invalidated=True)
    writer.close("failed", invalidated=True)
    assert len(checked) == 4 and len(published) == 5
    assert published[-1]["invalidated"] is True


def test_publication_identity_failure_invalidates_once_without_recursion(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    _append(writer, b"[minimizer] [done]\n")
    checked, published = [], []
    atomic = concrete._atomic_json
    monkeypatch.setattr(concrete, "_atomic_json",
                        lambda path, value: (published.append(value.copy()), atomic(path, value))[1])
    failure = RuntimeError("fixture identity changed")
    def invalidate():
        checked.append(True)
        writer.close("failed", invalidated=True)
        raise failure
    writer._check_identity = invalidate
    with pytest.raises(RuntimeError, match="fixture identity changed") as raised:
        writer.close("done")
    assert raised.value is failure
    writer.close("failed", invalidated=True)
    assert checked == [True] and len(published) == 1
    assert published[0]["invalidated"] and writer.invalidated
    with pytest.raises(concrete.ConcreteError, match="invalidated"):
        concrete.ConcreteReader(tmp_path).poll()


def test_idle_publisher_waits_without_zero_delay_or_heartbeat(tmp_path, monkeypatch):
    writer, clock = _create(tmp_path, monkeypatch)
    waits = []
    class IdleTimer:
        def wait(self, delay):
            waits.append(delay)
            clock[0] = 100.0
            return len(waits) == 2
        def set(self):
            pass
    monkeypatch.setattr(concrete, "_atomic_json", lambda *args: pytest.fail("idle heartbeat"))
    writer._publisher_stop = IdleTimer()
    writer._start_publisher()
    writer._publisher.join(timeout=3)
    assert not writer._publisher.is_alive()
    assert waits == [5.0, 5.0] and writer._publisher_failure is None


@pytest.mark.parametrize("state", ["starting", "collecting", "done", "failed", "cancelled"])
def test_startup_diagnostics_never_create_positive_evidence(tmp_path, state):
    status = {"schema_version": 1, "state": state, "started_at": 900.0,
              "reason": "fixture startup failure" if state in ("failed", "cancelled") else None}
    concrete._atomic_json(tmp_path / concrete.PRODUCER_STATUS, status)
    assert concrete.producer_status(tmp_path) == status
    reader = concrete.ConcreteReader(tmp_path)
    if state in ("done", "failed", "cancelled"):
        with pytest.raises(concrete.ConcreteError, match="concrete producer " + state):
            reader.poll()
    else:
        assert reader.poll() == [] and reader.stream_metadata() is None
    assert reader.identity is None and reader.boundary is None
    assert not (tmp_path / concrete.WATERMARK).exists()


def test_startup_diagnostics_are_ignored_after_real_stream_publication(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    (tmp_path / concrete.PRODUCER_STATUS).write_text("not JSON")
    assert [row["id"] for row in concrete.ConcreteReader(tmp_path).poll()] == [0]


def test_sequential_planning_clock_is_separate_immutable_and_restorable(tmp_path, monkeypatch):
    writer, clock = _create(tmp_path, monkeypatch, planning_started_at=990.0)
    _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    snapshot = reader.snapshot()
    assert reader.elapsed == 10.0 and reader.boundary["started_at"] == 900.0
    clock[0] = 20.0
    assert concrete.ConcreteReader.from_snapshot(tmp_path, snapshot).elapsed == 30.0
    writer.planning_started_at = 1010.0
    writer.publish()
    with pytest.raises(concrete.ConcreteError, match="continuity"):
        reader.stream_metadata()
    with pytest.raises(concrete.ConcreteError, match="continuity"):
        concrete.ConcreteReader.from_snapshot(tmp_path, snapshot)


def test_historical_boundary_defaults_planning_clock_to_concrete_start(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    path = tmp_path / concrete.WATERMARK
    boundary = json.loads(path.read_text())
    del boundary["planning_started_at"]
    path.write_text(json.dumps(boundary))
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    assert reader.elapsed == 100.0
    assert concrete.ConcreteReader.from_snapshot(tmp_path, reader.snapshot()).elapsed == 100.0


def test_legacy_completed_admission_does_not_compute_unused_prefix_digest(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    _append(writer, b"[minimizer] [done]\n")
    writer.close("done")
    (tmp_path / concrete.WATERMARK).unlink()
    monkeypatch.setattr(concrete.hashlib, "sha256", lambda *args: pytest.fail("unused prefix digest"))
    rows, reason = concrete.completed_rows(tmp_path, 0x401a82, check_inputs=False)
    assert [row["id"] for row in rows] == [0] and reason == "done"


@pytest.mark.parametrize("field,value", [("schema_version", True), ("state", "unknown"),
                                        ("started_at", True), ("started_at", float("nan")),
                                        ("reason", 1)])
def test_malformed_startup_diagnostics_are_rejected(tmp_path, field, value):
    status = {"schema_version": 1, "state": "starting", "started_at": 900.0, "reason": None}
    status[field] = value
    (tmp_path / concrete.PRODUCER_STATUS).write_text(json.dumps(status))
    with pytest.raises(concrete.ConcreteError, match="invalid concrete producer startup status"):
        concrete.ConcreteReader(tmp_path).poll()


@pytest.mark.parametrize("value", [True, "990", float("nan")])
def test_invalid_planning_start_is_not_admitted(tmp_path, monkeypatch, value):
    writer, _ = _create(tmp_path, monkeypatch)
    path = tmp_path / concrete.WATERMARK
    boundary = json.loads(path.read_text())
    boundary["planning_started_at"] = value
    path.write_text(json.dumps(boundary))
    with pytest.raises(concrete.ConcreteError, match="invalid committed concrete boundary"):
        concrete.ConcreteReader(tmp_path).poll()


@pytest.mark.parametrize("with_poc", [False, True])
def test_log_only_growth_never_publishes_idle_watermark(tmp_path, monkeypatch, with_poc):
    writer, clock = _create(tmp_path, monkeypatch)
    if with_poc:
        _commit(writer)
    reader = concrete.ConcreteReader(tmp_path)
    assert len(reader.poll()) == int(with_poc)
    snapshot = reader.snapshot()
    boundary_bytes = (tmp_path / concrete.WATERMARK).read_bytes()
    publications = []
    atomic = concrete._atomic_json
    monkeypatch.setattr(concrete, "_atomic_json",
                        lambda path, value: (publications.append(value), atomic(path, value))[1])
    for index in range(20):
        _append(writer, f"[testcase] [try] [id {index}] [file skipped]\n".encode())
        _append(writer, f"[testcase] [skip] [id {index}] [reason missed-site]\n".encode())
        clock[0] += 6
        writer.tick()
        writer.publish()
        assert reader.poll() == []
    assert publications == []
    assert (tmp_path / concrete.WATERMARK).read_bytes() == boundary_bytes
    restored = concrete.ConcreteReader.from_snapshot(tmp_path, snapshot)
    assert restored.poll() == [] and restored.snapshot() == snapshot
    # A real commit authenticates all preceding diagnostic bytes without
    # admitting an empty warm transaction at every diagnostic-only timer tick.
    case_id = int(with_poc)
    _commit(writer, case_id, b"next input" if with_poc else POC)
    assert [row["id"] for row in restored.poll()] == [case_id]
    assert publications[-1]["prefix_sha256"] == _sha((tmp_path / "minimizer.sbsv").read_bytes())
    assert publications[-1]["sequence"] == case_id + 1
    writer.close("failed", invalidated=True)
    with pytest.raises(concrete.ConcreteError, match="invalidated"):
        restored.stream_metadata()


def test_log_only_terminal_is_immediate_and_keeps_missing_evidence_gap(tmp_path, monkeypatch):
    writer, clock = _create(tmp_path, monkeypatch)
    reader = concrete.ConcreteReader(tmp_path)
    reader.poll()
    _append(writer, b"[testcase] [skip] [reason missing-site]\n")
    clock[0] = 100
    writer.tick()
    assert reader.poll() == [] and reader.boundary["offset"] == len(concrete.HEADER)
    _append(writer, b"[minimizer] [done]\n")
    writer.close("done")
    assert reader.poll() == [] and reader.closed
    assert reader.boundary["sequence"] == 0
    assert reader.boundary["prefix_sha256"] == _sha((tmp_path / "minimizer.sbsv").read_bytes())
    assert reader.snapshot()["rows"] == []


def test_metadata_only_poll_authenticates_manifest_without_payload_hashes(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    source = tmp_path / "minimized/0_input"
    source.write_bytes(b"changed payload remains unauthenticated")
    monkeypatch.setattr(concrete, "_sha256", lambda path: pytest.fail("metadata-only payload read"))
    reader = concrete.ConcreteReader(tmp_path)
    rows = reader.poll(check_inputs=False)
    assert [row["id"] for row in rows] == [0]
    assert rows[0]["sha256"] == _sha(POC)
    assert _sha(source.read_bytes()) != rows[0]["sha256"]
    assert reader.poll(check_inputs=False) == []


def test_metadata_only_poll_latches_failed_source_after_boundary_repair(tmp_path, monkeypatch):
    writer, _ = _create(tmp_path, monkeypatch)
    _commit(writer)
    path = tmp_path / concrete.WATERMARK
    published = path.read_bytes()
    damaged = json.loads(published)
    damaged["prefix_sha256"] = "0" * 64
    path.write_text(json.dumps(damaged))
    monkeypatch.setattr(concrete, "_sha256", lambda source: pytest.fail("metadata-only payload read"))
    reader = concrete.ConcreteReader(tmp_path)
    with pytest.raises(concrete.ConcreteError, match="prefix digest changed") as failed:
        reader.poll(check_inputs=False)
    path.write_bytes(published)
    for action in (lambda: reader.poll(check_inputs=False), reader.poll,
                   reader.snapshot, reader.stream_metadata):
        with pytest.raises(concrete.ConcreteError) as retried:
            action()
        assert str(retried.value) == str(failed.value)
