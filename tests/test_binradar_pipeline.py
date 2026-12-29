import threading

import pytest



from binradar import binradar_pipeline


class RecordingRegistry:
    def __init__(self):
        self.stop_calls = 0

    def stop_all(self):
        self.stop_calls += 1


def test_coordinator_streams_producers_and_joins_independent_worker():
    producer_started = threading.Event()
    release_producer = threading.Event()
    independent_done = threading.Event()
    events = []

    def producer():
        producer_started.set()
        assert release_producer.wait(timeout=2)
        events.append("producer-done")

    def independent():
        assert producer_started.wait(timeout=2)
        assert release_producer.wait(timeout=2)
        events.append("independent-done")
        independent_done.set()

    def stream_concrete(producer_threads, producer_exc_queue):
        assert producer_started.wait(timeout=2)
        assert len(producer_threads) == 1
        assert producer_threads[0].is_alive()
        assert producer_exc_queue.empty()
        events.append("streaming")
        release_producer.set()

    coordinator = binradar_pipeline.PipelineCoordinator(
        less_strict=False,
        record_tolerated_failure=lambda name, exc: None,
        stream_concrete=stream_concrete,
        registry=RecordingRegistry(),
    )

    coordinator.run(
        [binradar_pipeline.Producer("fuzzer", producer)],
        independent=binradar_pipeline.IndependentWorker(
            "binradar", independent))

    assert independent_done.is_set()
    assert events[0] == "streaming"
    assert set(events[1:]) == {"producer-done", "independent-done"}


def test_strict_producer_failure_invalidates_concrete_stream():
    registry = RecordingRegistry()
    failure = RuntimeError("producer failed")

    def producer():
        raise failure

    def stream_concrete(producer_threads, producer_exc_queue):
        for thread in producer_threads:
            thread.join()
        raise producer_exc_queue.get_nowait()

    coordinator = binradar_pipeline.PipelineCoordinator(
        less_strict=False,
        record_tolerated_failure=lambda name, exc: None,
        stream_concrete=stream_concrete,
        registry=registry,
    )

    with pytest.raises(RuntimeError, match="producer failed") as caught:
        coordinator.run([
            binradar_pipeline.Producer("fuzzer", producer),
        ])

    assert caught.value is failure
    assert registry.stop_calls == 1


def test_invalid_factory_policy_preserves_existing_worker_outputs(tmp_path):
    run_dir = tmp_path / "run"
    minimized = run_dir / "minimized"
    minimized.mkdir(parents=True)
    previous = minimized / "previous-input"
    previous.write_bytes(b"keep")
    with pytest.raises(ValueError, match="concrete input schedule"):
        binradar_pipeline.ConcreteWorkerFactory.create(
            str(tmp_path), str(run_dir), object(),
            {"BINRADAR_CONCRETE_INPUT_SCHEDULE": "random"},
            str(tmp_path / "afl"), [1], str(tmp_path / "binary.brpatched"), [1])
    assert previous.read_bytes() == b"keep"
    assert not (run_dir / "minimizer.sbsv").exists()
    assert not (run_dir / "verifier.log").exists()


def test_less_strict_producer_failure_is_recorded_not_streamed():
    recorded = []

    def producer():
        raise RuntimeError("optional failure")

    def stream_concrete(producer_threads, producer_exc_queue):
        for thread in producer_threads:
            thread.join()
        assert producer_exc_queue.empty()

    coordinator = binradar_pipeline.PipelineCoordinator(
        less_strict=True,
        record_tolerated_failure=lambda name, exc: recorded.append(
            (name, str(exc))),
        stream_concrete=stream_concrete,
        registry=RecordingRegistry(),
    )

    coordinator.run([
        binradar_pipeline.Producer("fuzzer", producer),
    ])

    assert recorded == [("fuzzer", "optional failure")]


def test_less_strict_never_tolerates_process_control_events():
    class ControlEvent(BaseException):
        pass

    registry = RecordingRegistry()
    recorded = []
    failure = ControlEvent("stop")

    def producer():
        raise failure

    def stream_concrete(producer_threads, producer_exc_queue):
        for thread in producer_threads:
            thread.join()
        raise producer_exc_queue.get_nowait()

    coordinator = binradar_pipeline.PipelineCoordinator(
        less_strict=True,
        record_tolerated_failure=lambda name, exc: recorded.append(name),
        stream_concrete=stream_concrete,
        registry=registry,
    )

    with pytest.raises(ControlEvent, match="stop") as caught:
        coordinator.run([
            binradar_pipeline.Producer("fuzzer", producer),
        ])

    assert caught.value is failure
    assert recorded == []
    assert registry.stop_calls == 1


def test_independent_failure_does_not_enter_producer_failure_queue():
    registry = RecordingRegistry()
    producer_done = threading.Event()

    def producer():
        producer_done.set()

    def independent():
        raise RuntimeError("binradar failed")

    def stream_concrete(producer_threads, producer_exc_queue):
        for thread in producer_threads:
            thread.join()
        assert producer_done.is_set()
        assert producer_exc_queue.empty()

    coordinator = binradar_pipeline.PipelineCoordinator(
        less_strict=False,
        record_tolerated_failure=lambda name, exc: None,
        stream_concrete=stream_concrete,
        registry=registry,
    )

    with pytest.raises(RuntimeError, match="binradar failed"):
        coordinator.run(
            [binradar_pipeline.Producer("fuzzer", producer)],
            independent=binradar_pipeline.IndependentWorker(
                "binradar", independent))

    assert registry.stop_calls == 1


@pytest.mark.parametrize("less_strict", [False, True])
def test_concrete_completion_retains_independent_evidence_until_worker_finishes(
        monkeypatch, less_strict):
    registry = RecordingRegistry()
    independent_started = threading.Event()
    concrete_done = threading.Event()
    release = threading.Event()
    independent_done = threading.Event()
    evidence = ["committed-prefix"]
    results = {}
    join_timeouts = []
    recorded = []

    def independent():
        thread = threading.current_thread()
        original_join = thread.join

        def join(timeout=None):
            assert concrete_done.is_set()
            assert not independent_done.is_set()
            join_timeouts.append(timeout)
            release.set()
            original_join(timeout=timeout)

        monkeypatch.setattr(thread, "join", join)
        independent_started.set()
        assert release.wait(timeout=2)
        evidence.append("committed-after-concrete")
        results["remaining_patches"] = [7]
        independent_done.set()

    def stream_concrete(**kwargs):
        assert independent_started.wait(timeout=2)
        assert not independent_done.is_set()
        concrete_done.set()

    coordinator = binradar_pipeline.PipelineCoordinator(
        less_strict=less_strict,
        record_tolerated_failure=lambda name, exc: recorded.append(name),
        stream_concrete=stream_concrete,
        registry=registry,
    )

    coordinator.run(
        [], independent=binradar_pipeline.IndependentWorker(
            "binradar", independent))

    assert independent_done.is_set()
    assert evidence == ["committed-prefix", "committed-after-concrete"]
    assert results == {"remaining_patches": [7]}
    assert join_timeouts == [None]
    assert recorded == []
    assert registry.stop_calls == 0


def test_independent_failure_while_joining_cancels_and_propagates(monkeypatch):
    registry = RecordingRegistry()
    independent_started = threading.Event()
    release = threading.Event()
    failure = RuntimeError("late binradar failure")

    def independent():
        thread = threading.current_thread()
        original_join = thread.join

        def join(timeout=None):
            release.set()
            original_join(timeout=timeout)

        monkeypatch.setattr(thread, "join", join)
        independent_started.set()
        assert release.wait(timeout=2)
        raise failure

    def stream_concrete(**kwargs):
        assert independent_started.wait(timeout=2)

    coordinator = binradar_pipeline.PipelineCoordinator(
        less_strict=False,
        record_tolerated_failure=lambda name, exc: None,
        stream_concrete=stream_concrete,
        registry=registry,
    )

    with pytest.raises(RuntimeError, match="late binradar failure") as caught:
        coordinator.run(
            [], independent=binradar_pipeline.IndependentWorker(
                "binradar", independent))

    assert caught.value is failure
    assert registry.stop_calls == 1


@pytest.mark.parametrize("less_strict", [False, True])
@pytest.mark.parametrize("failure_type", [KeyboardInterrupt, SystemExit])
def test_interruption_while_joining_cancels_independent_worker(
        monkeypatch, less_strict, failure_type):
    independent_started = threading.Event()
    release = threading.Event()
    independent_done = threading.Event()
    join_timeouts = []
    recorded = []
    failure = failure_type("cancel independent wait")

    class CancellingRegistry(RecordingRegistry):
        def stop_all(self):
            super().stop_all()
            release.set()

    registry = CancellingRegistry()

    def independent():
        thread = threading.current_thread()
        original_join = thread.join

        def join(timeout=None):
            join_timeouts.append(timeout)
            if timeout is None:
                raise failure
            original_join(timeout=timeout)

        monkeypatch.setattr(thread, "join", join)
        independent_started.set()
        assert release.wait(timeout=2)
        independent_done.set()

    def stream_concrete(**kwargs):
        assert independent_started.wait(timeout=2)

    coordinator = binradar_pipeline.PipelineCoordinator(
        less_strict=less_strict,
        record_tolerated_failure=lambda name, exc: recorded.append(name),
        stream_concrete=stream_concrete,
        registry=registry,
        shutdown_join_timeout=2,
    )

    with pytest.raises(failure_type, match="cancel independent wait") as caught:
        coordinator.run(
            [], independent=binradar_pipeline.IndependentWorker(
                "binradar", independent))

    assert caught.value is failure
    assert independent_done.is_set()
    assert join_timeouts == [None, 2]
    assert recorded == []
    assert registry.stop_calls == 1
