#!/usr/bin/env python3
"""Tests for the streaming minimizer.

The minimizer discovers atomically published testcase files while producer
phases run, executes immutable byte snapshots, propagates producer failures,
gracefully finalizes evidence at its deadline, cancels on verifier errors,
and keeps standalone snapshot behavior.
"""

import os
import hashlib
import json
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from binradar import binradar_config, binradar_pipeline, observation_plan
from binradar.binradar_taosc_predicates import parse_predicate_descriptor
from binradar import paths
from binradar.native_exec import safe_input_suffix



from binradar import binradar_evidence
from binradar import binradar_fuzzer
from binradar import binradar_minimizer
from binradar import binradar_runtime
from binradar import binradar_utils
from binradar import binradar_verifier

from binradar import cli as binradar


def _probe(exit_info="ok", fault_addr=0x1234):
    # Current probe/result identity: a crash must carry the current concrete
    # oracle, a native provenance, and a raw pc equal to the canonical pc, or
    # the verifier treats it as an unproved crash instead of a hard rejection.
    crash = exit_info == "crash"
    return binradar_verifier.BinRadarProbeResult(
        patch_loc=0x1000, patch_func_entry=0x2000, stacktrace=[],
        exit_info=exit_info, patch_hit_cnt=1, patch_func_hit_cnt=1,
        fault_addr=fault_addr if crash else 0, patch_func_candidates=[],
        tracer_fault_reference=None,
        concrete_oracle=binradar_verifier.CONCRETE_ORACLE,
        concrete_fault_valid=crash,
        raw_fault_addr=fault_addr if crash else 0,
        concrete_fault_source="native" if crash else "unavailable")


def _patch_result():
    return binradar_verifier.BinRadarPatchResult(0, [0])


class StubQemuRunner:
    """Stands in for BinRadarQemuRunner inside the minimizer/verifier."""

    def __init__(self):
        self.calls = []  # (testcase path, wall time)
        self.input_bytes = []

    def test_with_patched(self, patch_id, testcase, verbose=False):
        self.calls.append((testcase, time.time()))
        self.input_bytes.append(Path(testcase).read_bytes())
        return _probe(), _patch_result()

    def patched_binary(self):
        return "nm.brpatched"

    def cached_binary(self):
        return "nm.brcached"


@pytest.fixture
def stub_runner_env(monkeypatch):
    stub = StubQemuRunner()
    monkeypatch.setattr(
        binradar_verifier.BinRadarQemuRunner, "from_env",
        staticmethod(lambda dir, env: stub))
    return stub


def _publish(path: Path, data: bytes) -> None:
    partial = Path(f"{path}.binradar-part")
    partial.write_bytes(data)
    partial.replace(path)


def _original_settings(tmp_path):
    (tmp_path / "nm.orig").write_bytes(b"actual original")
    (tmp_path / "poc").write_bytes(b"authenticated poc")
    return {"BINARY": "nm", "TEST_CMD": "-l @@", "PATCH_LOC": "0x1000",
            "POC_INPUT": "poc"}


def _original_runner(workdir, original):
    runner = binradar_verifier.BinRadarQemuRunner(
        dir=str(workdir), binary="nm", test_cmd='-l "@@"', patch_loc="0x1000")
    runner.test_with_original = original
    return runner


def _make_minimizer(tmp_path, testcase_dirs, **kwargs):
    run_dir = tmp_path / "run"
    run_dir.mkdir(exist_ok=True)
    config = (_original_settings(tmp_path)
              if kwargs.get("baseline") is binradar_config.ConcreteBaseline.ORIGINAL else {})
    return binradar_minimizer.BinRadarMinimizer(
        str(tmp_path), str(run_dir), _probe(), testcase_dirs, config, **kwargs)


def _make_verifier(tmp_path, patches=(1,), *, poc_input=None):
    (tmp_path / "run").mkdir(exist_ok=True)
    runner = binradar_verifier.BinRadarQemuRunner(
        dir=str(tmp_path), binary="nm", test_cmd="-l @@", patch_loc="0x1000")
    runner.test_with_patched = \
        lambda patch_id, testcase, verbose=False: (_probe(), _patch_result())
    return binradar_verifier.BinRadarConcreteVerifier(
        str(tmp_path), str(tmp_path / "run"), runner, _probe(),
        "nm.brpatched", list(patches), poc_input=poc_input)


def _verifier_result(run_dir: Path):
    return binradar_evidence.read_verifier(run_dir / "verifier.br")





@pytest.mark.parametrize("path,expected", [
    ("input/poc/1.pdf", ".pdf"), (Path("folder/a.zip"), ".zip"), ("a.tar", ".tar"),
    ("drawing.dwg", ".dwg"), ("module.wasm", ".wasm"), ("input/poc/foo.tar.gz", ".gz"),
    (".hidden.PDF", ".PDF"), ("a.0123456789ABCdef", ".0123456789ABCdef"),
    ("input/poc/5085640728510464", ""), ("input/poc/.hidden", ""), ("input/poc/a.b/c", ""),
    ("input/poc/weird.p df", ""), ("a.x-y", ""), ("a.é", ""), ("a.pdf\n", ""),
    ("a.0123456789abcdefg", ""), ("a.", ""), (None, ""), ("", ""),
])
def test_safe_input_suffix(path, expected):
    assert safe_input_suffix(path) == expected


@pytest.mark.parametrize("name,staged", [("1.pdf", ".cur_input.pdf"), ("crash", ".cur_input")])
def test_original_stages_poc_and_producer_with_subject_suffix(tmp_path, monkeypatch, name, staged):
    settings = _original_settings(tmp_path)
    settings["POC_INPUT"] = f"input/poc/{name}"
    (tmp_path / "input/poc").mkdir(parents=True)
    (tmp_path / "poc").rename(tmp_path / settings["POC_INPUT"])
    queue_dir = tmp_path / "queue"
    queue_dir.mkdir()
    producer = "test_case_original_0_0.dat"
    _publish(queue_dir / producer, b"producer")
    calls = []

    def original(testcase, verbose=False):
        path = Path(testcase)
        calls.append((path.name, path.read_bytes()))
        return _probe("crash")

    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda workdir, env: _original_runner(workdir, original)))
    run = tmp_path / "run"
    minimizer = binradar_minimizer.BinRadarMinimizer(
        str(tmp_path), str(run), _probe("crash"), [str(queue_dir)], settings,
        baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    assert not minimizer.run_testcases()
    assert calls == [(staged, b"authenticated poc"), (staged, b"producer")]
    identity = json.loads((run / "original-identity.json").read_text())
    assert identity["poc"]["path"] == settings["POC_INPUT"]
    log = (run / "minimizer.sbsv").read_text()
    for filename in (f"0_{name}", f"1_{producer}"):
        assert (run / "minimized" / filename).is_file()
        assert f"[file {filename}]" in log


@pytest.mark.parametrize("poc,suffix,producer", [
    ("input/poc/1.pdf", ".pdf", "generated.dat"),
    ("input/poc/1.PDF", ".PDF", "generated"),
    ("input/poc/crash", "", "generated.dat"),
    ("input/poc/unsafe.p df", "", "generated.dat"),
    (None, "", "generated.dat"),
    ("input/poc/1.pdf", ".pdf", "generated.pdf"),
])
@pytest.mark.parametrize("mode", ["patched", "cached", "fallback"])
def test_pipeline_preserves_format_between_minimizer_and_verifier(
        tmp_path, monkeypatch, poc, suffix, producer, mode):
    run = tmp_path / "run"
    queue_dir = run / "directed-tests"
    queue_dir.mkdir(parents=True)
    (queue_dir / producer).write_bytes(b"input bytes")
    settings = {"BINARY": "nm", "TEST_CMD": "@@", "PATCH_LOC": "0x1000"}
    if poc is not None:
        settings["POC_INPUT"] = poc
    runner = binradar_verifier.BinRadarQemuRunner(str(tmp_path), "nm", "@@", "0x1000")
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda workdir, env: runner))
    calls = []

    def observe(kind, patch, testcase):
        path = Path(testcase)
        assert path.read_bytes() == b"input bytes"
        calls.append((kind, int(patch), path))
        return _probe("crash" if path.suffix == suffix else "ok")

    def patched(patch, testcase, verbose=False):
        return observe("patched", patch, testcase), binradar_verifier.BinRadarPatchResult(int(patch), [0])

    def cached(patch, predicate, testcase):
        result = observe("cached", patch, testcase)
        if mode == "fallback":
            if Path(producer).suffix != suffix:
                Path(testcase).write_bytes(b"cached child changed its private copy")
            return None, None
        snapshot = binradar_verifier.CachedSnapshot(patch, 0, (0,) * 16)
        return result, binradar_verifier.BinRadarCachedRun(patch, [snapshot])

    runner.test_with_patched = patched
    runner.test_with_cached = cached
    factory = binradar_pipeline.ConcreteWorkerFactory.create(
        str(tmp_path), str(run), _probe("crash"), settings,
        str(tmp_path / "afl"), [1], "nm.brpatched", [1])
    minimizer = factory.build_minimizer()
    verifier = factory.build_verifier()
    if mode != "patched":
        verifier.cache_family = binradar_verifier.PredicateFamily.GENERIC_ERM
        verifier.cached_predicates = {1: parse_predicate_descriptor("p0")}
    assert not minimizer.run_testcases()
    assert not verifier.run_verification_streaming(factory.minimizer_result_file)
    record = _verifier_result(run).patches[1]
    assert not record.verified
    assert record.accept_evidences == 0 and record.total_evidences == 1
    assert verifier.observation_counts[1] == {"crash-fail": 1}
    assert [(kind, patch) for kind, patch, _ in calls] == (
        [("patched", 0)] + ([("patched", 1)] if mode == "patched" else
                           [("cached", 1)] + ([("patched", 1)] if mode == "fallback" else [])))
    source = run / "minimized" / f"0_{producer}"
    assert source.read_bytes() == b"input bytes"
    if Path(producer).suffix != suffix:
        assert all(not path.exists() for _, _, path in calls)


@pytest.mark.parametrize("mode", ["patched", "cached"])
def test_verifier_staged_input_is_cleaned_after_execution_error(tmp_path, mode):
    verifier = _make_verifier(tmp_path, poc_input="input/poc/1.pdf")
    minimized = Path(verifier.minimized_dir)
    minimized.mkdir()
    source = minimized / "input.dat"
    source.write_bytes(b"original input")
    paths_seen = []

    def fail(*args):
        staged = Path(args[-1])
        paths_seen.append(staged)
        assert staged.suffix == ".pdf" and staged.read_bytes() == b"original input"
        staged.write_bytes(b"child output")
        raise RuntimeError("execution failed")

    testcase = binradar_verifier.Testcase(0, source.name, "crash", 0x1234, [0])
    verifier.cached_predicates = {1: parse_predicate_descriptor("p0")}
    setattr(verifier.runner, f"test_with_{mode}", fail)
    with pytest.raises(RuntimeError, match="execution failed"):
        getattr(verifier, f"run_testcase_{mode}")(1, testcase)
    assert source.read_bytes() == b"original input"
    assert len(paths_seen) == 1 and not paths_seen[0].parent.exists()


@pytest.mark.parametrize("name,extension", [("1.pdf", "pdf"), ("crash", None), ("unsafe.p df", None)])
def test_aflpp_subject_extension(tmp_path, name, extension):
    settings = {**_original_settings(tmp_path), "POC_INPUT": f"input/poc/{name}"}
    fuzzer = binradar_fuzzer.AFLppFuzzer.from_env(str(tmp_path), str(tmp_path / "out"), settings)
    command = fuzzer.get_aflpp_command("nm.orig", "input/poc")
    options = command[:command.index("--")]
    if extension is None:
        assert "-e" not in options
    else:
        assert options[options.index("-e") + 1] == extension


@pytest.mark.parametrize("preload", [False, True], ids=["scan-in-run", "scan-before-run"])
@pytest.mark.parametrize("total_patches", [0, 3])
def test_original_minimizer_retains_unique_reached_bytes_and_real_observations(
        tmp_path, monkeypatch, total_patches, preload):
    import hashlib

    inputs = tmp_path / "inputs"
    inputs.mkdir()
    payloads = {
        "a-normal": b"normal\x00\xff",
        "b-duplicate": b"normal\x00\xff",
        "c-other-crash": b"other-crash",
        "d-no-hit": b"no-hit",
        "e-unusable": b"unusable",
        "f-poc-copy": b"authenticated poc",
    }
    for name, data in payloads.items():
        _publish(inputs / name, data)
    (inputs / "ignored.binradar-part").write_bytes(b"partial")
    observations = {
        b"authenticated poc": _probe(),
        payloads["a-normal"]: _probe(),
        payloads["c-other-crash"]: _probe("crash", 0x5678),
        payloads["d-no-hit"]: _probe(),
        payloads["e-unusable"]: None,
    }
    observations[b"no-hit"].patch_hit_cnt = 0
    executed = []

    def original(testcase, verbose=False):
        data = Path(testcase).read_bytes()
        executed.append(data)
        # Mutation after snapshot publication must not change retained bytes.
        if len(executed) == 1:
            (inputs / "a-normal").write_bytes(b"changed-after-snapshot")
        return observations[data]

    monkeypatch.setattr(
        binradar_verifier.BinRadarQemuRunner, "from_env",
        staticmethod(lambda workdir, env: _original_runner(workdir, original)))
    # No patched/cached artifact, map, manifest, capture, or novelty machinery
    # may be consulted, even when stale candidate configuration is nonzero.
    def forbidden(*args, **kwargs):
        pytest.fail("original baseline consulted patched feature machinery")

    monkeypatch.setattr(binradar_minimizer, "BaselineFeatureCollector", forbidden)
    monkeypatch.setattr(binradar_minimizer, "NoveltyScorer", forbidden)
    monkeypatch.setattr(binradar_minimizer, "CaptureJournal", forbidden)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    minimizer = binradar_minimizer.BinRadarMinimizer(
        str(tmp_path), str(run_dir), _probe("crash"), [str(inputs)],
        {**_original_settings(tmp_path), "TOTAL_PATCHES": str(total_patches),
         # Caller claims are not execution evidence: the actual fake runner
         # still executes nm.orig at 0x1000 with -l @@.
         "BINARY": "claimed", "TEST_CMD": "--claimed @@", "PATCH_LOC": "0x9999",
         "original_sha256": "f" * 64},
        baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    if preload:
        minimizer.load_testcases()
    assert not minimizer.run_testcases()
    retained = {p.name: p.read_bytes() for p in (run_dir / "minimized").iterdir()}
    assert retained["0_poc"] == b"authenticated poc"
    assert len(retained) == 3
    assert set(retained.values()) == {
        b"authenticated poc", payloads["a-normal"], payloads["c-other-crash"]}
    assert sorted(int(name.split("_", 1)[0]) for name in retained) == [0, 1, 2]
    for filename, data in retained.items():
        source_name = filename.split("_", 1)[1]
        assert data == (b"authenticated poc" if source_name == "poc" else payloads[source_name])
    assert executed[0] == b"authenticated poc"
    assert len(executed) == 5
    assert set(executed) == {b"authenticated poc"} | {
        payloads[name] for name in ("a-normal", "c-other-crash", "d-no-hit", "e-unusable")}
    text = (run_dir / "minimizer.sbsv").read_text()
    assert text.splitlines()[0] == "[minimizer] [baseline] [version 1] [baseline original]"
    parser = binradar_verifier.sbsv.parser()
    parser.add_schema(
        "[testcase] [original-result] [id: int] [file: str] [input-sha256: str] "
        + binradar_verifier.PROBE_RESULT_SCHEMA_V4.removeprefix("[probe-info] ")
        + " [time: int]")
    rows = [row for line in text.splitlines()
            if (row := parser.parse_line_detached(line)) is not None]
    assert [row["id"] for row in rows] == [0, 1, 2]
    assert rows[0]["file"] == "0_poc"
    assert {row["file"] for row in rows} == set(retained)
    for row in rows:
        assert row["file"].startswith(f"{row['id']}_")
        data = retained[row["file"]]
        assert row["input-sha256"] == hashlib.sha256(data).hexdigest()
        assert row["exit"] == observations[data].exit_info
        assert row["fault-addr"] == observations[data].fault_addr
        assert row["patch-hit"] == observations[data].patch_hit_cnt
    assert "[pid " not in text and "[br [" not in text
    assert "[minimizer] [done]" in text
    assert not (run_dir / "feedback-capture").exists()
    identity = json.loads((run_dir / "original-identity.json").read_text())
    assert identity == {"schema_version": 1, "kind": "original-only-minimizer", "binary": "nm",
                        "original_sha256": hashlib.sha256(b"actual original").hexdigest(),
                        "invocation": ["-l", "@@"], "patch_location": "0x1000",
                        "poc": {"path": "poc", "sha256": hashlib.sha256(b"authenticated poc").hexdigest()}}


def test_original_stream_drains_final_atomic_publication(tmp_path, monkeypatch):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    _publish(inputs / "a", b"first")
    partial = inputs / "b.binradar-part"
    partial.write_bytes(b"second")
    alive = [True]
    observed = []

    def original(testcase, verbose=False):
        observed.append(Path(testcase).read_bytes())
        if alive[0]:
            partial.replace(inputs / "b")
            alive[0] = False
        return _probe()

    monkeypatch.setattr(
        binradar_verifier.BinRadarQemuRunner, "from_env",
        staticmethod(lambda workdir, env: _original_runner(workdir, original)))
    minimizer = _make_minimizer(
        tmp_path, [str(inputs)], min_file_age=0,
        baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    assert not minimizer.run_testcases(
        producer_threads=[SimpleNamespace(is_alive=lambda: alive[0])],
        scan_interval=0, poll_interval=0)
    assert observed == [b"authenticated poc", b"first", b"second"]
    assert {p.read_bytes() for p in (tmp_path / "run" / "minimized").iterdir()} == {
        b"authenticated poc", b"first", b"second"}
    assert "[minimizer] [done]" in (tmp_path / "run" / "minimizer.sbsv").read_text()


def test_original_minimizer_deadline_preserves_only_completed_evidence(tmp_path, monkeypatch):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    _publish(inputs / "a", b"first")
    _publish(inputs / "b", b"second")
    clock = [0.0]
    calls = []
    monkeypatch.setattr(binradar_minimizer.time, "monotonic", lambda: clock[0])

    def original(testcase, verbose=False):
        calls.append(Path(testcase).read_bytes())
        if len(calls) == 2:
            clock[0] = 2.0
        return _probe()

    monkeypatch.setattr(
        binradar_verifier.BinRadarQemuRunner, "from_env",
        staticmethod(lambda workdir, env: _original_runner(workdir, original)))
    minimizer = _make_minimizer(
        tmp_path, [str(inputs)], baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    assert minimizer.run_testcases(timeout=1)
    assert calls == [b"authenticated poc", b"first"]
    assert {p.name: p.read_bytes() for p in (tmp_path / "run" / "minimized").iterdir()} == {
        "0_poc": b"authenticated poc"}
    text = (tmp_path / "run" / "minimizer.sbsv").read_text()
    assert text.count("[original-result]") == 1
    assert "[minimizer] [stopped] [reason wall-time-reached]" in text
    assert "[minimizer] [done]" not in text


@pytest.mark.parametrize("damage", ["original", "poc", "command", "site"])
def test_original_producer_never_completes_with_changed_execution_identity(
        tmp_path, monkeypatch, damage):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    _publish(inputs / "a", b"input")
    def original(testcase, verbose=False):
        if damage in ("original", "poc"):
            path = tmp_path / ("nm.orig" if damage == "original" else "poc")
            path.write_bytes(b"changed executed identity")
        elif damage == "command":
            runner.test_cmd = "--different @@"
        else:
            runner.patch_loc = "0x2000"
        return _probe()
    runner = _original_runner(tmp_path, original)
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda workdir, env: runner))
    minimizer = _make_minimizer(tmp_path, [str(inputs)],
                                baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    with pytest.raises(RuntimeError, match="identity changed"):
        minimizer.run_testcases()
    text = (tmp_path / "run/minimizer.sbsv").read_text()
    assert "[minimizer] [done]" not in text and "[minimizer] [stopped]" not in text
    from binradar.concrete_stream import ConcreteError, ConcreteReader
    with pytest.raises(ConcreteError, match="invalidated"):
        ConcreteReader(tmp_path / "run").poll()


@pytest.mark.parametrize("damage", ["original", "poc"])
def test_original_producer_invalidates_discovery_identity_changes(
        tmp_path, monkeypatch, damage):
    runner = _original_runner(tmp_path, lambda *args, **kwargs: _probe("crash"))
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda workdir, env: runner))
    minimizer = _make_minimizer(tmp_path, [], baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    def mutate_at_final_scan(**kwargs):
        (tmp_path / ("nm.orig" if damage == "original" else "poc")).write_bytes(b"changed")
    monkeypatch.setattr(minimizer, "scan_testcases", mutate_at_final_scan)
    with pytest.raises(RuntimeError, match="identity changed"):
        minimizer.run_testcases()
    assert "[minimizer] [done]" not in (tmp_path / "run/minimizer.sbsv").read_text()


def test_original_representative_is_observed_without_producer_inputs(tmp_path, monkeypatch):
    """The configured PoC is a corpus member even when no producer published."""
    observed = []

    def original(testcase, verbose=False):
        observed.append(Path(testcase).read_bytes())
        return _probe("crash", 0x1234)

    runner = _original_runner(tmp_path, original)
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda workdir, env: runner))
    minimizer = _make_minimizer(tmp_path, [], baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    assert not minimizer.run_testcases()
    assert observed == [b"authenticated poc"]
    assert (tmp_path / "run/minimized/0_poc").read_bytes() == b"authenticated poc"
    text = (tmp_path / "run/minimizer.sbsv").read_text()
    assert "[original-result]" in text and "[minimizer] [done]" in text


@pytest.mark.parametrize("damage", ["original", "poc", "manifest"])
def test_original_producer_rechecks_identity_before_graceful_cutoff(
        tmp_path, monkeypatch, damage):
    runner = _original_runner(tmp_path, lambda *args, **kwargs: pytest.fail("unexpected execution"))
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda workdir, env: runner))
    minimizer = _make_minimizer(tmp_path, [], baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    def cutoff(deadline):
        if damage == "manifest":
            path = tmp_path / "run/original-identity.json"
            value = json.loads(path.read_text())
            value["invocation"] = ["--different", "@@"]
            path.write_text(json.dumps(value))
        else:
            (tmp_path / ("nm.orig" if damage == "original" else "poc")).write_bytes(b"changed")
        raise binradar_minimizer._MinimizerTimeout()
    monkeypatch.setattr(minimizer, "_raise_if_timed_out", cutoff)
    with pytest.raises(RuntimeError, match="identity changed"):
        minimizer.run_testcases(timeout=1)
    text = (tmp_path / "run/minimizer.sbsv").read_text()
    assert "[minimizer] [done]" not in text and "[minimizer] [stopped]" not in text


@pytest.mark.parametrize("damage", [None, "engine", "runtime", "settings", "missing"])
def test_original_stream_binds_native_engine_once(tmp_path, monkeypatch, damage):
    from binradar import concrete_stream, native_exec
    settings = _original_settings(tmp_path)
    engine, runtime = tmp_path / "qemu", tmp_path / "libqasan.so"
    engine.write_bytes(b"controlled concrete engine")
    runtime.write_bytes(b"controlled runtime")
    monkeypatch.setattr(paths, "QASAN_QEMU_BIN", str(engine))
    monkeypatch.setattr(paths, "qasan_library", lambda: runtime)
    runner = binradar_verifier.BinRadarQemuRunner(
        str(tmp_path), "nm", "-l @@", "0x1000")
    def observe(testcase, entry, timeout, verbose):
        if damage in ("engine", "runtime"):
            (engine if damage == "engine" else runtime).write_bytes(b"changed engine identity")
        elif damage == "settings":
            runner.exec_timeout += 1
        return _probe("crash")
    # Exercise native identity construction, but never launch a guest process.
    monkeypatch.setattr(runner, "_original_probe", observe)
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda *args: runner))
    hashed = []
    sha256 = native_exec.cached_sha256
    def record_hash(path, **kwargs):
        hashed.append(Path(path).name)
        return sha256(path, **kwargs)
    monkeypatch.setattr(native_exec, "cached_sha256", record_hash)
    run = tmp_path / "run"
    run.mkdir()
    minimizer = binradar_minimizer.BinRadarMinimizer(
        str(tmp_path), str(run), _probe("crash"), [], settings,
        baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    if damage == "missing":
        engine.unlink()
        with pytest.raises(RuntimeError, match="engine is unavailable"):
            minimizer.run_testcases()
        assert not (run / concrete_stream.WATERMARK).exists()
    elif damage is not None:
        with pytest.raises(RuntimeError, match="identity changed"):
            minimizer.run_testcases()
        with pytest.raises(concrete_stream.ConcreteError, match="invalidated"):
            concrete_stream.ConcreteReader(run).poll()
    else:
        assert minimizer.run_testcases() is False
        reader = concrete_stream.ConcreteReader(run)
        assert [row["id"] for row in reader.poll()] == [0]
        execution = reader.boundary["execution"]
        assert execution["oracle"] == binradar_verifier.CONCRETE_ORACLE
        assert execution["engine"] == {"path": str(engine), "sha256": hashlib.sha256(engine.read_bytes()).hexdigest()}
        assert execution["runtime"] == {"path": str(runtime), "sha256": hashlib.sha256(runtime.read_bytes()).hexdigest()}
        assert execution["settings"]["timeout"] == runner.exec_timeout
        assert reader.closed
    assert hashed == ([] if damage == "missing" else [engine.name, runtime.name])


def test_original_active_writer_blocks_second_minimizer_before_deletion(tmp_path, monkeypatch):
    from binradar.concrete_stream import ConcreteError, _writer_lock
    runner = _original_runner(tmp_path, lambda *args, **kwargs: _probe("crash"))
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda *args: runner))
    minimizer = _make_minimizer(tmp_path, [], baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    run = tmp_path / "run"
    (run / "minimized").mkdir()
    (run / "minimized/retained").write_bytes(b"preserve active bytes")
    (run / "minimizer.sbsv").write_bytes(b"preserve manifest")
    with _writer_lock(run):
        replacement = binradar_minimizer.BinRadarMinimizer(
            str(tmp_path), str(run), _probe(), [], dict(minimizer.config),
            baseline=binradar_config.ConcreteBaseline.ORIGINAL)
        with pytest.raises(ConcreteError, match="active writer"):
            replacement.run_testcases()
        assert (run / "minimized/retained").read_bytes() == b"preserve active bytes"
        assert (run / "minimizer.sbsv").read_bytes() == b"preserve manifest"
    # Unused constructors hold no lock; the actual run claims and replaces.
    assert not minimizer.run_testcases()
    assert not replacement.run_testcases()
    assert not (run / "minimized/retained").exists()


@pytest.mark.parametrize("failure_at", ["construction", "setup", "runner"])
def test_original_startup_errors_release_run_ownership(tmp_path, monkeypatch, failure_at):
    from binradar.concrete_stream import _writer_lock
    settings = _original_settings(tmp_path)
    run = tmp_path / "run"
    run.mkdir()
    original = RuntimeError("startup sentinel")
    if failure_at == "construction":
        settings["BINRADAR_CONCRETE_STARTED_AT"] = "not-a-clock"
        with pytest.raises(ValueError):
            binradar_minimizer.BinRadarMinimizer(
                str(tmp_path), str(run), _probe(), [], settings,
                baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    else:
        minimizer = binradar_minimizer.BinRadarMinimizer(
            str(tmp_path), str(run), _probe(), [], settings,
            baseline=binradar_config.ConcreteBaseline.ORIGINAL)
        def fail(*args, **kwargs):
            raise original
        if failure_at == "setup":
            monkeypatch.setattr(minimizer, "_prepare_outputs", fail)
        else:
            monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env", fail)
        with pytest.raises(RuntimeError) as caught:
            minimizer.run_testcases()
        assert caught.value is original
    with _writer_lock(run):
        pass


@pytest.mark.parametrize("identity_changed", [False, True])
@pytest.mark.parametrize("error_type", [RuntimeError, OSError])
def test_original_failure_preserves_exception_and_invalidates_once(
        tmp_path, monkeypatch, identity_changed, error_type):
    from binradar.concrete_stream import ConcreteError, ConcreteReader, ConcreteWriter, _writer_lock
    original = error_type("original execution sentinel")
    publications = []
    publish = ConcreteWriter.publish
    def record_publish(writer):
        publications.append(writer.invalidated)
        return publish(writer)
    monkeypatch.setattr(ConcreteWriter, "publish", record_publish)
    def observe(*args, **kwargs):
        if identity_changed:
            (tmp_path / "nm.orig").write_bytes(b"changed executed identity")
        raise original
    runner = _original_runner(tmp_path, observe)
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda *args: runner))
    minimizer = _make_minimizer(tmp_path, [], baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    with pytest.raises(error_type) as caught:
        minimizer.run_testcases()
    assert caught.value is original
    assert publications.count(True) == int(identity_changed)
    reader = ConcreteReader(tmp_path / "run")
    if identity_changed:
        with pytest.raises(ConcreteError, match="invalidated"):
            reader.poll()
    else:
        assert reader.poll() == []
        assert reader.boundary["terminal_reason"] == "failed"
    with _writer_lock(tmp_path / "run"):
        pass


@pytest.mark.parametrize("phase", ["identity", "publication", "publisher"])
def test_original_cleanup_failure_preserves_execution_error(tmp_path, monkeypatch, caplog, phase):
    from binradar.concrete_stream import ConcreteWriter, _writer_lock

    original = RuntimeError("original execution sentinel")
    cleanup = OSError("cleanup diagnostic sentinel")
    def observe(*args, **kwargs):
        raise original
    runner = _original_runner(tmp_path, observe)
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda *args: runner))
    minimizer = _make_minimizer(tmp_path, [], baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    if phase == "identity":
        check = minimizer._check_original_identity
        def check_identity(runner, *, final=False):
            if final:
                raise cleanup
            return check(runner)
        monkeypatch.setattr(minimizer, "_check_original_identity", check_identity)
    elif phase == "publication":
        close = ConcreteWriter.close
        def close_stream(writer, reason, *, invalidated=False):
            if reason == "failed" and not invalidated:
                raise cleanup
            return close(writer, reason, invalidated=invalidated)
        monkeypatch.setattr(ConcreteWriter, "close", close_stream)
    else:
        stop = ConcreteWriter._stop_publisher
        def stop_publisher(writer):
            stop(writer)
            raise cleanup
        monkeypatch.setattr(ConcreteWriter, "_stop_publisher", stop_publisher)
    with pytest.raises(RuntimeError) as caught:
        minimizer.run_testcases()
    assert caught.value is original
    assert str(cleanup) in caplog.text
    assert not minimizer._concrete_stream._publisher.is_alive()
    with _writer_lock(tmp_path / "run"):
        pass


def test_original_publisher_startup_failure_releases_ownership(tmp_path, monkeypatch):
    from binradar.concrete_stream import ConcreteReader, _writer_lock
    original = RuntimeError("publisher start sentinel")
    runner = _original_runner(tmp_path, lambda *args, **kwargs: pytest.fail("unexpected execution"))
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda *args: runner))
    def fail_start(*args, **kwargs):
        raise original
    monkeypatch.setattr(threading.Thread, "start", fail_start)
    minimizer = _make_minimizer(tmp_path, [], baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    with pytest.raises(RuntimeError) as caught:
        minimizer.run_testcases()
    assert caught.value is original
    reader = ConcreteReader(tmp_path / "run")
    assert reader.poll() == []
    assert reader.boundary["terminal_reason"] == "failed"
    with _writer_lock(tmp_path / "run"):
        pass


def test_original_native_discovery_is_not_repeated_per_case(tmp_path, monkeypatch):
    settings = _original_settings(tmp_path)
    engine, runtime = tmp_path / "qemu", tmp_path / "libqasan.so"
    engine.write_bytes(b"fake engine")
    runtime.write_bytes(b"fake runtime")
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    for index in range(34):
        (inputs / str(index)).write_bytes(f"normal {index}".encode())
    monkeypatch.setattr(paths, "QASAN_QEMU_BIN", str(engine))
    discoveries = []
    def library():
        discoveries.append("runtime")
        return runtime
    monkeypatch.setattr(paths, "qasan_library", library)
    runner = binradar_verifier.BinRadarQemuRunner(
        str(tmp_path), "nm", "-l @@", "0x1000")
    environment = runner.get_env_for_exec
    def get_environment(*args, **kwargs):
        discoveries.append("environment")
        return environment(*args, **kwargs)
    monkeypatch.setattr(runner, "get_env_for_exec", get_environment)
    initial_discoveries = []
    observed = []
    def observe(*args, **kwargs):
        if not observed:
            initial_discoveries.extend(discoveries)
        assert discoveries == initial_discoveries
        observed.append(True)
        return _probe("crash")
    monkeypatch.setattr(runner, "_original_probe", observe)
    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda *args: runner))
    run = tmp_path / "run"
    run.mkdir()
    minimizer = binradar_minimizer.BinRadarMinimizer(
        str(tmp_path), str(run), _probe(), [str(inputs)], settings,
        baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    validations = []
    validate = minimizer._check_original_identity
    def check_identity(*args, **kwargs):
        validations.append(kwargs.get("final", False))
        return validate(*args, **kwargs)
    monkeypatch.setattr(minimizer, "_check_original_identity", check_identity)
    assert not minimizer.run_testcases()
    assert len(observed) == 35
    assert len(validations) < len(observed)
    assert validations.count(True) == 1
    assert discoveries == initial_discoveries
    assert discoveries.count("environment") == 1


@pytest.mark.parametrize("config", [
    {"BINRADAR_CONCRETE_INPUT_SCHEDULE": "novelty"},
    {"BINRADAR_FEEDBACK_MODE": "1"},
])
def test_original_invalid_options_preserve_existing_outputs(tmp_path, config):
    run_dir = tmp_path / "run"
    minimized = run_dir / "minimized"
    minimized.mkdir(parents=True)
    (minimized / "existing").write_bytes(b"keep me")
    log = run_dir / "minimizer.sbsv"
    log.write_text("existing evidence\n")
    with pytest.raises(ValueError):
        binradar_minimizer.BinRadarMinimizer(
            str(tmp_path), str(run_dir), _probe(), [], config,
            baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    assert (minimized / "existing").read_bytes() == b"keep me"
    assert log.read_text() == "existing evidence\n"


@pytest.mark.parametrize("patches", [(), (1,)])
@pytest.mark.parametrize("with_header", [True, False])
def test_verifier_fails_closed_on_original_only_stream(tmp_path, patches, with_header):
    verifier = _make_verifier(tmp_path, patches=patches)
    path = tmp_path / "run" / "minimizer.sbsv"
    header = "[minimizer] [baseline] [version 1] [baseline original]\n"
    row = ("[testcase] [original-result] [id 0] [file 0_input] "
           f"[input-sha256 {'a' * 64}] {_probe().serialize()} [time 1]\n")
    path.write_text((header if with_header else "") + row + "[minimizer] [done] [time 1]\n")
    with pytest.raises(ValueError, match="original"):
        verifier.run_verification_streaming(str(path))
    assert not (tmp_path / "run" / "verifier.br").exists()
    assert verifier.verdicts == {}
    assert verifier.dispatched_count == 0


@pytest.mark.parametrize("artifact", ["original", "patched", "cached"])
def test_original_qasan_environment_does_not_inherit_patched_controls(
        tmp_path, monkeypatch, artifact):
    inherited = (
        "AFL_QEMU_INST_RANGES", "AFL_QEMU_EXCLUDE_RANGES",
        "AFL_QEMU_INST_START", "AFL_QEMU_INST_END", "E9_EXCLUDE_RANGES",
        "E9_RELOCATED_CALL_JUMPS", "E9_RELOCATED_INSTRUCTIONS",
        "PATCH_FD", "PATCH_CACHED_FD", "TAOSC_PRED", "BRCACHE_STACK_SIZE",
        "BRCACHE_MAX_BYTES", "BRCACHE_MAX_CAPTURE_BYTES", "__AFL_SHM_ID",
    )
    for key in (*inherited, *observation_plan.RUNTIME_ENVIRONMENT_KEYS):
        monkeypatch.setenv(key, "inherited")
    monkeypatch.setenv("UNRELATED_SETTING", "preserved")
    monkeypatch.setenv("BINRADAR_REPLAY_NO_OBSERVATION_LIMIT", "1")
    monkeypatch.setenv("BINRADAR_REPLAY_STRICT_AUDIT", "1")
    runner = binradar_verifier.BinRadarQemuRunner(
        str(tmp_path), "fixture", "@@", "0x1000",
        e9_metadata={"brpatched": ("0x2000-0x3000", []),
                     "brcached": ("0x4000-0x5000", [])})
    binary = getattr(runner, f"{artifact}_binary")()
    original = Path(runner.original_binary())
    original.write_bytes(b"original")
    if artifact != "original":
        selected = Path(binary)
        selected.write_bytes(artifact.encode())
        observation_plan.publish_artifact_observations(selected, original)
    env = runner.get_env_for_exec("0", binary=binary)
    assert {key: env[key] for key in observation_plan.RUNTIME_ENVIRONMENT_KEYS} == (
        observation_plan.cleared_observation_environment())
    assert env["AFL_USE_QASAN"] == "1"
    assert env["UNRELATED_SETTING"] == "preserved"
    assert "BINRADAR_REPLAY_NO_OBSERVATION_LIMIT" not in env
    assert "BINRADAR_REPLAY_STRICT_AUDIT" not in env
    if artifact == "original":
        assert all(key not in env for key in inherited)
    else:
        assert env["PATCH_CACHED_FD"] == "inherited"
        assert env["TAOSC_PRED"] == "inherited"
        assert env["AFL_QEMU_INST_RANGES"] == (
            "0x2000-0x3000" if artifact == "patched" else "0x4000-0x5000")


def _scheduled_stream(tmp_path, monkeypatch, scores, patches=(1,)):
    import hashlib
    from binradar.binradar_input_schedule import InputScore

    run_dir = tmp_path / "run"
    (run_dir / "minimized").mkdir(parents=True)
    artifact = tmp_path / "nm.brpatched"
    artifact.write_bytes(b"test artifact")
    qemu = tmp_path / "qemu"
    qemu.write_bytes(b"test qemu")
    monkeypatch.setattr(paths, "QASAN_QEMU_BIN", str(qemu))
    context = {
        "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
        "qemu_sha256": hashlib.sha256(qemu.read_bytes()).hexdigest(),
        "descriptor_digest": "none", "map_bytes": 65536,
        "coverage_settings": "{}", "patch_reason": "unsupported",
        "backend": "coverage-only",
    }
    header = binradar_verifier.concrete_schedule_header(patches, context) + "\n"

    def row(seq, edges):
        name = f"{seq}_input"
        (run_dir / "minimized" / name).write_bytes(str(seq).encode())
        score = InputScore(seq, 0, 0, edges, "unsupported")
        return (f"[testcase] [result] [id {seq}] [file {name}] "
                f"{_probe().serialize()} {_patch_result().serialize()} "
                f"{score.serialize()} [time 1]\n")

    path = run_dir / "minimizer.sbsv"
    path.write_text(header + "".join(row(i, edges) for i, edges in enumerate(scores)))
    verifier = _make_verifier(tmp_path, patches)
    return verifier, path, row


def test_scheduled_backlog_uses_score_then_publication_order(tmp_path, monkeypatch):
    verifier, path, _ = _scheduled_stream(tmp_path, monkeypatch, [1, 9, 9, 0])
    with path.open("a") as stream:
        stream.write("[minimizer] [done] [time 1]\n")
    observed = []

    def execute(patch_id, testcase, verbose=False):
        observed.append(Path(testcase).name)
        return _probe(), _patch_result()

    verifier.runner.test_with_patched = execute
    assert not verifier.run_verification_streaming(str(path), poll_interval=0.001)
    assert observed == ["1_input", "2_input", "0_input", "3_input"]


def test_live_newcomer_overtakes_pending_without_batch_wait(tmp_path, monkeypatch):
    verifier, path, row = _scheduled_stream(tmp_path, monkeypatch, [5, 0])
    verifier.input_schedule = "novelty"
    started = threading.Event()
    published = threading.Event()
    observed = []
    failures = queue.Queue()

    def produce():
        try:
            assert started.wait(5), "verifier waited for the producer instead of dispatching"
            with path.open("a") as stream:
                stream.write(row(2, 8) + "[minimizer] [done] [time 1]\n")
        except BaseException as exc:
            failures.put(exc)
        finally:
            published.set()

    def execute(patch_id, testcase, verbose=False):
        observed.append(Path(testcase).name)
        if len(observed) == 1:
            started.set()
            assert published.wait(5)
        return _probe(), _patch_result()

    verifier.runner.test_with_patched = execute
    producer = threading.Thread(target=produce)
    producer.start()
    try:
        assert not verifier.run_verification_streaming(
            str(path), minimizer_thread=producer, minimizer_exc_queue=failures,
            poll_interval=0.001)
    finally:
        started.set()
        producer.join(5)
    assert observed == ["0_input", "2_input", "1_input"]


@pytest.mark.parametrize("policy", ["fifo", "novelty"])
def test_slow_input_yields_and_ingests_new_input_between_turns(
        tmp_path, monkeypatch, policy):
    from binradar.binradar_input_schedule import split_score

    verifier, path, row = _scheduled_stream(
        tmp_path, monkeypatch, [9, 0], patches=(1, 2, 3))
    verifier.input_schedule = policy
    if policy == "fifo":
        path.write_text("".join(split_score(line)[0] + "\n"
                                for line in path.read_text().splitlines()[1:]))
    clock = [0.0]
    monkeypatch.setattr(binradar_verifier.time, "monotonic", lambda: clock[0])
    calls = []
    logs = []
    monkeypatch.setattr(verifier.logger, "info", logs.append)

    def execute(patch_id, testcase, verbose=False):
        case = Path(testcase).name
        calls.append((case, int(patch_id)))
        if len(calls) == 1:
            # A committed newcomer must join round zero before this high-score
            # input gets a second turn. This also proves a lone long child
            # returns normally rather than being killed at the quantum.
            clock[0] += 1.1
            appended = row(2, 5)
            if policy == "fifo":
                appended = split_score(appended.rstrip("\n"))[0] + "\n"
            with path.open("a") as stream:
                stream.write(appended + "[minimizer] [done] [time 1]\n")
        return _probe(), _patch_result()

    verifier.runner.test_with_patched = execute
    # Standalone requires a terminal marker at its first read; the appended
    # rows are instead supplied by an active, deterministic writer facade.
    writer = SimpleNamespace(is_alive=lambda: True)
    assert not verifier.run_verification_streaming(
        str(path), minimizer_thread=writer, poll_interval=0.001)
    middle = ["2_input", "1_input"] if policy == "novelty" else ["1_input", "2_input"]
    assert calls == ([("0_input", 1)]
                     + [(case, patch) for case in middle for patch in (1, 2, 3)]
                     + [("0_input", 2), ("0_input", 3)])
    assert verifier.total_evidences == {1: 3, 2: 3, 3: 3}
    assert verifier.dispatched_count == 3
    assert any("[yield]" in line for line in logs)
    assert any("[resume]" in line for line in logs)
    assert any("[admitted 3] [dispatched 3] [completed 3] [pending 0] "
               "[resumable 0] [inflight 0]" in line for line in logs)


def test_resumed_input_omits_globally_rejected_candidate(tmp_path, monkeypatch):
    verifier, path, _ = _scheduled_stream(
        tmp_path, monkeypatch, [9, 0], patches=(1, 2, 3))
    with path.open("a") as stream:
        stream.write("[minimizer] [done] [time 1]\n")
    clock = [0.0]
    monkeypatch.setattr(binradar_verifier.time, "monotonic", lambda: clock[0])
    calls = []

    def execute(patch_id, testcase, verbose=False):
        calls.append((Path(testcase).name, int(patch_id)))
        if len(calls) == 1:
            clock[0] += 1.1
        patch_result = binradar_verifier.BinRadarPatchResult(
            int(patch_id), [2] if calls[-1] == ("1_input", 2) else [0])
        return _probe(), patch_result

    verifier.runner.test_with_patched = execute
    assert not verifier.run_verification_streaming(str(path))
    assert ("0_input", 2) not in calls
    assert calls[-1] == ("0_input", 3)
    assert verifier.total_evidences == {1: 2, 2: 1, 3: 2}
    assert not _verifier_result(tmp_path / "run").patches[2].verified


@pytest.mark.parametrize("stop", ["shared-cutoff", "writer-failure"])
def test_yield_checks_writer_and_shared_cutoff_before_resume(tmp_path, monkeypatch, stop):
    verifier, path, _ = _scheduled_stream(
        tmp_path, monkeypatch, [9, 0], patches=(1, 2))
    clock = [0.0]
    monkeypatch.setattr(binradar_verifier.time, "monotonic", lambda: clock[0])
    failures = queue.Queue()
    calls = []

    def execute(patch_id, testcase, verbose=False):
        calls.append((Path(testcase).name, int(patch_id)))
        clock[0] += 1.1
        if stop == "shared-cutoff":
            with path.open("a") as stream:
                stream.write("[minimizer] [stopped] [reason wall-time-reached] [time 1]\n")
        else:
            failures.put(RuntimeError("writer failed between turns"))
        return _probe(), binradar_verifier.BinRadarPatchResult(1, [2])

    verifier.runner.test_with_patched = execute
    kwargs = dict(minimizer_thread=SimpleNamespace(is_alive=lambda: True),
                  minimizer_exc_queue=failures)
    if stop == "writer-failure":
        with pytest.raises(RuntimeError, match="writer failed between turns"):
            verifier.run_verification_streaming(str(path), **kwargs)
        assert verifier.verdicts == {1: ("rejected", "0_input")}
        assert not (tmp_path / "run" / "verifier.br").exists()
    else:
        assert verifier.run_verification_streaming(str(path), **kwargs)
        evidence = _verifier_result(tmp_path / "run")
        assert evidence.stop_reason == binradar_utils.WALL_TIME_REACHED
        assert not evidence.patches[1].verified
        assert evidence.patches[2].verified
        assert "[admitted 2] [dispatched 1] [completed 0] [pending 1] " \
               "[resumable 1] [inflight 0]" in (tmp_path / "run" / "verifier.log").read_text()
    assert calls == [("0_input", 1)]
    assert verifier.total_evidences == {1: 1, 2: 0}


def test_failure_mid_turn_keeps_prior_conclusive_rejection(tmp_path, monkeypatch):
    verifier, path, _ = _scheduled_stream(
        tmp_path, monkeypatch, [1], patches=(1, 2, 3))
    with path.open("a") as stream:
        stream.write("[minimizer] [done] [time 1]\n")
    monkeypatch.setattr(binradar_verifier.time, "monotonic", lambda: 0.0)

    def execute(patch_id, testcase, verbose=False):
        if int(patch_id) == 2:
            raise RuntimeError("child transport failed")
        return _probe(), binradar_verifier.BinRadarPatchResult(1, [2])

    verifier.runner.test_with_patched = execute
    with pytest.raises(RuntimeError, match="child transport failed"):
        verifier.run_verification_streaming(str(path))
    assert verifier.verdicts == {1: ("rejected", "0_input")}
    assert verifier.total_evidences == {1: 1, 2: 0, 3: 0}
    assert "[verifier] [patch-crashed] [patch 1]" in (tmp_path / "run" / "verifier.log").read_text()
    assert not (tmp_path / "run" / "verifier.br").exists()


@pytest.mark.parametrize("candidate_count", [4, 17])
def test_cached_quantum_records_each_candidate_once_and_releases_capture(
        tmp_path, monkeypatch, candidate_count):
    import weakref

    patches = tuple(range(1, candidate_count + 1))
    active = set(patches)
    verifier = _make_verifier(tmp_path, patches)
    verifier.cache_family = binradar_verifier.PredicateFamily.GENERIC_ERM
    verifier.cached_predicates = {
        patch: "=p1p0" if patch % 2 else "=p0p0" for patch in patches}
    testcase = binradar_verifier.Testcase(0, "input", "ok", 0, [0])
    sweep = binradar_verifier.ConcreteInputSweep(candidate_count)
    clock = [0.0]
    monkeypatch.setattr(binradar_verifier.time, "monotonic", lambda: clock[0])
    calls = []
    snapshots = []

    def execute(patch, case):
        calls.append(patch)
        snapshot = binradar_verifier.CachedSnapshot(
            patch, int(patch % 2 == 0), (0,) * 16)
        snapshots.append(weakref.ref(snapshot))
        clock[0] += 1.1
        return _probe(), binradar_verifier.BinRadarCachedRun(patch, [snapshot])

    monkeypatch.setattr(verifier, "run_testcase_cached", execute)
    verifier._test_testcase_quantum(patches, testcase, sweep, active)
    assert calls == [1]
    assert verifier.total_evidences == {patch: patch % 2 for patch in patches}
    assert all(ref() is None for ref in snapshots)
    verifier._test_testcase_quantum(patches, testcase, sweep, active)
    assert sweep.remaining == 0
    assert calls == [1, 2]
    assert verifier.total_evidences == dict.fromkeys(patches, 1)
    assert all(ref() is None for ref in snapshots)


def test_failed_cached_capture_falls_back_once_across_resume(tmp_path, monkeypatch):
    verifier = _make_verifier(tmp_path, (1, 2))
    verifier.cache_family = binradar_verifier.PredicateFamily.GENERIC_ERM
    testcase = binradar_verifier.Testcase(0, "input", "ok", 0, [0])
    sweep = binradar_verifier.ConcreteInputSweep(2)
    clock = [0.0]
    monkeypatch.setattr(binradar_verifier.time, "monotonic", lambda: clock[0])
    cached_calls = []
    patched_calls = []

    def cached(patch, case):
        cached_calls.append(patch)
        clock[0] += 1.1
        return None, None

    def patched(patch, case):
        patched_calls.append(patch)
        return _probe(), _patch_result()

    monkeypatch.setattr(verifier, "run_testcase_cached", cached)
    monkeypatch.setattr(verifier, "run_testcase_patched", patched)
    for expected_calls in ([1], [1, 2]):
        verifier._test_testcase_quantum((1, 2), testcase, sweep, {1, 2})
        assert cached_calls == patched_calls == expected_calls
    assert sweep.remaining == 0
    assert verifier.total_evidences == {1: 1, 2: 1}


@pytest.mark.parametrize("damage", ["missing-score", "duplicate-sequence", "no-header",
                                     "candidate-mismatch", "artifact-mismatch", "torn-tail"])
def test_scheduled_stream_rejects_inconsistent_protocol(tmp_path, monkeypatch, damage):
    verifier, path, _ = _scheduled_stream(tmp_path, monkeypatch, [1, 2])
    text = path.read_text() + "[minimizer] [done] [time 1]\n"
    if damage == "missing-score":
        from binradar.binradar_input_schedule import split_score
        text = "\n".join(split_score(line)[0] if "[id 0]" in line else line
                         for line in text.split("\n"))
    elif damage == "duplicate-sequence":
        text = text.replace("[schedule-seq 1]", "[schedule-seq 0]")
    elif damage == "no-header":
        text = text.split("\n", 1)[1]
    elif damage == "candidate-mismatch":
        text = text.replace(binradar_verifier.concrete_candidate_digest([1]), "0" * 64)
    elif damage == "artifact-mismatch":
        (tmp_path / "nm.brpatched").write_bytes(b"changed artifact")
    else:
        text += "[testcase] [result] [id"
    path.write_text(text)
    with pytest.raises((ValueError, RuntimeError)):
        verifier.run_verification_streaming(str(path), poll_interval=0.001)
    assert not (tmp_path / "run" / "verifier.br").exists()


def test_historical_scheduled_cutoff_replays_backlog_and_retains_cutoff(tmp_path, monkeypatch):
    verifier, path, _ = _scheduled_stream(tmp_path, monkeypatch, [1, 3])
    with path.open("a") as stream:
        stream.write("[minimizer] [stopped] [reason wall-time-reached] [time 1]\n")
    observed = []

    def execute(patch_id, testcase, verbose=False):
        observed.append(Path(testcase).name)
        return _probe(), _patch_result()

    verifier.runner.test_with_patched = execute
    assert verifier.run_verification_streaming(str(path), poll_interval=0.001)
    assert observed == ["1_input", "0_input"]


def test_scan_defers_recent_files_while_producers_alive(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    testcases = tmp_path / "tests"
    testcases.mkdir()
    recent = testcases / "recent.dat"
    recent.write_bytes(b"recent")
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=60.0)

    # While producers run, a file younger than min_file_age is deferred.
    minimizer.scan_testcases(producers_alive=True)
    assert len(minimizer.seen_hashes) == 0
    assert len(minimizer.pending) == 0

    # The final scan (producers done) skips the age guard.
    minimizer.scan_testcases(producers_alive=False)
    assert len(minimizer.seen_hashes) == 1
    assert len(minimizer.pending) == 1

    # Already-seen files are not queued twice.
    minimizer.scan_testcases(producers_alive=False)
    assert len(minimizer.pending) == 1


def test_scan_picks_old_files_immediately(tmp_path):
    testcases = tmp_path / "tests"
    testcases.mkdir()
    old_file = testcases / "old.dat"
    old_file.write_bytes(b"old")
    stale = time.time() - 120
    os.utime(old_file, (stale, stale))
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=60.0)

    minimizer.scan_testcases(producers_alive=True)
    assert len(minimizer.pending) == 1


def test_vanished_file_is_retried_while_producers_alive(tmp_path, monkeypatch):
    import builtins

    testcases = tmp_path / "tests"
    testcases.mkdir()
    ghost = testcases / "ghost.dat"
    ghost.write_bytes(b"ghost")
    stale = time.time() - 120
    os.utime(ghost, (stale, stale))
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=1.0)
    opened = builtins.open
    removed = []

    def remove_before_open(path, *args, **kwargs):
        if Path(path) == ghost and not removed:
            removed.append(True)
            ghost.unlink()
        return opened(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", remove_before_open)
    minimizer.scan_testcases(producers_alive=True)
    assert removed
    assert len(minimizer.seen_hashes) == 0
    # The file is gone; a later scan finds nothing and does not crash.
    minimizer.scan_testcases(producers_alive=False)
    assert len(minimizer.seen_hashes) == 0


def test_standalone_processes_all_without_age_guard(tmp_path, stub_runner_env):
    testcases = tmp_path / "tests"
    testcases.mkdir()
    (testcases / "a.dat").write_bytes(b"aaa")  # fresh mtime
    (testcases / "b.dat").write_bytes(b"bbb")
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=60.0)

    minimizer.load_testcases()
    assert len(minimizer.seen_hashes) == 2
    minimizer.run_testcases()

    assert len(stub_runner_env.calls) == 2
    assert len(os.listdir(minimizer.minimized_dir)) == 2
    assert "[minimizer] [done]" in (tmp_path / "run" / "minimizer.sbsv").read_text()


def test_standalone_minimizer_timeout_is_graceful_cutoff(tmp_path, monkeypatch):
    testcases = tmp_path / "tests"
    testcases.mkdir()
    (testcases / "a.dat").write_bytes(b"aaa")
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=0.0)
    minimizer.load_testcases()

    class SlowRunner(StubQemuRunner):
        def test_with_patched(self, patch_id, testcase, verbose=False):
            time.sleep(0.05)
            return super().test_with_patched(patch_id, testcase, verbose)

    monkeypatch.setattr(
        binradar_verifier.BinRadarQemuRunner, "from_env",
        staticmethod(lambda dir, env: SlowRunner()))

    assert minimizer.run_testcases(timeout=0.01) is True

    minimizer_log = (tmp_path / "run" / "minimizer.sbsv").read_text()
    assert (f"[minimizer] [stopped] "
            f"[reason {binradar_utils.WALL_TIME_REACHED}]") in minimizer_log
    assert "[minimizer] [done]" not in minimizer_log


@pytest.mark.parametrize("current_schema", [False, True])
@pytest.mark.parametrize("field, replacement", [
    ("[fault-addr 1234]", "[fault-addr nothex]"),
    ("[id 0]", "[id invalid]"),
    ("[file 0_case.dat] ", ""),
])
def test_malformed_testcase_cannot_finalize_verified_candidates(
        tmp_path, current_schema, field, replacement):
    run_dir = tmp_path / "run"
    (run_dir / "minimized").mkdir(parents=True)
    observation = (_probe(exit_info="crash").serialize() if current_schema
                   else "[exit crash] [fault-addr 1234]")
    row = ("[testcase] [result] [id 0] [file 0_case.dat] "
           f"{observation} [pid 0] [br [0]]")
    minimizer_log = run_dir / "minimizer.sbsv"
    minimizer_log.write_text(
        row.replace(field, replacement) + "\n[minimizer] [done] [time 0]\n")
    verifier = _make_verifier(tmp_path)
    verifier.probe_result = _probe(exit_info="crash")

    with pytest.raises(ValueError):
        verifier.run_verification_streaming(str(minimizer_log))

    assert not (run_dir / "verifier.br").exists()
    assert verifier.verdicts == {}


def test_high_hit_minimizer_stream_preserves_actual_branch_verdicts(tmp_path, stub_runner_env):
    inputs = tmp_path / "queue"
    inputs.mkdir()
    (inputs / "one").write_bytes(b"one")
    hits = 56_417_565
    probe = _probe()
    probe.patch_hit_cnt = hits

    def observation(patch, *args, **kwargs):
        text = f"[patch-rle] [id {patch}] [br 0] [v 0] [n {hits - 1}]\n"
        text += f"[patch] [id {patch}] [br {max(0, int(patch) - 1)}] [v 0]\n"
        return probe, binradar_verifier.BinRadarPatchResult.from_log(text)

    stub_runner_env.test_with_patched = observation
    minimizer = _make_minimizer(tmp_path, [str(inputs)], min_file_age=0.0)
    minimizer.load_testcases()
    minimizer.run_testcases()
    stream = tmp_path / "run" / "minimizer.sbsv"
    assert stream.stat().st_size < 4096
    verifier = _make_verifier(tmp_path, patches=(1, 2, 3))
    verifier.runner.test_with_patched = observation
    verifier.run_verification_streaming(str(stream))
    assert verifier.observation_counts == {
        1: {"no-crash-pass-same-br": 1}, 2: {"no-crash-confidence-diff-br": 1},
        3: {"patch-crashed": 1}}
    assert verifier.security_rejected == {3}


def test_standalone_verifier_timeout_finalizes_partial_evidence(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    minimized = run_dir / "minimized"
    minimized.mkdir()
    (minimized / "0_case.dat").write_bytes(b"aaa")
    minimizer_log = run_dir / "minimizer.sbsv"
    minimizer_log.write_text(
        "[testcase] [result] [id 0] [file 0_case.dat] [exit ok] "
        "[fault-addr 1234] [pid 0] [br [0]]\n"
        "[minimizer] [done] [time 0]\n")

    verifier = _make_verifier(tmp_path)

    def slow_test(patch_id, testcase, verbose=False):
        time.sleep(0.05)
        return _probe(), _patch_result()

    verifier.runner.test_with_patched = slow_test
    assert verifier.run_verification_streaming(
        str(minimizer_log), timeout=0.01) is True

    evidence = _verifier_result(run_dir)
    assert evidence.stop_reason == binradar_utils.WALL_TIME_REACHED
    assert evidence.patches[1].verified
    assert evidence.patches[1].accept_evidences == 0
    assert evidence.patches[1].total_evidences == 0
    parsed = binradar_verifier.BinRadarConcreteVerifierResult.from_file(
        str(run_dir / "verifier.br"))
    assert parsed is not None
    assert parsed.stop_reason == binradar_utils.WALL_TIME_REACHED


def test_late_shared_cutoff_replaces_completed_verifier_evidence(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "minimized").mkdir()
    minimizer_log = run_dir / "minimizer.sbsv"
    minimizer_log.write_text("[minimizer] [done] [time 0]\n")

    verifier = _make_verifier(tmp_path)
    assert verifier.run_verification_streaming(str(minimizer_log)) is False
    assert _verifier_result(run_dir).stop_reason is None

    verifier.mark_wall_time_reached()

    assert (_verifier_result(run_dir).stop_reason
            == binradar_utils.WALL_TIME_REACHED)


def test_standalone_verifier_replays_minimizer_timeout_cutoff(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "minimized").mkdir()
    minimizer_log = run_dir / "minimizer.sbsv"
    minimizer_log.write_text(
        f"[minimizer] [stopped] "
        f"[reason {binradar_utils.WALL_TIME_REACHED}] [time 10]\n")

    verifier = _make_verifier(tmp_path)
    assert verifier.run_verification_streaming(str(minimizer_log)) is True

    evidence = _verifier_result(run_dir)
    assert evidence.stop_reason == binradar_utils.WALL_TIME_REACHED
    assert evidence.patches[1].verified
    assert evidence.patches[1].accept_evidences == 0
    assert evidence.patches[1].total_evidences == 0


def test_verifier_timeout_preserves_prior_hard_rejection(tmp_path, monkeypatch):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    minimized = run_dir / "minimized"
    minimized.mkdir()
    (minimized / "0_case.dat").write_bytes(b"aaa")
    minimizer_log = run_dir / "minimizer.sbsv"
    minimizer_log.write_text(
        "[testcase] [result] [id 0] [file 0_case.dat] [exit ok] "
        "[fault-addr 1234] [pid 0] [br [0]]\n"
        "[minimizer] [done] [time 0]\n")

    runner = binradar_verifier.BinRadarQemuRunner(
        dir=str(tmp_path), binary="nm", test_cmd="-l @@",
        patch_loc="0x1000")

    class _Clock:
        """Deterministic monotonic clock; other time functions pass through.

        A real sub-100ms wall-clock budget made the rejection race the
        deadline under suite load: when patch 1 never ran, evidence was 0 and
        the test failed for the wrong reason. Advancing the clock explicitly
        from patch 2's probe keeps the claim — a cutoff after a hard rejection
        preserves that rejection — independent of scheduling.
        """
        now = 1000.0

        def __getattr__(self, name):
            return getattr(time, name)

        def monotonic(self):
            return self.now

    clock = _Clock()
    monkeypatch.setattr(binradar_verifier, "time", clock)

    def timed_test(patch_id, testcase, verbose=False):
        if int(patch_id) == 1:
            return (_probe(exit_info="crash", fault_addr=0x1234),
                    binradar_verifier.BinRadarPatchResult(1, [0]))
        clock.now += 10.0
        return _probe(), binradar_verifier.BinRadarPatchResult(2, [0])

    runner.test_with_patched = timed_test
    # The POC identity used for hard rejection is the crash probe: a normal
    # row carries no concrete fault to compare against.
    verifier = binradar_verifier.BinRadarConcreteVerifier(
        str(tmp_path), str(run_dir), runner, _probe(exit_info="crash"),
        "nm.brpatched", [1, 2])

    assert verifier.run_verification_streaming(
        str(minimizer_log), timeout=0.5) is True

    evidence = _verifier_result(run_dir)
    assert not evidence.patches[1].verified
    assert evidence.patches[1].accept_evidences == 0
    assert evidence.patches[1].total_evidences == 1
    assert evidence.patches[2].verified


def test_dedup_across_dirs(tmp_path, stub_runner_env):
    d1 = tmp_path / "d1"
    d2 = tmp_path / "d2"
    d1.mkdir()
    d2.mkdir()
    (d1 / "x.dat").write_bytes(b"same")
    (d2 / "y.dat").write_bytes(b"same")
    minimizer = _make_minimizer(tmp_path, [str(d1), str(d2)], min_file_age=0.0)

    minimizer.load_testcases()
    minimizer.run_testcases()
    assert len(stub_runner_env.calls) == 1
    # A later publication must not replay already processed bytes, even
    # after the snapshot itself is no longer in the pending queue.
    _publish(d2 / "later.dat", b"same")
    _publish(d2 / "x.dat", b"new")
    minimizer.scan_testcases()
    assert [case.data for case in minimizer.pending] == [b"new"]


def test_partial_publication_names_are_ignored(tmp_path):
    testcases = tmp_path / "tests"
    testcases.mkdir()
    (testcases / "case.dat.binradar-part").write_bytes(b"partial")
    (testcases / "README.txt").write_bytes(b"AFL metadata")
    (testcases / "case.dat").write_bytes(b"complete")
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=0.0)

    minimizer.load_testcases()

    assert [case.data for case in minimizer.pending] == [b"complete"]


def test_atomic_replacement_of_same_path_is_discovered(tmp_path):
    testcases = tmp_path / "tests"
    testcases.mkdir()
    testcase = testcases / "case.dat"
    _publish(testcase, b"first")
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=0.0)

    minimizer.scan_testcases()
    assert [case.data for case in minimizer.pending] == [b"first"]
    minimizer.pending.clear()
    _publish(testcase, b"second")
    minimizer.scan_testcases()

    assert [case.data for case in minimizer.pending] == [b"second"]


def test_minimizer_executes_and_saves_scanned_snapshot(
        tmp_path, stub_runner_env):
    testcases = tmp_path / "tests"
    testcases.mkdir()
    source = testcases / "case.dat"
    source.write_bytes(b"scanned-bytes")
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=0.0)

    minimizer.load_testcases()
    source.write_bytes(b"producer-mutated-source")
    # Isolate processing of the already captured version; normal streaming
    # discovery would correctly queue the atomic replacement as another case.
    minimizer.testcases_dirs = []
    minimizer.run_testcases()

    assert stub_runner_env.input_bytes == [b"scanned-bytes"]
    saved = list(Path(minimizer.minimized_dir).iterdir())
    assert len(saved) == 1
    assert saved[0].read_bytes() == b"scanned-bytes"


def test_streaming_waits_for_atomic_publication(tmp_path, stub_runner_env):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    testcases = tmp_path / "tests"
    testcases.mkdir()
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=0.0)
    verifier = _make_verifier(tmp_path)
    published = threading.Event()

    def producer():
        partial = testcases / "case.dat.binradar-part"
        partial.write_bytes(b"incomplete")
        time.sleep(0.15)
        partial.write_bytes(b"complete")
        partial.replace(testcases / "case.dat")
        published.set()
        time.sleep(0.05)

    thread = threading.Thread(target=producer)
    thread.start()
    binradar_minimizer.run_minimizer_and_verifier(
        minimizer, verifier, str(run_dir / "minimizer.sbsv"),
        poll_interval=0.01, producer_threads=[thread])
    thread.join()

    assert published.is_set()
    assert stub_runner_env.input_bytes == [b"complete"]


def test_streaming_minimizer_and_verifier(tmp_path, stub_runner_env):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    d1 = tmp_path / "fuzzolic-tests"
    d1.mkdir()
    minimizer = _make_minimizer(tmp_path, [str(d1)], min_file_age=0.2)
    verifier = _make_verifier(tmp_path)

    def producer():
        for i in range(5):
            time.sleep(0.15)
            _publish(d1 / f"tc_{i}.dat", f"data-{i}".encode())

    thread = threading.Thread(target=producer)
    thread.start()
    binradar_minimizer.run_minimizer_and_verifier(
        minimizer, verifier, str(run_dir / "minimizer.sbsv"),
        poll_interval=0.05, producer_threads=[thread])
    thread.join()

    # Files written while the producer was still running were all picked up.
    assert len(stub_runner_env.calls) == 5
    assert len(os.listdir(minimizer.minimized_dir)) == 5
    assert "[minimizer] [done]" in (run_dir / "minimizer.sbsv").read_text()
    # The verifier consumed the streamed rows and verified patch 1.
    assert verifier.dispatched_count == 5
    assert _verifier_result(run_dir).patches[1].verified


def test_streaming_verifier_rejects_patch_while_producer_is_running(
        tmp_path, monkeypatch):
    """A hard failure must be serialized before the sole fuzzer producer
    exits; streaming must not turn a rejected patch into a default verify."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    fuzzer_queue = tmp_path / "fuzzer-out" / "default" / "queue"
    fuzzer_queue.mkdir(parents=True)

    class OriginalCrashRunner:
        def test_with_patched(self, patch_id, testcase, verbose=False):
            return (_probe(exit_info="crash", fault_addr=0x1234),
                    binradar_verifier.BinRadarPatchResult(0, [0]))

    monkeypatch.setattr(
        binradar_verifier.BinRadarQemuRunner, "from_env",
        staticmethod(lambda dir, env: OriginalCrashRunner()))
    minimizer = binradar_minimizer.BinRadarMinimizer(
        str(tmp_path), str(run_dir), _probe(exit_info="crash"),
        [str(fuzzer_queue)], {}, min_file_age=0.0)

    patch_executed = threading.Event()

    class RejectingPatchRunner:
        patch_kind = ""
        brcache_stack_size = 0

        def cached_binary(self):
            return str(tmp_path / "missing.brcached")

        def test_with_patched(self, patch_id, testcase, verbose=False):
            patch_executed.set()
            return (_probe(exit_info="crash", fault_addr=0x1234),
                    binradar_verifier.BinRadarPatchResult(
                        int(patch_id), [0]))

    verifier = binradar_verifier.BinRadarConcreteVerifier(
        str(tmp_path), str(run_dir), RejectingPatchRunner(),
        _probe(exit_info="crash"), "nm.brpatched", [1])

    def fuzzer_producer():
        _publish(fuzzer_queue / "id:000000", b"crashing-input")
        # Keep the producer alive until the verifier has consumed this case.
        assert patch_executed.wait(timeout=2)

    producer_thread = threading.Thread(
        target=fuzzer_producer, name="fuzzer-test-producer")
    producer_thread.start()
    binradar_minimizer.run_minimizer_and_verifier(
        minimizer, verifier, str(run_dir / "minimizer.sbsv"),
        poll_interval=0.01, producer_threads=[producer_thread])
    producer_thread.join()

    assert not _verifier_result(run_dir).patches[1].verified


def test_queued_producer_failure_aborts(tmp_path, stub_runner_env):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    testcases = tmp_path / "tests"
    testcases.mkdir()
    (testcases / "tc.dat").write_bytes(b"data")
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=0.2)
    verifier = _make_verifier(tmp_path)

    exc_queue = queue.Queue()
    exc_queue.put(RuntimeError("directed failed"))
    with pytest.raises(RuntimeError, match="directed failed"):
        binradar_minimizer.run_minimizer_and_verifier(
            minimizer, verifier, str(run_dir / "minimizer.sbsv"),
            poll_interval=0.05, producer_threads=[],
            producer_exc_queue=exc_queue)
    assert "[minimizer] [done]" not in (run_dir / "minimizer.sbsv").read_text()


def test_producer_timeout_exception_remains_fatal(tmp_path, stub_runner_env):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    testcases = tmp_path / "tests"
    testcases.mkdir()
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=0.0)
    verifier = _make_verifier(tmp_path)
    exc_queue = queue.Queue()
    exc_queue.put(TimeoutError("producer timed out"))

    with pytest.raises(TimeoutError, match="producer timed out"):
        binradar_minimizer.run_minimizer_and_verifier(
            minimizer, verifier, str(run_dir / "minimizer.sbsv"),
            poll_interval=0.01, producer_threads=[],
            producer_exc_queue=exc_queue, timeout=1.0)

    assert not (run_dir / "verifier.br").exists()


def test_producer_thread_failure_propagates(tmp_path, stub_runner_env):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    d1 = tmp_path / "fuzzolic-tests"
    d1.mkdir()
    minimizer = _make_minimizer(tmp_path, [str(d1)], min_file_age=0.2)
    verifier = _make_verifier(tmp_path)
    exc_queue = queue.Queue()

    def producer():
        for i in range(3):
            time.sleep(0.1)
            _publish(d1 / f"tc_{i}.dat", f"data-{i}".encode())
        exc_queue.put(RuntimeError("fuzzer exploded"))

    thread = threading.Thread(target=producer)
    thread.start()
    with pytest.raises(RuntimeError, match="fuzzer exploded"):
        binradar_minimizer.run_minimizer_and_verifier(
            minimizer, verifier, str(run_dir / "minimizer.sbsv"),
            poll_interval=0.05, producer_threads=[thread],
            producer_exc_queue=exc_queue)
    thread.join()
    assert "[minimizer] [done]" not in (run_dir / "minimizer.sbsv").read_text()


def test_verifier_failure_cancels_minimizer_waiting_for_producer(
        tmp_path, stub_runner_env):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    testcases = tmp_path / "tests"
    testcases.mkdir()
    minimizer = _make_minimizer(tmp_path, [str(testcases)], min_file_age=0.0)
    stop = threading.Event()

    def producer():
        stop.wait(timeout=5)

    producer_thread = threading.Thread(target=producer)
    producer_thread.start()

    class FailingVerifier:
        def run_verification_streaming(self, *args, **kwargs):
            raise ValueError("verifier failed")

    start = time.monotonic()
    with pytest.raises(ValueError, match="verifier failed"):
        binradar_minimizer.run_minimizer_and_verifier(
            minimizer, FailingVerifier(), str(run_dir / "minimizer.sbsv"),
            poll_interval=0.01, producer_threads=[producer_thread])
    elapsed = time.monotonic() - start

    stop.set()
    producer_thread.join()
    assert elapsed < 1.0
    assert not any(t.name == "minimizer" and t.is_alive()
                   for t in threading.enumerate())
    assert "[minimizer] [done]" not in \
        (run_dir / "minimizer.sbsv").read_text()


def test_incremental_discovery_bounds_live_io_and_schedules_each_producer(tmp_path, monkeypatch):
    large, small = tmp_path / "large", tmp_path / "small"
    large.mkdir()
    small.mkdir()
    for index in range(600):
        (large / str(index)).write_bytes(f"large-{index}".encode())
    for index in range(3):
        (small / str(index)).write_bytes(f"small-{index}".encode())
    minimizer = _make_minimizer(tmp_path, [str(large), str(small)], min_file_age=0)
    scandir = os.scandir
    visited, opened = [], []

    class Entry:
        def __init__(self, entry):
            self.entry, self.path, self.name = entry, entry.path, entry.name

        def stat(self):
            visited.append(self.path)
            return self.entry.stat()

    class Cursor:
        def __init__(self, path):
            opened.append(path)
            self.iterator = scandir(path)

        def __next__(self):
            return Entry(next(self.iterator))

        def close(self):
            self.iterator.close()

    monkeypatch.setattr(os, "scandir", Cursor)
    try:
        minimizer.scan_testcases(producers_alive=True)
        assert len(visited) == 259
        assert {case.data for case in minimizer.pending if case.filename.startswith(str(small))} == {
            b"small-0", b"small-1", b"small-2"}
        assert len(minimizer.files) == 259
        minimizer.scan_testcases(producers_alive=True)
        assert opened.count(str(large)) == 1  # Resume, never reopen/sort the full directory.
        assert len(minimizer.files) == 515
        minimizer.scan_testcases(producers_alive=True)
        assert len(minimizer.files) == 603
        minimizer.pending.clear()
        changed = large / "0"
        changed.write_bytes(b"modified existing input")
        (small / "late").write_bytes(b"late published input")
        for _ in range(4):
            before = len(visited)
            minimizer.scan_testcases(producers_alive=True)
            assert len(visited) - before <= 512
        assert {case.data for case in minimizer.pending} == {
            b"modified existing input", b"late published input"}
    finally:
        minimizer._close_discovery()


def test_pending_fifo_does_not_starve_older_input_with_filename_order(tmp_path):
    import heapq

    minimizer = _make_minimizer(tmp_path, [])
    for filename in ("z-old", "a-new", "a-even-newer"):
        minimizer._enqueue(binradar_minimizer.TestcaseInfo(filename.encode(), filename))
    assert [heapq.heappop(minimizer.pending).filename for _ in range(3)] == [
        "z-old", "a-new", "a-even-newer"]


def test_discovery_metadata_only_changes_do_not_reread_inputs(tmp_path, monkeypatch):
    import builtins

    inputs = tmp_path / "inputs"
    inputs.mkdir()
    source = inputs / "input"
    source.write_bytes(b"same evidence")
    minimizer = _make_minimizer(tmp_path, [str(inputs)], min_file_age=0)
    minimizer.scan_testcases()
    minimizer.pending.clear()
    source.chmod(0o600)
    os.link(source, tmp_path / "linked")
    opened = builtins.open
    reads = []

    def tracked(path, *args, **kwargs):
        if Path(path) == source:
            reads.append(path)
        return opened(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", tracked)
    minimizer.scan_testcases()
    assert not reads and not minimizer.pending
    source.write_bytes(b"changed evidence")
    minimizer.scan_testcases()
    assert reads == [str(source)]
    assert [case.data for case in minimizer.pending] == [b"changed evidence"]


@pytest.mark.parametrize("target", ["original", "poc", "identity"])
@pytest.mark.parametrize("change", ["chmod", "hardlink", "touch", "replacement"])
def test_producer_identity_metadata_rechecks_content_without_veto(
        tmp_path, monkeypatch, target, change):
    from binradar import concrete_stream, native_exec

    minimizer = _make_minimizer(tmp_path, [], baseline=binradar_config.ConcreteBaseline.ORIGINAL)
    path = {"original": tmp_path / "nm.orig", "poc": tmp_path / "poc",
            "identity": tmp_path / "run/original-identity.json"}[target]
    hashed = []
    sha256 = native_exec.sha256
    monkeypatch.setattr(native_exec, "sha256", lambda source: (hashed.append(source), sha256(source))[1])

    def observe(*args, **kwargs):
        if change == "chmod":
            path.chmod(0o600)
        elif change == "hardlink":
            os.link(path, tmp_path / "metadata-link")
        elif change == "touch":
            state = path.stat()
            os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns + 1_000_000_000))
        else:
            replacement = tmp_path / "same-content"
            replacement.write_bytes(path.read_bytes())
            replacement.replace(path)
        return _probe("crash")

    monkeypatch.setattr(binradar_verifier.BinRadarQemuRunner, "from_env",
                        staticmethod(lambda workdir, env: _original_runner(workdir, observe)))
    assert minimizer.run_testcases() is False
    reader = concrete_stream.ConcreteReader(tmp_path / "run")
    assert [row["id"] for row in reader.poll()] == [0]
    assert reader.closed and not reader.boundary["invalidated"]
    assert hashed == ([path] if target != "identity" and change in ("touch", "replacement") else [])


def test_incremental_discovery_final_sweep_drains_young_and_unseen_inputs(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    for index in range(300):
        (inputs / str(index)).write_bytes(str(index).encode())
    minimizer = _make_minimizer(tmp_path, [str(inputs)], min_file_age=60)
    minimizer.scan_testcases(producers_alive=True)
    assert not minimizer.pending
    minimizer.scan_testcases(producers_alive=False)
    assert {case.data for case in minimizer.pending} == {str(index).encode() for index in range(300)}
    assert not minimizer._discovery


def _stub_executor(tmp_path):
    executor = binradar.BinRadarExecutor.__new__(binradar.BinRadarExecutor)
    executor.workdir = str(tmp_path)
    executor.outdir = str(tmp_path / "out")
    executor.timeout = 10
    executor.binary = "nm"
    executor.poc_input = "poc"
    executor.test_cmd = "-l @@"
    executor.patch_loc = "0x1000"
    executor.total_patches = 1
    executor.brpatched_total_patches = 1
    executor.filter_total_patches = 1
    executor.fuzzy = False
    executor.reverse_directed = False
    executor.disable_binradar = True
    executor.feedback_mode = False
    executor.less_strict = False
    executor.symbolic_mutation_mode = "off"
    executor.symbolic_schedule = "existing"
    executor.mutation_portfolio = "replacement"
    executor.representative_budget = 0
    executor.symbolic_budgets = binradar_config.SymbolicBudgets(
        max_work=binradar_config.SYMBOLIC_MAX_WORK_DEFAULT,
        max_bytes=binradar_config.SYMBOLIC_MAX_BYTES_DEFAULT,
        deadline_ms=binradar_config.SYMBOLIC_DEADLINE_MS_DEFAULT)
    executor.forkserver_child_timeout = 900
    executor.invocation = "test"
    executor.requested_candidate_scope = "top-30"
    executor.candidate_scope_status = "top-30"
    executor.candidate_scope_reason = "requested top-30"
    executor.config = {}
    executor.artifacts = binradar.binradar_artifacts.ArtifactSet(
        str(tmp_path), "nm", "", 0, 1)
    executor._worker_environment = lambda: {
        "BINRADAR_OUTDIR": executor.outdir,
        "BINRADAR_TIMEOUT": str(executor.timeout),
        "BINARY": executor.binary,
        "POC_INPUT": executor.poc_input,
        "TEST_CMD": executor.test_cmd,
        "PATCH_LOC": executor.patch_loc,
        "TOTAL_PATCHES": str(executor.total_patches),
    }
    executor.progress_filename = str(tmp_path / "out" / "progress.sbsv")
    executor.previous_progress = None
    executor.start_time = time.time()
    executor.probe_result = _probe()
    executor.filter_result = [1]
    executor.run_id = -1
    executor.run_prefix = ""
    executor.run_dir = ""
    return executor


def test_fuzzer_paths_do_not_create_output_directory(tmp_path):
    outdir = tmp_path / "not-created"

    paths = binradar_fuzzer.AFLppFuzzer.testcase_dirs_for_outdir(str(outdir))

    assert paths == [str(outdir / "default" / "queue"),
                     str(outdir / "default" / "crashes")]
    assert not outdir.exists()


def test_prepare_fuzzer_output_removes_stale_cases(tmp_path):
    executor = _stub_executor(tmp_path)
    executor.run_dir = str(tmp_path / "run")
    stale = Path(executor.fuzzer_outdir()) / "default" / "queue" / "stale"
    stale.parent.mkdir(parents=True)
    stale.write_bytes(b"stale")

    executor.prepare_fuzzer_output()

    assert Path(executor.fuzzer_outdir()).is_dir()
    assert not stale.exists()
    assert executor._fuzzer_output_prepared is True


def test_run_fuzzer_rejects_unexpected_exit(tmp_path, monkeypatch):
    executor = _stub_executor(tmp_path)
    executor.run_dir = str(tmp_path / "run")
    Path(executor.run_dir).mkdir()
    executor.check_requirements = lambda **kwargs: None
    executor._worker_environment = lambda: {}
    progress = []
    executor.save_progress = progress.append
    # pid must exist for the process-group registry (2**30 is not a live pid;
    # getpgid fails and the fallback records it unchanged).
    process = SimpleNamespace(
        pid=2 ** 30, returncode=0,
        communicate=lambda timeout=None: (b"", b""))
    fake = SimpleNamespace(
        process=process,
        start=lambda: process,
        wait=lambda timeout: binradar_utils.ExecutionResult(
            True, 7, "", ""))
    monkeypatch.setattr(
        binradar_fuzzer.AFLppFuzzer, "from_env",
        staticmethod(lambda workdir, outdir, config: fake))

    with pytest.raises(RuntimeError, match="status 7"):
        executor.run_fuzzer()

    assert not any("[fuzzer] [done]" in row for row in progress)
    assert not binradar_runtime.PROCESS_REGISTRY.contains(process)


def test_run_fuzzer_accepts_configured_timeout(tmp_path, monkeypatch):
    executor = _stub_executor(tmp_path)
    executor.run_dir = str(tmp_path / "run")
    Path(executor.run_dir).mkdir()
    executor.check_requirements = lambda **kwargs: None
    executor._worker_environment = lambda: {}
    progress = []
    executor.save_progress = progress.append
    process = SimpleNamespace(
        pid=2 ** 30, returncode=0,
        communicate=lambda timeout=None: (b"", b""))
    fake = SimpleNamespace(
        process=process,
        start=lambda: process,
        wait=lambda timeout: binradar_utils.ExecutionResult(
            False, -15, "", "", timed_out=True))
    monkeypatch.setattr(
        binradar_fuzzer.AFLppFuzzer, "from_env",
        staticmethod(lambda workdir, outdir, config: fake))

    executor.run_fuzzer()

    assert any(f"[fuzzer] [{binradar_utils.WALL_TIME_REACHED}]" in row
               for row in progress)
    assert any("[fuzzer] [done]" in row for row in progress)
    assert not binradar_runtime.PROCESS_REGISTRY.contains(process)


def test_solver_wait_rejects_nonzero_exit():
    solver = binradar_runtime.SolverExecutor.__new__(
        binradar_runtime.SolverExecutor)
    solver.mode = "test"
    solver.deadline = binradar_runtime.Deadline.from_timeout(1)
    solver.process = subprocess.Popen(["sh", "-c", "exit 7"])

    _, succeeded = solver.wait()

    assert succeeded is False
    assert solver.timed_out is False
    assert solver.process.returncode == 7


def test_solver_wait_stops_at_deadline():
    solver = binradar_runtime.SolverExecutor.__new__(
        binradar_runtime.SolverExecutor)
    solver.mode = "test"
    solver.deadline = binradar_runtime.Deadline.from_timeout(0.05)
    solver.registry = binradar_runtime.ProcessRegistry()
    solver.process = subprocess.Popen([
        sys.executable, "-c",
        "import signal, sys, time; signal.signal(signal.SIGUSR2, lambda *_: sys.exit(0)); time.sleep(60)",
    ], start_new_session=True)
    solver.pgid = solver.registry.register(solver.process)

    try:
        started = time.monotonic()
        _, succeeded = solver.wait()

        assert succeeded is False
        assert solver.timed_out is True
        assert time.monotonic() - started < 1.0
    finally:
        if solver.process.poll() is None:
            solver.process.kill()
            solver.process.wait(timeout=2)
        solver.registry.unregister(solver.process)


@pytest.mark.parametrize("method_name, mode", [
    ("run_fuzzolic", "fuzzolic"),
    ("run_directed", "directed"),
])
def test_concolic_solver_deadline_is_graceful(
        tmp_path, monkeypatch, method_name, mode):
    executor = _stub_executor(tmp_path)
    executor.run_dir = str(tmp_path / "run")
    Path(executor.run_dir).mkdir()
    executor.check_requirements = lambda **kwargs: None
    executor._phase_environment = lambda phase, run_dir: {}
    progress = []
    executor.save_progress = progress.append

    class FakeShm:
        def __init__(self, env, identity=""):
            del env, identity

        def assign_random_keys(self):
            pass

        def cleanup(self):
            pass

    solvers = []

    class FakeSolver:
        def __init__(self, *args, deadline, **kwargs):
            self.deadline = deadline
            self.timed_out = True
            self.process = SimpleNamespace(returncode=1)
            solvers.append(self)

        def start(self):
            pass

        def create_inputs(self):
            pass

        def wait(self):
            return 5, False

        def stop(self):
            pass

    class FakeTracer:
        def __init__(self, *args, deadline, **kwargs):
            self.deadline = deadline
            self.run_result = None

        def start(self):
            pass

        def run(self):
            return binradar_runtime.RunSummary(
                elapsed_ms=3, success=True, attempt=1, representative_runs=1,
                remaining_plans=0,
                attempt_result=binradar_runtime.AttemptResult.COMPLETED,
                stop_reason=binradar_runtime.StopReason.EXHAUSTED)

        def stop(self):
            pass

        def phase_deadline_reached(self):
            return False

    monkeypatch.setattr(binradar_runtime, "SharedMemoryManager", FakeShm)
    monkeypatch.setattr(binradar_runtime, "SolverExecutor", FakeSolver)
    monkeypatch.setattr(binradar_runtime, "TracerExecutor", FakeTracer)

    getattr(executor, method_name)()

    remaining = solvers[0].deadline.remaining()
    assert remaining is not None and 0 < remaining <= executor.timeout
    assert any(f"[{mode}] [{binradar_utils.WALL_TIME_REACHED}]" in row
               for row in progress)
    assert any(f"[{mode}] [done]" in row for row in progress)


def test_concolic_non_timeout_solver_exit_is_failure(tmp_path, monkeypatch):
    executor = _stub_executor(tmp_path)
    executor.run_dir = str(tmp_path / "run")
    Path(executor.run_dir).mkdir()
    executor.check_requirements = lambda **kwargs: None
    executor._phase_environment = lambda phase, run_dir: {}
    executor.save_progress = lambda row: None

    class FakeShm:
        def __init__(self, env, identity=""):
            del env, identity

        def assign_random_keys(self):
            pass

        def cleanup(self):
            pass

    class FakeSolver:
        def __init__(self, *args, deadline, **kwargs):
            self.deadline = deadline
            self.timed_out = False
            self.process = SimpleNamespace(returncode=7)

        def start(self):
            pass

        def create_inputs(self):
            pass

        def wait(self):
            return 5, False

        def stop(self):
            pass

    class FakeTracer:
        def __init__(self, *args, deadline, **kwargs):
            self.deadline = deadline
            self.run_result = None

        def start(self):
            pass

        def run(self):
            return binradar_runtime.RunSummary(
                elapsed_ms=3, success=True, attempt=1, representative_runs=1,
                remaining_plans=0,
                attempt_result=binradar_runtime.AttemptResult.COMPLETED,
                stop_reason=binradar_runtime.StopReason.EXHAUSTED)

        def stop(self):
            pass

        def phase_deadline_reached(self):
            return False

    monkeypatch.setattr(binradar_runtime, "SharedMemoryManager", FakeShm)
    monkeypatch.setattr(binradar_runtime, "SolverExecutor", FakeSolver)
    monkeypatch.setattr(binradar_runtime, "TracerExecutor", FakeTracer)

    with pytest.raises(RuntimeError, match="Directed solver exited with status 7"):
        executor.run_directed()


def test_run_multithreaded_starts_minimizer_while_producers_run(
        tmp_path, stub_runner_env, monkeypatch):
    """The minimizer must process producer testcases while fuzzolic is still
    running instead of waiting for it to finish."""

    # Keep the file-age guard short so the test does not need 10s.
    real_minimizer = binradar_minimizer.BinRadarMinimizer

    class FastMinimizer(real_minimizer):
        def __init__(self, *args, **kwargs):
            kwargs["min_file_age"] = 0.2
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(binradar_minimizer, "BinRadarMinimizer", FastMinimizer)
    fuzzer_queue = tmp_path / "fuzzer-out" / "default" / "queue"
    monkeypatch.setattr(
        binradar_fuzzer.AFLppFuzzer, "from_env",
        staticmethod(lambda workdir, outdir, config: SimpleNamespace(
            get_testcase_dirs=lambda: [str(fuzzer_queue)])))

    executor = _stub_executor(tmp_path)
    events = []
    executor.run_probe = lambda: None
    executor.check_requirements = lambda **kwargs: None
    executor.run_directed = lambda: None
    executor.run_fuzzer = lambda: None
    executor.run_final = lambda: events.append("final")
    executor.done = lambda: events.append("done")
    calls_by_patch = {"0": [], "1": []}
    execute = stub_runner_env.test_with_patched

    def record_execution(patch_id, testcase, verbose=False):
        calls_by_patch[patch_id].append((testcase, time.time()))
        return execute(patch_id, testcase, verbose)

    stub_runner_env.test_with_patched = record_execution

    def run_fuzzolic():
        fuzz_tests = Path(executor.run_dir) / "fuzzolic-tests"
        fuzz_tests.mkdir(parents=True, exist_ok=True)
        for i in range(10):
            time.sleep(0.3)
            _publish(fuzz_tests / f"tc_{i}.dat", f"data-{i}".encode())
        events.append(("fuzzolic_done", time.time()))

    executor.run_fuzzolic = run_fuzzolic

    binradar.BinRadarExecutor.run_multithreaded(executor)

    minimizer_calls = calls_by_patch["0"]
    verifier_calls = calls_by_patch["1"]
    assert len(minimizer_calls) == 10
    assert len(verifier_calls) == 10
    fuzzolic_done_time = next(t for name, t in events if name == "fuzzolic_done")
    # The first testcase was already minimized while fuzzolic was running.
    assert minimizer_calls[0][1] < fuzzolic_done_time
    assert len(os.listdir(Path(executor.run_dir) / "minimized")) == 10
    assert "[minimizer] [done]" in \
        (Path(executor.run_dir) / "minimizer.sbsv").read_text()
    assert _verifier_result(Path(executor.run_dir)).patches[1].verified
    assert "final" in events and "done" in events