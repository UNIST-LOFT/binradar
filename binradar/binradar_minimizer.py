#!/usr/bin/env python3

import os
import tempfile
import shutil
import hashlib
import json
from pathlib import Path
import shlex
import heapq
import time
from contextlib import ExitStack
import threading
import queue
import fcntl

from typing import List, Dict, Set, Tuple, Optional, Sequence

from . import binradar_utils, logger
from . import binradar_verifier
from . import binradar_config
from .binradar_feedback_capture import CaptureJournal
from .binradar_input_features import BaselineFeatureCollector
from .binradar_input_schedule import InputScore, NoveltyScorer
from .native_exec import safe_input_suffix
from .concrete_stream import (
    ConcreteError, ConcreteWriter, _validate_original_observation, _writer_lock,
)


class TestcaseInfo:
    """One immutable input snapshot, owned by the queue until processing."""

    __slots__ = ("data", "filename", "representative", "discovery_sequence", "hash")

    def __init__(self, data: bytes, filename: str, *, representative: bool = False):
        self.data = data
        self.filename = filename
        self.representative = representative
        self.discovery_sequence = 0
        self.hash = hashlib.sha256(data).hexdigest()

    def __lt__(self, other):
        # The identity-bound representative is observed before producer
        # inputs so a deadline cannot defer the one snapshot selection needs.
        return ((not self.representative, self.discovery_sequence)
                < (not other.representative, other.discovery_sequence))
    


class _MinimizerCancelled(Exception):
    """Internal cooperative-cancellation signal for verifier failures."""


class _MinimizerTimeout(TimeoutError):
    """The minimizer's own wall-clock evidence budget was exhausted."""


class BinRadarMinimizer:
    work_dir: str
    run_dir: str
    probe_result: binradar_verifier.BinRadarProbeResult
    minimized_dir: str
    testcases_dirs: List[str]
    files: Dict[str, Tuple[int, int, int, int]]
    seen_hashes: Set[str]
    pending: List[TestcaseInfo]
    min_file_age: float
    config: Dict[str, str]
    log_file: str
    start_time: float
    def __init__(self, work_dir: str, run_dir: str, probe_result: binradar_verifier.BinRadarProbeResult, testcases_dirs: List[str], config: Dict[str, str],
                 min_file_age: float = 10.0, *,
                 patches: Optional[Sequence[int]] = None,
                 baseline: binradar_config.ConcreteBaseline = binradar_config.ConcreteBaseline.PATCHED):
        self.baseline = binradar_config.ConcreteBaseline(baseline)
        self.input_schedule = binradar_config.resolve_concrete_input_schedule(None, config)
        self.feedback_mode = config.get("BINRADAR_FEEDBACK_MODE", "0") == "1"
        if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
            binradar_config.validate_original_baseline(
                self.input_schedule, self.feedback_mode)
        if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
            self.patches = []
        elif patches is not None:
            self.patches = list(patches)
        else:
            self.patches = list(range(1, int(config.get("TOTAL_PATCHES", "0")) + 1))
        self._candidate_digest = binradar_verifier.concrete_candidate_digest(self.patches)
        self._collector: Optional[BaselineFeatureCollector] = None
        self._scorer: Optional[NoveltyScorer] = None
        self._capture_journal: Optional[CaptureJournal] = None
        self.work_dir = work_dir
        self.run_dir = run_dir
        self.minimized_dir = os.path.join(run_dir, "minimized")
        self.testcases_dirs = testcases_dirs
        self.files = {}
        self._discovery = {}
        self.seen_hashes = set()
        self.pending = list()
        self.min_file_age = min_file_age
        self.config = config
        self.probe_result = probe_result
        if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
            # Selection requires the representative's exact bytes, but producer
            # queues are mutable (AFL trims in place). Snapshot it now and
            # enqueue it independently of discovery, which cannot see input/poc.
            poc = Path(work_dir) / config["POC_INPUT"]
            if poc.is_symlink() or not poc.is_file():
                raise RuntimeError(
                    f"original-only identity requires a regular file: {poc}")
            representative = TestcaseInfo(poc.read_bytes(), str(poc), representative=True)
            self.representative_hash = representative.hash
            self._enqueue(representative)
        self.start_time = time.time()
        self._concrete_stream = None
        self.concrete_started_at = float(config.get("BINRADAR_CONCRETE_STARTED_AT", self.start_time))
        self.planning_started_at = float(config.get(
            "BINRADAR_CONCRETE_PLANNING_STARTED_AT", self.concrete_started_at))
        self.log_file = os.path.join(run_dir, "minimizer.sbsv")
        # Original evidence is replaced only inside the run's ownership scope.
        # A constructed worker owns no FD and cannot erase an active producer.
        if self.baseline is not binradar_config.ConcreteBaseline.ORIGINAL:
            self._prepare_outputs()

    def _prepare_outputs(self) -> None:
        if os.path.exists(self.minimized_dir):
            shutil.rmtree(self.minimized_dir)
        os.makedirs(self.minimized_dir, exist_ok=True)
        if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
            (Path(self.run_dir) / "concrete-watermark.json").unlink(missing_ok=True)
        with open(self.log_file, "w", encoding="utf-8") as stream:
            if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
                stream.write("[minimizer] [baseline] [version 1] [baseline original]\n")

    def log(self, msg: str):
        elapsed = int((time.time() - self.start_time) * 1000)
        ts = time.strftime("%Y-%m-%d %H:%M:%S") + f",{int(time.time() * 1000) % 1000:03d}"
        line = f"{ts} - {msg} [time {elapsed}]\n"
        with open(self.log_file, "a", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.write(line)
            f.flush()
            fcntl.flock(f, fcntl.LOCK_UN)
        if self._concrete_stream is not None and self._concrete_stream.terminal_reason is None:
            self._concrete_stream.append(line.encode("utf-8"))

    def load_testcases(self):
        """One-shot discovery: scan every testcase dir once (standalone runs
        where the producers have already finished)."""
        self.scan_testcases(producers_alive=False)

    def scan_testcases(self, producers_alive: bool = False):
        """Incrementally discover new and modified published producer inputs.

        Live rounds visit at most 256 entries per producer, retaining scandir
        cursors instead of allocating/sorting/statting the entire corpus every
        second. Every directory gets a turn, and repeated sweeps also discover
        in-place modifications and files deferred by the age guard. A final
        standalone scan drains a fresh complete sweep without the age guard.
        """
        if not producers_alive:
            self._close_discovery()
        for testcases_dir in self.testcases_dirs:
            iterator = self._discovery.get(testcases_dir)
            if iterator is None:
                try:
                    iterator = os.scandir(testcases_dir)
                except FileNotFoundError:
                    # Producers may not have created their output directory yet.
                    continue
                self._discovery[testcases_dir] = iterator
            remaining = 256 if producers_alive else None
            while remaining is None or remaining > 0:
                try:
                    entry = next(iterator)
                except StopIteration:
                    iterator.close()
                    del self._discovery[testcases_dir]
                    break
                if remaining is not None:
                    remaining -= 1
                testcase_file = entry.path
                if (entry.name.startswith(".") or entry.name.endswith(".binradar-part")
                        or entry.name == "README.txt"):
                    continue
                try:
                    path_stat = entry.stat()
                    if self.files.get(testcase_file) == self._file_version(path_stat):
                        continue
                    if producers_alive and time.time() - path_stat.st_mtime < self.min_file_age:
                        continue
                    with open(testcase_file, "rb") as f:
                        data = f.read()
                        opened_version = self._file_version(os.fstat(f.fileno()))
                except OSError:
                    if producers_alive:
                        continue
                    raise
                # Bind the opened version, so a replacement racing open is
                # reconsidered on a subsequent sweep rather than lost.
                self.files[testcase_file] = opened_version
                self._enqueue(TestcaseInfo(data, testcase_file))

    def _close_discovery(self) -> None:
        for iterator in self._discovery.values():
            iterator.close()
        self._discovery.clear()

    def _enqueue(self, testcase: TestcaseInfo) -> None:
        if testcase.hash not in self.seen_hashes:
            testcase.discovery_sequence = len(self.seen_hashes)
            self.seen_hashes.add(testcase.hash)
            heapq.heappush(self.pending, testcase)

    @staticmethod
    def _file_version(stat: os.stat_result) -> Tuple[int, int, int, int]:
        return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)

    def run_testcases(self,
                      producer_threads: Optional[List[threading.Thread]] = None,
                      producer_exc_queue: Optional["queue.Queue[BaseException]"] = None,
                      poll_interval: float = 0.2,
                      scan_interval: float = 1.0,
                      cancel_event: Optional[threading.Event] = None,
                      timeout: Optional[float] = None, *,
                      writer_lock=None) -> bool:
        """Run the discovered testcases and log one row per kept testcase.

        With ``producer_threads`` (streaming mode), testcases are discovered
        while the producers still run: each round rescans the testcase dirs,
        processes whatever is new, and polls until every producer thread has
        ended; a final scan without the file-age guard then picks up
        everything written before the producers exited. A failure queued in
        ``producer_exc_queue`` is re-raised so the minimizer aborts instead
        of silently verifying a truncated testcase set. Without producers,
        all queued testcases are processed once (previous behavior).
        ``timeout`` is the total wall-clock budget for this minimizer run;
        non-positive values disable the deadline. Reaching the deadline is a
        graceful evidence cutoff: a ``[minimizer] [stopped]`` marker replaces
        the complete-run ``[minimizer] [done]`` marker and ``True`` is
        returned.
        """
        with ExitStack() as ownership:
            if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
                if writer_lock is None:
                    ownership.enter_context(_writer_lock(Path(self.run_dir)))
                self._prepare_outputs()
            failure = None
            try:
                return self._run_testcases(
                    producer_threads, producer_exc_queue, poll_interval, scan_interval,
                    cancel_event, timeout)
            except BaseException as error:
                failure = error
                stream = self._concrete_stream
                if stream is not None and not stream.invalidated:
                    # Validate even failed executions, but cleanup must never
                    # replace the producer's exception or its traceback.
                    try:
                        self._check_original_identity(self._original_runner, final=True)
                    except BaseException as cleanup_error:
                        logger.warning(f"Concrete identity validation: {cleanup_error}")
                    if not stream.invalidated:
                        reason = ("cancelled" if isinstance(error, (
                            _MinimizerCancelled, KeyboardInterrupt, SystemExit)) else "failed")
                        try:
                            stream.close(reason)
                        except BaseException as cleanup_error:
                            logger.warning(f"Concrete failure publication: {cleanup_error}")
                raise
            finally:
                self._close_discovery()
                if self._concrete_stream is not None:
                    try:
                        self._concrete_stream._stop_publisher()
                    except BaseException as cleanup_error:
                        if failure is None:
                            raise
                        logger.warning(f"Concrete publisher cleanup: {cleanup_error}")

    def _run_testcases(self, producer_threads, producer_exc_queue, poll_interval,
                       scan_interval, cancel_event, timeout) -> bool:
        runner = binradar_verifier.BinRadarQemuRunner.from_env(self.work_dir, self.config)
        if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
            self._original_runner = runner
            self._record_original_identity(runner)
            if self.representative_hash != self._original_execution_identity["poc"]["sha256"]:
                self._concrete_stream.close("failed", invalidated=True)
                raise RuntimeError(
                    "original-only representative bytes changed before observation")
        deadline = (time.monotonic() + timeout
                    if timeout is not None and timeout > 0 else None)
        id = 0
        last_scan = float("-inf")
        final_scan = False
        try:
            with ExitStack() as resources:
                self._raise_if_cancelled(cancel_event)
                self._raise_if_timed_out(deadline)
                if self.input_schedule == "novelty" or self.feedback_mode:
                    self._collector = resources.enter_context(
                        BaselineFeatureCollector(
                            runner, self.patches,
                            coverage_enabled=self.input_schedule == "novelty"))
                    if self.feedback_mode:
                        self._capture_journal = CaptureJournal(
                            self.run_dir, "baseline", workdir=self.work_dir,
                            candidates=self.patches,
                            context=dict(self._collector.metadata,
                                         descriptor_digest=self._collector.descriptor_digest,
                                         input_schedule=self.input_schedule))
                if self.input_schedule == "novelty":
                    namespace = self._candidate_digest + ":" + self._collector.descriptor_digest
                    self._scorer = resources.enter_context(
                        NoveltyScorer(self._collector.predicates, namespace))
                    context = dict(self._collector.metadata,
                                   descriptor_digest=self._collector.descriptor_digest,
                                   backend=self._scorer.backend)
                    self._raise_if_timed_out(deadline)
                    self.log(binradar_verifier.concrete_schedule_header(self.patches, context))
                tmpdir = resources.enter_context(tempfile.TemporaryDirectory(dir=self.run_dir))
                # Producer names describe queue entries, not the subject's file format.
                suffix = safe_input_suffix(self.config.get("POC_INPUT"))
                current_testcase = os.path.join(tmpdir, f".cur_input{suffix}")
                while True:
                    if self._concrete_stream is not None:
                        self._concrete_stream.tick()
                    self._raise_if_cancelled(cancel_event)
                    self._raise_if_timed_out(deadline)
                    self._raise_producer_failure(producer_exc_queue)
                    producers_alive = (producer_threads is not None
                                       and any(t.is_alive() for t in producer_threads))
                    now = time.monotonic()
                    if not final_scan and (not producers_alive or now - last_scan >= scan_interval):
                        self.scan_testcases(producers_alive=producers_alive)
                        last_scan = now
                        final_scan = not producers_alive
                    if self.pending:
                        id = self._process_pending(
                            runner, id, current_testcase, producer_exc_queue,
                            cancel_event, deadline)
                        continue
                    if final_scan:
                        self._raise_producer_failure(producer_exc_queue)
                        break
                    time.sleep(poll_interval)
                if self._scorer is not None:
                    counts = self._scorer.counts
                    self.log(f"[minimizer] [schedule-history] "
                             f"[patch-outcomes {counts['patch_outcomes']}] "
                             f"[patch-signatures {counts['patch_signatures']}] "
                             f"[edges {counts['edges']}]")
        except _MinimizerTimeout:
            if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
                self._check_original_identity(runner, final=True)
            if self._capture_journal is not None:
                self._capture_journal.finish(binradar_utils.WALL_TIME_REACHED)
            self.log(f"[minimizer] [stopped] "
                     f"[reason {binradar_utils.WALL_TIME_REACHED}]")
            if self._concrete_stream is not None:
                self._concrete_stream.close("wall-time-reached")
            return True
        except _MinimizerCancelled:
            if self._capture_journal is not None:
                self._capture_journal.finish("cancelled")
            raise
        except BaseException:
            if self._capture_journal is not None:
                self._capture_journal.finish("failed")
            raise
        finally:
            self._collector = None
            self._scorer = None
        if self._capture_journal is not None:
            self._capture_journal.finish("done")
        if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
            self._check_original_identity(runner, final=True)
        self.log("[minimizer] [done]")
        if self._concrete_stream is not None:
            self._concrete_stream.close("done")
        return False

    @staticmethod
    def _raise_if_cancelled(
            cancel_event: Optional[threading.Event]) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise _MinimizerCancelled()

    @staticmethod
    def _raise_if_timed_out(deadline: Optional[float]) -> None:
        if deadline is not None and time.monotonic() >= deadline:
            raise _MinimizerTimeout("Minimizer phase timed out")

    @staticmethod
    def _raise_producer_failure(
            producer_exc_queue: Optional["queue.Queue[BaseException]"]) -> None:
        if producer_exc_queue is None:
            return
        try:
            exc = producer_exc_queue.get_nowait()
        except queue.Empty:
            return
        raise exc

    def _process_pending(
            self, runner, id: int, current_testcase: str,
            producer_exc_queue: Optional["queue.Queue[BaseException]"] = None,
            cancel_event: Optional[threading.Event] = None,
            deadline: Optional[float] = None) -> int:
        """Process one snapshot, then return to discovery and deadline checks."""
        def check() -> None:
            self._raise_if_cancelled(cancel_event)
            self._raise_if_timed_out(deadline)
            self._raise_producer_failure(producer_exc_queue)

        check()
        testcase = heapq.heappop(self.pending)
        self.log(f"[testcase] [try] [id {id}] / {len(self.seen_hashes)}: [file {testcase.filename}]")
        with open(current_testcase, "wb") as stream:
            stream.write(testcase.data)
        if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
            return self._process_original(runner, testcase, id, current_testcase, check)
        return self._process_patched(runner, testcase, id, current_testcase, check)

    def _save_testcase(self, testcase: TestcaseInfo, id: int) -> str:
        save_file = f"{id}_{os.path.basename(testcase.filename)}"
        with open(os.path.join(self.minimized_dir, save_file), "wb") as stream:
            stream.write(testcase.data)
        return save_file

    def _original_identity(self, runner) -> dict:
        original = Path(runner.original_binary())
        poc = Path(self.work_dir) / self.config["POC_INPUT"]
        for path in (original, poc):
            if path.is_symlink() or not path.is_file():
                raise RuntimeError(f"original-only identity requires a regular file: {path}")
        def digest(path):
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            return digest.hexdigest()
        return {"schema_version": 1, "kind": "original-only-minimizer",
                "binary": runner.binary, "original_sha256": digest(original),
                "invocation": shlex.split(runner.test_cmd),
                "patch_location": f"0x{int(runner.patch_loc, 16):x}",
                "poc": {"path": str(Path(self.config["POC_INPUT"])),
                        "sha256": digest(poc)}}

    def _record_original_identity(self, runner) -> None:
        # Read the runner, not a caller's claimed artifact hash or invocation.
        self._original_execution_identity = self._original_identity(runner)
        self._original_execution_settings = (runner.binary, runner.test_cmd, runner.patch_loc,
                                             self.config["POC_INPUT"])
        self._original_execution_files = {
            path: self._identity_file_version(path) for path in (
                Path(runner.original_binary()), Path(self.work_dir) / self.config["POC_INPUT"])}
        path = Path(self.run_dir) / "original-identity.json"
        temporary = path.with_suffix(".json.tmp")
        try:
            with temporary.open("w") as stream:
                json.dump(self._original_execution_identity, stream, sort_keys=True)
                stream.write("\n")
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
        self._original_execution_files[path] = self._identity_file_version(path)
        self._original_identity_path = path
        self._original_execution_digests = {
            Path(runner.original_binary()): self._original_execution_identity["original_sha256"],
            Path(self.work_dir) / self.config["POC_INPUT"]: self._original_execution_identity["poc"]["sha256"]}
        execution = None
        # Stub runners and deliberately replaced execution methods are the
        # controlled test seam; native runs must identify their real engine.
        if (isinstance(runner, binradar_verifier.BinRadarQemuRunner)
                and getattr(runner.test_with_original, "__func__", None)
                is binradar_verifier.BinRadarQemuRunner.test_with_original):
            from . import paths
            from .native_exec import cached_sha256
            engine, runtime = Path(paths.QASAN_QEMU_BIN).resolve(), paths.qasan_library().resolve()
            for native in (engine, runtime):
                if not native.is_file():
                    raise RuntimeError(f"original-only concrete engine is unavailable: {native}")
                self._original_execution_files[native] = self._identity_file_version(native)
            environment = runner.get_env_for_exec("0", binary=runner.original_binary())
            execution = {"schema_version": 1, "oracle": binradar_verifier.CONCRETE_ORACLE,
                         "engine": {"path": str(engine), "sha256": cached_sha256(engine)},
                         "runtime": {"path": str(runtime), "sha256": cached_sha256(runtime)},
                         "settings": {"engine_path": str(engine), "runtime_path": str(runtime),
                                      "timeout": runner.exec_timeout, "memory_mb": runner.limits.memory,
                                      "environment": self._native_environment(environment)}}
            self._original_execution_digests.update({engine: execution["engine"]["sha256"],
                                                      runtime: execution["runtime"]["sha256"]})
            self._original_native_stability = self._native_stability(runner)
        self._original_native_execution = execution
        self._concrete_stream = ConcreteWriter(
            Path(self.run_dir), self._original_execution_identity,
            started_at=self.concrete_started_at, planning_started_at=self.planning_started_at,
            execution=execution, check_identity=lambda: self._check_original_identity(runner))
        self._concrete_stream._start_publisher()

    @staticmethod
    def _identity_file_version(path: Path) -> tuple:
        stat = path.stat()
        return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns

    @staticmethod
    def _native_environment(environment) -> dict:
        return {key: value for key, value in environment.items()
                if key.startswith(("AFL_", "QEMU_", "QASAN_", "ASAN_", "LD_"))}

    @classmethod
    def _native_stability(cls, runner) -> tuple:
        from . import paths
        # No environment copy, path resolution or runtime discovery on the
        # publication path. Artifacts were bound once and are checked by stat.
        return (paths.QASAN_QEMU_BIN, runner.exec_timeout, runner.limits.memory,
                cls._native_environment(os.environ))

    def _check_original_identity(self, runner, *, final: bool = False) -> None:
        from .native_exec import sha256

        try:
            changed = (
                (runner.binary, runner.test_cmd, runner.patch_loc, self.config["POC_INPUT"])
                != self._original_execution_settings
                or (self._original_native_execution is not None
                    and self._native_stability(runner) != self._original_native_stability))
            for path, version in self._original_execution_files.items():
                if changed:
                    break
                current = self._identity_file_version(path)
                if path.is_symlink():
                    changed = True
                elif current != version:
                    if path == self._original_identity_path:
                        changed = json.loads(path.read_text()) != self._original_execution_identity
                    else:
                        changed = sha256(path) != self._original_execution_digests[path]
                    if not changed:
                        self._original_execution_files[path] = current
            if final and not changed:
                changed = (self._original_identity(runner) != self._original_execution_identity
                           or json.loads(self._original_identity_path.read_text())
                           != self._original_execution_identity)
        except (OSError, ValueError, KeyError, RuntimeError):
            changed = True
        if changed:
            if self._concrete_stream is not None:
                self._concrete_stream.close("failed", invalidated=True)
            raise RuntimeError("original-only execution identity changed during minimization")

    def _process_original(self, runner, testcase: TestcaseInfo, id: int,
                          current_testcase: str, check) -> int:
        run_res = runner.test_with_original(current_testcase, verbose=False)
        check()
        if testcase.representative and (run_res is None or not run_res.patch_hit()):
            # Keep the legacy collector useful, but it cannot supply a stream
            # whose first admitted case is the identity-bound representative.
            self._concrete_stream.unavailable("missing-representative")
        if run_res is None:
            self.log(f"Failed {testcase.filename} with error.")
            return id
        if not run_res.patch_hit():
            self.log(f"[testcase] [skip] [id {id}] [file {testcase.filename}] {run_res.serialize()}")
            return id
        try:
            _validate_original_observation({
                "version": run_res._probe_serialization_version,
                "concrete-oracle": run_res.concrete_oracle,
                "patch-loc": run_res.patch_loc, "patch-hit": run_res.patch_hit_cnt,
                "exit": run_res.exit_info, "fault-addr": run_res.fault_addr,
                "concrete-fault-valid": run_res.concrete_fault_valid,
                "concrete-fault-source": run_res.concrete_fault_source,
                "raw-fault-addr": run_res.raw_fault_addr,
            }, int(runner.patch_loc, 16))
        except ConcreteError as error:
            if testcase.representative:
                self._concrete_stream.unavailable("unusable-representative")
            else:
                self.log(f"[testcase] [skip] [id {id}] [file {testcase.filename}] "
                         f"[reason unavailable-observation] [detail {error}] {run_res.serialize()}")
                return id
        if testcase.representative and run_res.exit_info != "crash":
            self._concrete_stream.unavailable("unusable-representative")
        save_file = self._save_testcase(testcase, id)
        self.log(f"[testcase] [original-result] [id {id}] [file {save_file}] "
                 f"[input-sha256 {testcase.hash}] {run_res.serialize()}")
        if self._concrete_stream.terminal_reason is None:
            self._concrete_stream.commit(testcase.hash)
        return id + 1

    def _process_patched(self, runner, testcase: TestcaseInfo, id: int,
                         current_testcase: str, check) -> int:
        features = None
        if self._collector is not None:
            features = self._collector.run(current_testcase)
            run_res, patch_res = features.probe, features.patch
        else:
            run_res, patch_res = runner.test_with_patched("0", current_testcase, verbose=False)
        check()
        if run_res is None:
            self.log(f"Failed {testcase.filename} with error.")
            return id
        if not run_res.patch_hit():
            self.log(f"[testcase] [skip] [id {id}] [file {testcase.filename}] {run_res.serialize()}")
            return id
        if patch_res is None:
            self.log(f"Failed to run patched binary for {testcase.filename}.")
            return id
        score_suffix = ""
        if self._scorer is not None:
            assert features is not None
            if binradar_verifier.concrete_testcase_eligible(
                    run_res.exit_info, run_res.concrete_fault_addr,
                    self.probe_result.concrete_fault_addr):
                score = self._scorer.score(
                    id, features.snapshots, features.coverage,
                    patch_reason=features.patch_reason,
                    coverage_reason=features.coverage_reason, check=check)
            else:
                # Preserve the baseline row for existing consumers, but don't
                # let a verifier-excluded crash reserve novelty for others.
                score = InputScore(id, 0, 0, 0, "ineligible", "ineligible")
            score_suffix = " " + score.serialize()
        check()
        save_file = self._save_testcase(testcase, id)
        if self._capture_journal is not None:
            assert features is not None and self._collector is not None
            self._capture_journal.record(
                id, save_file, representative=0, members=[],
                probe=run_res, branches=patch_res.br_selection,
                artifact=self._collector.binary,
                snapshots=features.snapshots, state_reason=features.patch_reason,
                observation="baseline")
        self.log(f"[testcase] [result] [id {id}] [file {save_file}] "
                 f"{run_res.serialize()} {patch_res.serialize()}{score_suffix}")
        return id + 1


def run_minimizer_and_verifier(minimizer: BinRadarMinimizer,
                               verifier: "binradar_verifier.BinRadarConcreteVerifier",
                               minimizer_result_file: str,
                               poll_interval: float = 0.2,
                               producer_threads: Optional[List[threading.Thread]] = None,
                               producer_exc_queue: Optional["queue.Queue[BaseException]"] = None,
                               timeout: Optional[float] = None) -> bool:
    """Run the minimizer and the concrete verifier concurrently: the verifier
    streams [testcase] [result] rows from minimizer.sbsv while the minimizer
    appends them, and finishes when the minimizer ends (or earlier, when every
    patch is already rejected). The minimizer's exceptions are re-raised here.

    With ``producer_threads`` (the fuzzolic/directed/fuzzer threads), the
    minimizer itself streams too: it discovers testcase files while those
    phases still run and finishes only after all of them have ended. A
    producer failure raised through ``producer_exc_queue`` aborts the
    minimizer and therefore the verifier. ``timeout`` is one shared
    wall-clock budget for the concurrent pair; non-positive values disable
    the deadline. Reaching it is a graceful evidence cutoff and returns
    ``True`` after both workers have stopped; other failures still propagate.
    """
    exc_queue: "queue.Queue[BaseException]" = queue.Queue()
    minimizer_status: "queue.Queue[bool]" = queue.Queue()
    cancel_event = threading.Event()
    deadline = (time.monotonic() + timeout
                if timeout is not None and timeout > 0 else None)

    def _run_minimizer():
        try:
            minimizer_status.put(minimizer.run_testcases(
                producer_threads=producer_threads,
                producer_exc_queue=producer_exc_queue,
                poll_interval=poll_interval,
                cancel_event=cancel_event,
                timeout=timeout))
        except _MinimizerCancelled:
            # The verifier failed or reached the shared cutoff. The caller
            # records a timeout marker after the worker has fully stopped.
            return
        except BaseException as exc:
            exc_queue.put(exc)

    thread = threading.Thread(target=_run_minimizer, name="minimizer", daemon=True)
    thread.start()
    timed_out = False
    try:
        timed_out = verifier.run_verification_streaming(
            minimizer_result_file,
            poll_interval=poll_interval,
            minimizer_thread=thread,
            minimizer_exc_queue=exc_queue,
            timeout=timeout,
        )
        if timed_out:
            cancel_event.set()
            thread.join()
        elif deadline is None:
            thread.join()
        else:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
            if thread.is_alive():
                timed_out = True
                cancel_event.set()
                thread.join()
    except BaseException:
        # Cooperatively stop discovery/processing. A currently running QEMU
        # check has a bounded timeout; join fully so no minimizer can keep
        # mutating the run directory after this function returns.
        cancel_event.set()
        thread.join()
        raise
    if not exc_queue.empty():
        raise exc_queue.get()
    if not minimizer_status.empty():
        timed_out = minimizer_status.get_nowait() or timed_out
    elif timed_out:
        # The verifier or join deadline cancelled the minimizer before its own
        # deadline handler could serialize the terminal cutoff marker.
        minimizer.log(f"[minimizer] [stopped] "
                      f"[reason {binradar_utils.WALL_TIME_REACHED}]")
    if timed_out and getattr(minimizer, "_capture_journal", None) is not None:
        minimizer._capture_journal.finish(binradar_utils.WALL_TIME_REACHED)
    if timed_out and hasattr(verifier, "mark_wall_time_reached"):
        # The verifier can finish early after rejecting every patch while the
        # minimizer continues. If the shared pair then reaches its deadline,
        # retain the cutoff metadata in verifier.br for resumed FINAL runs.
        verifier.mark_wall_time_reached()
    return timed_out
