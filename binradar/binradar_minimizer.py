#!/usr/bin/env python3

import os
import sys
import glob
import subprocess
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

from typing import List, Dict, Set, Tuple, Any, Optional, Sequence

from . import binradar_utils
from . import binradar_verifier
from . import binradar_config
from .binradar_feedback_capture import CaptureJournal
from .binradar_input_features import BaselineFeatureCollector
from .binradar_input_schedule import InputScore, NoveltyScorer
from .native_exec import safe_input_suffix

class TestcaseInfo:
    hash: str
    data: bytes
    filename: str
    is_crash: bool
    patch_hit_cnt: int
    patch_func_hit_cnt: int
    stacktrace: List[Tuple[int, str]]
    fault_addr: Optional[Tuple[int, str]]
    def __init__(self, data: bytes, filename: str, *,
                 representative: bool = False):
        self.data = data
        self.filename = filename
        self.representative = representative
        self.discovery_sequence = 0
        self.hash = self.compute_hash(data)
        self.is_crash = False
        self.patch_hit_cnt = 0
        self.patch_func_hit_cnt = 0
        self.stacktrace = []
        self.fault_addr = None
    
    def __hash__(self):
        return hash(self.hash)
    
    def __eq__(self, other):
        if not isinstance(other, TestcaseInfo):
            return False
        return self.hash == other.hash

    def __lt__(self, other):
        # The identity-bound representative is observed before producer
        # inputs so a deadline cannot defer the one snapshot selection needs.
        return ((not self.representative, self.filename, self.discovery_sequence)
                < (not other.representative, other.filename, other.discovery_sequence))
    
    def compute_hash(self, data: bytes) -> str:
        hasher = hashlib.sha256()
        hasher.update(data)
        return hasher.hexdigest()

"""
Minimize testcases
Filter out same testcases based on hash, 
and run them to get more info (patch hit count, stacktrace, etc).
Currently, we just run them one by one, which is not very efficient.
Plus, we only check if they hit the patch or not, without doing any actual minimization.

In streaming mode (producer_threads given to run_testcases), testcase files are
discovered incrementally while the producer phases (fuzzolic/directed/fuzzer)
still run. Producers publish final filenames atomically; temporary
``*.binradar-part`` files are ignored. The age guard remains a conservative
delay for unknown/external writers, not the publication protocol.
"""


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
    testcases: Set[TestcaseInfo]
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
        if os.path.exists(self.minimized_dir):
            shutil.rmtree(self.minimized_dir)
        os.makedirs(self.minimized_dir, exist_ok=True)
        self.testcases_dirs = testcases_dirs
        self.files = {}
        self.testcases = set()
        self.pending = list()
        self.min_file_age = min_file_age
        self.config = config
        self.probe_result = probe_result
        self.representative: Optional[TestcaseInfo] = None
        if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
            # Selection requires the representative's exact bytes, but producer
            # queues are mutable (AFL trims in place). Snapshot it now and
            # enqueue it independently of discovery, which cannot see input/poc.
            poc = Path(work_dir) / config["POC_INPUT"]
            if poc.is_symlink() or not poc.is_file():
                raise RuntimeError(
                    f"original-only identity requires a regular file: {poc}")
            self.representative = TestcaseInfo(
                poc.read_bytes(), str(poc), representative=True)
            self._enqueue(self.representative)
        self.start_time = time.time()
        self.log_file = os.path.join(run_dir, "minimizer.sbsv")
        with open(self.log_file, "a+", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.seek(0)
            f.truncate()
            if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
                f.write("[minimizer] [baseline] [version 1] [baseline original]\n")
            f.flush()
            fcntl.flock(f, fcntl.LOCK_UN)

    def log(self, msg: str):
        elapsed = int((time.time() - self.start_time) * 1000)
        ts = time.strftime("%Y-%m-%d %H:%M:%S") + f",{int(time.time() * 1000) % 1000:03d}"
        line = f"{ts} - {msg} [time {elapsed}]\n"
        with open(self.log_file, "a", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.write(line)
            f.flush()
            fcntl.flock(f, fcntl.LOCK_UN)

    def load_testcases(self):
        """One-shot discovery: scan every testcase dir once (standalone runs
        where the producers have already finished)."""
        self.scan_testcases(producers_alive=False)

    def scan_testcases(self, producers_alive: bool = False):
        """Discover testcase files not seen before and queue the new unique
        ones for processing.

        Producers write ``*.binradar-part`` and atomically rename/link the
        completed file into its final name. Partial names are ignored. While
        ``producers_alive`` is true, the additional ``min_file_age`` guard
        defers recently modified final files from unknown/external writers;
        files that vanish between glob and open are retried. Once every
        producer has ended, the final scan reads every published final file.
        """
        for testcases_dir in self.testcases_dirs:
            for testcase_file in sorted(glob.glob(os.path.join(testcases_dir, "*"))):
                if (testcase_file.endswith(".binradar-part")
                        or os.path.basename(testcase_file) == "README.txt"):
                    continue
                if producers_alive and self._recently_modified(testcase_file):
                    continue
                try:
                    path_stat = os.stat(testcase_file)
                    path_version = self._file_version(path_stat)
                    if self.files.get(testcase_file) == path_version:
                        continue
                    with open(testcase_file, "rb") as f:
                        data = f.read()
                        opened_version = self._file_version(os.fstat(f.fileno()))
                except OSError:
                    if producers_alive:
                        continue
                    raise
                # Remember the inode actually read, not the pre-open path.
                # If an atomic producer replacement won the race with open(),
                # the next scan sees the new path version and consumes it too.
                self.files[testcase_file] = opened_version
                self._enqueue(TestcaseInfo(data, testcase_file))

    def _enqueue(self, testcase: TestcaseInfo) -> None:
        if testcase not in self.testcases:
            testcase.discovery_sequence = len(self.testcases)
            self.testcases.add(testcase)
            heapq.heappush(self.pending, testcase)

    @staticmethod
    def _file_version(stat: os.stat_result) -> Tuple[int, int, int, int]:
        return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)

    def _recently_modified(self, path: str) -> bool:
        """Conservatively defer a recently changed external final file.

        BinRadar's own producers use atomic publication; this guard covers
        unknown writers while producer phases are still active.
        """
        try:
            stat = os.stat(path)
        except OSError:
            return True
        return (time.time() - stat.st_mtime) < self.min_file_age
    
    def run_testcases(self,
                      producer_threads: Optional[List[threading.Thread]] = None,
                      producer_exc_queue: Optional["queue.Queue[BaseException]"] = None,
                      poll_interval: float = 0.2,
                      scan_interval: float = 1.0,
                      cancel_event: Optional[threading.Event] = None,
                      timeout: Optional[float] = None) -> bool:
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
        runner = binradar_verifier.BinRadarQemuRunner.from_env(self.work_dir, self.config)
        if self.baseline is binradar_config.ConcreteBaseline.ORIGINAL:
            self._record_original_identity(runner)
            if (self.representative is not None
                    and self.representative.hash
                    != self._original_execution_identity["poc"]["sha256"]):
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
        self.log(f"[testcase] [try] [id {id}] / {len(self.testcases)}: [file {testcase.filename}]")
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
            path: self._file_version(path.stat()) for path in (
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

    def _check_original_identity(self, runner, *, final: bool = False) -> None:
        if ((runner.binary, runner.test_cmd, runner.patch_loc, self.config["POC_INPUT"])
                != self._original_execution_settings
                or any(path.is_symlink() or self._file_version(path.stat()) != version
                       for path, version in self._original_execution_files.items())
                or (final and (self._original_identity(runner) != self._original_execution_identity
                               or json.loads((Path(self.run_dir) / "original-identity.json").read_text())
                               != self._original_execution_identity))):
            raise RuntimeError("original-only execution identity changed during minimization")

    def _process_original(self, runner, testcase: TestcaseInfo, id: int,
                          current_testcase: str, check) -> int:
        self._check_original_identity(runner)
        run_res = runner.test_with_original(current_testcase, verbose=False)
        self._check_original_identity(runner)
        check()
        if run_res is None:
            self.log(f"Failed {testcase.filename} with error.")
            return id
        if not run_res.patch_hit():
            self.log(f"[testcase] [skip] [id {id}] [file {testcase.filename}] {run_res.serialize()}")
            return id
        save_file = self._save_testcase(testcase, id)
        self.log(f"[testcase] [original-result] [id {id}] [file {save_file}] "
                 f"[input-sha256 {testcase.hash}] {run_res.serialize()}")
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
