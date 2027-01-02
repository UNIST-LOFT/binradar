"""Bounded, process-backed caching for saved patch reports."""
from __future__ import annotations

import multiprocessing
import pickle
import signal
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple


class EpochQuery(NamedTuple):
    generation: str
    selected: str | None
    frozen: bool


Key = tuple[Path, str | EpochQuery, str, str]
Worker = Callable[[Path, str | EpochQuery, str, str], tuple[dict, tuple[Path, ...]]]


def _stamp(path: Path) -> tuple:
    try:
        stat = path.stat()
    except OSError as exc:
        # Missing dependencies must remain in the snapshot: creation is a change.
        return (exc.errno,)
    return (stat.st_dev, stat.st_ino, stat.st_size,
            stat.st_mtime_ns, stat.st_ctime_ns)


def _matches(stamps, probes=None):
    for path, expected in stamps:
        current = probes.get(path) if probes is not None else None
        if current is None:
            current = _stamp(path)
            if probes is not None:
                probes[path] = current
        if current != expected:
            return False
    return True


def _error(exc: BaseException) -> dict:
    return {"error": f"{type(exc).__name__}: {exc}"}


def _run_worker(connection, worker: Worker) -> None:
    """All evaluation, validation, and result serialization happen in the child."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        while True:
            try:
                key = connection.recv()
            except EOFError:
                return
            try:
                result = worker(*key)
                if not isinstance(result, tuple) or len(result) != 2:
                    raise TypeError("patch worker must return (dict, tuple[Path, ...])")
                value, dependencies = result
                if not isinstance(value, dict):
                    raise TypeError("patch worker value must be a dict")
                if (not isinstance(dependencies, tuple)
                        or not all(isinstance(path, Path) for path in dependencies)):
                    raise TypeError("patch worker dependencies must be a tuple of Paths")
                stamps = tuple((path, _stamp(path)) for path in dependencies)
                connection.send((value, stamps))
            except (OSError, ValueError, TypeError, AttributeError, pickle.PickleError) as exc:
                # This also catches serialization failures before they can strand a key.
                connection.send((_error(exc), ()))
    finally:
        connection.close()


class PatchCache:
    """One lazy evaluator process, with independent summary and detail LRUs.

    A daemon coordinator only handles IPC and scheduling; it never evaluates a
    report. In particular, HTTP threads neither wait for nor deserialize results.
    Overflow requests are retried on later lookups, without displacing queued
    summaries except to admit an explicitly requested detail.
    """

    _SUMMARY_LIMIT = 1024
    _DETAIL_LIMIT = 2
    _PENDING_LIMIT = 256
    _FOREGROUND_PROBES = 32
    _VALIDATION_INTERVAL = 2.0

    def __init__(self, worker: Worker):
        self._worker = worker
        self._condition = threading.Condition()
        self._summaries = OrderedDict()
        self._details = OrderedDict()
        self._pending_summaries = OrderedDict()
        self._pending_details = OrderedDict()
        self._pending_validations = OrderedDict()
        self._active: Key | None = None
        self._thread: threading.Thread | None = None
        self._process = None
        self._connection = None
        self._closed = False

    def lookup(self, key: Key, *, priority: bool = False, version=None, probes=None) -> dict | None:
        """Queue a saved projection, binding only its relevant scheduler receipt."""
        with self._condition:
            if self._closed:
                return {"error": "Patch cache is closed"}
            cache = self._details if key[3] else self._summaries
            entry = cache.get(key)
            if entry is not None:
                value, stamps, saved_version, checked = entry
                if saved_version == version:
                    large = len(stamps) > self._FOREGROUND_PROBES
                    if large and time.monotonic() - checked >= self._VALIDATION_INTERVAL:
                        # Never scan a case-sized dependency list in HTTP/PTY
                        # callers, or substitute its previous verdict while due.
                        self._pending_validations[key] = entry
                        del cache[key]
                        self._condition.notify()
                        return None
                    if large or _matches(stamps, probes):
                        cache.move_to_end(key)
                        return value
                del cache[key]
            if key in self._pending_validations:
                if self._pending_validations[key][2] == version:
                    return None
                del self._pending_validations[key]
            urgent = priority or bool(key[3])
            if key == self._active:
                return None
            if key in self._pending_details:
                self._pending_details[key] = version
                return None
            if key in self._pending_summaries:
                if not urgent:
                    self._pending_summaries[key] = version
                    return None
                del self._pending_summaries[key]
            pending = self._pending_details if urgent else self._pending_summaries
            if len(self._pending_summaries) + len(self._pending_details) >= self._PENDING_LIMIT:
                if urgent and self._pending_summaries:
                    self._pending_summaries.popitem(last=True)
                else:
                    return None
            pending[key] = version
            if self._thread is None:
                self._thread = threading.Thread(target=self._serve,
                                                name="patch-cache", daemon=True)
                self._thread.start()
            self._condition.notify()
            return None

    def wait_for_change(self, timeout: float) -> None:
        """Allow noninteractive owners to await work without blocking snapshots."""
        with self._condition:
            if not self._closed and (self._active or self._pending_details or self._pending_summaries
                                     or self._pending_validations):
                self._condition.wait(timeout)

    @staticmethod
    def _stop(process, connection) -> None:
        if connection is not None:
            connection.close()
        if process is not None:
            if process.is_alive():
                process.terminate()
            process.join(timeout=0.2)
            if process.is_alive():
                process.kill()
                process.join(timeout=0.2)

    def _discard_worker(self) -> None:
        with self._condition:
            process, connection = self._process, self._connection
            self._process = self._connection = None
        self._stop(process, connection)

    def _evaluate(self, key: Key) -> tuple:
        try:
            with self._condition:
                connection = self._connection
            if connection is None:
                # Spawn is safe even when the web server already has request threads.
                context = multiprocessing.get_context("spawn")
                connection, child = context.Pipe()
                process = context.Process(target=_run_worker,
                                          args=(child, self._worker), daemon=True)
                try:
                    process.start()
                except BaseException:
                    connection.close()
                    child.close()
                    raise
                child.close()
                with self._condition:
                    closed = self._closed
                    if not closed:
                        self._process, self._connection = process, connection
                if closed:
                    self._stop(process, connection)
                    return {"error": "Patch cache is closed"}, ()
            connection.send(key)
            return connection.recv()
        except (EOFError, OSError, ValueError, RuntimeError, TypeError, AttributeError, pickle.PickleError) as exc:
            self._discard_worker()
            return _error(exc), ()

    def _serve(self) -> None:
        detail_streak = 0
        while True:
            with self._condition:
                while not self._closed and not (self._pending_details or self._pending_summaries
                                                or self._pending_validations):
                    self._condition.wait()
                if self._closed:
                    return
                validation = None
                # Details jump the overview queue, but cannot starve it indefinitely.
                if self._pending_details and (detail_streak < 4 or not self._pending_summaries):
                    pending = self._pending_details
                    detail_streak += 1
                elif self._pending_summaries:
                    pending = self._pending_summaries
                    detail_streak = 0
                else:
                    pending = None
                if pending is None:
                    key, validation = self._pending_validations.popitem(last=False)
                    version = validation[2]
                else:
                    key, version = pending.popitem(last=False)
                self._active = key
            if validation is not None and _matches(validation[1]):
                value, stamps = validation[:2]
            else:
                value, stamps = self._evaluate(key)
            with self._condition:
                self._active = None
                if self._closed:
                    return
                cache = self._details if key[3] else self._summaries
                limit = self._DETAIL_LIMIT if key[3] else self._SUMMARY_LIMIT
                cache[key] = value, stamps, version, time.monotonic()
                while len(cache) > limit:
                    cache.popitem(last=False)
                self._condition.notify_all()

    def close(self) -> None:
        """Discard queued work and stop the child, without draining its workload."""
        with self._condition:
            self._closed = True
            self._pending_summaries.clear()
            self._pending_details.clear()
            self._pending_validations.clear()
            self._summaries.clear()
            self._details.clear()
            thread = self._thread
            self._condition.notify_all()
        self._discard_worker()
        if thread is not None:
            thread.join(timeout=0.2)
