"""Phase runtime ownership for BinRadar subprocesses and transports."""

import ctypes
import enum
import hashlib
import json
import os
import random
import select
import shlex
import signal
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from functools import lru_cache, wraps
from pathlib import Path
from typing import BinaryIO, Callable, Dict, List, NoReturn, Optional, Tuple

from . import binradar_utils
from . import logger
from . import paths

SOLVER_WAIT_TIME_AT_STARTUP = 1.0
SOLVER_TIMEOUT = 10.0
SHM_KEYS = ("EXPR_POOL_SHM_KEY", "QUERY_SHM_KEY", "BITMAP_SHM_KEY")
SHM_KEY_SEED_ENV = "BINRADAR_SHM_KEY_SEED"
SHM_KEY_DRAW_LIMIT = 1024
# Protocol v6 handshake word.  Mirrors BINRADAR_FORKSERVER_PROTOCOL_V6 in
# tracer/linux-user/binradar-forkserver.h; tests/test_binradar_forkserver_protocol.py
# pins both sides so a half-migrated deployment fails the handshake rather
# than misreading packet bytes.
HANDSHAKE_EXPECTED = 0x41464C05
FORKSERVER_SUMMARY_WORDS = 5
# Resident replay protocol.  Mirrors BINRADAR_FORKSERVER_PROTOCOL_REPLAY and
# the command/reply words in tracer/linux-user/binradar-forkserver.h.  The
# resident handshake word is distinct so a generation-only tracer never
# interprets a replay command as was-killed.
REPLAY_HANDSHAKE_EXPECTED = 0x41464C0F
REPLAY_SUMMARY_WORDS = 8
REPLAY_COMMAND_GENERATE = 0
REPLAY_COMMAND_FINISH = 1
REPLAY_COMMAND_CASE = 2
REPLAY_COMMAND_SHUTDOWN = 3
REPLAY_COMMAND_LIST = 4
REPLAY_COMMAND_VALIDATE = 5
REPLAY_COMMAND_INVENTORY = 6
REPLAY_DESCRIPTOR_MAX = 4095
GPE_HANDSHAKE_EXPECTED = 0x41464C0C
GPE_REPLAY_HANDSHAKE_EXPECTED = 0x41464C10
GPE_DESCRIPTOR_MAX = 4096
REPLAY_REPLY_SUMMARY = 1
REPLAY_REPLY_ACK = 2
REPLAY_REPLY_CASE = 3
REPLAY_REPLY_LIST = 4
REPLAY_REPLY_INVENTORY = 5
# Bounded capture identity JSON; BRCH state bytes never cross the pipe.
REPLAY_CASE_TEXT_MAX = 32768


class AttemptResult(enum.IntEnum):
    """How one complete logical sweep ended.

    Mirrors BinradarForkserverAttemptResult in
    ``tracer/linux-user/binradar-forkserver.h``.  Only COMPLETED publishes
    evidence; every other value is a discarded attempt.
    """

    COMPLETED = 0
    NO_OBSERVATION = 1
    UNUSABLE_EXIT = 2
    TIMEOUT = 3
    CAPACITY = 4


class StopReason(enum.IntEnum):
    """Why the tracer stopped replying with CONTINUE.

    Mirrors BinradarForkserverStopReason in
    ``tracer/linux-user/binradar-forkserver.h``.
    """

    CONTINUE = 0
    EXHAUSTED = 1
    BASELINE_UNAVAILABLE = 2
    FAILURE_LIMIT = 3
    RESOURCE_FAILURE = 4
    CAPACITY = 5
    MISSING_ARTIFACT_ORACLE = 6
    UNSUPPORTED_BOUNDARY = 7
    NO_OBSERVATION_LIMIT = 8


@dataclass(frozen=True)
class CollectionStatus:
    """Collection completeness is independent of subprocess success."""

    complete: Optional[bool] = None
    reason: str = "unknown"
    queries: Optional[int] = None
    expr_bytes: Optional[int] = None
    query_capacity: Optional[int] = None
    expr_capacity_bytes: Optional[int] = None

    @property
    def capacity(self) -> bool:
        return self.complete is False and self.reason in (
            "query-capacity", "expr-capacity")

    def serialize(self) -> str:
        complete = "unknown" if self.complete is None else str(self.complete).lower()
        fields = [("collection-complete", complete),
                  ("collection-reason", self.reason)]
        fields.extend((name, "unknown" if value is None else str(value))
                      for name, value in (
                          ("collection-queries", self.queries),
                          ("collection-expr-bytes", self.expr_bytes),
                          ("collection-query-capacity", self.query_capacity),
                          ("collection-expr-capacity-bytes", self.expr_capacity_bytes)))
        return " ".join(f"[{name} {value}]" for name, value in fields)


def aggregate_collection_status(
        previous: Optional[CollectionStatus], current: CollectionStatus
) -> CollectionStatus:
    """Retain the first cutoff; unknown attempts cannot prove completeness."""
    if previous is None:
        return current
    if previous.complete is False:
        return previous
    if current.complete is False:
        return current
    if previous.complete is None:
        return previous
    return current


def read_collection_status(path: str) -> CollectionStatus:
    """Missing state is unknown; malformed or contradictory state is an error."""
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate collection status field: {key}")
            result[key] = value
        return result

    try:
        with open(path, encoding="utf-8") as stream:
            row = json.load(stream, object_pairs_hook=unique_object)
    except FileNotFoundError:
        return CollectionStatus()
    fields = {"version", "complete", "reason", "queries", "expr_bytes",
              "query_capacity", "expr_capacity_bytes"}
    if not isinstance(row, dict) or set(row) != fields:
        raise ValueError("Invalid collection status fields")
    if type(row["version"]) is not int or row["version"] != 1:
        raise ValueError("Unsupported collection status version")
    if type(row["complete"]) is not bool or row["reason"] not in (
            "none", "query-capacity", "expr-capacity"):
        raise ValueError("Invalid collection completeness/reason")
    if row["complete"] != (row["reason"] == "none"):
        raise ValueError("Contradictory collection completeness/reason")
    counters = fields - {"version", "complete", "reason"}
    if any(type(row[key]) is not int or row[key] < 0 for key in counters):
        raise ValueError("Invalid collection status counters")
    if (row["query_capacity"] < 2 or row["expr_capacity_bytes"] == 0
            or row["queries"] > row["query_capacity"] - 2
            or row["expr_bytes"] > row["expr_capacity_bytes"]):
        raise ValueError("Collection status counters exceed capacity")
    if (row["reason"] == "query-capacity" and
            row["queries"] != row["query_capacity"] - 2):
        raise ValueError("Query capacity status does not fill the ordinary queue")
    return CollectionStatus(**{key: row[key] for key in fields - {"version"}})


def protocol_enum_name(value: enum.IntEnum) -> str:
    """Return the shared C/Python wire spelling used in run records."""
    return value.name.lower().replace("_", "-")


@dataclass(frozen=True)
class Deadline:
    """One absolute monotonic deadline shared by a phase's resources."""

    expires_at: Optional[float]

    @classmethod
    def from_timeout(cls, timeout: Optional[float], factor: float = 1.0) -> "Deadline":
        if timeout is None or timeout <= 0:
            return cls(None)
        return cls(time.monotonic() + timeout * factor)

    def remaining(self, cap: Optional[float] = None) -> Optional[float]:
        if self.expires_at is None:
            return cap
        remaining = max(0.0, self.expires_at - time.monotonic())
        return remaining if cap is None else min(cap, remaining)

    def expired(self) -> bool:
        return self.expires_at is not None and time.monotonic() >= self.expires_at

    def worker_timeout(self) -> Optional[float]:
        """Adapt this deadline to workers whose non-positive timeout means off."""
        remaining = self.remaining()
        if remaining is None or remaining > 0:
            return remaining
        return 1e-9


class ProcessRegistry:
    """Thread-safe owner of spawn-time process-group identities."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._processes: Dict[int, Tuple[subprocess.Popen, int]] = {}
        self._owner_waits: set[int] = set()

    def register(self, process: subprocess.Popen, *, owner_waits: bool = False) -> int:
        pgid = binradar_utils.process_group_id(process)
        with self._lock:
            if owner_waits:
                self._owner_waits.add(process.pid)
            self._processes[process.pid] = (process, pgid)
        return pgid

    def unregister(self, process: subprocess.Popen) -> None:
        with self._lock:
            self._processes.pop(process.pid, None)
            self._owner_waits.discard(process.pid)

    def pgid(self, process: subprocess.Popen) -> Optional[int]:
        with self._lock:
            item = self._processes.get(process.pid)
        return None if item is None else item[1]

    def contains(self, process: subprocess.Popen) -> bool:
        with self._lock:
            return process.pid in self._processes

    def snapshot(self) -> List[Tuple[subprocess.Popen, int]]:
        with self._lock:
            return list(self._processes.values())

    def stop(self, process: subprocess.Popen, grace: float = 1.0) -> None:
        with self._lock:
            pgid = self.pgid(process)
            if process.pid in self._owner_waits and pgid is not None:
                # SIGINT may interrupt communicate() itself. Let the owning
                # context drain/reap in finally, never re-enter its pipe reads.
                binradar_utils.kill_process_group(pgid, grace=0, first_signal=signal.SIGKILL)
                return
        try:
            binradar_utils.execute_await(process, timeout=grace)
            if pgid is not None:
                binradar_utils.kill_process_group(pgid, grace=grace)
            else:
                logger.warning(
                    f"[CLEANUP] No registered process group for pid {process.pid}")
        finally:
            self.unregister(process)

    def stop_all(self) -> None:
        for process, _ in self.snapshot():
            try:
                self.stop(process)
            except BaseException as exc:
                logger.error(
                    f"[CLEANUP] Failed to stop process {process.pid}: {exc}")


PROCESS_REGISTRY = ProcessRegistry()


def abort_handler(signo, stackframe) -> None:
    del signo
    del stackframe
    print("[BINRADAR] Aborting... Wait for safe cleanup.")
    PROCESS_REGISTRY.stop_all()
    sys.exit("Aborted binradar with cleanup.")


class SharedMemoryManager:
    def __init__(self, env: Dict[str, str], identity: str = ""):
        self.env = env
        self.libc = ctypes.CDLL("libc.so.6")
        self.shm_keys: List[int] = []
        # This host-only test control is consumed before the environment reaches
        # solver/tracer/guest processes.  Normal runs retain system-seeded keys.
        seed_text = env.pop(SHM_KEY_SEED_ENV, None)
        self._key_random = random
        if seed_text is not None:
            if (len(seed_text) != 18 or not seed_text.startswith("0x") or
                    any(char not in "0123456789abcdef"
                        for char in seed_text[2:])):
                raise ValueError(
                    f"{SHM_KEY_SEED_ENV} must be 16 lowercase hex digits")
            # One seed reaches every concurrent phase, and each phase opens its
            # own expression pool, query queue and bitmaps.  Deriving the stream
            # from the phase identity keeps one seed reproducible per phase
            # without letting two live phases alias the same SysV segments.
            seed = int(seed_text, 16)
            if identity:
                seed = int.from_bytes(hashlib.sha256(
                    seed_text.encode() + b"\0" + identity.encode()
                ).digest()[:8], "big")
            self._key_random = random.Random(seed)

    @staticmethod
    def _format_key(shm_key: int) -> str:
        # These values enter the guest environment.  Fixed width prevents a
        # random leading-zero count from shifting the guest's initial stack.
        return f"0x{shm_key:08x}"

    def _assign_random_key(self, name: str) -> None:
        # SysV key 0 means IPC_PRIVATE rather than a shareable named segment.
        # Reusing one key for two transports aliases incompatible layouts.
        for _ in range(SHM_KEY_DRAW_LIMIT):
            shm_key = self._key_random.getrandbits(32)
            if shm_key != 0 and shm_key not in self.shm_keys:
                self.env[name] = self._format_key(shm_key)
                self.shm_keys.append(shm_key)
                return
        raise RuntimeError(
            "Could not generate a distinct nonzero shared-memory key")

    def assign_random_keys(self) -> None:
        for key in SHM_KEYS:
            self._assign_random_key(key)

    def assign_random_key_for_binradar(self) -> None:
        self._assign_random_key("BINRADAR_PATCH_SHM_KEY")

    def cleanup(self) -> None:
        ipc_rmid = 0
        for shm_key in self.shm_keys:
            shm_id = self.libc.shmget(
                ctypes.c_int(shm_key), ctypes.c_int(1), ctypes.c_int(0))
            if shm_id == -1:
                continue
            result = self.libc.shmctl(
                ctypes.c_int(shm_id), ctypes.c_int(ipc_rmid), ctypes.c_void_p(0))
            logger.info(
                "Shared memory detach on (%s, %s): %s"
                % (shm_key, shm_id, result))
        self.shm_keys.clear()


class ForkserverTransport:
    """Owned forkserver descriptors plus exact bounded protocol I/O."""

    def __init__(self, env: Dict[str, str], mode: str,
                 replay_mode: bool = False):
        self.env = env
        self.mode = mode
        self.replay_mode = replay_mode
        self.ctrl_r: Optional[int] = None
        self.ctrl_w: Optional[int] = None
        self.stat_r: Optional[int] = None
        self.stat_w: Optional[int] = None
        self.patch_fd_r: Optional[int] = None
        self.patch_fd_w: Optional[int] = None
        self.patch_cached_fd_r: Optional[int] = None
        self.patch_cached_fd_w: Optional[int] = None
        self.cancel_r: Optional[int] = None
        self.cancel_w: Optional[int] = None
        self._read_buffer = bytearray()
        self._state_lock = threading.Lock()
        self.request_id = 0
        self._active_request_id: Optional[int] = None
        self._cancel_sent = False
        self.poisoned = False

    @property
    def handshake_expected(self) -> int:
        if self.env.get("BINRADAR_GPE_ENABLE") == "1":
            return (GPE_REPLAY_HANDSHAKE_EXPECTED if self.replay_mode
                    else GPE_HANDSHAKE_EXPECTED)
        return (REPLAY_HANDSHAKE_EXPECTED if self.replay_mode
                else HANDSHAKE_EXPECTED)

    def setup(self) -> None:
        try:
            self.ctrl_r, self.ctrl_w = os.pipe()
            self.stat_r, self.stat_w = os.pipe()
            self.env["BINRADAR_FORKSERVER_CTRL_R"] = str(self.ctrl_r)
            self.env["BINRADAR_FORKSERVER_STAT_W"] = str(self.stat_w)
            if self.replay_mode:
                self.cancel_r, self.cancel_w = os.pipe()
                os.set_blocking(self.cancel_w, False)
                self.env["BINRADAR_REPLAY_CANCEL_FD"] = str(self.cancel_r)
            if self.mode != "binradar":
                return
            self.patch_fd_r, self.patch_fd_w = os.pipe()
            self.env["PATCH_FD"] = str(self.patch_fd_w)
            self.env["BINRADAR_PATCH_FD_R"] = str(self.patch_fd_r)
            if self.env.get("BINRADAR_PATCH_CACHE_ENABLE") == "1":
                self.patch_cached_fd_r, self.patch_cached_fd_w = os.pipe()
                self.env["PATCH_CACHED_FD"] = str(self.patch_cached_fd_w)
                self.env["BINRADAR_PATCH_CACHED_FD_R"] = str(
                    self.patch_cached_fd_r)
        except BaseException:
            self.cleanup()
            raise

    def pass_fds(self) -> List[int]:
        descriptors = [self.ctrl_r, self.stat_w]
        if self.cancel_r is not None:
            descriptors.append(self.cancel_r)
        if self.mode == "binradar":
            descriptors.extend([self.patch_fd_r, self.patch_fd_w])
            if self.patch_cached_fd_r is not None:
                descriptors.extend(
                    [self.patch_cached_fd_r, self.patch_cached_fd_w])
        return [fd for fd in descriptors if fd is not None]

    def close_child_ends(self) -> None:
        for name in (
                "ctrl_r", "stat_w", "patch_fd_r", "patch_fd_w",
                "patch_cached_fd_r", "patch_cached_fd_w", "cancel_r"):
            self._close(name)

    def cleanup(self) -> None:
        for name in (
                "ctrl_r", "ctrl_w", "stat_r", "stat_w", "patch_fd_r",
                "patch_fd_w", "patch_cached_fd_r", "patch_cached_fd_w",
                "cancel_r", "cancel_w"):
            self._close(name)

    def cancel_child(self) -> None:
        """Emit at most one atomic, scoped token without taking the I/O lock."""
        with self._state_lock:
            if self.poisoned or self._active_request_id is None or self._cancel_sent:
                return
            if self.cancel_w is None:
                raise RuntimeError("Resident cancellation pipe is closed")
            os.write(self.cancel_w, struct.pack("<I", self._active_request_id))
            self._cancel_sent = True

    def complete_request(self) -> None:
        with self._state_lock:
            self._active_request_id = None

    def poison(self) -> None:
        with self._state_lock:
            self.poisoned = True
            self._active_request_id = None

    def check_healthy(self) -> None:
        if self.poisoned:
            raise RuntimeError("Resident transport is poisoned; process cleanup required")

    def _check_reply(self, kind: int, request_id: int, expected: int) -> None:
        if request_id != self.request_id or kind != expected:
            self.poison()
            raise RuntimeError(
                f"Resident reply kind/id {kind}/{request_id}; "
                f"expected {expected}/{self.request_id}")

    def _close(self, name: str) -> None:
        fd = getattr(self, name)
        if fd is None:
            return
        try:
            os.close(fd)
        except OSError:
            pass
        setattr(self, name, None)

    def write_u32(self, value: int) -> None:
        self.write(struct.pack("<I", value))

    def write(self, data: bytes) -> None:
        if self.ctrl_w is None:
            raise RuntimeError(
                f"[TRACER] [{self.mode}] Forkserver control pipe is closed")
        total_written = 0
        while total_written < len(data):
            try:
                written = os.write(self.ctrl_w, data[total_written:])
                if written == 0:
                    raise RuntimeError(
                        f"[TRACER] [{self.mode}] Forkserver control pipe made no progress")
                total_written += written
            except BrokenPipeError as exc:
                raise RuntimeError(
                    f"[TRACER] [{self.mode}] Tracer forkserver pipe is broken") from exc
            except BlockingIOError:
                continue

    def read_u32(self, timeout: Optional[float]) -> int:
        return struct.unpack("<I", self.read(4, timeout))[0]

    def read_summary(self, timeout: Optional[float]) -> Tuple[int, ...]:
        """Read one attempt summary.

        Ordinary peers reply with the fixed five-word v5 packet.  Resident
        replay peers prefix a kind word and append retained-mutation count.
        """
        if self.replay_mode:
            words = struct.unpack(
                "<8I", self.read(4 * REPLAY_SUMMARY_WORDS, timeout))
            self._check_reply(words[0], words[1], REPLAY_REPLY_SUMMARY)
            self.complete_request()
            return words[2:]
        return struct.unpack(
            "<IIIII", self.read(4 * FORKSERVER_SUMMARY_WORDS, timeout))

    def send_command(self, command: int) -> None:
        self.check_healthy()
        with self._state_lock:
            if self.request_id == 0xFFFFFFFF:
                raise RuntimeError("Resident request IDs exhausted")
            self.request_id += 1
            self._active_request_id = (self.request_id if command in
                (REPLAY_COMMAND_GENERATE, REPLAY_COMMAND_CASE) else None)
            self._cancel_sent = False
        self.write(struct.pack("<II", command, self.request_id))

    def send_replay_case(self, mutation: int, descriptor: bytes) -> None:
        self.write(struct.pack("<II", mutation, len(descriptor)))
        self.write(descriptor)

    def read_ack(self, timeout: Optional[float]) -> int:
        kind, request_id, code = struct.unpack("<III", self.read(12, timeout))
        self._check_reply(kind, request_id, REPLAY_REPLY_ACK)
        return code

    def read_replay_list(self, timeout: Optional[float]) -> List[int]:
        kind, request_id, count = struct.unpack("<III", self.read(12, timeout))
        self._check_reply(kind, request_id, REPLAY_REPLY_LIST)
        if count == 0:
            return []
        return list(struct.unpack(f"<{count}I", self.read(4 * count, timeout)))

    def read_replay_case(self, timeout: Optional[float]) -> Tuple[int, int, int, str]:
        expires = None if timeout is None else time.monotonic() + timeout
        kind, request_id, source, outcome, reason, length = struct.unpack(
            "<6I", self.read(24, timeout))
        self._check_reply(kind, request_id, REPLAY_REPLY_CASE)
        if length > REPLAY_CASE_TEXT_MAX:
            raise RuntimeError(f"Resident case text exceeds {REPLAY_CASE_TEXT_MAX} bytes")
        remaining = None if expires is None else max(0, expires - time.monotonic())
        text = self.read(length, remaining) if length else b""
        self.complete_request()
        try:
            decoded = text.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RuntimeError("Resident case metadata is not UTF-8") from exc
        return source, outcome, reason, decoded

    def read(self, size: int, timeout: Optional[float]) -> bytes:
        if self.stat_r is None:
            raise RuntimeError(
                f"[TRACER] [{self.mode}] Forkserver status pipe is closed")
        expires_at = None if timeout is None else time.monotonic() + timeout
        data = self._read_buffer
        while len(data) < size:
            wait = None
            if expires_at is not None:
                # Header decoding can exhaust the budget with the payload
                # already in the pipe. Poll it without extending the deadline.
                wait = max(0.0, expires_at - time.monotonic())
            try:
                readable, _, _ = select.select([self.stat_r], [], [], wait)
            except InterruptedError:
                continue
            if not readable:
                raise TimeoutError(
                    f"[TRACER] [{self.mode}] Timeout while waiting for forkserver response")
            try:
                chunk = os.read(self.stat_r, size - len(data))
            except InterruptedError:
                continue
            if not chunk:
                error = EOFError(
                    f"[TRACER] [{self.mode}] EOF while reading from forkserver")
                error.bytes_read = len(data)
                raise error
            data.extend(chunk)
        result = bytes(data[:size])
        del data[:size]
        return result


class ReplayOutcome(enum.IntEnum):
    """One resident replay case outcome.

    Mirrors BinradarReplayOutcome in tracer/linux-user/binradar-cache.h.
    UNAVAILABLE and IGNORED never provide a trusted observation. Crash names
    include complete oracle finding stops, not only observed guest signals;
    the capture's finding_stopped field preserves that distinction.
    """

    NORMAL = 0
    TARGET_CRASH = 1
    OTHER_CRASH = 2
    UNAVAILABLE = 3
    IGNORED = 4


class ReplayReason(enum.IntEnum):
    """Why a resident replay case produced no reusable observation."""

    NONE = 0
    UNKNOWN_MUTATION = 1
    INVALID_DESCRIPTOR = 2
    UNSUPPORTED_EXTERNAL_STATE = 3
    CANCELLED = 4
    TIMEOUT = 5
    INCOMPLETE_OBSERVATION = 6
    PREDICATE_TRAP = 7


@dataclass(frozen=True)
class ReplayCaseResult:
    """One replay case reply; capture identity is diagnostic, not a verdict."""

    mutation: int
    source: str
    outcome: ReplayOutcome
    reason: ReplayReason
    capture: dict | None
    prefix_fired: bool = False


@dataclass(frozen=True)
class RunSummary:
    """One protocol-v5 attempt reply plus the wall time it took.

    ``remaining_plans`` is the tracer's real not-yet-executed plan count, never
    a fabricated stop flag.  ``attempt_result`` and ``stop_reason`` are the
    shared enum values mirrored in the tracer header.  A valid
    ``RESOURCE_FAILURE`` packet is terminal with ``success=False`` so its stop
    row can be persisted before the phase raises.
    """

    elapsed_ms: int
    success: bool
    attempt: int
    representative_runs: int
    remaining_plans: int
    attempt_result: AttemptResult
    stop_reason: StopReason
    collection: CollectionStatus = CollectionStatus()
    # Resident replay summary word; zero for ordinary v5 peers.
    retained_mutations: int = 0

    @property
    def terminal(self) -> bool:
        return self.stop_reason != StopReason.CONTINUE


def _resident_operation(method):
    @wraps(method)
    def serialized(self, *args, **kwargs):
        if not self.replay_mode:
            return method(self, *args, **kwargs)
        with self._resident_lock:
            assert self.transport is not None
            self.transport.check_healthy()
            previous_id = self.transport.request_id
            try:
                return method(self, *args, **kwargs)
            except BaseException:
                if (self.transport.request_id != previous_id or
                        self.transport._active_request_id is not None):
                    self.transport.poison()
                raise
    return serialized


class _BoundedStderr:
    """Host-only log: drain a non-seekable pipe, retain a bounded head/tail.

    The writer never inherits the log file. A stop event bounds teardown even
    if an escaped descendant retains its pipe endpoint after group cleanup.
    """

    retained_bytes = 1024 * 1024
    marker = b"\n[binradar stderr truncated: middle omitted]\n"
    chunk_bytes = 65536
    # Periodic persistence is deliberately infrequent: a full retained log is
    # rewritten each time. Explicit diagnostics and exit still flush promptly.
    snapshot_interval = 5.0

    def __init__(self, path: str):
        self._file = open(path, "wb")
        self._reader = self.writer = -1
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._head = bytearray()
        self._tail = deque()
        self._tail_bytes = 0
        self._total = 0
        self._dirty = False
        self.error: Optional[OSError] = None
        self._thread: Optional[threading.Thread] = None
        try:
            self._reader, self.writer = os.pipe()
            os.set_blocking(self._reader, False)
            self._thread = threading.Thread(
                target=self._drain, name="binradar-stderr-drain", daemon=True)
            self._thread.start()
        except BaseException:
            self.close()
            raise

    def close_writer(self) -> None:
        if self.writer >= 0:
            os.close(self.writer)
            self.writer = -1

    def _read(self) -> bool:
        """Read at most one chunk, with the lock held; false means EOF."""
        try:
            chunk = os.read(self._reader, self.chunk_bytes)
        except BlockingIOError:
            return True
        if not chunk:
            return False
        self._total = min(self.retained_bytes + 1, self._total + len(chunk))
        self._dirty = True
        head_limit = self.retained_bytes // 2
        take = min(head_limit - len(self._head), len(chunk))
        if take:
            self._head.extend(chunk[:take])
            chunk = chunk[take:]
        if chunk:
            self._tail.append(chunk)
            self._tail_bytes += len(chunk)
            tail_limit = self.retained_bytes - head_limit
            while self._tail_bytes > tail_limit:
                excess = self._tail_bytes - tail_limit
                first = self._tail.popleft()
                if len(first) > excess:
                    self._tail.appendleft(first[excess:])
                    self._tail_bytes -= excess
                else:
                    self._tail_bytes -= len(first)
        return True

    def _snapshot(self) -> None:
        if self.error is not None or not self._dirty:
            return
        try:
            self._file.seek(0)
            self._file.write(self._head)
            if self._total > self.retained_bytes:
                self._file.write(self.marker)
            for chunk in self._tail:
                self._file.write(chunk)
            self._file.truncate()
            self._file.flush()
            self._dirty = False
        except OSError as exc:
            # Keep draining on a log I/O failure, rather than deadlocking the
            # tracer. Diagnostics explicitly report the persistence failure.
            self.error = exc

    def _flush_locked(self) -> None:
        if self._file.closed:
            return
        # Capture pending error bytes before reporting a startup failure.
        # This is bounded even when a live descendant continuously writes.
        for _ in range(max(1, self.retained_bytes // self.chunk_bytes)):
            ready, _, _ = select.select([self._reader], [], [], 0)
            if not ready or not self._read():
                break
        self._snapshot()

    def flush(self) -> None:
        with self._lock:
            self._flush_locked()

    def diagnostics(self, limit: int = 8192) -> tuple[bytes, Optional[OSError]]:
        """Flush promptly and return a consistent retained tail, even after close.

        Read only the requested suffix from memory, never the rewriting file.
        Persistence failures do not prevent the pipe from supplying diagnostics.
        """
        with self._lock:
            self._flush_locked()
            parts = []
            remaining = limit
            for chunk in reversed(self._tail):
                if remaining <= 0:
                    break
                part = memoryview(chunk)[-remaining:]
                parts.append(part)
                remaining -= len(part)
            if remaining > 0 and self._total > self.retained_bytes:
                part = self.marker[-remaining:]
                parts.append(part)
                remaining -= len(part)
            if remaining > 0:
                parts.append(self._head[-remaining:])
            return b"".join(reversed(parts)), self.error

    def _drain(self) -> None:
        next_snapshot = time.monotonic() + self.snapshot_interval
        try:
            while not self._stop.is_set():
                ready, _, _ = select.select([self._reader], [], [], 0.05)
                with self._lock:
                    if ready and not self._read():
                        break
                    if time.monotonic() >= next_snapshot:
                        self._snapshot()
                        next_snapshot = time.monotonic() + self.snapshot_interval
        finally:
            self.flush()

    def close(self) -> None:
        self.close_writer()
        self._stop.set()
        if self._thread is not None and self._thread.ident is not None:
            self._thread.join()
        with self._lock:
            if self._reader >= 0:
                os.close(self._reader)
                self._reader = -1
            try:
                self._file.close()
            except OSError as exc:
                if self.error is None:
                    self.error = exc


def tracer_arguments(test_cmd: str, testcase: str):
    """Parse template quoting before inserting the literal testcase path."""
    for argument in shlex.split(test_cmd):
        yield argument.replace("@@", testcase)


@lru_cache(maxsize=256)
def _validate_gpe_descriptor(descriptor: bytes, plan) -> None:
    """Cache valid wire/plan pairs, not decoded trees or case outcomes."""
    from .gpe_capture import decode_program
    decode_program(descriptor, plan)


class TracerExecutor:
    forkserver_init_timeout = 1800.0
    forkserver_timeout = 1800.0
    forkserver_analyze_margin = 300.0
    process_cleanup_grace = 0.2
    process_cleanup_wait = 0.25
    process_reap_timeout = 0.5

    @classmethod
    def forkserver_response_timeout(cls) -> float:
        """Allow the native attempt budget plus grace for its final summary."""
        return cls.forkserver_timeout + cls.forkserver_analyze_margin

    def __init__(
            self, mode: str, env: Dict[str, str], workdir: str, rundir: str,
            binary: str, test_cmd: str, testcase: str, deadline: Deadline,
            registry: ProcessRegistry = PROCESS_REGISTRY,
            replay_mode: bool = False, gpe_generation=None):
        self.gpe_generation = gpe_generation
        self.gpe_mode = env.get("BINRADAR_GPE_ENABLE") == "1"
        if self.gpe_mode:
            from .gpe_capture import encode_binding
            if gpe_generation is None or gpe_generation.binding is None:
                raise ValueError("GPE execution requires an admitted BRGC generation")
            self._gpe_binding = encode_binding(gpe_generation.binding).hex()
            if (env.get("BINRADAR_GPE_BINDING") != self._gpe_binding
                    or env.get("BINRADAR_GPE_GENERATION_ID") != gpe_generation.generation_id):
                raise ValueError("GPE execution binding differs from generation")
            if gpe_generation.plan.denied_mask:
                from .gpe_mapping import admit_mapping_peer
                admit_mapping_peer(gpe_generation, Path(paths.TRACER_BIN), 'tracer')
                if env.get('BINRADAR_GPE_MAPPING_PROVIDER') != 'guest-v1':
                    raise ValueError('GPE guest mapping execution requires its bound provider')
        elif gpe_generation is not None:
            raise ValueError("GPE generation requires BINRADAR_GPE_ENABLE=1")
        self.command = [paths.TRACER_BIN, "-symbolic", "-d", "page", binary,
                        *tracer_arguments(test_cmd, testcase)]
        self.mode = mode
        self.replay_mode = replay_mode
        self.retained_mutations = 0
        self._resident_lock = threading.RLock()
        self.replay_cancel_event: Optional[threading.Event] = None
        # Resident generation state: an in-flight command has no reply yet,
        # and the last observed remaining count is never reused after an
        # interrupted request.
        self._generation_inflight = False
        self._last_remaining_plans: Optional[int] = None
        self.env = env
        self.workdir = workdir
        self.rundir = rundir
        self.deadline = deadline
        self.registry = registry
        self.process: Optional[subprocess.Popen] = None
        self.pgid: Optional[int] = None
        self._process_cleanup_started = False
        self._process_cleanup_done = False
        self.forkserver_mode = env.get("BINRADAR_FORKSERVER_ENABLE", "0") == "1"
        if replay_mode and not self.forkserver_mode:
            raise ValueError("Resident replay requires the forkserver protocol")
        self.iter = 0
        self.representative_runs = 0
        self.attempt_result = AttemptResult.COMPLETED
        self.stop_reason = StopReason.EXHAUSTED
        self.run_result: Optional[binradar_utils.ExecutionResult] = None
        self.transport: Optional[ForkserverTransport] = None
        self._stderr_log: Optional[_BoundedStderr] = None
        self.stderr_path = str(
            Path(rundir).resolve() / f"{mode}-tracer-stderr.log")
        self.collection_status_path = str(
            Path(rundir).resolve() / f"{mode}-collection-status.json")
        self.env["SYMBOLIC_COLLECTION_STATUS_FILE"] = self.collection_status_path
        self.collection = CollectionStatus()
        self._early_capacity = False

    def _clear_collection_status(self) -> None:
        Path(self.collection_status_path).unlink(missing_ok=True)
        self.collection = CollectionStatus()

    def remaining_phase_time(self, cap: Optional[float] = None) -> Optional[float]:
        return self.deadline.remaining(cap)

    def phase_deadline_reached(self) -> bool:
        return self.deadline.expired()

    def _stderr_diagnostics(self) -> str:
        persistence_error = None
        if self._stderr_log is not None:
            data, persistence_error = self._stderr_log.diagnostics()
        else:
            try:
                with open(self.stderr_path, "rb") as stream:
                    stream.seek(0, os.SEEK_END)
                    stream.seek(max(0, stream.tell() - 8192), os.SEEK_SET)
                    data = stream.read(8192)
            except OSError as exc:
                return f"tracer stderr {self.stderr_path} unavailable: {exc}"
        tail = data.decode("utf-8", errors="replace").strip()
        error = (f"; log persistence failed: {persistence_error}"
                 if persistence_error is not None else "")
        return f"tracer stderr {self.stderr_path}: {tail or '(empty)'}{error}"

    def _forkserver_startup_diagnostics(self) -> str:
        stderr = self._stderr_diagnostics()
        log_path = self.env.get("BINRADAR_TRACER_LOG_FILE")
        if not log_path:
            return f"{stderr}; tracer log not configured"
        path = Path(log_path)
        try:
            with path.open("rb") as stream:
                stream.seek(0, os.SEEK_END)
                size = stream.tell()
                stream.seek(max(0, size - 65536), os.SEEK_SET)
                text = stream.read(65536).decode("utf-8", errors="replace")
        except OSError as exc:
            return f"{stderr}; tracer log {path} unavailable: {exc}"

        selected: List[str] = []
        markers = (
            "[snapshot] [crash]", "[snapshot] [exit]", "[snapshot] [finding-stop]",
            "[forkserver]", "[osprey] [fatal]", "[binradar] [attempt-discarded]")
        for line in reversed(text.splitlines()):
            if any(marker in line for marker in markers):
                selected.append(line.strip())
                if len(selected) == 3:
                    break
        if not selected:
            selected = [line.strip() for line in text.splitlines()
                        if line.strip()][-3:]
        else:
            selected.reverse()
        if not selected:
            return f"{stderr}; tracer log {path} is empty"
        return f"{stderr}; tracer log {path}: " + "; ".join(selected)

    def _raise_forkserver_startup_failure(
            self, error: BaseException, timeout: float) -> NoReturn:
        status = self.process.poll() if self.process is not None else None
        process_state = ("still running" if status is None else
                         f"signal {-status}" if status < 0 else
                         f"exit status {status}")
        message = (
            f"[TRACER] [{self.mode}] Did not reach BINRADAR_ENTRYPOINT/"
            f"forkserver handshake within {timeout:g}s ({process_state}); "
            f"{self._forkserver_startup_diagnostics()}")
        if isinstance(error, TimeoutError):
            raise TimeoutError(message) from error
        raise EOFError(message) from error

    def start(self) -> None:
        try:
            self._start()
        except BaseException:
            # Also own cleanup when called without a PhaseSession, including
            # interrupted startup and partially created transports.
            self.stop()
            raise

    def _start(self) -> None:
        self._clear_collection_status()
        self._early_capacity = False
        self._process_cleanup_started = False
        self._process_cleanup_done = False
        self._stderr_log = _BoundedStderr(self.stderr_path)
        pass_fds = [self._stderr_log.writer]
        if self.forkserver_mode:
            self.transport = ForkserverTransport(self.env, self.mode,
                                                 replay_mode=self.replay_mode)
            self.transport.setup()
            pass_fds.extend(self.transport.pass_fds())
        # Also cover direct launches without a phase environment. Only the
        # tracer inherits the diagnostic writer; guest fds 1 and 2 are sinks.
        self.env.setdefault("QEMU_RAND_SEED", "1")
        self.env["BINRADAR_TRACER_STDERR_FD"] = str(self._stderr_log.writer)
        try:
            self.process = subprocess.Popen(
                self.command, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, cwd=self.workdir, env=self.env,
                pass_fds=pass_fds, start_new_session=True)
            self.pgid = self.registry.register(self.process)
        except OSError as exc:
            raise RuntimeError(
                f"[TRACER] [{self.mode}] Could not start tracer: {exc}; "
                f"{self._stderr_diagnostics()}") from exc
        finally:
            self.env.pop("BINRADAR_TRACER_STDERR_FD", None)
            self._stderr_log.close_writer()
        if not self.forkserver_mode:
            logger.info(
                f"[TRACER] [{self.mode}] Started tracer without forkserver mode. "
                f"{' '.join(self.command)}")
            return
        assert self.transport is not None
        self.transport.close_child_ends()

        logger.info(f"[TRACER] [{self.mode}] Started tracer {' '.join(self.command)}")
        startup_timeout = self.forkserver_init_timeout
        startup_wait = self.deadline.remaining(startup_timeout)
        try:
            banner = self.transport.read_u32(startup_wait)
        except (EOFError, TimeoutError) as exc:
            if isinstance(exc, EOFError) and getattr(exc, "bytes_read", None) == 0:
                # EOF can precede reaping by a scheduling tick. Only a bounded,
                # successful exit with a strictly valid capacity sidecar qualifies.
                try:
                    exit_code = self.process.wait(timeout=self.process_reap_timeout)
                except subprocess.TimeoutExpired:
                    exit_code = None
                self.collection = read_collection_status(self.collection_status_path)
                if exit_code == 0 and self.collection.capacity:
                    self._early_capacity = True
                    return
            effective_timeout = startup_wait \
                if startup_wait is not None else startup_timeout
            self._raise_forkserver_startup_failure(exc, effective_timeout)
        expected = self.transport.handshake_expected
        if banner != expected:
            raise RuntimeError(
                f"[TRACER] [{self.mode}] Unexpected forkserver handshake: {banner:#x}; "
                f"{self._forkserver_startup_diagnostics()}")
        try:
            self.transport.write_u32(expected ^ 0xFFFFFFFF)
            ack = self.transport.read_u32(
                self.deadline.remaining(self.forkserver_timeout))
        except (EOFError, TimeoutError) as exc:
            self._raise_forkserver_startup_failure(exc, self.forkserver_timeout)
        if ack != expected:
            raise RuntimeError(
                f"[TRACER] [{self.mode}] Unexpected forkserver ack: {ack:#x}; "
                f"{self._forkserver_startup_diagnostics()}")
        logger.info(
            f"[TRACER] [{self.mode}] Tracer forkserver started successfully.")

    def _validate_partial_stop(self, summary: Tuple[int, ...]) -> None:
        """Only a resident parent may stop a live, still-empty queue early."""
        attempt, runs, remaining, result, stop = summary[:5]
        if stop in (StopReason.MISSING_ARTIFACT_ORACLE, StopReason.UNSUPPORTED_BOUNDARY):
            valid = attempt == 1 and result == AttemptResult.COMPLETED
        elif stop == StopReason.NO_OBSERVATION_LIMIT:
            # The historical wire name covers every unretained mutation,
            # including completed observations that were not useful.
            valid = attempt > 1 and result in (
                AttemptResult.COMPLETED, AttemptResult.NO_OBSERVATION,
                AttemptResult.TIMEOUT, AttemptResult.UNUSABLE_EXIT)
        else:
            return
        if (not self.replay_mode or not valid or runs != 1 or remaining == 0
                or summary[5] != 0 or self.retained_mutations != 0):
            raise RuntimeError(f"Invalid resident partial stop {stop} at attempt {attempt}")

    @_resident_operation
    def run(self) -> RunSummary:
        if self.process is None:
            raise RuntimeError(
                f"[TRACER] [{self.mode}] Tracer process not started")
        started = time.monotonic()
        if self._early_capacity:
            self.attempt_result = AttemptResult.CAPACITY
            self.stop_reason = StopReason.CAPACITY
            return RunSummary(
                elapsed_ms=0, success=True, attempt=0,
                representative_runs=0, remaining_plans=0,
                attempt_result=self.attempt_result, stop_reason=self.stop_reason,
                collection=self.collection)
        if not self.forkserver_mode:
            self.run_result = binradar_utils.execute_await(
                self.process, timeout=self.deadline.remaining())
            if self._stderr_log is not None:
                self._stderr_log.flush()
            logger.info(
                f"[TRACER] [{self.mode}] Target process finished with exit code "
                f"{self.run_result.decode_status()}, success {self.run_result.success}")
            self.collection = read_collection_status(self.collection_status_path)
            self.representative_runs = 1
            self.attempt_result = (AttemptResult.CAPACITY if self.collection.capacity
                                   else AttemptResult.COMPLETED)
            self.stop_reason = (StopReason.CAPACITY if self.collection.capacity
                                else StopReason.EXHAUSTED)
            return RunSummary(
                elapsed_ms=int((time.monotonic() - started) * 1000),
                # A real guest crash is still a useful ordinary trace. Only a
                # claimed capacity cutoff must prove its intentional exit 0.
                success=(self.run_result.success and
                         (not self.collection.capacity or
                          self.run_result.exit_code == 0)),
                attempt=0,
                representative_runs=1,
                remaining_plans=0,
                attempt_result=self.attempt_result,
                stop_reason=self.stop_reason,
                collection=self.collection,
            )
        try:
            assert self.transport is not None
            self._clear_collection_status()
            if self.replay_mode:
                if self.replay_cancel_event is not None and self.replay_cancel_event.is_set():
                    raise InterruptedError("Resident generation cancelled before admission")
                self._generation_inflight = True
                self.transport.send_command(REPLAY_COMMAND_GENERATE)
                if self.replay_cancel_event is not None and self.replay_cancel_event.is_set():
                    self.cancel_replay_child()
            else:
                self.transport.write_u32(0)
            summary = self.transport.read_summary(
                self.deadline.remaining(self.forkserver_response_timeout()))
            attempt, representative_runs, remaining_plans, attempt_result, \
                stop_reason = summary[:5]
            self._validate_partial_stop(summary)
            if self.replay_mode:
                self.retained_mutations = summary[5]
            try:
                parsed_result = AttemptResult(attempt_result)
                parsed_stop = StopReason(stop_reason)
            except ValueError as exc:
                raise RuntimeError(
                    f"[TRACER] [{self.mode}] Forkserver returned unknown "
                    f"attempt result {attempt_result} / stop reason "
                    f"{stop_reason}") from exc

            if ((parsed_result == AttemptResult.CAPACITY) !=
                    (parsed_stop == StopReason.CAPACITY)):
                raise RuntimeError(
                    f"[TRACER] [{self.mode}] Invalid capacity result/stop pair")
            self.collection = read_collection_status(self.collection_status_path)
            if parsed_stop == StopReason.CAPACITY:
                if self.collection.complete is True:
                    raise RuntimeError("Capacity reply claims complete collection")
                if self.collection.complete is None:
                    self.collection = CollectionStatus(False, "capacity")
            elif self.collection.capacity and self.mode != "binradar":
                raise RuntimeError("Capacity sidecar without capacity reply")

            expected_attempt = self.iter + 1
            if attempt != expected_attempt:
                raise RuntimeError(
                    f"[TRACER] [{self.mode}] Forkserver returned attempt "
                    f"{attempt}; expected {expected_attempt}")
            if representative_runs == 0:
                # A reply without a single representative run is a protocol
                # or engine defect, never an ordinary mutation miss.
                raise RuntimeError(
                    f"[TRACER] [{self.mode}] Forkserver returned an empty "
                    f"attempt summary for attempt {attempt}")
            if parsed_stop == StopReason.CONTINUE and remaining_plans == 0:
                raise RuntimeError(
                    f"[TRACER] [{self.mode}] Forkserver returned continue "
                    f"without a queued plan at attempt {attempt}")
            if parsed_stop == StopReason.EXHAUSTED and remaining_plans != 0:
                raise RuntimeError(
                    f"[TRACER] [{self.mode}] Forkserver reported exhaustion "
                    f"with {remaining_plans} queued plan(s) at attempt "
                    f"{attempt}")
            if parsed_stop == StopReason.BASELINE_UNAVAILABLE and (
                    attempt != 1 or remaining_plans != 0 or
                    parsed_result not in (
                        AttemptResult.UNUSABLE_EXIT, AttemptResult.TIMEOUT)):
                raise RuntimeError(
                    f"[TRACER] [{self.mode}] Forkserver returned an invalid "
                    f"baseline-unavailable summary at attempt {attempt}")
            if (parsed_stop == StopReason.RESOURCE_FAILURE and
                    parsed_result != AttemptResult.UNUSABLE_EXIT):
                raise RuntimeError(
                    f"[TRACER] [{self.mode}] Forkserver returned resource-"
                    f"failure with {protocol_enum_name(parsed_result)} at "
                    f"attempt {attempt}")

            self._generation_inflight = False
            self.iter = attempt
            self.representative_runs = representative_runs
            self.attempt_result = parsed_result
            self.stop_reason = parsed_stop
            self._last_remaining_plans = remaining_plans
            if self.stop_reason == StopReason.RESOURCE_FAILURE:
                logger.error(
                    f"[TRACER] [{self.mode}] resource-failure at attempt {attempt}; "
                    f"{self._forkserver_startup_diagnostics()}")
            if self.mode != "binradar":
                logger.debug(
                    f"[TRACER] [{self.mode}] Logical attempt {attempt} "
                    f"finished after {representative_runs} child run(s); "
                    f"remaining {remaining_plans}")
        except TimeoutError as exc:
            if self.replay_mode and self._generation_inflight and \
                    self.process.poll() is None:
                # A resident generation cutoff must return the native parent to
                # a command boundary instead of tearing down the whole session.
                logger.info(
                    f"[TRACER] [{self.mode}] Generation deadline reached; "
                    "cancelling the in-flight child")
                try:
                    aborted = self.abort_generation()
                    return RunSummary(
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                        success=True,
                        attempt=aborted.attempt if aborted else 0,
                        representative_runs=(
                            aborted.representative_runs if aborted else 0),
                        remaining_plans=(
                            aborted.remaining_plans
                            if aborted else (self._last_remaining_plans or 0)),
                        attempt_result=self.attempt_result,
                        stop_reason=self.stop_reason,
                        collection=self.collection,
                        retained_mutations=self.retained_mutations)
                except Exception as abort_exc:
                    logger.error(
                        f"[TRACER] [{self.mode}] Could not recover from the "
                        f"generation cutoff: {abort_exc}")
                    exc = abort_exc
            logger.error(
                f"[TRACER] [{self.mode}] Error while waiting for tracer "
                f"forkserver: {exc}")
            if self.process.poll() is not None:
                logger.error(
                    f"[TRACER] [{self.mode}] Tracer process exited with code "
                    f"{self.process.returncode}")
            else:
                logger.error(
                    f"[TRACER] [{self.mode}] Tracer process is still running - "
                    "killing its process group")
            self._cleanup_process_group(grace=self.process_cleanup_grace)
            raise
        return RunSummary(
            elapsed_ms=int((time.monotonic() - started) * 1000),
            # DIRECTED has just one child. Only a completed run or an explicit
            # capacity cutoff can hand its trace to the solver. A BINRADAR
            # sweep can instead discard a child and continue with another plan.
            success=(self.stop_reason != StopReason.RESOURCE_FAILURE and
                     (self.mode != "directed" or self.attempt_result in
                      (AttemptResult.COMPLETED, AttemptResult.CAPACITY))),
            attempt=attempt,
            representative_runs=representative_runs,
            remaining_plans=remaining_plans,
            attempt_result=self.attempt_result,
            stop_reason=self.stop_reason,
            collection=self.collection,
            retained_mutations=self.retained_mutations,
        )

    @_resident_operation
    def finish_generation(self) -> Dict[str, object]:
        """Leave generation and enter the resident ready state.

        Must be called only after the last generation reply.  The native parent
        acknowledges only after the attempt's partial capture is dropped and no
        child is running; an acknowledgement failure is fatal.
        """
        if not self.replay_mode:
            raise RuntimeError("Generation finish requires a resident session")
        assert self.transport is not None
        # The generation deadline has already expired by the time the service
        # becomes resident; only fresh child work keeps a deadline.
        self.transport.send_command(REPLAY_COMMAND_FINISH)
        code = self.transport.read_ack(self.forkserver_response_timeout())
        if code != 0:
            raise RuntimeError(
                f"[TRACER] [{self.mode}] Resident finish was refused with "
                f"code {code}")
        ids = self.transport.read_replay_list(self.forkserver_response_timeout())
        if len(ids) != self.retained_mutations:
            raise RuntimeError("Resident FINISH count disagrees with generation summary")
        previous = 1
        for mutation in ids:
            if not previous < mutation <= self.iter:
                raise RuntimeError("Resident FINISH IDs are not strictly ordered attempts")
            previous = mutation
        info: Dict[str, object] = {
            "mutation_ids": ids,
            "retained_mutations": len(ids),
            "remaining_plans": self.last_remaining_plans,
        }
        return info

    @_resident_operation
    def retained_inventory(
            self, after_revision: int = 0, timeout: float = 10.0
    ) -> Tuple[int, List[int]]:
        """Read only retained IDs appended after an admitted inventory revision."""
        if not self.replay_mode:
            raise RuntimeError("Retained inventory requires a resident session")
        if (type(after_revision) is not int or
                not 0 <= after_revision <= self.retained_mutations):
            raise ValueError("Inventory revision is outside the retained prefix")
        assert self.transport is not None
        expires = time.monotonic() + timeout
        self.transport.send_command(REPLAY_COMMAND_INVENTORY)
        self.transport.write_u32(after_revision)
        kind, request_id, revision, count = struct.unpack(
            "<4I", self.transport.read(16, timeout))
        self.transport._check_reply(kind, request_id, REPLAY_REPLY_INVENTORY)
        if (revision != self.retained_mutations or revision < after_revision or
                count != revision - after_revision):
            raise RuntimeError("Resident inventory revision/count is inconsistent")
        ids = list(struct.unpack(
            f"<{count}I", self.transport.read(
                4 * count, max(0, expires - time.monotonic())))) if count else []
        previous = after_revision + 1
        for mutation in ids:
            if not previous < mutation <= self.iter:
                raise RuntimeError("Resident inventory IDs are not strictly ordered attempts")
            previous = mutation
        return revision, ids

    @property
    def last_remaining_plans(self) -> Optional[int]:
        return self._last_remaining_plans

    def _encode_replay_descriptor(self, descriptor: str | bytes) -> bytes:
        if getattr(self, "gpe_mode", False):
            if not isinstance(descriptor, bytes):
                raise ValueError("GPE replay requires raw descriptor bytes")
            if not 5 <= len(descriptor) <= GPE_DESCRIPTOR_MAX:
                raise ValueError("GPE descriptor exceeds native byte limit")
            _validate_gpe_descriptor(descriptor, self.gpe_generation.plan)
            return descriptor
        if not isinstance(descriptor, str):
            raise ValueError("Legacy replay requires a text descriptor")
        encoded = descriptor.encode("utf-8")
        if not encoded or b"\0" in encoded or len(encoded) > REPLAY_DESCRIPTOR_MAX:
            raise ValueError("Replay descriptor exceeds native byte limit or contains NUL")
        return encoded

    @_resident_operation
    def request_replay_case(
            self, mutation: int, descriptor: str | bytes,
            timeout: Optional[float], *,
            cancel_event: Optional[threading.Event] = None) -> ReplayCaseResult:
        """Run one predicate against one retained mutation.

        Cancellation is the caller's responsibility: it writes the cancel
        token from another thread, the native parent kills and reaps that
        child, and this call then returns a CANCELLED unavailable row.
        """
        if not self.replay_mode:
            raise RuntimeError("Replay cases require a resident session")
        assert self.transport is not None
        encoded = self._encode_replay_descriptor(descriptor)
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("Resident replay cancelled before admission")
        self.transport.send_command(REPLAY_COMMAND_CASE)
        self.transport.send_replay_case(mutation, encoded)
        if cancel_event is not None and cancel_event.is_set():
            self.cancel_replay_child()
        source, outcome, reason, text = self.transport.read_replay_case(timeout)
        try:
            parsed_outcome = ReplayOutcome(outcome)
            parsed_reason = ReplayReason(reason)
        except ValueError as exc:
            raise RuntimeError(
                f"[TRACER] [{self.mode}] Resident replay returned unknown "
                f"outcome {outcome} / reason {reason}") from exc
        ignored_reasons = (ReplayReason.UNSUPPORTED_EXTERNAL_STATE, ReplayReason.TIMEOUT)
        unavailable_reasons = (ReplayReason.UNKNOWN_MUTATION,
                               ReplayReason.INVALID_DESCRIPTOR,
                               ReplayReason.CANCELLED,
                               ReplayReason.INCOMPLETE_OBSERVATION,
                               ReplayReason.PREDICATE_TRAP)
        valid_reason = (parsed_reason in ignored_reasons
                        if parsed_outcome == ReplayOutcome.IGNORED else
                        parsed_reason in unavailable_reasons
                        if parsed_outcome == ReplayOutcome.UNAVAILABLE else
                        parsed_reason == ReplayReason.NONE)
        if not valid_reason:
            raise RuntimeError(
                f"[TRACER] Resident replay returned "
                f"{protocol_enum_name(parsed_outcome)} with invalid reason "
                f"{protocol_enum_name(parsed_reason)}")
        source_name = "cache" if source == 1 else "executed"
        if source not in (0, 1):
            raise RuntimeError(
                f"[TRACER] Resident replay returned unknown source {source}")
        try:
            metadata = json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise RuntimeError("Resident case metadata is malformed") from exc
        prefix_fired = isinstance(metadata, dict) and 'prefix_fired' in metadata
        if prefix_fired and (metadata.pop('prefix_fired') is not True or not getattr(self, 'gpe_mode', False)
                             or source_name != 'executed' or parsed_reason not in (
                                 ReplayReason.TIMEOUT, ReplayReason.INCOMPLETE_OBSERVATION,
                                 ReplayReason.CANCELLED, ReplayReason.UNSUPPORTED_EXTERNAL_STATE,
                                 ReplayReason.PREDICATE_TRAP)):
            raise RuntimeError('Invalid resident prefix activity')
        if not isinstance(metadata, dict) or set(metadata) != {"mutation", "capture"} \
                or type(metadata["mutation"]) is not int or metadata["mutation"] != mutation:
            raise RuntimeError("Resident case metadata has another mutation identity")
        capture = metadata["capture"]
        if parsed_outcome in (ReplayOutcome.UNAVAILABLE, ReplayOutcome.IGNORED):
            cached_trap = (getattr(self, "gpe_mode", False)
                           and parsed_outcome == ReplayOutcome.UNAVAILABLE
                           and parsed_reason == ReplayReason.PREDICATE_TRAP)
            if capture is not None or (source_name != "executed" and not cached_trap):
                raise RuntimeError("Unobserved resident case carries a capture or cache source")
        else:
            fields = {"mutation", "path", "sha256", "descriptor", "patch_id", "reuse", "observation", "finding_stopped"}
            if getattr(self, "gpe_mode", False):
                fields.add("gpe_binding")
            if not isinstance(capture, dict) or set(capture) != fields:
                raise RuntimeError("Resident capture identity is missing or malformed")
            if (type(capture["finding_stopped"]) is not bool
                    or (capture["finding_stopped"] and parsed_outcome == ReplayOutcome.NORMAL)):
                raise RuntimeError("Resident capture has inconsistent finding-stop outcome")
            from .binradar_taosc_predicates import validate_runtime_observation
            try:
                binding = validate_runtime_observation(capture["observation"])
                expected_binding = {
                    "schema_version": 1,
                    "count": int(self.env.get("BINRADAR_BROBS_COUNT", "0")),
                    "plan_crc32": int(self.env.get("BINRADAR_BROBS_CRC32", "0")),
                    "plan_sha256": self.env.get("BINRADAR_BROBS_SHA256", "0" * 64),
                }
                if binding != expected_binding:
                    raise ValueError("capture observation plan mismatch")
            except (ValueError, TypeError) as exc:
                raise RuntimeError("Resident capture has invalid observation binding") from exc
            if type(capture["mutation"]) is not int or capture["mutation"] != mutation:
                raise RuntimeError("Resident capture belongs to another mutation")
            if type(capture["patch_id"]) is not int or capture["patch_id"] not in (0, 1):
                raise RuntimeError("Resident capture has an unknown selector")
            digest = capture["sha256"]
            representative = capture["descriptor"]
            if not isinstance(digest, str) or len(digest) != 64 or \
                    any(c not in "0123456789abcdef" for c in digest):
                raise RuntimeError("Resident capture has an invalid digest")
            if getattr(self, "gpe_mode", False):
                try:
                    if capture["gpe_binding"] != self._gpe_binding:
                        raise ValueError("capture GPE binding mismatch")
                    if not isinstance(representative, str):
                        raise ValueError("descriptor is not hex text")
                    raw = bytes.fromhex(representative)
                    if raw.hex() != representative or not 5 <= len(raw) <= GPE_DESCRIPTOR_MAX:
                        raise ValueError("descriptor is not canonical bounded hex")
                    _validate_gpe_descriptor(raw, self.gpe_generation.plan)
                    if capture["patch_id"] == 0 and raw != b"GPE\x01\x00":
                        raise ValueError("neutral selector has an active descriptor")
                except (ValueError, TypeError) as exc:
                    raise RuntimeError("Resident capture has invalid GPE binding or descriptor") from exc
                requested = encoded.hex()
            else:
                if not isinstance(representative, str) or not representative or \
                        len(representative.encode("utf-8")) > REPLAY_DESCRIPTOR_MAX:
                    raise RuntimeError("Resident capture has an invalid descriptor")
                requested = descriptor
            if capture["reuse"] not in ("fresh", "exact-descriptor", "full-vector-equivalent") or \
                    (source_name == "executed") != (capture["reuse"] == "fresh"):
                raise RuntimeError("Resident capture has inconsistent reuse provenance")
            if (getattr(self, "gpe_mode", False) and capture["reuse"] == "exact-descriptor"
                    and representative != requested):
                raise RuntimeError("Resident exact-descriptor capture identifies another predicate")
            if source_name == "executed" and (capture["patch_id"] != 1 or representative != requested):
                raise RuntimeError("Resident fresh capture does not identify the executed predicate")
            path = capture["path"]
            root = self.env.get("BINRADAR_REPLAY_DIR")
            if not isinstance(path, str) or len(path.encode("utf-8")) > 8192 or \
                    not Path(path).is_absolute() or not root or \
                    not Path(path).resolve().is_relative_to(Path(root).resolve()):
                raise RuntimeError("Resident capture is outside the owned replay directory")
        return ReplayCaseResult(mutation, source_name, parsed_outcome,
                                parsed_reason, capture, prefix_fired)

    @_resident_operation
    def abort_generation(self, timeout: Optional[float] = None) -> Optional[RunSummary]:
        """Cancel and reap the in-flight generation child, if any.

        The native parent stays at a command boundary afterwards; the reply it
        produced for the interrupted attempt is consumed here so the next
        command can never read a stale summary.
        """
        if not self.replay_mode or not self._generation_inflight:
            return None
        assert self.transport is not None
        self.cancel_replay_child()
        summary = self.transport.read_summary(
            self.forkserver_response_timeout() if timeout is None else timeout)
        self._validate_partial_stop(summary)
        attempt, representative_runs, remaining_plans, attempt_result, \
            stop_reason = summary[:5]
        try:
            self.attempt_result = AttemptResult(attempt_result)
            self.stop_reason = StopReason(stop_reason)
        except ValueError as exc:
            raise RuntimeError(
                f"[TRACER] [{self.mode}] Aborted attempt returned unknown "
                f"attempt result {attempt_result} / stop reason "
                f"{stop_reason}") from exc
        self.iter = attempt
        self.representative_runs = representative_runs
        self._last_remaining_plans = remaining_plans
        self.retained_mutations = summary[5]
        self._generation_inflight = False
        return RunSummary(
            elapsed_ms=0,
            success=self.stop_reason != StopReason.RESOURCE_FAILURE,
            attempt=attempt,
            representative_runs=representative_runs,
            remaining_plans=remaining_plans,
            attempt_result=self.attempt_result,
            stop_reason=self.stop_reason,
            collection=self.collection,
            retained_mutations=self.retained_mutations,
        )

    def cancel_replay_child(self) -> None:
        if self.transport is not None:
            self.transport.cancel_child()

    @_resident_operation
    def validate_replay_descriptor(
            self, descriptor: str | bytes, timeout: Optional[float]) -> bool:
        """Validate against the live native grammar/capture bounds without a child."""
        if not self.replay_mode:
            raise RuntimeError("Descriptor validation requires a resident session")
        try:
            encoded = self._encode_replay_descriptor(descriptor)
        except ValueError:
            return False
        assert self.transport is not None
        self.transport.send_command(REPLAY_COMMAND_VALIDATE)
        self.transport.send_replay_case(0, encoded)
        code = self.transport.read_ack(timeout)
        if code not in (0, 1):
            raise RuntimeError(f"Resident validation returned unknown code {code}")
        return code == 0

    def shutdown_replay(self, timeout: Optional[float] = None) -> None:
        """Bound lock acquisition and acknowledgement by the caller's budget."""
        if not self.replay_mode or self.transport is None:
            return
        budget = self.forkserver_response_timeout() if timeout is None else timeout
        expires = time.monotonic() + budget
        if not self._resident_lock.acquire(timeout=max(0, budget)):
            raise TimeoutError("Resident shutdown timed out waiting for execution owner")
        try:
            self.transport.check_healthy()
            self.transport.send_command(REPLAY_COMMAND_SHUTDOWN)
            code = self.transport.read_ack(max(0, expires - time.monotonic()))
            if code != 0:
                raise RuntimeError(f"Resident shutdown refused with code {code}")
        except BaseException:
            self.transport.poison()
            raise
        finally:
            self._resident_lock.release()

    def _cleanup_process_group(
            self, grace: float, wait_before_signal: float = 0.0) -> None:
        if self.process is None or self._process_cleanup_done:
            return
        process = self.process
        if self.pgid is None:
            self.pgid = self.registry.pgid(process)
        retry = self._process_cleanup_started
        self._process_cleanup_started = True
        if not retry and wait_before_signal and process.poll() is None:
            try:
                process.wait(timeout=wait_before_signal)
            except subprocess.TimeoutExpired:
                pass
        if self.pgid is not None:
            binradar_utils.kill_process_group(
                self.pgid, grace=0 if retry else grace,
                first_signal=signal.SIGKILL if retry else signal.SIGINT)
        else:
            logger.warning(
                f"[TRACER] [{self.mode}] No registered process group for pid "
                f"{process.pid}")
            try:
                process.kill()
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=self.process_reap_timeout)
        except subprocess.TimeoutExpired:
            if self.pgid is not None:
                binradar_utils.kill_process_group(
                    self.pgid, grace=0, first_signal=signal.SIGKILL)
            else:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            try:
                process.wait(timeout=self.process_reap_timeout)
            except subprocess.TimeoutExpired:
                logger.error(
                    f"[TRACER] [{self.mode}] Tracer did not reap after "
                    "process-group SIGKILL")
        if process.poll() is None:
            return
        self._process_cleanup_done = True
        self.registry.unregister(process)

    def stop(self) -> None:
        try:
            if self.transport is not None:
                self.transport.cleanup()
                self.transport = None
            if self.process is not None:
                logger.info(f"[TRACER] [{self.mode}] Stopping tracer process...")
                self._cleanup_process_group(
                    grace=self.process_cleanup_grace,
                    wait_before_signal=self.process_cleanup_wait)
                if self._process_cleanup_done:
                    self.process = None
        finally:
            if self._stderr_log is not None:
                self._stderr_log.close()
                if self._stderr_log.error is not None:
                    logger.error(f"[TRACER] stderr log failed: {self._stderr_log.error}")


class SolverExecutor:
    def __init__(
            self, mode: str, testcase: str, run_dir: str, env: Dict[str, str],
            workdir: str, deadline: Deadline, fuzzy: bool = False,
            reverse_directed: bool = False,
            registry: ProcessRegistry = PROCESS_REGISTRY):
        self.mode = mode
        self.testcase = testcase
        self.run_dir = run_dir
        self.env = env
        self.workdir = workdir
        self.deadline = deadline
        self.fuzzy = fuzzy
        self.reverse_directed = reverse_directed
        self.registry = registry
        self.out_dir = os.path.join(run_dir, f"{mode}-tests")
        self.command: List[str] = []
        self.log_fp: Optional[BinaryIO] = None
        self.process: Optional[subprocess.Popen] = None
        self.pgid: Optional[int] = None
        self.run_result: Optional[binradar_utils.ExecutionResult] = None
        self.timed_out = False

    def _prepare(self) -> None:
        global_bitmap = os.path.join(self.run_dir, f"{self.mode}-branch-bitmap")
        context_bitmap = os.path.join(self.run_dir, f"{self.mode}-context-bitmap")
        memory_bitmap = os.path.join(self.run_dir, f"{self.mode}-memory-bitmap")
        os.makedirs(self.out_dir, exist_ok=True)
        for bitmap in (global_bitmap, context_bitmap, memory_bitmap):
            with open(bitmap, "w", encoding="utf-8"):
                pass
        solver_bin = (paths.SOLVER_SMT_BIN if self.reverse_directed else
                      (paths.SOLVER_FUZZY_BIN if self.fuzzy else paths.SOLVER_SMT_BIN))
        self.command = [
            "stdbuf", "-o0", solver_bin, "-i", self.testcase,
            "-o", self.out_dir, "-b", global_bitmap, "-c", context_bitmap,
            "-m", memory_bitmap,
        ]
        self.log_fp = open(
            os.path.join(self.run_dir, f"{self.mode}-solver.log"), "wb")

    def start(self) -> None:
        self._prepare()
        logger.info(
            f"[SOLVER] [{self.mode}] Starting solver with command: "
            f"{' '.join(self.command)}")
        logger.debug(
            f"[SOLVER] [{self.mode}] phase deadline: {self.deadline.expires_at}")
        assert self.log_fp is not None
        self.process = subprocess.Popen(
            self.command, stdout=self.log_fp, stderr=subprocess.STDOUT,
            cwd=self.run_dir, env=self.env, start_new_session=True)
        self.pgid = self.registry.register(self.process)
        startup_wait = self.deadline.remaining(SOLVER_WAIT_TIME_AT_STARTUP)
        if startup_wait is None:
            startup_wait = SOLVER_WAIT_TIME_AT_STARTUP
        if startup_wait > 0:
            time.sleep(startup_wait)

    def create_inputs(self) -> None:
        if self.process is None:
            raise RuntimeError(
                f"[SOLVER] [{self.mode}] Solver process not started")
        logger.info(f"[SOLVER] [{self.mode}] Sending signal to create inputs...")
        self.process.send_signal(signal.SIGUSR1)

    def wait(self) -> Tuple[int, bool]:
        if self.process is None:
            raise RuntimeError(
                f"[SOLVER] [{self.mode}] Solver process not started - cannot wait")
        started = time.monotonic()
        self.timed_out = False
        while True:
            remaining = self.deadline.remaining(SOLVER_TIMEOUT)
            if remaining == 0:
                self.timed_out = True
                break
            try:
                self.process.wait(timeout=remaining)
                break
            except subprocess.TimeoutExpired:
                if self.deadline.expired():
                    self.timed_out = True
                    break
        if self.timed_out:
            logger.info(
                f"[SOLVER] [{self.mode}] Solver reached its phase deadline. "
                "Let us stop it.")
            try:
                self.process.send_signal(signal.SIGUSR2)
            except ProcessLookupError:
                pass
            try:
                self.process.wait(SOLVER_TIMEOUT)
            except subprocess.TimeoutExpired:
                logger.info(f"[SOLVER] [{self.mode}] Solver will be killed.")
                self._kill_group()
        succeeded = not self.timed_out and self.process.returncode == 0
        return int((time.monotonic() - started) * 1000), succeeded

    def _kill_group(self) -> None:
        if self.process is None:
            return
        if self.pgid is None:
            self.pgid = self.registry.pgid(self.process)
        if self.pgid is not None:
            binradar_utils.kill_process_group(self.pgid, grace=1)
        else:
            logger.warning(
                f"[SOLVER] [{self.mode}] No registered process group for pid "
                f"{self.process.pid}")
            try:
                self.process.kill()
            except ProcessLookupError:
                pass

    def stop(self) -> None:
        try:
            if self.process is not None:
                process = self.process
                logger.info(f"[SOLVER] [{self.mode}] Stopping solver process...")
                if process.poll() is None:
                    try:
                        process.terminate()
                    except ProcessLookupError:
                        pass
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self._kill_group()
                        try:
                            process.wait(timeout=1)
                        except subprocess.TimeoutExpired:
                            pass
                self._kill_group()
                if process.poll() is not None:
                    self.registry.unregister(process)
                    self.process = None
        finally:
            if self.log_fp is not None and not self.log_fp.closed:
                self.log_fp.close()


class PhaseSession:
    """LIFO owner for one phase's SHM, executors, transports and processes."""

    def __init__(
            self, mode: str, timeout: Optional[float], factor: float = 1.0,
            registry: ProcessRegistry = PROCESS_REGISTRY):
        self.mode = mode
        self.deadline = Deadline.from_timeout(timeout, factor)
        self.registry = registry
        self._cleanups: List[Tuple[str, Callable[[], None]]] = []
        self._closed = False

    def __enter__(self) -> "PhaseSession":
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        del exc_type
        del traceback
        self.close(primary_exception=exc)
        return False

    def own(self, name: str, cleanup: Callable[[], None]) -> None:
        self._cleanups.append((name, cleanup))

    def shared_memory(
            self, env: Dict[str, str], include_patch_key: bool = False
    ) -> SharedMemoryManager:
        # The phase mode scopes a seeded key stream: one driver seed covers
        # concurrent producer phases, and each phase must still receive
        # distinct SysV segments.
        manager = SharedMemoryManager(env, identity=self.mode)
        self.own("shared memory", manager.cleanup)
        manager.assign_random_keys()
        if include_patch_key:
            manager.assign_random_key_for_binradar()
        return manager

    def start_solver(self, **kwargs) -> SolverExecutor:
        solver = SolverExecutor(
            deadline=self.deadline, registry=self.registry, **kwargs)
        self.own("solver", solver.stop)
        solver.start()
        return solver

    def start_tracer(self, **kwargs) -> TracerExecutor:
        tracer = TracerExecutor(
            deadline=self.deadline, registry=self.registry, **kwargs)
        self.own("tracer", tracer.stop)
        tracer.start()
        return tracer

    def track_process(self, process: subprocess.Popen) -> None:
        self.registry.register(process)
        self.own(
            f"process {process.pid}", lambda: self.registry.stop(process))

    def close(self, primary_exception: Optional[BaseException] = None) -> None:
        if self._closed:
            return
        self._closed = True
        failures: List[Tuple[str, BaseException]] = []
        while self._cleanups:
            name, cleanup = self._cleanups.pop()
            try:
                cleanup()
            except BaseException as exc:
                failures.append((name, exc))
                logger.error(f"[CLEANUP] Failed to release {name}: {exc}")
        if failures and primary_exception is None:
            name, failure = failures[0]
            raise RuntimeError(f"Failed to release {name}") from failure
