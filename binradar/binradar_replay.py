"""Local replay service for a resident BinRadar generation snapshot.

The orchestrator publishes ``<rundir>/replay.sock`` as a symlink to its short,
private Unix-domain socket under ``/tmp``. Clients resolve it before connecting.
Requests are newline-delimited JSON, one per connection. GPE endpoints also
accept ``stop-generation``: request FINISH after the current complete attempt,
without shutting down the resident. Published retained prefixes are replayable
while generation continues; only one native execution owner issues commands.

    {"op":"status"}
    {"op":"evaluate","patches":[{"id":1,"predicate":"rax <= 0"}]}
    {"op":"shutdown"}

A patch entry carries exactly ``id`` and ``predicate``. The endpoint selects
the resident run. GPE clients can additionally pin ``execution_sha256`` when
reusing a committed inventory. The native tracer checks the running grammar.
The service maps caller IDs to request-local work and never lets a caller ID
become a native index. Status reports ``mutation_ids`` and ``inventory_revision``.
An explicit revision pins that prefix; selected IDs must belong to it. Without
one, admission pins the current prefix and preserves selected-ID intersection
semantics. Omitting IDs requests every plan in the pinned prefix.

Guest execution stays in the existing tracer/solver runtime.  This module only
frames requests, serializes evaluation admission, streams case rows from the
native parent and keeps a synchronized, host-owned progress view for status.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import secrets
import select
import socket
import stat
import struct
import tempfile
import threading
import time
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from . import binradar_runtime
from . import binradar_taosc_predicates
from . import logger

SOCKET_NAME = "replay.sock"
MAX_REQUEST_BYTES = 1 << 20
MAX_PATCHES = 65536
MAX_IDENTIFIER = 2 ** 63 - 1
SOCKET_BACKLOG = 8
CLIENT_READ_TIMEOUT = 30.0
# The longest native case reply text is a short diagnostic; the descriptor
# bound is enforced natively.
MAX_STATES = ("starting", "generating", "ready", "evaluating", "stopping")


class ReplayProtocolError(ValueError):
    """A client request the service refuses without touching tracer state."""


class GenerationAdmissionClosed(TimeoutError):
    """Generation closed while queued; no generation attempt was consumed."""


@dataclass(frozen=True)
class Patch:
    id: int
    predicate: str


@dataclass
class GenerationProgress:
    """Synchronized host-owned view; status never waits for the native pipe."""

    state: str = "starting"
    generation_stop: str | None = None
    remaining_plans: int | None = None
    retained_mutations: int = 0
    error: str | None = None

    def snapshot(self) -> dict[str, object]:
        return {
            "state": self.state,
            "generation_stop": self.generation_stop,
            "remaining_plans": self.remaining_plans,
            "retained_mutations": self.retained_mutations,
        }


@dataclass(frozen=True)
class CaseRow:
    patch_id: int
    mutation: int
    source: str
    outcome: str
    reason: str


@dataclass
class _Evaluation:
    patches: list[Patch]
    mutations: list[int]
    revision: int
    pinned: bool
    cancelled: threading.Event = field(default_factory=threading.Event)
    lowered: list | None = None
    validation: int = 0
    slice_started: float = 0.0
    slice_steps: int = 0
    cursor: int = 0
    total: int = 0
    unavailable: int = 0
    ignored: int = 0
    rows: deque = field(default_factory=deque)
    complete: bool = False


@dataclass
class _GenerationCall:
    operation: str
    done: bool = False
    result: object = None
    error: BaseException | None = None


@dataclass
class _CaseFailure:
    mutation: int
    reason: str


def extend_inventory_digest(digest, ids: list[int]) -> None:
    """Bind the exact ordered prefix independently of publication boundaries."""
    if ids:
        digest.update(struct.pack(f"<{len(ids)}I", *ids))


def parse_request(data: bytes, *, gpe: bool = False) -> dict[str, object]:
    """Parse exactly one request object, rejecting unknown/malformed fields."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReplayProtocolError("request is not valid UTF-8") from exc
    if not text.strip():
        raise ReplayProtocolError("empty request")
    try:
        request = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ReplayProtocolError(f"malformed JSON: {exc}") from exc
    if not isinstance(request, dict):
        raise ReplayProtocolError("request must be a JSON object")
    op = request.get("op")
    if not isinstance(op, str):
        raise ReplayProtocolError("request field 'op' must be a string")
    if op == "status":
        _reject_extra_keys(request, {"op", "ready_only", "after_revision"})
        if type(request.get("ready_only", False)) is not bool:
            raise ReplayProtocolError("ready_only must be a boolean")
        if "after_revision" in request:
            after = request["after_revision"]
            if type(after) is not int or not 0 <= after <= 0xffffffff:
                raise ReplayProtocolError("after_revision must be a uint32")
        return request
    if op == "shutdown":
        _reject_extra_keys(request, {"op"})
        return {"op": "shutdown"}
    if op == "stop-generation" and gpe:
        _reject_extra_keys(request, {"op"})
        return {"op": "stop-generation"}
    if op == "evaluate":
        allowed = {"op", "patches", "mutation_ids", "inventory_revision"}
        if "inventory_revision" in request and (
                type(request["inventory_revision"]) is not int
                or not 0 <= request["inventory_revision"] <= 0xffffffff):
            raise ReplayProtocolError("inventory_revision must be a uint32")
        if gpe:
            allowed.add("execution_sha256")
            if "execution_sha256" in request and not isinstance(request["execution_sha256"], str):
                raise ReplayProtocolError("invalid resident execution identity")
        _reject_extra_keys(request, allowed)
        request["patches"] = parse_patches(request.get("patches"))
        if "mutation_ids" in request:
            ids = request["mutation_ids"]
            if (not isinstance(ids, list) or not ids
                    or any(type(item) is not int or not 0 < item <= 0xffffffff for item in ids)
                    or len(set(ids)) != len(ids)):
                raise ReplayProtocolError("mutation_ids must be a non-empty array of unique positive uint32 IDs")
        return request
    raise ReplayProtocolError(f"unknown op {op!r}")


def _reject_extra_keys(request: dict[str, object], allowed: set) -> None:
    extra = set(request) - allowed
    if extra:
        raise ReplayProtocolError(
            f"unexpected request field(s): {', '.join(sorted(extra))}")


def parse_patches(value: object) -> list[Patch]:
    """Validate the whole batch before any candidate is admitted."""
    if not isinstance(value, list) or not value:
        raise ReplayProtocolError("'patches' must be a non-empty array")
    if len(value) > MAX_PATCHES:
        raise ReplayProtocolError(
            f"'patches' carries more than {MAX_PATCHES} entries")
    patches: list[Patch] = []
    seen = set()
    for index, entry in enumerate(value):
        if not isinstance(entry, dict):
            raise ReplayProtocolError(f"patch {index} must be an object")
        extra = set(entry) - {"id", "predicate"}
        if extra:
            raise ReplayProtocolError(
                f"patch {index} has unexpected field(s): "
                f"{', '.join(sorted(extra))}")
        identifier = entry.get("id")
        predicate = entry.get("predicate")
        if not isinstance(identifier, int) or isinstance(identifier, bool) or \
                not 1 <= identifier <= MAX_IDENTIFIER:
            raise ReplayProtocolError(
                f"patch {index} id must be a positive integer")
        if identifier in seen:
            raise ReplayProtocolError(f"duplicate patch id {identifier}")
        if not isinstance(predicate, str) or not predicate.strip():
            raise ReplayProtocolError(
                f"patch {identifier} predicate must be a non-empty string")
        seen.add(identifier)
        patches.append(Patch(identifier, predicate))
    return patches


def lower_predicate(family: str, predicate: str) -> str:
    """Lower one source predicate in the running artifact's existing grammar.

    The native tracer parses and evaluates the result; this call only rejects
    input that is malformed for the selected family before any child forks.
    """
    text = predicate.strip()
    if family == binradar_taosc_predicates.PredicateFamily.GENERIC_ERM.value:
        return binradar_taosc_predicates.predicate_to_branch_patch_str(text)
    if family == binradar_taosc_predicates.PredicateFamily.CWE805_ERM.value:
        parsed = binradar_taosc_predicates.parse_CWE805_predicate(text)
        return binradar_taosc_predicates.predicate_descriptor(parsed)
    raise ReplayProtocolError(f"unsupported predicate family {family!r}")


SUPPORTED_FAMILIES = (
    binradar_taosc_predicates.PredicateFamily.GENERIC_ERM,
    binradar_taosc_predicates.PredicateFamily.CWE805_ERM,
)


def parse_family(name: str) -> binradar_taosc_predicates.PredicateFamily:
    """Reject any family without an existing cached replay grammar."""
    try:
        family = binradar_taosc_predicates.PredicateFamily(name)
    except ValueError as exc:
        raise ValueError(
            f"replay does not support generation family {name!r}") from exc
    if family not in SUPPORTED_FAMILIES:
        raise ValueError(
            f"replay does not support generation family {name!r}")
    return family


class ReplayServer:
    """Host listener with one evaluation owner and independent status reads."""

    control_timeout = 10.0
    generation_slice_attempts = 16
    generation_slice_seconds = 10.0
    replay_slice_seconds = 30.0
    replay_slice_steps: int | None = None
    replay_buffer_rows = 32

    def __init__(self, run_dir: str, family: str, stack_size: int = 0, *,
                 gpe_generation=None):
        self.run_dir = str(run_dir)
        self.path = os.path.join(self.run_dir, SOCKET_NAME)
        self.gpe_generation = gpe_generation
        self.resident_id = secrets.token_hex(32)
        self.execution_sha256: str | None = None
        self.model_sha256: str | None = None
        if gpe_generation is not None:
            if family != "GPE/1" or gpe_generation.binding is None:
                raise ValueError("GPE replay requires an admitted BRGC generation")
            self.family = None
        else:
            self.family = parse_family(family)
        self.stack_size = stack_size
        self.progress = GenerationProgress()
        self.shutdown_requested = threading.Event()
        # Only a socket request can turn an interrupted CLI run into a normal exit.
        self.client_shutdown = False
        self._finish_requested = False
        # GPE collection closure never cancels a native attempt or its parent.
        self.generation_stop_requested = threading.Event()
        self._lock = threading.RLock()
        self._evaluation_idle = threading.Event()
        self._evaluation_idle.set()
        self._batch_cancel: threading.Event | None = None
        self._evaluation_connection: socket.socket | None = None
        self._connections: set[socket.socket] = set()
        self._socket: socket.socket | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._public_identity: tuple[int, int] | None = None
        self._private_dir: str | None = None
        self._private_identity: tuple[int, int] | None = None
        self._socket_path: str | None = None
        self._lifecycle_lock = threading.RLock()
        self._listener: threading.Thread | None = None
        self._running = False
        self._tracer: binradar_runtime.TracerExecutor | None = None
        self._mutation_ids: list[int] = []
        self._digest_ids = self._mutation_ids
        self._digest_revision = 0
        self._inventory_digest = hashlib.sha256()
        self._generation_retained = 0
        self._generation_attempt = 0
        self._inventory_published_at = time.monotonic()
        self._generation_finished = False
        self._condition = threading.Condition(self._lock)
        self._owner: threading.Thread | None = None
        self._generation_calls: deque[_GenerationCall] = deque()
        self._evaluation: _Evaluation | None = None
        self._active: tuple[str, _Evaluation | None] | None = None

    def _stopping_error(self) -> Exception:
        if self.progress.error is not None:
            return RuntimeError(self.progress.error)
        return InterruptedError("resident is stopping")

    def _ensure_owner(self) -> None:
        with self._condition:
            if self.shutdown_requested.is_set():
                raise self._stopping_error()
            if self._owner is None:
                self._owner = threading.Thread(
                    target=self._execution_loop, name="replay-execution", daemon=True)
                try:
                    self._owner.start()
                except BaseException:
                    if self._owner.ident is None:
                        self._owner = None
                    raise

    def _generation_call(self, tracer, operation: str):
        if tracer is not self.tracer:
            self.attach_tracer(tracer)
        call = _GenerationCall(operation)
        with self._condition:
            self._ensure_owner()
            if operation == "finish":
                if self._finish_requested:
                    raise RuntimeError("FINISH has already been requested")
                self._finish_requested = True
            elif self._finish_requested or self._generation_finished:
                raise GenerationAdmissionClosed("generation is already finished")
            self._generation_calls.append(call)
            self._condition.notify_all()
            self._condition.wait_for(lambda: call.done or self.shutdown_requested.is_set())
            draining = not call.done
        if draining:
            # The generation caller may itself own PhaseSession teardown. Do not
            # wait for a stalled SUMMARY/FINISH before starting the drain budget.
            with self._lifecycle_lock:
                self._join_owner()
            if self.progress.error is not None:
                raise RuntimeError(self.progress.error)
        if call.error is not None:
            raise call.error
        return call.result

    def run_generation_attempt(self, tracer) -> binradar_runtime.RunSummary:
        """Execute exactly one caller-budgeted attempt through the native owner."""
        return self._generation_call(tracer, "generate")

    def finish_generation(self, tracer) -> dict:
        """FINISH only after prior replies, publishing the final retained prefix."""
        return self._generation_call(tracer, "finish")

    def _publish_inventory(self, tracer, *, force: bool = False) -> None:
        now = time.monotonic()
        with self._lock:
            if self.shutdown_requested.is_set():
                return
            revision = len(self._mutation_ids)
            due = (force or (not revision and self._generation_retained > 0)
                   or self._generation_retained - revision >= 32
                   or (self._generation_retained > revision
                       and now - self._inventory_published_at >= 60.0))
        if not due:
            return
        next_revision, ids = tracer.retained_inventory(revision, self.control_timeout)
        with self._lock:
            if next_revision != revision + len(ids):
                raise RuntimeError("resident inventory revision disagrees with delta")
            if ids and self._mutation_ids and ids[0] <= self._mutation_ids[-1]:
                raise RuntimeError("resident inventory is not append-only")
            self._mutation_ids.extend(ids)
            self.progress.retained_mutations = next_revision
            self._inventory_published_at = now

    def _execution_loop(self) -> None:
        # Zero commands means the next turn has not started. Replay counters
        # belong to a batch, so a new batch cannot inherit the preceding turn.
        generation_attempts = 0
        generation_started = 0.0
        try:
            while True:
                with self._condition:
                    if self.shutdown_requested.is_set():
                        return
                    tracer = self._tracer
                    if tracer is None:
                        self._condition.wait(0.1)
                        continue
                    if tracer.process is None or tracer.process.poll() is not None:
                        raise RuntimeError("Resident tracer parent exited")
                    batch = self._evaluation
                    if batch is not None and batch.cancelled.is_set():
                        batch.complete = True
                        self._condition.notify_all()
                    replay_ready = (batch is not None and batch.lowered is not None
                                    and not batch.complete and len(batch.rows) < self.replay_buffer_rows)
                    now = time.monotonic()
                    generation_due = bool(self._generation_calls)
                    if (generation_due and replay_ready and not self._generation_finished
                            and self._generation_calls[0].operation == "generate"):
                        if batch.slice_steps:
                            generation_due = (
                                now - batch.slice_started >= self.replay_slice_seconds
                                or (self.replay_slice_steps is not None
                                    and batch.slice_steps >= self.replay_slice_steps))
                        elif generation_attempts:
                            generation_due = (generation_attempts < self.generation_slice_attempts
                                              and now - generation_started < self.generation_slice_seconds)
                    if (not self._finish_requested and self._generation_retained > len(self._mutation_ids)
                            and now - self._inventory_published_at >= 60.0):
                        call = _GenerationCall("inventory")
                        self._active = ("inventory", None)
                    elif generation_due:
                        call = self._generation_calls.popleft()
                        self._active = (call.operation, None)
                    elif replay_ready:
                        call = None
                        generation_attempts = 0
                        if not batch.slice_steps:
                            batch.slice_started = now
                        batch.slice_steps += 1
                        self._active = ("validate" if batch.validation < len(batch.lowered)
                                        else "case", batch)
                    else:
                        self._condition.wait(0.1)
                        continue
                try:
                    if call is not None:
                        try:
                            if call.operation == "generate":
                                if self._generation_finished:
                                    raise GenerationAdmissionClosed("generation is already finished")
                                deadline = getattr(tracer, "deadline", None)
                                if deadline is not None and deadline.expired():
                                    raise GenerationAdmissionClosed("generation deadline expired before admission")
                                with self._lock:
                                    if (self.generation_stop_requested.is_set()
                                            and self._generation_attempt > 0):
                                        raise GenerationAdmissionClosed(
                                            "generation collection stopped before admission")
                                if not generation_attempts:
                                    generation_started = now
                                generation_attempts += 1
                                if batch is not None:
                                    batch.slice_steps = 0
                                call.result = tracer.run()
                                with self._lock:
                                    summary = call.result
                                    self._generation_finished = summary.stop_reason != binradar_runtime.StopReason.CONTINUE
                                    self._generation_attempt = summary.attempt
                                    self._generation_retained = summary.retained_mutations
                                    self.progress.remaining_plans = summary.remaining_plans
                                    if self.progress.state == "starting":
                                        self.progress.state = "generating"
                                self._publish_inventory(tracer)
                            elif call.operation == "finish":
                                call.result = tracer.finish_generation()
                                ids = call.result["mutation_ids"]
                                with self._lock:
                                    revision = len(self._mutation_ids)
                                    if (len(ids) != self._generation_retained or len(ids) < revision
                                            or any(old != new for old, new in zip(self._mutation_ids, ids))):
                                        raise RuntimeError("FINISH inventory differs from committed prefix")
                                    self._mutation_ids.extend(ids[revision:])
                                    self.progress.retained_mutations = len(ids)
                                    self.progress.remaining_plans = call.result['remaining_plans']
                                    self._generation_finished = True
                                    # FINISH acknowledges the native READY boundary,
                                    # even when no mutation was retained. Context
                                    # callers need not enter serve() to observe it.
                                    self.progress.state = 'ready'
                            else:
                                self._publish_inventory(tracer, force=True)
                        except GenerationAdmissionClosed as exc:
                            call.error = exc
                        except InterruptedError as exc:
                            call.error = exc
                            if not self.shutdown_requested.is_set():
                                raise
                        except BaseException as exc:
                            call.error = exc
                            raise
                    else:
                        assert batch is not None
                        self._replay_step(tracer, batch)
                finally:
                    with self._condition:
                        self._active = None
                        if call is not None:
                            call.done = True
                        if (call is not None or batch.complete or batch.cancelled.is_set()
                                or len(batch.rows) == 1):
                            self._condition.notify_all()
        except BaseException as exc:
            self._fail(f"Resident execution failed: {exc}")
        finally:
            with self._condition:
                for call in self._generation_calls:
                    call.error = self._stopping_error()
                    call.done = True
                self._generation_calls.clear()
                if self._evaluation is not None:
                    self._evaluation.complete = True
                self._condition.notify_all()

    def _replay_step(self, tracer, batch: _Evaluation) -> None:
        assert batch.lowered is not None
        if batch.cancelled.is_set():
            return
        if batch.validation < len(batch.lowered):
            patch, descriptor = batch.lowered[batch.validation]
            if not tracer.validate_replay_descriptor(descriptor, self.control_timeout):
                with self._condition:
                    batch.rows.append({"error": f"patch {patch.id} exceeds native predicate or capture limits"})
                    batch.complete = True
                return
            batch.validation += 1
            return
        if not batch.mutations:
            with self._condition:
                batch.rows.append({"error": "no retained mutations; zero coverage"})
                batch.complete = True
            return
        patch, descriptor = batch.lowered[batch.cursor // len(batch.mutations)]
        mutation = batch.mutations[batch.cursor % len(batch.mutations)]
        try:
            result = tracer.request_replay_case(
                mutation, descriptor, self._case_timeout(tracer),
                cancel_event=batch.cancelled)
        except InterruptedError:
            if batch.cancelled.is_set() or self.shutdown_requested.is_set():
                return
            raise
        with self._condition:
            if batch.cancelled.is_set() or self.shutdown_requested.is_set():
                return
            outcome = self._outcome_name(result)
            batch.rows.append({
                "mutation": result.mutation, "patch": patch.id,
                "source": result.source, "outcome": outcome,
                "reason": self._reason_name(result), "capture": result.capture,
                **({"prefix_fired": True} if self.gpe_generation is not None
                   and result.prefix_fired else {}),
            })
            batch.cursor += 1
            batch.total += 1
            batch.unavailable += outcome == "unavailable"
            batch.ignored += outcome == "ignored"
            # A completed batch needs no further native turn. The sender can
            # drain both rows even if the next GENERATE takes minutes.
            if batch.cursor == len(batch.lowered) * len(batch.mutations):
                if tracer.process is None or tracer.process.poll() is not None:
                    raise RuntimeError("Resident tracer parent exited")
                batch.rows.append({
                    "done": True, "cases": batch.total,
                    "unavailable": batch.unavailable, "ignored": batch.ignored,
                    "patches": len(batch.lowered), "mutations": len(batch.mutations),
                    "coverage": "partial" if batch.unavailable or batch.ignored else "complete",
                })
                batch.complete = True

    def _join_owner(self) -> None:
        owner = self._owner
        if owner is None or owner is threading.current_thread():
            return
        owner.join(self.control_timeout)
        if owner.is_alive():
            self._fail("Resident execution did not reach its shutdown boundary")
            tracer = self.tracer
            if tracer is not None:
                tracer._cleanup_process_group(grace=0)
            owner.join(self.control_timeout)
            if owner.is_alive():
                raise RuntimeError("Resident execution owner failed to drain")

    def shutdown_tracer(self, tracer) -> None:
        self.request_shutdown()
        self._join_owner()
        tracer.shutdown_replay(timeout=self.control_timeout)

    def start(self) -> None:
        with self._lifecycle_lock:
            if os.path.lexists(self.path):
                raise RuntimeError(
                    f"replay socket already exists; a server may be running: "
                    f"{self.path}")
            try:
                os.makedirs(self.run_dir, exist_ok=True)
                # TMPDIR may itself exceed sockaddr_un.sun_path.  Always use
                # a short, owner-only directory, even for short public paths.
                self._private_dir = tempfile.mkdtemp(
                    prefix="binradar-replay-", dir="/tmp")
                info = os.lstat(self._private_dir)
                self._private_identity = (info.st_dev, info.st_ino)
                self._socket_path = os.path.join(self._private_dir, SOCKET_NAME)
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self._socket = listener
                listener.bind(self._socket_path)
                info = os.lstat(self._socket_path)
                self._socket_identity = (info.st_dev, info.st_ino)
                os.chmod(self._socket_path, stat.S_IRUSR | stat.S_IWUSR)
                listener.listen(SOCKET_BACKLOG)
                # Record the symlink inode before exposing it.  Hard-linking
                # the symlink itself publishes atomically without clobbering,
                # and a concurrent replacement can never become our property.
                # Stage beside the public endpoint so publication also works
                # when the run directory and /tmp are on different mounts.
                staging_path = os.path.join(
                    self.run_dir, f".replay-{secrets.token_hex(16)}")
                os.symlink(self._socket_path, staging_path)
                try:
                    info = os.lstat(staging_path)
                    self._public_identity = (info.st_dev, info.st_ino)
                    try:
                        os.link(staging_path, self.path, follow_symlinks=False)
                    except FileExistsError as exc:
                        raise RuntimeError(
                            f"replay socket already exists; a server may be running: "
                            f"{self.path}") from exc
                finally:
                    os.unlink(staging_path)
                self._running = True
                self._listener = threading.Thread(
                    target=self._accept_loop, args=(listener,),
                    name="replay-listener", daemon=True)
                self._listener.start()
            except BaseException:
                self.close()
                raise

    def request_shutdown(self) -> None:
        """Stop admission and interrupt only the current native request."""
        with self._condition:
            self.progress.state = "stopping"
            self.shutdown_requested.set()
            if self._batch_cancel is not None:
                self._batch_cancel.set()
            tracer = self._tracer
            connection = self._evaluation_connection
            if tracer is not None and self._active is not None and self._active[0] in ("generate", "case"):
                try:
                    tracer.cancel_replay_child()
                except (OSError, RuntimeError):
                    pass  # The execution owner propagates channel/parent failure.
            self._condition.notify_all()
        if connection is not None:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self) -> None:
        with self._lifecycle_lock:
            self.request_shutdown()
            self._running = False
            listener, self._socket = self._socket, None
            if listener is not None:
                try:
                    listener.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                listener.close()
            thread, self._listener = self._listener, None
            # Thread.start() can fail before a thread exists.  Startup rollback
            # must still release every filesystem resource in that case.
            if thread is not None and thread.ident is not None:
                thread.join(timeout=self.control_timeout)
            with self._lock:
                connections = tuple(self._connections)
            for connection in connections:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            # PhaseSession may close the native transport as soon as close
            # returns, so no execution owner may survive endpoint retirement.
            try:
                self._join_owner()
            finally:
                self._retire_endpoint()

    def _retire_endpoint(self) -> None:
        # Replacing the public link must not prevent retirement of our socket.
        public_identity, self._public_identity = self._public_identity, None
        socket_identity, self._socket_identity = self._socket_identity, None
        private_identity, self._private_identity = self._private_identity, None
        try:
            self._unlink_owned(self.path, public_identity, link_target=self._socket_path)
        finally:
            try:
                self._unlink_owned(self._socket_path, socket_identity)
            finally:
                if self._owns_path(self._private_dir, private_identity):
                    try:
                        os.rmdir(self._private_dir)
                    except OSError as exc:
                        # Never recurse into unexpected replacement data.
                        if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                            raise

    @staticmethod
    def _owns_path(path: str | None, identity: tuple[int, int] | None) -> bool:
        if path is None or identity is None:
            return False
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return False
        return identity == (info.st_dev, info.st_ino)

    @classmethod
    def _unlink_owned(cls, path: str | None,
                      identity: tuple[int, int] | None, *,
                      link_target: str | None = None) -> None:
        if not cls._owns_path(path, identity):
            return
        if link_target is not None:
            # An unlinked public symlink's inode can be reused immediately.
            # Another server's unique private target must still be preserved.
            try:
                if os.readlink(path) != link_target:
                    return
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.EINVAL):
                    return
                raise
        os.unlink(path)

    def update_generation(self, **fields: object) -> None:
        with self._lock:
            for name, value in fields.items():
                if not hasattr(self.progress, name):
                    raise AttributeError(f"unknown progress field {name}")
                setattr(self.progress, name, value)

    def attach_tracer(self, tracer: binradar_runtime.TracerExecutor) -> None:
        with self._lock:
            if self._tracer is not None and self._tracer is not tracer:
                raise RuntimeError("resident execution owner already has a tracer")
        if self.gpe_generation is not None:
            from .native_exec import cached_sha256
            generation = getattr(tracer, "gpe_generation", None)
            if (generation is None or not getattr(tracer, "gpe_mode", False)
                    or generation.generation_id != self.gpe_generation.generation_id
                    or generation.binding != self.gpe_generation.binding):
                raise ValueError("Resident tracer belongs to another GPE generation")
            models = tracer.env.get("PLT_INFO_FILE")
            self.model_sha256 = cached_sha256(Path(models)) if models else None
            qasan_policy = {}
            if tracer.env.get("BINRADAR_GPE_QASAN") == "1":
                qasan_policy = {
                    "qasan_policy": "native-libqasan-shadow-v2",
                    "qasan_enabled": True,
                    "qasan_library_sha256": tracer.env.get("BINRADAR_GPE_QASAN_LIBRARY_SHA256"),
                    "qasan_guest_environment": tracer.env.get("QEMU_SET_ENV"),
                }
            self.execution_sha256 = hashlib.sha256(json.dumps({
                **qasan_policy,
                "generation_id": generation.generation_id,
                "tracer_sha256": cached_sha256(Path(tracer.command[0])),
                "model_sha256": self.model_sha256,
                "strict_audit": tracer.env.get("BINRADAR_REPLAY_STRICT_AUDIT") == "1",
                "replay_timeout": tracer.env.get("BINRADAR_REPLAY_CHILD_TIMEOUT"),
                "replay_no_observation_limit": tracer.env.get('BINRADAR_REPLAY_NO_OBSERVATION_LIMIT'),
                "qemu_rand_seed": tracer.env.get('QEMU_RAND_SEED'),
                "child_timeout": tracer.env.get("BINRADAR_FORKSERVER_CHILD_TIMEOUT"),
                "capture_max_bytes": tracer.env.get("BRCACHE_MAX_BYTES"),
                "mount_namespace": tracer.env.get("BINRADAR_GPE_MOUNT_NAMESPACE") == "1",
                "mapping_provider": tracer.env.get("BINRADAR_GPE_MAPPING_PROVIDER"),
                "invocation": tracer.command,
                "resident_id": self.resident_id,
            }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        elif getattr(tracer, "gpe_mode", False):
            raise ValueError("Legacy replay cannot attach a GPE tracer")
        with self._lock:
            if self._tracer is not None and self._tracer is not tracer:
                raise RuntimeError("resident execution owner already has a tracer")
            self._tracer = tracer
            self._generation_attempt = getattr(tracer, "iter", self._generation_attempt)
            self._generation_retained = getattr(tracer, "retained_mutations", self._generation_retained)
            tracer.replay_cancel_event = self.shutdown_requested

    @property
    def tracer(self) -> binradar_runtime.TracerExecutor | None:
        with self._lock:
            return self._tracer

    def _status(self, *, ready_only: bool = False,
                after_revision: int | None = None) -> dict[str, object]:
        with self._lock:
            status = self.progress.snapshot()
            if self.gpe_generation is not None:
                from .gpe_capture import encode_binding
                status.update({
                    "generation_id": self.gpe_generation.generation_id,
                    "gpe_version": 1, "brgc_version": 1, "selector_version": 1,
                    "gpe_binding": encode_binding(self.gpe_generation.binding).hex(),
                    "resident_id": self.resident_id,
                    "execution_sha256": self.execution_sha256,
                    "model_sha256": self.model_sha256,
                })
            revision = len(self._mutation_ids)
            available = (not self.shutdown_requested.is_set() and self._tracer is not None
                         and self.progress.state in ("generating", "ready", "evaluating")
                         and revision > 0)
            if self._evaluation is not None and self.progress.state == "ready":
                status["state"] = "evaluating"
            # Snapshot under the publication lock, encode after releasing it.
            include_ids = not ready_only or status["state"] == "ready"
            if after_revision is not None and after_revision > revision:
                raise ReplayProtocolError("resident inventory changed: unknown after_revision")
            if include_ids and after_revision is not None:
                # A delta must also detect replacement of an earlier ID, not just
                # a lower count. Only index newly published IDs on this owner.
                if self._digest_ids is not self._mutation_ids:
                    self._digest_ids = self._mutation_ids
                    self._digest_revision = 0
                    self._inventory_digest = hashlib.sha256()
                ids = self._mutation_ids[after_revision:]
                if self._digest_revision != revision:
                    extend_inventory_digest(self._inventory_digest, ids if self._digest_revision == after_revision
                                            else self._mutation_ids[self._digest_revision:])
                    self._digest_revision = revision
                status.update(after_revision=after_revision, mutation_ids=ids,
                              inventory_sha256=self._inventory_digest.hexdigest())
            elif include_ids:
                status["mutation_ids"] = self._mutation_ids.copy()
            status.update({
                "retained_mutations": revision,
                "inventory_revision": revision,
                "replay_available": available,
                "generation_attempt": self._generation_attempt,
                "generation_retained_mutations": self._generation_retained,
            })
            return status

    def _fail(self, message: str) -> None:
        with self._lock:
            if self.progress.error is None:
                self.progress.error = message
        logger.error(f"[REPLAY] {message}")
        self.request_shutdown()
        tracer = self.tracer
        transport = getattr(tracer, "transport", None)
        if transport is not None:
            transport.poison()

    def _accept_loop(self, listener: socket.socket) -> None:
        while self._running:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with self._lock:
                self._connections.add(connection)
            threading.Thread(
                target=self._connection_thread, args=(connection,),
                name="replay-connection", daemon=True).start()

    def _connection_thread(self, connection: socket.socket) -> None:
        try:
            self._handle(connection)
        except ReplayProtocolError as exc:
            try:
                self._send(connection, {"error": str(exc)})
            except OSError:
                pass
        except OSError:
            pass
        except Exception as exc:
            logger.error(f"[REPLAY] Connection failed: {exc}")
        finally:
            with self._lock:
                self._connections.discard(connection)
            connection.close()

    def _handle(self, connection: socket.socket) -> None:
        connection.settimeout(CLIENT_READ_TIMEOUT)
        data = bytearray()
        while b"\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                if not data:
                    return
                raise ReplayProtocolError("request must end with a newline")
            data.extend(chunk)
            if len(data) > MAX_REQUEST_BYTES:
                raise ReplayProtocolError("request is too large")
        line, _, trailing = bytes(data).partition(b"\n")
        if trailing.strip():
            raise ReplayProtocolError("one request per connection is allowed")
        request = parse_request(line, gpe=self.gpe_generation is not None)
        if "execution_sha256" in request and request["execution_sha256"] != self.execution_sha256:
            raise ReplayProtocolError("resident execution changed")
        operation = request["op"]
        if operation == "status":
            self._send(connection, self._status(ready_only=request.get("ready_only", False),
                                                after_revision=request.get("after_revision")))
        elif operation == "stop-generation":
            with self._lock:
                if self.shutdown_requested.is_set():
                    raise ReplayProtocolError("resident is stopping")
                self.generation_stop_requested.set()
            self._send(connection, {"accepted": True})
        elif operation == "shutdown":
            with self._lock:
                self.client_shutdown = True
                self.progress.state = "stopping"
            try:
                self._send(connection, {"accepted": True})
            finally:
                self.request_shutdown()
        else:
            patches = request["patches"]
            assert isinstance(patches, list)
            self._evaluate(connection, patches, request.get("mutation_ids"),
                           request.get("inventory_revision"))

    @staticmethod
    def _send(connection: socket.socket, payload: dict[str, object]) -> None:
        connection.sendall(json.dumps(payload, separators=(",", ":"))
                           .encode("utf-8") + b"\n")

    def _evaluate(self, connection: socket.socket, patches: list[Patch],
                  selected: list[int] | None = None,
                  revision: int | None = None) -> None:
        # Freeze one append-only prefix and its explicit population at admission.
        with self._condition:
            state = self.progress.state
            tracer = self._tracer
            if self._evaluation is not None or state == "evaluating":
                error = "busy"
            elif self.shutdown_requested.is_set() or (state != "ready" and not (
                    state == "generating" and self._mutation_ids)):
                error = f"state {state} cannot evaluate"
            elif tracer is None:
                error = "no resident snapshot"
            elif revision is not None and revision > len(self._mutation_ids):
                error = "unknown inventory_revision"
            else:
                error = None
                limit = len(self._mutation_ids) if revision is None else revision
                if selected is not None:
                    from bisect import bisect_left
                    mutations = []
                    for item in sorted(selected):
                        index = bisect_left(self._mutation_ids, item, 0, limit)
                        if index < limit and self._mutation_ids[index] == item:
                            mutations.append(item)
                        elif revision is not None:
                            error = "mutation_ids contains an ID outside inventory_revision"
                            break
                else:
                    mutations = self._mutation_ids[:limit]
                if error is None:
                    self._ensure_owner()
                    batch = _Evaluation(patches, mutations, limit, revision is not None)
                    self._evaluation = batch
                    self._batch_cancel = batch.cancelled
                    self._evaluation_connection = connection
                    self._evaluation_idle.clear()
        if error is not None:
            self._send(connection, {"error": error})
            return
        assert tracer is not None
        stopped = threading.Event()

        def cancel() -> None:
            with self._condition:
                if stopped.is_set() or self._evaluation is not batch or batch.cancelled.is_set():
                    return
                batch.cancelled.set()
                # Validation, queued generation and post-terminal closes have
                # no child belonging to this evaluation to cancel.
                if self._active == ("case", batch):
                    try:
                        tracer.cancel_replay_child()
                    except (OSError, RuntimeError):
                        pass
                self._condition.notify_all()

        def watch_disconnect() -> None:
            poller = select.poll()
            poller.register(connection, select.POLLIN | select.POLLHUP |
                            select.POLLERR | select.POLLRDHUP)
            poller.poll()
            cancel()

        monitor = None

        def release() -> None:
            if stopped.is_set():
                return
            stopped.set()
            try:
                connection.shutdown(socket.SHUT_RD)
            except OSError:
                pass
            if monitor is not None and monitor.ident is not None:
                monitor.join()
            with self._condition:
                # Never retire ownership before an active reply is drained.
                while self._active is not None and self._active[1] is batch:
                    self._condition.wait()
                if self._evaluation is batch:
                    self._evaluation = None
                    self._batch_cancel = None
                    self._evaluation_connection = None
                    self._evaluation_idle.set()
                    self._condition.notify_all()

        def terminal(payload: dict[str, object]) -> None:
            release()
            if batch.pinned:
                payload["inventory_revision"] = batch.revision
            self._send(connection, payload)

        try:
            monitor = threading.Thread(target=watch_disconnect,
                                       name="replay-disconnect", daemon=True)
            monitor.start()
            try:
                if self.gpe_generation is not None:
                    from .general_patch import compile_patch
                    lowered = [(patch, compile_patch(patch.predicate,
                                                     self.gpe_generation.plan))
                               for patch in patches]
                else:
                    lowered = [(patch, lower_predicate(self.family.value, patch.predicate))
                               for patch in patches]
            except (ValueError, RecursionError) as exc:
                terminal({"error": str(exc)})
                return
            with self._condition:
                batch.lowered = lowered
                self._condition.notify_all()
            while True:
                with self._condition:
                    while (not batch.rows and not batch.complete
                           and not batch.cancelled.is_set()
                           and not self.shutdown_requested.is_set()):
                        self._condition.wait()
                    if batch.cancelled.is_set() or self.shutdown_requested.is_set():
                        return
                    if batch.rows:
                        payload = batch.rows.popleft()
                        if len(batch.rows) == self.replay_buffer_rows - 1:
                            self._condition.notify_all()
                    else:
                        return
                if "error" in payload or "done" in payload:
                    terminal(payload)
                    return
                # Socket backpressure never holds the native execution owner.
                self._send(connection, payload)
        except OSError:
            cancel()
        finally:
            release()

    @staticmethod
    def _outcome_name(result: binradar_runtime.ReplayCaseResult) -> str:
        return binradar_runtime.protocol_enum_name(result.outcome)

    @staticmethod
    def _reason_name(result: binradar_runtime.ReplayCaseResult) -> str | None:
        if result.reason == binradar_runtime.ReplayReason.NONE:
            return None
        return binradar_runtime.protocol_enum_name(result.reason)

    @staticmethod
    def _case_timeout(tracer: binradar_runtime.TracerExecutor) -> float:
        child_cap = float(tracer.env.get(
            "BINRADAR_FORKSERVER_CHILD_TIMEOUT",
            binradar_runtime.TracerExecutor.forkserver_timeout))
        return child_cap + 120.0

    def serve(self, tracer: binradar_runtime.TracerExecutor,
              mutation_ids: Iterable[int], generation_stop: str,
              remaining_plans: int | None) -> None:
        if tracer is not self._tracer:
            self.attach_tracer(tracer)
        ids = mutation_ids if isinstance(mutation_ids, list) else list(mutation_ids)
        with self._condition:
            if self._finish_requested:
                if ids != self._mutation_ids:
                    raise RuntimeError("completed inventory differs from FINISH")
            else:
                revision = len(self._mutation_ids)
                if len(ids) < revision or any(old != new for old, new in zip(self._mutation_ids, ids)):
                    raise RuntimeError("completed inventory replaces a published prefix")
                self._mutation_ids.extend(ids[revision:])
                self._generation_retained = len(ids)
                self._finish_requested = True
            self._generation_finished = True
            if not self.shutdown_requested.is_set():
                self.update_generation(
                    state="ready", generation_stop=generation_stop,
                    remaining_plans=remaining_plans,
                    retained_mutations=len(self._mutation_ids))
                self._ensure_owner()
        logger.info(
            f"[REPLAY] Ready: {len(ids)} retained mutation(s), "
            f"generation stop {generation_stop}")
        try:
            self.shutdown_requested.wait()
            self._join_owner()
            with self._lock:
                error = self.progress.error
            if error is not None:
                raise RuntimeError(error)
        finally:
            self.update_generation(state="stopping")
