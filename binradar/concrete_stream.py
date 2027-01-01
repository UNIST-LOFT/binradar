"""Completed and committed-prefix admission for original-only concrete evidence."""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import time
import uuid


HEADER = b"[minimizer] [baseline] [version 1] [baseline original]\n"
WATERMARK = "concrete-watermark.json"
PRODUCER_STATUS = "concrete-producer.json"
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_TERMINALS = ("done", "wall-time-reached", "failed", "cancelled")
_TIMESTAMP = r"(?:\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} - )?"
_RECORD = re.compile(r"^" + _TIMESTAMP + r"(?:\[testcase\] \[(original-result)(?=[\]\s]|$)|\[minimizer\] \[(done|stopped)(?=[\]\s]|$))")
_RECORD_BYTES = re.compile(_RECORD.pattern.encode("ascii"))
_TERMINAL = re.compile(r"^" + _TIMESTAMP + r"\[minimizer\] (?:\[(done)\]|\[stopped\] \[reason (wall-time-reached)\])(?: \[time -?[0-9]+\])?\n\Z")


def _record_kind(line: str | bytes) -> str | None:
    match = (_RECORD_BYTES if isinstance(line, bytes) else _RECORD).match(line)
    return ("original-result" if match.group(1) is not None else "terminal") if match else None


class ConcreteError(ValueError):
    """Concrete evidence is incomplete, incompatible, or no longer valid."""


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _json(path: Path) -> dict:
    try:
        if path.is_symlink() or not path.is_file():
            raise ConcreteError(f"concrete metadata is missing: {path}")
        value = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise ConcreteError(f"invalid concrete metadata: {path}: {error}") from error
    if not isinstance(value, dict):
        raise ConcreteError(f"invalid concrete metadata: {path}")
    return value


def _atomic_json(path: Path, value: dict) -> None:
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_bytes(_canonical(value) + b"\n")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def producer_status(run: Path) -> dict | None:
    """Read startup diagnostics, never treating them as concrete evidence."""
    path = Path(run) / PRODUCER_STATUS
    if not path.exists():
        return None
    status = _json(path)
    if (type(status.get("schema_version")) is not int or status["schema_version"] != 1
            or "reason" not in status
            or status.get("state") not in ("starting", "collecting", "done", "failed", "cancelled")
            or type(status.get("started_at")) not in (int, float)
            or not math.isfinite(status["started_at"])
            or status.get("reason") is not None and not isinstance(status["reason"], str)):
        raise ConcreteError("invalid concrete producer startup status")
    return status


def execution_identity(run: Path) -> dict:
    """Read the schema-1 producer identity shared by completed and live runs."""
    return validate_execution_identity(_json(Path(run) / "original-identity.json"))


def validate_execution_identity(identity: dict) -> dict:
    """Validate schema-1 execution identity without reading producer files."""
    if not isinstance(identity, dict):
        raise ConcreteError("invalid producer original-only execution identity")
    invocation, poc = identity.get("invocation"), identity.get("poc")
    location = identity.get("patch_location")
    if (type(identity.get("schema_version")) is not int or identity["schema_version"] != 1
            or identity.get("kind") != "original-only-minimizer"
            or not isinstance(identity.get("binary"), str)
            or not isinstance(invocation, list)
            or any(not isinstance(arg, str) for arg in invocation)
            or not isinstance(poc, dict) or not isinstance(poc.get("path"), str)
            or not isinstance(poc.get("sha256"), str) or not _DIGEST.fullmatch(poc["sha256"])
            or not isinstance(identity.get("original_sha256"), str)
            or not _DIGEST.fullmatch(identity["original_sha256"])
            or not isinstance(location, str)
            or not re.fullmatch(r"0x[0-9a-fA-F]+", location)
            or not 0 < int(location, 16) <= 0xffffffffffffffff):
        raise ConcreteError("invalid producer original-only execution identity")
    return identity


def _validate_original_observation(data: dict, location: int) -> None:
    from . import binradar_verifier
    if data.get("version") != binradar_verifier.CURRENT_PROBE_RESULT_VERSION:
        raise ConcreteError("unsupported concrete original-result version")
    if data.get("concrete-oracle") != binradar_verifier.CONCRETE_ORACLE:
        raise ConcreteError("concrete result has an unknown oracle")
    if (data.get("patch-loc") != location
            or type(data.get("patch-hit")) is not int or data["patch-hit"] <= 0):
        raise ConcreteError("concrete result belongs to another site or has no hit")
    if data.get("exit") not in ("crash", "ok"):
        raise ConcreteError("concrete result has an unknown exit outcome")
    if data["exit"] == "crash":
        if (data.get("concrete-fault-valid") is not True
                or type(data.get("fault-addr")) is not int or data["fault-addr"] <= 0
                or data.get("concrete-fault-source") not in ("native", "relocated")
                or type(data.get("raw-fault-addr")) is not int
                or not 0 <= data["raw-fault-addr"] <= 0xffffffffffffffff
                or (data["concrete-fault-source"] == "native"
                    and data["raw-fault-addr"] != data["fault-addr"])):
            raise ConcreteError("concrete crash lacks a proved fault identity")
    elif data.get("concrete-fault-valid") is not False or data.get("fault-addr") != 0:
        raise ConcreteError("concrete normal result has a fault identity")


class _Admission:
    def __init__(self, run: Path, location: int, *, incremental: bool = False,
                 committed: bool = False, metadata_only: bool = False, retain_rows: bool = True):
        from . import binradar_verifier
        import sbsv
        self.run, self.location, self.incremental = run, location, incremental
        self.committed = incremental or committed
        self.metadata_only = metadata_only
        self.retain_rows = retain_rows
        self.parser = sbsv.parser()
        self.parser.add_schema(
            "[testcase] [original-result] [id: int] [file: str] [input-sha256: str] "
            + binradar_verifier.PROBE_RESULT_SCHEMA_V4.removeprefix("[probe-info] ")
            + ("" if metadata_only else " [time: int]"))
        self.by_id = {}
        self.hashes = set()
        self.terminal = None

    def line(self, line: str, *, check_inputs: bool) -> dict | None:
        if not line.endswith("\n"):
            raise ConcreteError("incomplete concrete manifest row")
        kind = _record_kind(line)
        if kind == "terminal":
            terminal = _TERMINAL.fullmatch(line)
            if terminal is None:
                raise ConcreteError("malformed concrete terminal marker")
            if self.terminal is not None:
                raise ConcreteError("duplicate or conflicting concrete terminal marker")
            self.terminal = terminal.group(1) or terminal.group(2)
        elif kind == "original-result":
            if self.terminal is not None:
                raise ConcreteError("concrete result follows terminal marker")
            try:
                parsed = self.parser.parse_line_detached(line)
                if parsed is None:
                    raise ValueError("no original-result")
                data = dict(parsed.data)
            except (ValueError, TypeError, KeyError) as error:
                raise ConcreteError("malformed concrete original-result row") from error
            if self.metadata_only:
                # Timing is not an oracle field. Full frozen views remain usable
                # without it; timed selection validates it before closing its cut.
                timing = re.search(r"\[time ([^\[\]]*)\]\s*\n\Z", line)
                if timing is not None:
                    value = timing.group(1)
                    data["time"] = int(value) if re.fullmatch(r"-?[0-9]+", value) else value
            _validate_original_observation(data, self.location)
            case_id, filename = data.pop("id", None), data.pop("file", None)
            expected = data.pop("input-sha256", None)
            if type(case_id) is not int or case_id < 0:
                raise ConcreteError("invalid or duplicate concrete case id")
            if (not isinstance(filename, str) or filename in ("", ".", "..")
                    or Path(filename).name != filename
                    or not isinstance(expected, str) or not _DIGEST.fullmatch(expected)):
                raise ConcreteError("invalid concrete input identity")
            source = self.run / "minimized" / filename
            row = {"id": case_id, "path": source, "sha256": expected, "original": data}
            previous = self.by_id.get(case_id)
            if case_id in self.by_id:
                if self.incremental and row == previous:
                    return None
                raise ConcreteError("invalid or duplicate concrete case id (conflicting row)")
            if self.committed:
                if case_id == 0 and data["exit"] != "crash":
                    raise ConcreteError("representative PoC lacks a proved concrete crash")
                if case_id != len(self.by_id):
                    raise ConcreteError("gap in committed concrete case ids")
                if expected in self.hashes:
                    raise ConcreteError("duplicate committed concrete input identity")
            if not self.metadata_only and (source.is_symlink() or not source.is_file()):
                raise ConcreteError(f"concrete input is missing: {source}")
            if check_inputs and _sha256(source) != expected:
                raise ConcreteError(f"concrete input identity changed: {source}")
            self.by_id[case_id] = row if self.retain_rows else None
            self.hashes.add(expected)
            return row
        return None


def completed_rows(run: Path, location: int, *, check_inputs: bool) -> tuple[list[dict], str]:
    """Strict completed admission with one binary manifest parsing pass."""
    run = Path(run)
    metadata = ConcreteReader(run)._metadata()
    if metadata is not None:
        identity, boundary = metadata
        detail = boundary.get("terminal_detail")
        if detail == "missing-representative":
            raise ConcreteError("missing-representative: representative PoC is absent")
        if detail == "unusable-representative":
            raise ConcreteError("unusable-representative: representative PoC lacks a proved concrete crash")
    path = run / "minimizer.sbsv"
    if path.is_symlink() or not path.is_file():
        raise ConcreteError(f"concrete run has no minimizer manifest: {path}")
    admission = _Admission(run, location, committed=metadata is not None)
    digest = hashlib.sha256() if metadata is not None else None
    offset = 0
    try:
        with path.open("rb") as stream:
            raw = stream.readline()
            if raw != HEADER:
                raise ConcreteError("concrete run is not an original-only baseline v1")
            if digest is not None:
                digest.update(raw)
                offset += len(raw)
            for raw in stream:
                if digest is not None:
                    digest.update(raw)
                    offset += len(raw)
                row = admission.line(raw.decode("utf-8"), check_inputs=check_inputs)
                if (metadata is not None and row is not None and row["id"] == 0
                        and row["sha256"] != identity["poc"]["sha256"]):
                    raise ConcreteError("representative PoC must be the first committed concrete input")
    except (OSError, UnicodeError) as error:
        raise ConcreteError(f"cannot read concrete manifest: {error}") from error
    if admission.terminal is None:
        raise ConcreteError("concrete run lacks a completed minimizer marker")
    if metadata is not None:
        if (boundary["terminal_reason"] != admission.terminal
                or boundary["offset"] != offset
                or boundary["sequence"] != len(admission.by_id)
                or boundary["prefix_sha256"] != digest.hexdigest()
                or int(identity["patch_location"], 16) != location):
            raise ConcreteError("concrete run lacks a matching completed committed boundary")
    if not admission.by_id:
        raise ConcreteError("concrete run has no admitted original-site cases")
    return list(admission.by_id.values()), admission.terminal


def stream_metadata(run: Path) -> tuple[dict, dict] | None:
    """Read identity and watermark only; never ingest or hash corpus inputs."""
    return ConcreteReader(run)._metadata()


def _writer_lock(run: Path):
    """Claim the stable run lock before replacing any concrete evidence."""
    import fcntl
    run = Path(run)
    run.mkdir(parents=True, exist_ok=True)
    lock = (run / ".concrete-writer.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise ConcreteError("concrete run already has an active writer") from None
    except BaseException:
        lock.close()
        raise
    return lock


class ConcreteWriter:
    """Own synchronized append/commit state and rename-only watermarks."""
    def __init__(self, run: Path, identity: dict, *, started_at: float,
                 execution: dict | None = None, check_identity=None,
                 planning_started_at: float | None = None):
        import threading
        self._lock = threading.RLock()
        self._publisher_stop = threading.Event()
        self._publisher = None
        self._publisher_failure = None
        self.run = Path(run)
        self.identity = identity
        self.execution = json.loads(_canonical(execution))
        self._identity_sha256 = hashlib.sha256(_canonical(identity)).hexdigest()
        self.run_id = uuid.uuid4().hex
        self.started_at = started_at
        self.planning_started_at = started_at if planning_started_at is None else planning_started_at
        self._check_identity = check_identity
        self._published_state = None
        self._saw_terminal = False
        self.sequence = 0
        self.offset = 0
        self.digest = hashlib.sha256()
        self._pending_prefix = None
        self._terminal_prefix = None
        self.published_sequence = 0
        self.last_publish = time.monotonic()
        self.terminal_reason = None
        self.terminal_detail = None
        self.invalidated = False
        # Initialization reads only the already-written baseline header.
        self.append((self.run / "minimizer.sbsv").read_bytes())
        self._committed_prefix = (self.sequence, self.offset, self.digest.copy())
        self.publish()

    def _raise_publisher_failure(self) -> None:
        if self._publisher_failure is not None:
            raise self._publisher_failure

    def _publishable_prefix(self):
        if self.terminal_reason is None:
            return self._committed_prefix
        # Closure may publish diagnostics, but never an uncommitted result or
        # a success marker from a failed finalization. Future commits include
        # every intervening byte in their authenticated prefix digest.
        return self._pending_prefix or self._terminal_prefix or (self.sequence, self.offset, self.digest)

    def _has_pending_data(self) -> bool:
        sequence, offset, _ = self._publishable_prefix()
        return self._published_state is None or (sequence, offset) != self._published_state[:2]

    def _start_publisher(self) -> None:
        """Publish pending committed bytes during slow executions, never heartbeats."""
        import threading
        def publish_periodically():
            try:
                while True:
                    with self._lock:
                        if self.terminal_reason is not None:
                            return
                        delay = (max(0.0, 5 - (time.monotonic() - self.last_publish))
                                 if self._has_pending_data() else 5.0)
                    if self._publisher_stop.wait(delay):
                        return
                    with self._lock:
                        if self.terminal_reason is not None:
                            return
                        self.tick()
            except BaseException as error:
                with self._lock:
                    self._publisher_failure = error
                self._publisher_stop.set()
        self._publisher = threading.Thread(
            target=publish_periodically, name="concrete-publisher", daemon=True)
        self._publisher.start()

    def _stop_publisher(self) -> None:
        import threading
        self._publisher_stop.set()
        if (self._publisher is not None and self._publisher.ident is not None
                and self._publisher is not threading.current_thread()):
            self._publisher.join()

    def append(self, data: bytes) -> None:
        with self._lock:
            self._raise_publisher_failure()
            if not data.endswith(b"\n"):
                raise ConcreteError("cannot commit an incomplete concrete manifest row")
            for line in (data,) if data.count(b"\n") == 1 else data.splitlines(keepends=True):
                kind = _record_kind(line)
                if kind == "original-result":
                    if self._saw_terminal:
                        raise ConcreteError("concrete result follows terminal marker")
                    if self._pending_prefix is None:
                        self._pending_prefix = (self.sequence, self.offset, self.digest.copy())
                elif kind == "terminal":
                    if _TERMINAL.fullmatch(line.decode("utf-8")) is None:
                        raise ConcreteError("malformed concrete terminal marker")
                    if self._saw_terminal:
                        raise ConcreteError("duplicate or conflicting concrete terminal marker")
                    self._saw_terminal = True
                    self._terminal_prefix = (self.sequence, self.offset, self.digest.copy())
                self.digest.update(line)
                self.offset += len(line)

    def commit(self, input_sha256: str) -> None:
        with self._lock:
            self._raise_publisher_failure()
            if self.terminal_reason is not None:
                raise ConcreteError("cannot commit to a closed concrete stream")
            if self.sequence == 0 and input_sha256 != self.identity["poc"]["sha256"]:
                raise ConcreteError("representative PoC must be the first committed concrete input")
            self.sequence += 1
            self._pending_prefix = None
            self._committed_prefix = (self.sequence, self.offset, self.digest.copy())
            if self.sequence == 1 or self.sequence - self.published_sequence >= 16:
                self.publish()
            else:
                self.tick()

    def tick(self) -> None:
        with self._lock:
            self._raise_publisher_failure()
            if (self.terminal_reason is None and self._has_pending_data()
                    and time.monotonic() - self.last_publish >= 5):
                self.publish()

    def publish(self) -> None:
        with self._lock:
            sequence, offset, digest = self._publishable_prefix()
            prefix_sha256 = digest.hexdigest()
            state = (sequence, offset, self.run_id, self._identity_sha256,
                     _canonical(self.execution), self.started_at, self.planning_started_at,
                     self.terminal_reason, self.terminal_detail, self.invalidated, prefix_sha256)
            if state == self._published_state:
                return
            if not self.invalidated and self._check_identity is not None:
                self._check_identity()
                if self.invalidated:
                    return
            boundary = {"schema_version": 1, "kind": "original-only-committed-prefix",
                        "run_id": self.run_id, "identity_sha256": self._identity_sha256,
                        "execution": self.execution,
                        "sequence": sequence, "offset": offset,
                        "prefix_sha256": prefix_sha256, "started_at": self.started_at,
                        "planning_started_at": self.planning_started_at,
                        "published_at": time.time(), "terminal_reason": self.terminal_reason,
                        "terminal_detail": self.terminal_detail, "invalidated": self.invalidated}
            _atomic_json(self.run / WATERMARK, boundary)
            self.last_publish = time.monotonic()
            self.published_sequence = sequence
            self._published_state = state

    def unavailable(self, detail: str) -> None:
        """Seal an unusable stream without stopping the legacy collector."""
        with self._lock:
            self.terminal_detail = detail
            self.close("failed")

    def close(self, reason: str, *, invalidated: bool = False) -> None:
        with self._lock:
            if reason not in _TERMINALS:
                raise ValueError(f"unknown concrete terminal reason: {reason}")
            if self.invalidated:
                return
            if reason in ("done", "wall-time-reached"):
                self._raise_publisher_failure()
            if self.terminal_reason is not None and not invalidated:
                return
            # A failed terminal publication can be retried by the failure path.
            previous = self.terminal_reason, self.invalidated, self._terminal_prefix
            published = self._published_state
            self.terminal_reason = reason
            self.invalidated = self.invalidated or invalidated
            if reason in ("done", "wall-time-reached"):
                self._terminal_prefix = None
            try:
                self.publish()
            except BaseException:
                if self._published_state == published:
                    self.terminal_reason, self.invalidated, self._terminal_prefix = previous
                raise
            self._publisher_stop.set()


def _file_version(path: Path) -> list[int]:
    stat = path.stat()
    return [stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns]


class ConcreteReader:
    """Admit only newly committed rows, hashing each input once on admission.

    Polls read the small identity and watermark even after closure. Immutable
    log continuity is checked by inode and incremental prefix digest. A restart
    replays the prefix once; snapshot evidence avoids rehashing admitted inputs.
    """
    def __init__(self, run: Path):
        self.run = Path(run)
        self.identity = None
        self.boundary = None
        self._admission = None
        self._digest = None
        self._log_inode = None
        self._log_version = None
        self._versions = {}
        self._failure = None

    @property
    def closed(self) -> bool:
        return self.boundary is not None and self.boundary["terminal_reason"] is not None

    @property
    def elapsed(self) -> float:
        return max(0.0, time.time() - self.boundary.get(
            "planning_started_at", self.boundary["started_at"])) if self.boundary else 0.0

    def _check_log_version(self, stat: os.stat_result) -> os.stat_result:
        if self._log_inode is not None and (stat.st_dev, stat.st_ino) != self._log_inode:
            raise ConcreteError("committed concrete manifest was replaced")
        if (self._log_version is not None and stat.st_size == self._log_version[0]
                and stat.st_mtime_ns != self._log_version[1]):
            # An append can expose its new mtime before its new size (stat
            # fields need not describe one instant). Metadata is a reason to
            # audit the pinned bytes, not proof that those bytes were edited.
            # Never read the uncommitted tail or rehash input payloads here.
            with (self.run / "minimizer.sbsv").open("rb") as stream:
                checked = os.fstat(stream.fileno())
                if (checked.st_dev, checked.st_ino) != self._log_inode:
                    raise ConcreteError("committed concrete manifest was replaced")
                remaining = self.boundary["offset"]
                digest = hashlib.sha256()
                while remaining:
                    block = stream.read(min(remaining, 1024 * 1024))
                    if not block:
                        raise ConcreteError("committed concrete manifest is truncated")
                    digest.update(block)
                    remaining -= len(block)
            if digest.hexdigest() != self.boundary["prefix_sha256"]:
                raise ConcreteError("committed concrete manifest changed in place")
            # Cache a successfully audited version so idle metadata checks do
            # not keep reading the same prefix after a harmless mtime change.
            self._log_version = (checked.st_size, checked.st_mtime_ns)
            stat = checked
        return stat

    def stream_metadata(self) -> tuple[dict, dict] | None:
        """Validate current metadata and pinned log identity without ingesting tail."""
        if self._failure is not None:
            raise ConcreteError(self._failure)
        try:
            metadata = self._metadata()
            if self.boundary is not None:
                path = self.run / "minimizer.sbsv"
                if path.is_symlink() or not path.is_file():
                    raise ConcreteError("committed concrete manifest disappeared")
                stat = path.stat()
                stat = self._check_log_version(stat)
                if stat.st_size < metadata[1]["offset"]:
                    raise ConcreteError("committed concrete manifest is truncated")
            return metadata
        except (ConcreteError, OSError) as error:
            self._failure = str(error)
            raise ConcreteError(self._failure) from error

    def _metadata(self) -> tuple[dict, dict] | None:
        path = self.run / WATERMARK
        if not path.exists():
            if self.boundary is not None:
                raise ConcreteError("committed concrete boundary disappeared")
            status = producer_status(self.run)
            if status is not None and status["state"] in ("failed", "cancelled", "done"):
                detail = status.get("reason") or "no committed concrete stream"
                raise ConcreteError(f"concrete producer {status['state']}: {detail}")
            return None
        boundary = _json(path)
        if boundary.get("invalidated") is True:
            raise ConcreteError("producer original-only execution identity invalidated")
        identity = execution_identity(self.run)
        if (boundary.get("schema_version") != 1
                or boundary.get("kind") != "original-only-committed-prefix"
                or not isinstance(boundary.get("run_id"), str) or not boundary["run_id"]
                or type(boundary.get("sequence")) is not int or boundary["sequence"] < 0
                or type(boundary.get("offset")) is not int or boundary["offset"] < len(HEADER)
                or not _DIGEST.fullmatch(str(boundary.get("prefix_sha256", "")))
                or boundary.get("identity_sha256") != hashlib.sha256(_canonical(identity)).hexdigest()
                or type(boundary.get("started_at")) not in (int, float)
                or not math.isfinite(boundary["started_at"])
                or type(boundary.get("planning_started_at", boundary["started_at"])) not in (int, float)
                or not math.isfinite(boundary.get("planning_started_at", boundary["started_at"]))
                or "terminal_reason" not in boundary
                or boundary["terminal_reason"] not in _TERMINALS + (None,)
                or boundary.get("invalidated") is not False):
            raise ConcreteError("invalid committed concrete boundary or execution identity")
        if self.identity is not None and self.identity != identity:
            raise ConcreteError("producer original-only execution identity changed")
        if self.boundary is not None:
            previous = self.boundary
            if (boundary["run_id"] != previous["run_id"]
                    or boundary.get("execution") != previous.get("execution")
                    or boundary["started_at"] != previous["started_at"]
                    or boundary.get("planning_started_at", boundary["started_at"]) != previous.get(
                        "planning_started_at", previous["started_at"])
                    or boundary["sequence"] < previous["sequence"]
                    or boundary["offset"] < previous["offset"]
                    or (boundary["offset"] == previous["offset"]
                        and (boundary["sequence"] != previous["sequence"]
                             or boundary["prefix_sha256"] != previous["prefix_sha256"]))
                    or (self.closed and any(boundary[key] != previous[key] for key in
                        ("sequence", "offset", "prefix_sha256", "terminal_reason")))):
                raise ConcreteError("committed concrete boundary lost continuity")
        return identity, boundary

    def poll(self, *, check_inputs: bool = True) -> list[dict]:
        """Admit new rows, preserving sticky source failures in either mode.

        ``check_inputs=False`` authenticates manifest evidence but not payload
        bytes. Trusted sampling callers must verify every selected input against
        its row digest before using it; this mode supplies no payload evidence.
        """
        if self._failure is not None:
            raise ConcreteError(self._failure)
        try:
            return self._poll(check_inputs=check_inputs)
        except ConcreteError as error:
            self._failure = str(error)
            raise

    def _poll(self, *, check_inputs: bool) -> list[dict]:
        metadata = self._metadata()
        if metadata is None:
            return []
        identity, boundary = metadata
        if self.identity is None:
            self.identity = identity
            self._admission = _Admission(self.run, int(identity["patch_location"], 16), incremental=True)
        return self._advance(boundary, check_inputs=check_inputs)

    def _advance(self, boundary: dict, *, check_inputs: bool) -> list[dict]:
        offset = self.boundary["offset"] if self.boundary else 0
        path = self.run / "minimizer.sbsv"
        if path.is_symlink() or not path.is_file():
            raise ConcreteError(f"concrete run has no minimizer manifest: {path}")
        digest = self._digest.copy() if self._digest is not None else hashlib.sha256()
        rows = []
        try:
            with path.open("rb") as stream:
                stat = os.fstat(stream.fileno())
                inode = (stat.st_dev, stat.st_ino)
                stat = self._check_log_version(stat)
                if stat.st_size < boundary["offset"]:
                    raise ConcreteError("committed concrete manifest is truncated")
                stream.seek(offset)
                remaining = boundary["offset"] - offset
                first = offset == 0
                while remaining:
                    raw = stream.readline(remaining)
                    if not raw or not raw.endswith(b"\n"):
                        raise ConcreteError("incomplete concrete manifest row at committed boundary")
                    remaining -= len(raw)
                    digest.update(raw)
                    if first:
                        first = False
                        if raw != HEADER:
                            raise ConcreteError("concrete run is not an original-only baseline v1")
                        continue
                    row = self._admission.line(raw.decode("utf-8"), check_inputs=check_inputs)
                    if row is not None:
                        if row["id"] == 0 and row["sha256"] != self.identity["poc"]["sha256"]:
                            raise ConcreteError("representative PoC must be the first committed concrete input")
                        rows.append(row)
                        self._versions[row["id"]] = _file_version(row["path"])
        except (OSError, UnicodeError) as error:
            raise ConcreteError(f"cannot read committed concrete evidence: {error}") from error
        if digest.hexdigest() != boundary["prefix_sha256"]:
            raise ConcreteError("committed concrete prefix digest changed")
        if len(self._admission.by_id) != boundary["sequence"]:
            raise ConcreteError("gap or conflict in committed concrete sequence")
        terminal = self._admission.terminal
        reason = boundary["terminal_reason"]
        if (reason in ("done", "wall-time-reached") and terminal != reason
                or terminal is not None and terminal != reason):
            raise ConcreteError("concrete terminal marker disagrees with committed boundary")
        self._digest, self._log_inode, self.boundary = digest, inode, boundary
        self._log_version = (stat.st_size, stat.st_mtime_ns)
        return rows

    def snapshot(self) -> dict:
        """Return a JSON cursor with exact evidence and input stat versions."""
        if self._failure is not None:
            raise ConcreteError(self._failure)
        if self.boundary is None:
            raise ConcreteError("concrete stream has not published an initial boundary")
        value = {"schema_version": 1, "identity": self.identity, "boundary": self.boundary,
                 "rows": [{**row, "path": row["path"].name,
                           "input_version": self._versions[row["id"]]}
                          for row in self._admission.by_id.values()]}
        # Detach the caller-owned checkpoint from live reader state.
        return json.loads(_canonical(value))

    @classmethod
    def from_snapshot(cls, run: Path, snapshot: dict) -> ConcreteReader:
        """Restore a pinned cursor; re-read the log prefix once, not its inputs."""
        reader = cls(run)
        metadata = reader._metadata()
        if (not isinstance(snapshot, dict) or snapshot.get("schema_version") != 1
                or metadata is None or snapshot.get("identity") != metadata[0]
                or not isinstance(snapshot.get("boundary"), dict)
                or not isinstance(snapshot.get("rows"), list)):
            raise ConcreteError("invalid concrete cursor evidence snapshot")
        identity, current = metadata
        pinned = snapshot["boundary"]
        if (pinned.get("schema_version") != 1
                or pinned.get("kind") != current["kind"]
                or pinned.get("run_id") != current["run_id"]
                or pinned.get("identity_sha256") != current["identity_sha256"]
                or pinned.get("execution") != current.get("execution")
                or pinned.get("started_at") != current["started_at"]
                or pinned.get("planning_started_at", pinned.get("started_at")) != current.get(
                    "planning_started_at", current["started_at"])
                or type(pinned.get("offset")) is not int
                or not len(HEADER) <= pinned["offset"] <= current["offset"]
                or type(pinned.get("sequence")) is not int
                or not 0 <= pinned["sequence"] <= current["sequence"]
                or not _DIGEST.fullmatch(str(pinned.get("prefix_sha256", "")))
                or "terminal_reason" not in pinned
                or pinned["terminal_reason"] not in _TERMINALS + (None,)
                or pinned.get("invalidated") is not False):
            raise ConcreteError("concrete cursor boundary lost continuity")
        reader.identity = identity
        reader._admission = _Admission(reader.run, int(identity["patch_location"], 16), incremental=True)
        reader._advance(pinned, check_inputs=False)
        if (set(snapshot) != {"schema_version", "identity", "boundary", "rows"}
                or len(snapshot["rows"]) != len(reader._admission.by_id)):
            raise ConcreteError("concrete cursor evidence or admitted input identity changed")
        for saved, row in zip(snapshot["rows"], reader._admission.by_id.values()):
            if (not isinstance(saved, dict)
                    or set(saved) != {"id", "path", "sha256", "original", "input_version"}
                    or saved["id"] != row["id"] or saved["path"] != row["path"].name
                    or saved["sha256"] != row["sha256"] or saved["original"] != row["original"]):
                raise ConcreteError("concrete cursor evidence or admitted input identity changed")
            version = saved["input_version"]
            if (not isinstance(version, list) or len(version) not in (4, 5)
                    or any(type(part) is not int for part in version)):
                raise ConcreteError("invalid concrete cursor input version")
            # Schema-1 snapshots once included ctime. Permission/link changes
            # do not change evidence; only changed content versions need hashing.
            if (version[:4] != reader._versions[row["id"]]
                    and _sha256(row["path"]) != row["sha256"]):
                raise ConcreteError("concrete cursor evidence or admitted input identity changed")
        # Validate the current watermark against the pinned cursor, but leave
        # newly appended cases for the caller's first poll.
        reader._metadata()
        return reader
