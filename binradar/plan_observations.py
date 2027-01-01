"""Offline observation planning; never enters an ordinary BinRadar run.

Only local original artifacts and immutable input copies are executed. Workers
run directly under the caller's container permissions and inherited limits.
The output is analysis evidence, not a repair verdict or runtime slot ABI.
"""
from __future__ import annotations

import argparse
import copy
import gzip
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import hashlib
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import zlib
from collections.abc import Mapping

import orjson
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from . import binradar_config, binradar_utils, binradar_verifier as verifier, paths
from .concrete_stream import (ConcreteError, ConcreteReader, completed_rows, execution_identity,
                              validate_execution_identity)
from .native_exec import safe_input_suffix
from .observation_analysis import _Reject, plan_observations, resolve_snapshot_payloads

_MAX_NATIVE_TRACE_BYTES = 2_147_483_647
_MAX_TRACE_BYTES = 256 * 1024 * 1024
_MAX_DECOMPRESSED_TRACE_BYTES = 256 * 1024 * 1024
_MAX_CONFIGURED_TRACE_BYTES = 64 * 1024 * 1024 * 1024
_MAX_CONFIGURED_LIMIT = 2_147_483_647
_DEFAULT_MAX_EVENTS = 2_000_000
_DEFAULT_MAX_OBJECTS = 65_536
_DEFAULT_MAX_SHADOW_BYTES = 8 * 1024 * 1024
_MAX_PARTNER_TRACE_BYTES = 16 * 1024 * 1024
_MIN_NATIVE_TRACE_BYTES = 32 * 1024
_MIN_TRACE_LEASE_BYTES = 4 * _MIN_NATIVE_TRACE_BYTES
_MAX_INPUT_BYTES = 64 * 1024 * 1024
_MAX_TELEMETRY_BYTES = 8192
_MAX_TELEMETRY_LINE_BYTES = 2048
_MAX_LOG_BYTES = 1024 * 1024
_NO_REQUIRED_HIT = 2**64 - 1
_FIRST_PASS_SECONDS = 60.0
_RETRY_PASS_SECONDS = 300.0
_TELEMETRY_KINDS = frozenset({"start", "patch", "finding_candidate", "finding_admitted",
                              "refusal", "finish", "published"})
_OBS_CONFIG_FIELDS = {
    "BINRADAR_OBS_CASE_TIMEOUT": ("case_timeout", "timeout"),
    "BINRADAR_OBS_MAX_EVENTS": ("max_events", "bounded"),
    "BINRADAR_OBS_MAX_OBJECTS": ("max_objects", "bounded"),
    "BINRADAR_OBS_MAX_SHADOW_BYTES": ("max_shadow_bytes", "bounded"),
    "BINRADAR_OBS_TOTAL_TRACE_BYTES": ("total_trace_bytes", "trace"),
    "BINRADAR_OBS_MAX_DECOMPRESSED_TRACE_BYTES": ("max_decompressed_trace_bytes", "trace"),
}


class AnalysisError(ValueError):
    """No slot may be admitted from this execution/evidence."""


class _SharedFailure(AnalysisError):
    """Identity/storage failures invalidate the invocation, not just a case."""


class _ContinuationWindow(AnalysisError):
    """A same-PC signal needs one ordinary capture in the original deadline."""


class PlanningTimeout(Exception):
    """The invocation exhausted its shared wall-time budget."""


class _Budget:
    def __init__(self, seconds: float):
        self.seconds = seconds
        self.expires = time.monotonic() + seconds
        # One shared budget: keep a bounded final portion for analyzing completed
        # pairs rather than letting the last guest consume the entire allowance.
        self.analysis_reserve = min(60.0, seconds / 4)
        self.phase = "preparation"

    def _expire(self, *_):
        raise PlanningTimeout(f"planning exceeded {self.seconds:g} seconds during {self.phase}")

    def remaining(self) -> float:
        remaining = self.expires - time.monotonic()
        if remaining <= 0:
            self._expire()
        return remaining

    def collection_remaining(self) -> float:
        return max(0.0, self.remaining() - self.analysis_reserve)

    def __enter__(self):
        remaining = self.remaining()
        self.handler = signal.signal(signal.SIGALRM, self._expire)
        signal.setitimer(signal.ITIMER_REAL, remaining)
        return self

    def __exit__(self, *_):
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, self.handler)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_frozen(source: Path, destination: Path) -> str:
    if source.is_symlink() or not source.is_file():
        raise AnalysisError(f"not a regular immutable input: {source}")
    shutil.copyfile(source, destination)
    digest = _sha256(destination)
    if digest != _sha256(source):
        raise AnalysisError(f"input changed during capture: {source}")
    return digest


def _address(text: str) -> int:
    try:
        value = int(text, 16)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected an ELF hexadecimal address") from error
    if not 0 < value < 2**64:
        raise argparse.ArgumentTypeError("ELF address is zero or out of range")
    return value


def _concrete_source(run: Path) -> dict[str, str]:
    result = {}
    for field, name in (("identity_sha256", "original-identity.json"), ("minimizer_sha256", "minimizer.sbsv")):
        path = run / name
        if path.is_symlink() or not path.is_file():
            raise AnalysisError(f"missing regular concrete producer file: {name}")
        result[field] = _sha256(path)
    return result


def _concrete_identity(identity: dict, digest: str, location: int) -> tuple[list[str], str]:
    try:
        identity = validate_execution_identity(identity)
    except ConcreteError as error:
        raise AnalysisError(str(error)) from error
    if (identity["original_sha256"] != digest
            or int(identity["patch_location"], 16) != location):
        raise AnalysisError("concrete producer artifact/site/invocation identity mismatch")
    return identity["invocation"], safe_input_suffix(identity["poc"]["path"])


class _PlanningCorpus:
    """Classify newly admitted inputs once; repeated bytes never inflate counts."""

    def __init__(self, identity: dict):
        self.poc_sha256 = identity["poc"]["sha256"]
        self.cases: list[dict] = []
        self.seen: dict[str, dict] = {}
        self.target: int | None = None
        self.targets = self.normals = 0

    def admit(self, rows: list[dict]) -> None:
        for row in rows:
            original = row["original"]
            fault = None
            if original.get("exit") == "crash":
                fault = verifier.concrete_fault_addr_from_row(original)
                if not fault:
                    raise AnalysisError("concrete crash lacks current QASAN fault identity")
                outcome = "crash"
            elif (original.get("exit") == "ok" and original.get("concrete-fault-valid") is False
                  and original.get("fault-addr") == 0):
                outcome = "normal"
            else:
                raise AnalysisError("unknown concrete outcome")
            representative = row["sha256"] == self.poc_sha256
            if representative:
                if fault is None or self.target is not None and self.target != fault:
                    raise AnalysisError("representative PoC lacks a consistent concrete target crash")
                if self.target is None:
                    self.target = fault
                    for case in self.cases:
                        if case["fault"] is not None:
                            case["outcome"] = "target_crash" if case["fault"] == fault else "other_crash"
                    self.targets = sum(case["outcome"] == "target_crash" for case in self.cases)
            previous = self.seen.get(row["sha256"])
            if previous is not None:
                if previous["fault"] != fault or (previous["outcome"] == "normal") != (outcome == "normal"):
                    raise AnalysisError("conflicting concrete outcomes for identical input")
                continue
            if fault is not None and self.target is not None:
                outcome = "target_crash" if fault == self.target else "other_crash"
            case = {"case_id": f"corpus:{row['id']}", "path": row["path"], "sha256": row["sha256"],
                    "outcome": outcome, "fault": fault, "representative": representative}
            self.seen[row["sha256"]] = case
            self.cases.append(case)
            self.targets += outcome == "target_crash"
            self.normals += outcome == "normal"


def _corpus(run: Path, digest: str, location: int) -> tuple[list[dict], list[str], str]:
    """Keep completed legacy admission strict while sharing the row reader."""
    try:
        identity = execution_identity(run)
        invocation, suffix = _concrete_identity(identity, digest, location)
        rows, _ = completed_rows(run, location, check_inputs=True)
    except ConcreteError as error:
        raise AnalysisError(str(error)) from error
    corpus = _PlanningCorpus(identity)
    corpus.admit(rows)
    if corpus.target is None:
        raise AnalysisError("representative PoC lacks a consistent concrete target crash")
    return corpus.cases, invocation, suffix


def _sample_cases(cases: list[dict]) -> tuple[list[list[dict]], list[dict]]:
    groups = [sorted((case for case in cases if case["outcome"] == outcome),
                     key=lambda case: (not case.get("representative"), int(case["case_id"].split(":")[1])))[:32]
              for outcome in ("target_crash", "normal")]
    selected = [group[index] for index in range(max(map(len, groups)))
                for group in groups if index < len(group)]
    return groups, selected


def _frozen_snapshot(args, plan: dict, output: Path) -> dict:
    """Use the admitted finite selection immediately, without following its parent."""
    from .frozen_corpus import load_view
    view = load_view(args.frozen_view, verify_inputs=False)
    if args.concrete_run is not None and args.concrete_run.resolve() != view.run.resolve():
        raise AnalysisError("concrete run differs from frozen view")
    args.concrete_run = view.run
    digest = _sha256(args.binary)
    invocation, suffix = _concrete_identity(view.identity, digest, args.patch_location)
    if args.test_cmd is not None and shlex.split(args.test_cmd) != invocation:
        raise AnalysisError("command disagrees with concrete producer invocation")
    corpus = _PlanningCorpus(view.identity)
    corpus.admit(view.rows)
    if corpus.target is None:
        raise AnalysisError("representative PoC lacks a consistent concrete target crash")
    groups, selected = _sample_cases(corpus.cases)
    plan.update(frozen_view=view.reference(output), frozen_inputs=view.binding,
                concrete_source={'kind': 'frozen-view', **view.binding},
                concrete_snapshot={'identity': copy.deepcopy(view.identity),
                                   'boundary': copy.deepcopy(view.boundary),
                                   'frozen_view': view.binding,
                                   'available_ids': [case['case_id'] for case in corpus.cases],
                                   'sampled_ids': [case['case_id'] for case in selected],
                                   'usable_ids': []})
    args._frozen_view = view
    selected_ids = {case['case_id'] for case in selected}
    return {'cases': corpus.cases, 'groups': groups, 'selected': selected,
            'rows': {f"corpus:{row['id']}": row for row in view.rows
                     if f"corpus:{row['id']}" in selected_ids},
            'invocation': invocation, 'suffix': suffix, 'digest': digest,
            'identity': view.identity}


def _wait_for_snapshot(args, plan: dict, started: float) -> tuple[ConcreteReader, dict] | None:
    """Pin exactly one committed prefix; waiting does not spend analyzer time."""
    reader = ConcreteReader(args.concrete_run.absolute())
    digest = _sha256(args.binary)
    # A short collection window must leave useful time for native collection
    # and analysis. The timer only relaxes counts, never the authenticated
    # representative prerequisite; a target arriving after it can still start.
    trigger_seconds = (min(300.0, .75 * min(args.wait_timeout, args.subject_timeout))
                       if args.subject_timeout is not None else 300.0)
    waiting = plan["planning_wait"] = {
        "status": "waiting", "timeout_seconds": args.wait_timeout,
        "target_threshold": 8, "normal_threshold": 8, "trigger_seconds": trigger_seconds,
        "subject_timeout_seconds": args.subject_timeout}
    deadline = started + args.wait_timeout
    if args.subject_timeout is not None:
        deadline = min(deadline, started + args.subject_timeout)
    corpus = None
    concrete_start = None
    while True:
        # Do not ingest a newly due prefix after either waiting deadline.
        if time.monotonic() < deadline:
            try:
                rows = reader.poll()
            except ConcreteError as error:
                waiting.update(status="failed", elapsed_seconds=time.monotonic() - started,
                               targets=corpus.targets if corpus is not None else 0,
                               normals=corpus.normals if corpus is not None else 0)
                plan["diagnostics"].append({"code": "concrete_producer_failed", "phase": "planning_wait",
                                             "detail": str(error)})
                raise
            if reader.identity is not None and corpus is None:
                invocation, suffix = _concrete_identity(reader.identity, digest, args.patch_location)
                if args.test_cmd is not None and shlex.split(args.test_cmd) != invocation:
                    raise AnalysisError("command disagrees with concrete producer invocation")
                corpus = _PlanningCorpus(reader.identity)
            if corpus is not None:
                corpus.admit(rows)
        now = time.monotonic()
        if concrete_start is None and reader.boundary is not None:
            # Convert the producer's wall-clock start once. Later clock changes
            # must neither postpone the timer nor make it fire prematurely.
            concrete_start = now - reader.elapsed
        elapsed = max(0.0, now - concrete_start) if concrete_start is not None else 0.0
        targets, normals = (corpus.targets, corpus.normals) if corpus is not None else (0, 0)
        waiting.update(elapsed_seconds=now - started, concrete_elapsed_seconds=elapsed,
                       targets=targets, normals=normals)
        expired = now >= deadline
        due = targets >= 8 and normals >= 8 or elapsed >= trigger_seconds or reader.closed
        if not expired and corpus is not None and corpus.target is not None and due:
            waiting.update(status="ready", trigger="counts" if targets >= 8 and normals >= 8
                           else "closed" if reader.closed else "timer")
            groups, selected = _sample_cases(corpus.cases)
            snapshot = {"identity": copy.deepcopy(reader.identity), "boundary": copy.deepcopy(reader.boundary),
                        "available_ids": [case["case_id"] for case in corpus.cases],
                        "sampled_ids": [case["case_id"] for case in selected], "usable_ids": []}
            plan["concrete_snapshot"] = snapshot
            plan["concrete_source"] = {**copy.deepcopy(reader.boundary), "kind": "committed-prefix"}
            return reader, {"cases": corpus.cases, "groups": groups, "selected": selected,
                            "invocation": invocation, "suffix": suffix,
                            "digest": digest, "identity": snapshot["identity"]}
        if expired or reader.closed:
            waiting["status"] = "timeout" if expired else "missing_target"
            status = "planning_wait_timeout" if corpus is not None and corpus.target is not None else "missing_target_crash"
            plan["analysis_status"] = status
            plan["collection"]["status"] = "not_started"
            plan["diagnostics"].append({"code": status, "phase": "planning_wait",
                                         "reason": "wait_timeout" if expired else "concrete_closed"})
            if corpus is not None:
                plan["concrete_snapshot"] = {
                    "identity": copy.deepcopy(reader.identity), "boundary": copy.deepcopy(reader.boundary),
                    "available_ids": [case["case_id"] for case in corpus.cases],
                    "sampled_ids": [], "usable_ids": []}
            return None
        # Poll both commits and time: a quiet producer must still hit the timer.
        delay = min(1.0, deadline - time.monotonic())
        if elapsed < trigger_seconds:
            delay = min(delay, trigger_seconds - elapsed)
        if delay > 0:
            time.sleep(delay)


_ENV_BLOCKED_PREFIXES = (
    "LD_", "ASAN_", "UBSAN_", "TSAN_", "MSAN_", "LSAN_", "AFL_", "QASAN_",
    "QEMU_", "BINRADAR_", "TAOSC_", "BRCACHE_", "BROBS_", "E9_", "SYMBOLIC_",
    "FUZZOLIC_", "OSPREY_", "VALGRIND_",
)
_ENV_BLOCKED_NAMES = frozenset({
    "PLT_INFO_FILE", "PATCH_FD", "PATCH_RLE_FD", "PATCH_ID", "PATCH_CACHED_FD",
    "NO_EXTERNAL_SOLVER", "EXPR_POOL_SHM_KEY", "QUERY_SHM_KEY", "BITMAP_SHM_KEY",
    "DEBUG_RUN", "MALLOC_PERTURB_", "MALLOC_CHECK_", "GLIBC_TUNABLES",
    "GCONV_PATH", "HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS",
})
_ENV_SECRET_PREFIXES = (
    "OPENAI_", "ANTHROPIC_", "OPENROUTER_", "GEMINI_", "GOOGLE_API", "OLLAMA_",
    "AWS_", "GITHUB_", "HF_", "HUGGING_FACE_", "PI_",
)
_ENV_SECRET_SUBSTRINGS = (
    "API_KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL",
    "PRIVATE_KEY", "AUTH",
)


def _environment_key_allowed(key: str) -> bool:
    if key in _ENV_BLOCKED_NAMES or key.startswith(_ENV_BLOCKED_PREFIXES):
        return False
    if key.startswith(_ENV_SECRET_PREFIXES):
        return False
    upper = key.upper()
    return not any(fragment in upper for fragment in _ENV_SECRET_SUBSTRINGS)


def _environment(scratch: Path, perturb: int,
                 base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    # Inherit ordinary host environment variables so guest argv/envp/auxv stack
    # headroom matches the other BinRadar tracer phases, but strip preload hooks,
    # sanitizer/debugger/QEMU/symbolic/replay controls, credentials and E9 state.
    source = os.environ if base_env is None else base_env
    environment = {key: value for key, value in source.items()
                   if _environment_key_allowed(key)}
    environment.update({
        "PATH": source.get("PATH", os.defpath), "LC_ALL": "C",
        "HOME": str(scratch), "TMPDIR": str(scratch),
        # Decimal, never zero-padded: glibc parses MALLOC_PERTURB_ with
        # strtol(..., 0), so "085" is invalid octal and silently disables
        # perturbation instead of producing the 85 seed.
        "MALLOC_PERTURB_": str(perturb),
        "BINRADAR_OBS_ANALYSIS": "1",
        "BINRADAR_OBS_STOP_AT_FINDING": "0",
        "BINRADAR_OBS_REQUIRED_HIT": f"{_NO_REQUIRED_HIT:020d}",
        "BINRADAR_FORKSERVER_ENABLE": "0", "BINRADAR_REPLAY_SERVER": "0",
        "BINRADAR_MEMCHECK_ENABLE": "1", "BINRADAR_MEMCHECK_POLICY": verifier.MEMCHECK_POLICY,
        "BINRADAR_TRACE_FILE": "none", "BINRADAR_OSPREY_ENABLE": "0",
    })
    return environment


_worker_context = threading.local()


class _WorkerPool:
    """Only the main thread owns alarms; cancellation drains every process group."""

    def __init__(self, workers: int, scratches: list[Path]):
        self.executor = ThreadPoolExecutor(max_workers=workers)
        self.lock = threading.Lock()
        self.processes = set()
        self.stopped = False
        self.available = list(scratches)

    def _invoke(self, function, args):
        with self.lock:
            if self.stopped:
                return None
            scratch = self.available.pop()
        _worker_context.pool = self
        try:
            return function(scratch, *args)
        finally:
            _worker_context.pool = None
            with self.lock:
                self.available.append(scratch)

    def submit(self, function, *args):
        return self.executor.submit(self._invoke, function, args)

    def __enter__(self):
        return self

    def stop(self):
        with self.lock:
            self.stopped = True
            for process in self.processes:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def __exit__(self, *_):
        self.stop()
        self.executor.shutdown(wait=True, cancel_futures=True)


class _TraceBudget:
    """Charge retained evidence plus worst-case invisible native buffers.

    A fresh pair owns both allowances before starting; a retry reserves only
    missing seeds. Queued survivors stay charged without idle buffer reservations.
    Refusing a new pair never revokes another pair's allowance or kills its worker.
    """

    def __init__(self, scratches: list[Path], limit: int | None = None):
        self.limit = _MAX_TRACE_BYTES if limit is None else limit
        self.worker_limit = min(self.limit // len(scratches), _MAX_NATIVE_TRACE_BYTES)
        self.retained = 0
        self.reserved = 0
        self.exhausted = False
        self.lock = threading.Lock()

    def acquire(self, paired=True, seed=None, *, solo=False):
        with self.lock:
            available = self.limit - self.retained - self.reserved
            amount = min(_MAX_NATIVE_TRACE_BYTES if solo else self.worker_limit, available)
            if seed in (51, 170):
                amount = min(amount, _MAX_PARTNER_TRACE_BYTES)
            paired = paired and seed is None
            if amount < (_MIN_TRACE_LEASE_BYTES if paired else _MIN_NATIVE_TRACE_BYTES):
                self.exhausted = True
                return None
            partner = amount if seed in (51, 170) else min(_MAX_PARTNER_TRACE_BYTES, amount // 4) if paired else 0
            self.reserved += amount
            return _TraceLease(self, amount - partner, partner)


class _TraceLease:
    def __init__(self, owner, primary, partner):
        self.owner = owner
        self.primary = primary
        self.partner = partner
        self.reserved = primary + partner
        self.files = []

    def retain(self, source: Path, destination: Path, allowance: int):
        size = source.stat().st_size
        if size > allowance:
            self.owner.exhausted = True
            raise AnalysisError("worker trace capacity exceeded")
        with self.owner.lock:
            try:
                shutil.move(source, destination)
            except BaseException:
                destination.unlink(missing_ok=True)
                raise
            self.owner.reserved -= allowance
            self.reserved -= allowance
            self.owner.retained += size
            self.files.append((destination, size))

    def release_reservation(self):
        with self.owner.lock:
            self.owner.reserved -= self.reserved
            self.reserved = 0

    def close(self, complete=False):
        with self.owner.lock:
            self.owner.reserved -= self.reserved
            self.reserved = 0
            if not complete:
                for path, size in self.files:
                    path.unlink(missing_ok=True)
                    self.owner.retained -= size
            self.files.clear()


def _read_telemetry(path: Path) -> dict:
    """Read optional diagnostics, never evidence or a replacement process outcome."""
    result = {"schema_version": 1, "status": "missing", "records": []}

    def invalid(reason):
        result.update(status="invalid", reason=reason)
        return result

    if path.is_symlink():
        return invalid("diagnostic path is a symlink")
    try:
        with path.open("rb") as stream:
            payload = stream.read(_MAX_TELEMETRY_BYTES + 1)
    except FileNotFoundError:
        return result
    # Genuine filesystem errors retain their invocation-fatal classification.
    if len(payload) > _MAX_TELEMETRY_BYTES:
        return invalid("diagnostic byte limit exceeded")
    result["status"] = "partial"
    seen, previous_time = set(), 0
    for line in payload.splitlines(keepends=True):
        if len(line) > _MAX_TELEMETRY_LINE_BYTES or len(seen) == len(_TELEMETRY_KINDS):
            return invalid("diagnostic record limit exceeded")
        if not line.endswith(b"\n"):
            result["truncated"] = True
            break  # A killed writer can leave one incomplete final record.
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError):
            return invalid("malformed diagnostic JSON")
        if (not isinstance(row, dict) or len(row) > 64 or
                any(len(key) > 64 for key in row) or
                any(not (value is None or type(value) is bool or
                         type(value) is int and 0 <= value < 2**64 or
                         isinstance(value, str) and len(value) <= 128)
                    for value in row.values())):
            return invalid("diagnostic values are not bounded scalars")
        kind, timestamp = row.get("kind"), row.get("elapsed_us")
        if (type(row.get("schema_version")) is not int or row["schema_version"] != 1 or
                kind not in _TELEMETRY_KINDS or kind in seen or "published" in seen or
                type(timestamp) is not int or timestamp < previous_time):
            return invalid("invalid diagnostic schema, phase or timestamp")
        if not seen and (kind != "start" or timestamp != 0 or row.get("clock") != "monotonic"
                         or type(row.get("monotonic_start_us")) is not int
                         or row.get("mode") not in ("full", "snapshot", "oracle")):
            return invalid("missing diagnostic clock origin")
        if ((kind == "finding_admitted" and "finding_candidate" not in seen) or
                (kind == "published" and "finish" not in seen)):
            return invalid("missing diagnostic predecessor")
        result["records"].append(row)
        if len(json.dumps(result).encode()) > _MAX_TELEMETRY_BYTES + 1024:
            result["records"].pop()
            return invalid("diagnostic representation limit exceeded")
        seen.add(kind)
        previous_time = timestamp
    if "published" in seen and not result.get("truncated"):
        result["status"] = "complete"
    return result


def _discard_trace(path: Path, attempt: dict, records=()):
    """Failed evidence is diagnostic only: no raw payload or budget charge."""
    # Validated telemetry is already bounded and stays intact, including when
    # the raw trace is incomplete or a completed primary loses its partner.
    summary = {"attempt": {key: value[:4096] if isinstance(value, str) else value
                            for key, value in attempt.items()}, "records": []}
    if path.is_file() and not path.is_symlink():
        summary["raw_bytes"] = path.stat().st_size
    candidates = (record for index, record in enumerate(records)
                  if index >= len(records) - 64 or record.get("kind") in
                  ("header", "fault", "terminal_signal", "end"))
    for record in candidates:
        # Snapshots can contain megabytes of hex payload; diagnostics retain
        # record identity/status, never another serialization of that payload.
        compact = {key: value[:256] if isinstance(value, str) else value
                   for key, value in record.items()
                   if value is None or isinstance(value, (str, int, float, bool))}
        summary["records"].append(compact)
        if len(json.dumps(summary).encode()) >= 15 * 1024:
            summary["records"].pop()
            break
    path.unlink(missing_ok=True)
    path.with_suffix(".summary.json").write_text(json.dumps(summary) + "\n")


def _await_workers(futures, budget: _Budget):
    pending = set(futures)
    while pending:
        budget.remaining()
        done, pending = wait(pending, timeout=min(.02, budget.remaining()), return_when=FIRST_COMPLETED)
        for future in done:
            if future.cancelled():
                continue
            # Real shared identity/storage errors invalidate the invocation.
            result = future.result()
            if result is not None:
                yield result


def _run_worker(command: list[str], scratch: Path, environment: dict[str, str],
                timeout: float, log_prefix: Path) -> int:
    """Drain both streams without backpressure, retaining bounded head/tail logs."""
    process = subprocess.Popen(command, cwd=scratch, env=environment,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=True)
    logs, drain_errors = {}, []

    def drain(name, stream):
        head, tail, total = bytearray(), bytearray(), 0
        head_limit = (_MAX_LOG_BYTES + 1) // 2
        tail_limit = _MAX_LOG_BYTES - head_limit
        try:
            while chunk := os.read(stream.fileno(), 65536):
                total += len(chunk)
                take = min(head_limit - len(head), len(chunk))
                head.extend(chunk[:take])
                if tail_limit:
                    tail.extend(chunk[take:])
                    if len(tail) > tail_limit:
                        del tail[:-tail_limit]
        except BaseException as error:
            drain_errors.append(error)
        finally:
            try:
                stream.close()
            except BaseException as error:
                drain_errors.append(error)
            logs[name] = (head, tail, total)

    threads = [threading.Thread(target=drain, args=(name, stream))
               for name, stream in (("stdout", process.stdout), ("stderr", process.stderr))]
    pool = getattr(_worker_context, "pool", None)
    try:
        for thread in threads:
            thread.start()
        if pool is not None:
            with pool.lock:
                pool.processes.add(process)
                if pool.stopped:
                    os.killpg(process.pid, signal.SIGKILL)
        ceiling = environment.get("BINRADAR_OBS_MAX_TRACE_BYTES")
        deadline = time.monotonic() + timeout
        trace = scratch / "trace.jsonl"
        while True:
            if drain_errors:
                raise drain_errors[0]
            if ceiling is not None and trace.exists() and trace.stat().st_size > int(ceiling):
                raise AnalysisError("worker trace capacity exceeded")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                result = process.wait(timeout=min(.02, remaining))
                if ceiling is not None and trace.exists() and trace.stat().st_size > int(ceiling):
                    raise AnalysisError("worker trace capacity exceeded")
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        # Descendants may still hold pipe writers after the actual leader exit.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        for thread in threads:
            if thread.ident is not None:
                thread.join()
        if pool is not None:
            with pool.lock:
                pool.processes.discard(process)
        if drain_errors:
            raise drain_errors[0]
        metadata = {}
        for name, (head, tail, total) in logs.items():
            with log_prefix.with_suffix(f".{name}").open("wb") as stream:
                stream.write(head)
                stream.write(tail)
            metadata[name] = {"total_bytes": total, "retained_bytes": len(head) + len(tail),
                              "dropped_bytes": total - len(head) - len(tail)}
        log_prefix.with_suffix(".logs.json").write_text(json.dumps(metadata) + "\n")
    return result


def _read_trace(path: Path, remaining: int, *, max_decompressed_bytes: int | None = None,
                max_events: int | None = None,
                max_objects: int | None = None) -> tuple[list[dict], int]:
    decoded_limit = _MAX_DECOMPRESSED_TRACE_BYTES if max_decompressed_bytes is None else max_decompressed_bytes
    if not path.is_file() or path.is_symlink():
        raise AnalysisError("tracer did not publish analysis trace")
    size = path.stat().st_size
    if size > min(remaining, _MAX_NATIVE_TRACE_BYTES):
        raise AnalysisError("analysis trace compressed byte budget exceeded")
    records = []
    decoded = 0
    try:
        with path.open("rb") as raw:
            compressed = raw.read(2) == b"\x1f\x8b"
            raw.seek(0)
            stream = gzip.GzipFile(fileobj=raw) if compressed else raw
            try:
                carry = b""
                loads = orjson.loads
                append = records.append
                while True:
                    chunk = stream.read(min(1024 * 1024, decoded_limit - decoded + 1))
                    if not chunk:
                        break
                    decoded += len(chunk)
                    if decoded > decoded_limit:
                        raise AnalysisError("analysis trace decompressed byte budget exceeded")
                    data = carry + chunk if carry else chunk
                    lines = data.split(b"\n")
                    carry = lines.pop()
                    for line in lines:
                        record = loads(line)
                        if not isinstance(record, dict):
                            raise AnalysisError("invalid trace record")
                        append(record)
                if carry:
                    raise AnalysisError("truncated trace record")
            finally:
                if compressed:
                    stream.close()
    except (gzip.BadGzipFile, EOFError, orjson.JSONDecodeError, zlib.error) as error:
        # Storage OSError must reach main(), not become a skippable case failure.
        raise AnalysisError(f"corrupt/truncated analysis trace: {error}") from error
    if (not records or records[0].get("kind") != "header" or records[0].get("schema_version") != 2
            or records[-1].get("kind") != "end"):
        raise AnalysisError("incomplete/unsupported native analysis trace")
    try:
        records = resolve_snapshot_payloads(records, max_events=max_events,
                                            max_objects=max_objects)
    except _Reject as error:
        raise AnalysisError(f"invalid snapshot payloads: {error.code}") from error
    return records, remaining - size


def _read_trace_configured(path: Path, remaining: int, *, max_decompressed_bytes: int | None,
                           max_events: int | None,
                           max_objects: int | None) -> tuple[list[dict], int]:
    # Omit values identical to the reader defaults so two-argument test
    # monkeypatches remain effective for ordinary default-limit collection.
    options = {}
    if max_decompressed_bytes is not None:
        options["max_decompressed_bytes"] = max_decompressed_bytes
    if max_events is not None and max_events != _DEFAULT_MAX_EVENTS:
        options["max_events"] = max_events
    if max_objects is not None and max_objects != _DEFAULT_MAX_OBJECTS:
        options["max_objects"] = max_objects
    if not options:
        return _read_trace(path, remaining)
    return _read_trace(path, remaining, **options)


def _load_observation_config(path: Path) -> dict[str, object]:
    """Resolve only the supported BINRADAR_OBS_* subject limits."""
    if not path.is_file():
        raise ValueError(f"observation config is not a file: {path}")
    try:
        environment = binradar_utils.load_env(str(path))
    except (OSError, UnicodeError) as error:
        raise ValueError(f"cannot read observation config {path}: {error}") from error
    resolved: dict[str, object] = {}
    for key, (field, kind) in _OBS_CONFIG_FIELDS.items():
        if key not in environment:
            continue
        value = environment[key]
        if kind == "timeout":
            resolved[field] = binradar_utils.parse_positive_timeout(key, value)
            continue
        maximum = _MAX_CONFIGURED_LIMIT if kind == "bounded" else _MAX_CONFIGURED_TRACE_BYTES
        parsed = binradar_config.parse_bounded_unsigned_decimal(key, value, maximum)
        minimum = _MIN_NATIVE_TRACE_BYTES if field == "total_trace_bytes" else 1
        if parsed < minimum:
            raise ValueError(f"{key} must be at least {minimum}")
        resolved[field] = parsed
    return resolved


def _replay_fault(records: list[dict], result: int | None, patch_location: int,
                  target_pc: int | None = None) -> dict | None:
    patch = next((index for index, record in enumerate(records)
                  if record.get("kind") == "patch" and record.get("pc") == patch_location), None)
    if patch is None:
        raise AnalysisError("input did not reach patch location")
    faults, signals = [], []
    for index in range(patch + 1, len(records)):
        record = records[index]
        if record.get("kind") not in ("fault", "terminal_signal"):
            continue
        if type(record.get("pc")) is not int or not isinstance(record.get("fault_kind"), str):
            raise AnalysisError("invalid native fault identity")
        if record["kind"] == "fault":
            faults.append(record)
        if record["fault_kind"].startswith("signal-"):
            signals.append(record)
        elif record["kind"] == "terminal_signal":
            raise AnalysisError("invalid native terminal signal identity")
    for record in signals:
        try:
            number = int(record["fault_kind"].removeprefix("signal-"))
        except ValueError as error:
            raise AnalysisError("invalid native signal identity") from error
        if not 1 <= number < signal.NSIG or result not in (-number, 128 + number):
            raise AnalysisError("native signal and process outcome disagree")
    if result is None:
        # No guest exit is available: only an admitted, post-patch provenance
        # fault ending the captured window can stand on its own. In particular
        # never infer signal delivery or normal completion from the trace.
        if (len(faults) != 1 or faults[0] is not records[-2]
                or faults[0]["pc"] != target_pc or not faults[0]["fault_kind"]):
            raise AnalysisError("missing exact post-patch target finding")
        return faults[0]
    if result < 0 and not signals:
        raise AnalysisError(f"worker terminated by signal {-result} without native signal identity")
    exact = next((record for record in reversed(faults) if record["pc"] == target_pc), None)
    # Terminal evidence is always validated, even when an earlier exact target
    # finding owns the analysis identity. High positive exits alone are not signals.
    return exact if exact is not None else signals[-1] if signals else faults[-1] if faults else None


def _completed_snapshot_miss(records: list[dict], result: int) -> bool:
    """A no-hit diagnosis may contain one authenticated pre-patch guest signal."""
    header, end = records[0], records[-1]
    if (len(records) not in (2, 3) or type(header.get("schema_version")) is not int
            or header.get("capture_mode") != "snapshot"
            or set(header) - {"kind", "schema_version", "capture_mode", "architecture", "excluded_global_ranges"}
            or end != {"kind": "end", "status": "patch-not-reached"}):
        return False
    architecture = header.get("architecture")
    if "architecture" in header:
        if (not isinstance(architecture, dict)
                or set(architecture) != {"scratch_base", "hidden_base", "saved_base", "saved_limit"}
                or any(type(value) is not int for value in architecture.values())
                or architecture["scratch_base"] != 16 or architecture["hidden_base"] != 528
                or not 528 < architecture["saved_base"] < architecture["saved_limit"] <= 65536):
            return False
    excluded = header.get("excluded_global_ranges", [])
    if (not isinstance(excluded, list) or len(excluded) > 256
            or any(not isinstance(span, list) or len(span) != 2
                   or any(type(value) is not int for value in span)
                   or not 0 <= span[0] < span[1] <= 2**64 for span in excluded)):
        return False
    if len(records) == 2:
        if not 0 <= result <= 255:
            raise AnalysisError("snapshot miss process outcome lacks native signal identity")
        return True
    terminal = records[1]
    kind = terminal.get("fault_kind", "")
    number = int(kind[7:]) if isinstance(kind, str) and kind.startswith("signal-") and kind[7:].isdigit() else 0
    if (terminal.get("kind") != "terminal_signal"
            or set(terminal) - {"kind", "pc", "actual_pc", "fault_kind"}
            or type(terminal.get("pc")) is not int or not 0 <= terminal["pc"] < 2**64
            or "actual_pc" in terminal and (type(terminal["actual_pc"]) is not int
                                            or not 0 <= terminal["actual_pc"] < 2**64)
            or not 1 <= number < signal.NSIG or kind != f"signal-{number}"
            or result not in (-number, 128 + number)):
        raise AnalysisError("invalid snapshot miss native signal or process outcome")
    return True


def _records_loader(path: Path, allowance: int, *, result: int | None, patch_location: int,
                    target_pc: int, outcome: str, stability_only: bool, excluded_global_ranges,
                    max_decompressed_bytes: int | None = None,
                    max_events: int | None = None,
                    max_objects: int | None = None):
    """Keep compressed evidence, never a closure over decoded event lists."""
    def identity():
        if path.is_symlink() or not path.is_file():
            raise _SharedFailure("retained analysis trace changed after admission")
        state = path.stat()
        return state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns

    admitted = identity()
    admitted_digest = _sha256(path)

    def verify():
        nonlocal admitted
        current = identity()
        if current != admitted:
            if _sha256(path) != admitted_digest:
                raise _SharedFailure("retained analysis trace changed after admission")
            admitted = current

    def load():
        verify()
        records, _ = _read_trace_configured(
            path, allowance, max_decompressed_bytes=max_decompressed_bytes,
            max_events=max_events, max_objects=max_objects)
        try:
            verify()
        except _SharedFailure:
            records.clear()
            raise
        if records[-1].get("status") != "ok":
            raise _SharedFailure("retained analysis trace lost complete capture")
        fault = _replay_fault(records, result, patch_location, target_pc)
        records[0]["excluded_global_ranges"] = excluded_global_ranges
        for index in range(len(records) - 1, -1, -1):
            row = records[index]
            if row.get("kind") == "terminal_signal" or (row.get("kind") == "fault" and
                    (stability_only or outcome != "target_crash" or row is not fault)):
                records.pop(index)
        return records

    load.verify = verify
    return load


def _collect(args, output: Path, plan: dict, budget: _Budget) -> None:
    original = args.binary.absolute()
    frozen = output / "artifact.orig"
    digest = _copy_frozen(original, frozen)
    plan["artifact_orig_sha256"] = digest
    with frozen.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 64 or elf.get_machine_arch() != "x64" or not elf.little_endian:
            raise AnalysisError("observation analysis requires little-endian x86-64 ELF")
        dynamic = any(segment["p_type"] == "PT_INTERP" for segment in elf.iter_segments())
        excluded_global_ranges = [[section["sh_addr"], section["sh_addr"] + section["sh_size"]]
                                  for section in elf.iter_sections()
                                  if section.name in (".got", ".got.plt") and section["sh_size"]]
        executable_ranges = [(segment["p_vaddr"], segment["p_vaddr"] + segment["p_memsz"])
                             for segment in elf.iter_segments()
                             if segment["p_type"] == "PT_LOAD" and segment["p_flags"] & 1]
        if not all(any(start <= pc < end for start, end in executable_ranges)
                   for pc in (args.patch_location, args.fault_reference)):
            raise AnalysisError("patch/fault reference must belong to original main executable text")
    if args.concrete_run:
        concrete_run = args.concrete_run.absolute()
        if getattr(args, "frozen_view", None):
            snapshot = args._frozen_snapshot
            args._frozen_view.validate(verify_inputs=False)
            if digest != snapshot["digest"]:
                raise AnalysisError("original artifact changed after frozen admission")
            _concrete_identity(snapshot["identity"], digest, args.patch_location)
            cases, invocation, input_suffix = snapshot["cases"], snapshot["invocation"], snapshot["suffix"]
            source_identity = plan["concrete_source"]
        elif args.stream:
            snapshot = args._stream_snapshot
            if digest != snapshot["digest"]:
                raise AnalysisError("original artifact changed while waiting for planning snapshot")
            _concrete_identity(snapshot["identity"], digest, args.patch_location)
            cases, invocation, input_suffix = snapshot["cases"], snapshot["invocation"], snapshot["suffix"]
            source_identity = plan["concrete_source"]
        else:
            source_identity = _concrete_source(concrete_run)
            plan["concrete_source"] = source_identity
            cases, invocation, input_suffix = _corpus(concrete_run, digest, args.patch_location)
        if args.test_cmd is not None and shlex.split(args.test_cmd) != invocation:
            raise AnalysisError("command disagrees with concrete producer invocation")
    else:
        input_suffix = safe_input_suffix(args.crash_input[0])
        invocation = shlex.split(args.test_cmd if args.test_cmd is not None else "@@")
        cases: list[dict] = [{"case_id": f"{outcome}:{index}", "path": path.absolute(), "outcome": outcome}
                 for outcome, inputs in (("target_crash", args.crash_input), ("normal", args.normal_input))
                 for index, path in enumerate(inputs)]
    plan["invocation"] = invocation
    # Stream membership was sealed at the trigger, before preparation began.
    # Alternate outcomes so a slow target tail cannot starve every normal case.
    groups, selected = ((snapshot["groups"], snapshot["selected"]) if args.stream or getattr(args, "frozen_view", None)
                        else _sample_cases(cases))
    inventory = plan["corpus_inventory"] = {
        "available_ids": [case["case_id"] for case in cases],
        "sampled_ids": [case["case_id"] for case in selected], "usable_ids": []}
    if args.stream or getattr(args, "frozen_view", None):
        plan["concrete_snapshot"].update(inventory)
    counts = plan["corpus_counts"] = {
        "available": len(cases), "selected": len(selected), "completed": 0,
        "available_by_outcome": {outcome: sum(case["outcome"] == outcome for case in cases)
                                 for outcome in ("target_crash", "normal", "other_crash")},
        "sampled_by_outcome": {outcome: len(group) for outcome, group in zip(("target_crash", "normal"), groups)}}
    states = plan["collection"]["cases"] = [
        {"case_id": case["case_id"], "outcome": case["outcome"], "status": "pending", "attempts": []}
        for case in selected]
    if not all(groups):
        plan["diagnostics"].append({"code": "missing_outcome",
                                    "outcomes": [outcome for outcome, group in zip(("target_crash", "normal"), groups)
                                                 if not group]})
        if not groups[0]:
            plan["analysis_status"] = "missing_target_crash"
            return
    inputs = output / "inputs"
    traces = output / "traces"
    inputs.mkdir()
    traces.mkdir()
    plan["inputs"] = []
    for index, case in enumerate(selected):
        source = case["path"]
        if source.stat().st_size > _MAX_INPUT_BYTES:
            raise AnalysisError("input byte budget exceeded")
        destination = inputs / f"{index:04d}.input"
        if getattr(args, "frozen_view", None):
            view = args._frozen_view
            row = args._frozen_snapshot['rows'][case['case_id']]
            view.validate_row(row)
            shutil.copyfile(source, destination)
            copied = _sha256(destination)
            view.validate_row(row)
        else:
            copied = _copy_frozen(source, destination)
        if case.get("sha256", copied) != copied:
            raise AnalysisError("corpus input changed during snapshot")
        case.update(path=destination, sha256=copied)
        plan["inputs"].append({"case_id": case["case_id"], "outcome": case["outcome"],
                               "sha256": copied, "path": str(destination.relative_to(output))})
    tracer = str(Path(paths.TRACER_BIN).resolve(strict=True))
    runs, target_capture_failures = [], []
    collection = plan["collection"]
    collection["status"] = "collecting"
    with tempfile.TemporaryDirectory(prefix="binradar-observations-") as temporary:
        root = Path(temporary)
        # All worker paths have equal byte length, including the probe's path.
        # Scratch contents are reset between replays, never shared concurrently.
        seeds = (85, 170) if args.require_stability else (85,)
        workers = min(args.workers, len(seeds) * len(selected))
        width = max(2, len(str(workers - 1)))
        scratches = [root / f"run-{index:0{width}d}" for index in range(workers)]
        executable_versions = {}

        def executable_version(scratch):
            state = (scratch / "subject.orig").stat()
            return state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns

        for scratch in scratches:
            scratch.mkdir(mode=0o700)
            shutil.copyfile(frozen, scratch / "subject.orig")
            os.chmod(scratch / "subject.orig", 0o500)
            executable_versions[scratch] = executable_version(scratch)
        scratch = scratches[0]
        plt = scratch / "plt_info.txt"
        if dynamic:
            budget.phase = "models"
            environment = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C",
                           "HOME": str(scratch), "TMPDIR": str(scratch)}
            result = _run_worker(paths.find_models_command("subject.orig", "plt_info.txt", isolated=True),
                                 scratch, environment, budget.remaining(), output / "models")
            if result != 0 or not plt.is_file():
                raise AnalysisError("allocator/model metadata generation failed; see models.stderr")
        else:
            plt.write_text("")
        plt_bytes = plt.read_bytes()
        (output / "plt_info.txt").write_bytes(plt_bytes)
        trace_budget = (_TraceBudget(scratches) if args.total_trace_bytes is None
                        else _TraceBudget(scratches, limit=args.total_trace_bytes))
        # Keep argv byte lengths identical across the oracle and all replays.
        input_name = f"input{input_suffix}"
        arguments = [arg.replace("@@", input_name) for arg in invocation]

        def replay(scratch, case, perturb, prefix, attempt, allowance, reference, lease, oracle=False,
                   deadline=None, stop_at_finding=True, required_hit=_NO_REQUIRED_HIT):
            # The owned worker retains its immutable executable. All mutable
            # replay inputs, outputs and guest-created files remain isolated.
            for child in scratch.iterdir():
                if child.name == "subject.orig":
                    continue
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
            staged_input = scratch / input_name
            shutil.copyfile(case["path"], staged_input)
            plt = scratch / "plt_info.txt"
            plt.write_bytes(plt_bytes)
            environment = _environment(scratch, perturb)
            stability_only = not oracle and perturb in (51, 170)
            mode = "oracle" if oracle else "snapshot" if stability_only or case["outcome"] == "normal" else "full"
            trace_allowance = lease.partner if stability_only else lease.primary
            stop_mode = "0"
            if stop_at_finding and mode != "snapshot":
                if not args.require_stability:
                    stop_mode = "2"  # Publish the exact finding and stop the worker.
                elif mode == "full":
                    stop_mode = "1"  # Strict mode retains terminal-signal arbitration.
            environment.update(BINRADAR_OBS_PATCH_LOC=hex(args.patch_location),
                               BINRADAR_OBS_TRACE_FILE=str(scratch / "trace.jsonl"),
                               BINRADAR_OBS_DIAGNOSTICS_FILE=str(scratch / "diagnostics.jsonl"),
                               BINRADAR_OBS_MAX_EVENTS=str(args.max_events),
                               BINRADAR_OBS_MAX_OBJECTS=str(args.max_objects),
                               BINRADAR_OBS_MAX_SHADOW_BYTES=str(args.max_shadow_bytes),
                               BINRADAR_OBS_MAX_TRACE_BYTES=f"{trace_allowance:010d}",
                               BINRADAR_OBS_FAULT_PC=hex(reference),
                               BINRADAR_OBS_MODE=mode,
                               BINRADAR_OBS_STOP_AT_FINDING=stop_mode,
                               BINRADAR_OBS_REQUIRED_HIT=f"{required_hit:020d}",
                               # Equal byte lengths preserve the initial guest stack layout.
                               BINRADAR_OBS_PADDING="0" * (8 - len(mode)),
                               PLT_INFO_FILE=str(plt))
            started = time.monotonic()
            if deadline is not None:
                allowance = min(allowance, deadline - started)
            attempt.update(started_seconds=started - (budget.expires - budget.seconds),
                           allowance_seconds=max(0.0, allowance), trace_limit_bytes=trace_allowance)
            source, destination = scratch / "trace.jsonl", prefix.with_suffix(".jsonl")
            records = []
            timeout_error = None
            try:
                try:
                    if allowance <= 0:
                        raise subprocess.TimeoutExpired("native replay preparation", 0)
                    result = _run_worker([tracer, "-d", "page", "subject.orig", *arguments],
                                         scratch, environment, allowance, prefix)
                    attempt["returncode"] = result
                except subprocess.TimeoutExpired as error:
                    if mode != "full" and not (oracle and stop_mode == "2"):
                        raise
                    timeout_error = error
                    result = None
                finally:
                    attempt["elapsed_seconds"] = time.monotonic() - started
                    attempt["telemetry"] = _read_telemetry(scratch / "diagnostics.jsonl")
                    version = executable_version(scratch)
                    if version != executable_versions[scratch]:
                        if _sha256(scratch / "subject.orig") != digest:
                            raise _SharedFailure("guest modified original/input during analysis")
                        executable_versions[scratch] = version
                    if _sha256(staged_input) != case["sha256"]:
                        raise _SharedFailure("guest modified original/input during analysis")
                try:
                    records, _ = _read_trace_configured(
                        source, trace_allowance,
                        max_decompressed_bytes=args.max_decompressed_trace_bytes,
                        max_events=args.max_events, max_objects=args.max_objects)
                except AnalysisError as error:
                    if timeout_error is not None:
                        raise timeout_error from error
                    if result != 0:
                        attempt["reason"] = "process_error"
                    raise
                status = records[-1].get("status")
                if "stopped_at_finding" in records[-1]:
                    if (records[-1]["stopped_at_finding"] is not True or stop_mode != "2"
                            or result not in (0, None) or records[0].get("capture_mode") != mode):
                        raise AnalysisError("invalid native finding stop")
                    if result is not None:
                        attempt["worker_returncode"] = attempt.pop("returncode")
                        result = None
                if status != "ok":
                    if status == "trace-byte-capacity":
                        trace_budget.exhausted = True
                    attempt["capture_status"] = str(status or "incomplete_capture")
                    # A framed site miss (including an authenticated early guest
                    # signal) is a diagnosis, never snapshot or outcome evidence.
                    if status == "patch-not-reached" and stability_only:
                        try:
                            if _completed_snapshot_miss(records, result):
                                attempt["completed_site_miss"] = True
                                if len(records) == 3:
                                    attempt["terminal_signal"] = records[1]
                        except AnalysisError:
                            attempt["reason"] = "process_error"
                            raise
                    if status == "continuation-signal-window" and mode == "full" and stop_at_finding:
                        terminal = next((row for row in records if row.get("kind") == "terminal_signal"), {})
                        kind = terminal.get("fault_kind", "")
                        number = int(kind[7:]) if kind.startswith("signal-") and kind[7:].isdigit() else 0
                        if (terminal.get("pc") == reference and 1 <= number < signal.NSIG
                                and result in (-number, 128 + number)):
                            attempt["terminal_signal"] = terminal
                            raise _ContinuationWindow("same-PC signal requires ordinary full capture")
                    raise AnalysisError(f"native capture is incomplete: {attempt['capture_status']}")
                records[0]["excluded_global_ranges"] = excluded_global_ranges
                try:
                    fault = _replay_fault(records, result, args.patch_location, reference)
                except AnalysisError as error:
                    if timeout_error is not None:
                        raise timeout_error from error
                    attempt["reason"] = "process_error"
                    raise
                terminal = next((row for row in reversed(records)
                                 if row.get("kind") == "terminal_signal" or
                                 row.get("kind") == "fault" and row.get("fault_kind", "").startswith("signal-")), None)
                if terminal is not None:
                    attempt["terminal_signal"] = {key: terminal[key] for key in ("pc", "actual_pc", "fault_kind")
                                                  if key in terminal}
                attempt["fault_reference"] = hex(fault["pc"]) if fault is not None else None
                attempt["fault_kind"] = fault["fault_kind"] if fault is not None else None
                attempt["stability_only"] = stability_only
                hits = [row["hit_id"] for row in records if row.get("kind") == "patch"
                        and type(row.get("hit_id")) is int]
                attempt["snapshot_hits"] = hits
                if result is None and (not hits or type(fault.get("hit_id")) is not int
                                       or fault["hit_id"] != hits[-1]):
                    raise AnalysisError("target finding lacks its actual patch hit")
                if case["outcome"] == "target_crash" and not stability_only and not oracle:
                    fault_hit = fault.get("hit_id") if fault is not None else None
                    if fault_hit is None and hits:
                        fault_hit = hits[-1]  # Legacy traces retain their actual latest fault window.
                    if fault_hit is not None and fault_hit in hits:
                        attempt["fault_hit_id"] = fault_hit
                if stability_only:
                    pass  # Value stability, never a second fault oracle or normal evidence.
                elif oracle:
                    if fault is None or not any(start <= fault["pc"] < end for start, end in executable_ranges):
                        attempt["reason"] = "fault_reference_unavailable"
                        raise AnalysisError("representative PoC lacks post-patch native main-image fault identity")
                elif fault is not None and fault["fault_kind"].startswith("signal-") and fault["pc"] != reference:
                    attempt["reason"] = "non_target_signal"
                    raise AnalysisError(f"non-target signal ignored: expected {hex(reference)}, observed {hex(fault['pc'])}")
                elif case["outcome"] == "target_crash":
                    if fault is None or fault["pc"] != reference:
                        attempt["reason"] = "fault_reference_mismatch"
                        actual = hex(fault["pc"]) if fault else None
                        raise AnalysisError(f"target input fault reference mismatch: expected {hex(reference)}, observed {actual}")
                elif fault is not None and fault["pc"] == reference:
                    attempt["reason"] = "normal_target_fault"
                    raise AnalysisError(f"normal input reproduced target fault {hex(reference)}")
                lease.retain(source, destination, trace_allowance)
                if result is None:
                    attempt.update(status="partial", process_outcome="unavailable",
                                   reason="post_finding_timeout" if timeout_error else "stopped_at_finding")
                else:
                    attempt["status"] = "complete"
                if oracle:
                    return None, fault
                loader = _records_loader(
                    destination, trace_allowance, result=result,
                    patch_location=args.patch_location, target_pc=reference,
                    outcome=case["outcome"], stability_only=stability_only,
                    excluded_global_ranges=excluded_global_ranges,
                    max_decompressed_bytes=args.max_decompressed_trace_bytes,
                    max_events=args.max_events, max_objects=args.max_objects)
                records.clear()
                return loader, fault
            except BaseException as error:
                if source.is_file() and not source.is_symlink() and source.stat().st_size > trace_allowance:
                    trace_budget.exhausted = True
                    attempt["reason"] = "trace_capacity_exhausted"
                if (isinstance(error, subprocess.TimeoutExpired) and mode == "full" and perturb == 85
                        and attempt.get("telemetry", {}).get("status") in ("partial", "complete")
                        and any(row.get("kind") == "finding_admitted" and type(row.get("pc")) is int
                                and row["pc"] == reference
                                for row in attempt["telemetry"]["records"])):
                    attempt["reason"] = "post_finding_timeout"
                failure(attempt, error)
                _discard_trace(source, attempt, records)
                shutil.move(source.with_suffix(".summary.json"), prefix.with_suffix(".summary.json"))
                raise

        def failure(attempt, error):
            if isinstance(error, subprocess.TimeoutExpired):
                reason = attempt.get("reason", "timeout")
            elif isinstance(error, PlanningTimeout):
                reason = "collection_budget_exhausted"
            elif isinstance(error, _SharedFailure):
                reason = "integrity_error"
            elif isinstance(error, OSError):
                reason = "storage_error"
            else:
                reason = attempt.get("reason", attempt.get("capture_status", "capture_error")).replace("-", "_")
            attempt.update(status="timeout" if reason == "timeout" else "unavailable",
                           reason=reason, detail=str(error))

        budget.phase = "native_probe"
        representative = groups[0][0]
        probe = collection["representative_probe"] = {
            "case_id": representative["case_id"], "perturb": 85, "status": "running"}

        def probe_worker(scratch):
            lease = trace_budget.acquire(paired=False, solo=True)
            complete = False
            try:
                if lease is None:
                    raise AnalysisError("representative trace capacity exhausted")
                started = time.monotonic()
                allowance = budget.collection_remaining()
                if args.case_timeout is not None:
                    allowance = min(allowance, args.case_timeout)
                if allowance <= 0:
                    raise subprocess.TimeoutExpired("native representative probe", 0)
                result = replay(scratch, representative, 85, traces / "probe-085", probe, allowance,
                                args.fault_reference, lease, oracle=True, deadline=started + allowance)
                complete = True
                return result
            except _SharedFailure:
                raise
            except (ValueError, subprocess.TimeoutExpired) as error:
                failure(probe, error)
                return None
            finally:
                if lease is not None:
                    lease.close(complete)

        with _WorkerPool(workers, scratches) as pool:
            probed = next(_await_workers([pool.submit(probe_worker)], budget), None)
            if probed is None:
                plan["analysis_status"] = probe.get("capture_status", "native_reference_unavailable")
                collection["status"] = "native_reference_unavailable"
                plan["diagnostics"].append({"code": "native_reference_unavailable", **probe})
                if _sha256(original) != digest:
                    raise AnalysisError("original artifact changed during analysis")
                if args.concrete_run and not args.stream and not getattr(args, "frozen_view", None) and _concrete_source(concrete_run) != source_identity:
                    raise AnalysisError("concrete producer changed during observation planning")
                return
            reference = probed[1]["pc"]
            del probed
            plan["native_fault_reference"] = plan["fault_reference"] = hex(reference)
            probe["fault_reference"] = hex(reference)
            if probe["status"] == "partial":
                plan["diagnostics"].append({"code": probe["reason"], "case_id": probe["case_id"],
                                            "phase": "native_probe"})
            if reference != args.fault_reference:
                plan["diagnostics"].append({"code": "native_fault_reference_mismatch",
                                            "supplied": hex(args.fault_reference), "native": hex(reference),
                                            "case_id": representative["case_id"]})
            budget.phase = "collection"
            # Pairs never block a worker waiting for a mate. Alternate outcome
            # admission and reserve capacity for the opposite pending class.
            pairs, queued, futures, completed, case_diagnostics = {}, {}, {}, {}, {}
            fresh, retries = list(range(len(selected))), []
            pass_number, next_outcome = 1, "target_crash"

            def authenticate(captured):
                try:
                    captured["records_loader"].verify()
                except AnalysisError as error:
                    raise _SharedFailure(str(error)) from error

            def seed_worker(scratch, index, perturb):
                pair, case, state = pairs[index], selected[index], states[index]
                deadline = pair["seed_deadlines"].setdefault(
                    170 if perturb == 51 else perturb,
                    min(pair["deadline"], time.monotonic() + pair["seed_cap"]))
                attempt = {"perturb": perturb, "pass": pair["pass"], "status": "running"}
                if perturb == 51:
                    attempt.update(purpose="reachability_fallback", required_hit=pair.get("required_hit", _NO_REQUIRED_HIT))
                elif pair.get("aligning"):
                    attempt.update(purpose="alignment", required_hit=pair["required_hit"])
                state["attempts"].append(attempt)
                pair["attempts"][perturb] = attempt
                suffix = "" if pair["pass"] == 1 else "-retry"
                if perturb == 51:
                    suffix += "-alternate"
                elif pair.get("aligning"):
                    suffix += "-align"
                prefix = traces / f"{index:04d}{suffix}-{perturb:03d}"
                try:
                    try:
                        loader, _ = replay(scratch, case, perturb, prefix, attempt,
                                           deadline - time.monotonic(), reference, pair["lease"],
                                           deadline=deadline, required_hit=pair.get("required_hit", _NO_REQUIRED_HIT))
                    except _ContinuationWindow:
                        attempt = {"perturb": perturb, "pass": pair["pass"], "status": "running",
                                   "purpose": "continuation_fallback"}
                        state["attempts"].append(attempt)
                        pair["attempts"][perturb] = attempt
                        prefix = traces / f"{index:04d}{suffix}-fallback-{perturb:03d}"
                        loader, _ = replay(scratch, case, perturb, prefix, attempt,
                                           deadline - time.monotonic(), reference, pair["lease"],
                                           deadline=deadline, stop_at_finding=False)
                    if attempt["status"] != "partial" and time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired("native replay seed", attempt["allowance_seconds"])
                    return {"case_id": case["case_id"], "outcome": case["outcome"],
                            "perturb": perturb, "stability_only": perturb in (51, 170),
                            "records_loader": loader, "trace_path": prefix.with_suffix(".jsonl"),
                            "attempt": attempt}, None
                except _SharedFailure:
                    raise
                except (ValueError, subprocess.TimeoutExpired) as error:
                    if isinstance(error, subprocess.TimeoutExpired) and attempt.get("purpose") == "continuation_fallback":
                        attempt["reason"] = "continuation_fallback_timeout"
                    failure(attempt, error)
                    return None, {"code": "worker_timeout" if "timeout" in attempt["reason"] else "case_unavailable",
                                  "case_id": case["case_id"], "perturb": perturb, "pass": pair["pass"],
                                  "reason": attempt["reason"], "detail": str(error)}

            def release_pair(pair, keep=False):
                retained = {run["trace_path"] for run in pair["runs"].values()} if keep else set()
                released = False
                try:
                    for captured in pair["runs"].values():
                        authenticate(captured)
                    for lease in pair["leases"]:
                        for path, size in list(lease.files):
                            if path in retained:
                                continue
                            perturb = int(path.stem.rsplit("-", 1)[1])
                            attempt = next((row for row in reversed(states[pair["index"]]["attempts"])
                                            if row["perturb"] == perturb), {})
                            _discard_trace(path, {**attempt, "pair_status": "incomplete" if not keep else "replaced"})
                            with trace_budget.lock:
                                trace_budget.retained -= size
                                lease.files.remove((path, size))
                    released = True
                finally:
                    for lease in pair["leases"]:
                        lease.close(complete=keep and released)

            def stability_seed(pair):
                return 51 if pair["attempts"].get(170, {}).get("completed_site_miss") else 170

            def missing_seeds(pair):
                if pair is None:
                    return seeds
                required = (85, stability_seed(pair)) if args.require_stability else seeds
                return [seed for seed in required if seed not in pair["runs"]]

            def retryable(pair, state):
                # Display diagnoses prioritize useful non-timeout reasons. Retry
                # admission instead follows each still-unsatisfied seed obligation.
                for seed in missing_seeds(pair):
                    attempt = pair["attempts"].get(seed)
                    if attempt is not None:
                        if attempt.get("reason") != "timeout":
                            return False
                    elif seed == 51:
                        fallback = state.get("stability_fallback", {})
                        if fallback and fallback.get("reason") != "budget_exhausted":
                            return False
                    elif seed != 170:  # 170 may be unstarted after a primary timeout.
                        return False
                return True

            def finish_pair(index, interrupted=False):
                pair, state = pairs[index], states[index]
                complete = not interrupted and not missing_seeds(pair)
                state["attempts"].sort(key=lambda attempt: (attempt["pass"], attempt["perturb"]))
                if interrupted:
                    if state.get("stability_fallback", {}).get("status") == "running":
                        state["stability_fallback"].update(status="unavailable", reason="collection_budget_exhausted")
                    for attempt in pair["attempts"].values():
                        if attempt["status"] == "running":
                            attempt.update(status="interrupted", reason="collection_budget_exhausted")
                reasons = [attempt["reason"] for _, attempt in sorted(pair["attempts"].items())
                           if "reason" in attempt]
                reason = next((reason for reason in reasons if reason != "timeout"),
                              reasons[0] if reasons else "collection_budget_exhausted")
                state["elapsed_seconds"] = state.get("elapsed_seconds", 0) + time.monotonic() - pair["started"]
                state["status"] = "complete" if complete else "excluded"
                if complete:
                    for captured in pair["runs"].values():
                        authenticate(captured)
                    release_pair(pair, keep=True)
                    state.pop("reason", None)
                    primary = pair["runs"][85]["attempt"]
                    if primary["status"] == "partial":
                        state.update(status="partial", reason=primary["reason"])
                        case_diagnostics[index].append({"code": primary["reason"], "case_id": state["case_id"],
                                                        "perturb": 85, "pass": primary["pass"]})
                    completed[index] = [{key: run[key] for key in
                                         ("case_id", "outcome", "perturb", "stability_only", "records_loader")}
                                        for run in sorted(pair["runs"].values(), key=lambda run: run["stability_only"])]
                    counts["completed"] += 1
                else:
                    state["reason"] = reason
                    state.setdefault("retry_history", []).append({"pass": pair["pass"], "reason": reason})
                    if (args.require_stability and not interrupted and pair["pass"] == 1 and args.case_timeout is None
                            and retryable(pair, state)):
                        for captured in pair["runs"].values():
                            authenticate(captured)
                        for lease in pair["leases"]:
                            lease.release_reservation()
                        queued[index] = pair
                        retries.append(index)
                        state["status"] = "retry_pending"
                    else:
                        release_pair(pair)
                pairs.pop(index)

            def alternate(index):
                pair, state = pairs[index], states[index]
                missed = pair["attempts"].get(170, {})
                if (85 not in pair["runs"] or not missed.get("completed_site_miss")
                        or 51 in pair["attempts"]):
                    return False
                authenticate(pair["runs"][85])
                fallback = state.get("stability_fallback")
                if fallback is None:
                    fallback = state["stability_fallback"] = {"from_perturb": 170, "perturb": 51}
                    case_diagnostics[index].append({"code": "perturb_dependent_reachability",
                                                    "case_id": state["case_id"], "from_perturb": 170, "perturb": 51})
                fallback.update(status="unavailable", reason="budget_exhausted")
                # No live writers remain. Release failed-seed buffers, not the
                # authenticated primary's retained-byte charge, before admission.
                for lease in pair["leases"]:
                    lease.release_reservation()
                if time.monotonic() >= min(pair["deadline"], pair["seed_deadlines"].get(170, pair["deadline"])):
                    return False
                lease = trace_budget.acquire(seed=51)
                if lease is None:
                    fallback["reason"] = "trace_capacity_exhausted"
                    return False
                fallback.update(status="running", reason="patch_not_reached")
                pair.update(stability_seed=51, lease=lease, pending=1,
                            required_hit=pair["runs"][85]["attempt"].get("fault_hit_id", _NO_REQUIRED_HIT))
                pair["leases"].append(lease)
                futures[pool.submit(seed_worker, index, 51)] = (index, 51)
                return True

            def alignment(index):
                pair, state = pairs[index], states[index]
                seed = pair["stability_seed"]
                if len(pair["runs"]) != 2 or selected[index]["outcome"] != "target_crash" or pair.get("alignment_done"):
                    return False
                pair["alignment_done"] = True
                hit = pair["runs"][85]["attempt"].get("fault_hit_id")
                if hit is not None and hit in pair["runs"][seed]["attempt"].get("snapshot_hits", ()):
                    state["stability_alignment"] = {"status": "aligned", "hit_id": hit}
                    return False
                reason = "primary_hit_unavailable" if hit is None else "required_hit_missing" if seed == 51 else "budget_exhausted"
                lease = None
                if (seed == 170 and hit is not None
                        and time.monotonic() < min(pair["deadline"], pair["seed_deadlines"].get(170, pair["deadline"]))):
                    lease = trace_budget.acquire(seed=170)
                    reason = "trace_capacity_exhausted"
                if lease is None:
                    state["stability_alignment"] = {"status": "partial", "reason": reason, "hit_id": hit}
                    case_diagnostics[index].append({"code": "stability_alignment_partial", "case_id": state["case_id"],
                                                    **state["stability_alignment"]})
                    return False
                pair.update(aligning=True, required_hit=hit, lease=lease, pending=1)
                pair["leases"].append(lease)
                futures[pool.submit(seed_worker, index, 170)] = (index, 170)
                return True

            def width_for(index):
                old = queued.get(index)
                missing = missing_seeds(old)
                # An alternate needs the primary's actual hit; a retained 170
                # miss must not launch 51 concurrently with a recovering 85.
                concurrent = workers > 1 and selected[index]["outcome"] == "target_crash" and 51 not in missing
                return min(len(missing), 2 if concurrent else 1)

            def choose():
                available = workers - len(futures)
                for outcome in (next_outcome, "normal" if next_outcome == "target_crash" else "target_crash"):
                    candidates = [index for index in fresh if selected[index]["outcome"] == outcome]
                    if not candidates:
                        continue
                    index = candidates[0]
                    width = width_for(index)
                    if width > available:
                        continue
                    opposite = "normal" if outcome == "target_crash" else "target_crash"
                    waiting = [other for other in fresh if selected[other]["outcome"] == opposite]
                    active = [other for other in pairs if selected[other]["outcome"] == opposite]
                    own_active = any(selected[other]["outcome"] == outcome for other in pairs)
                    if waiting and not active and own_active:
                        reserve = width_for(waiting[0])
                        if available - width < reserve:
                            continue
                    return index, width
                return None

            try:
                while fresh or futures or retries:
                    # No retry starts until every admitted fresh pair has drained.
                    if not fresh and not futures and retries:
                        fresh, retries = sorted(retries), []
                        pass_number, next_outcome = 2, "normal"
                    while fresh:
                        choice = choose()
                        if choice is None:
                            break
                        index, width = choice
                        fresh.remove(index)
                        state, case = states[index], selected[index]
                        diagnostics = case_diagnostics.setdefault(index, [])
                        started = time.monotonic()
                        seed_cap = _FIRST_PASS_SECONDS if pass_number == 1 else _RETRY_PASS_SECONDS
                        old = queued.get(index)
                        missing = missing_seeds(old)
                        # Deferring 51 until 85 recovers does not turn a
                        # concurrent target pair into two renewed case budgets.
                        parallel_pair = workers > 1 and case["outcome"] == "target_crash"
                        cap = args.case_timeout if args.case_timeout is not None else seed_cap * (1 if parallel_pair else len(missing))
                        deadline = min(budget.expires - budget.analysis_reserve, started + cap)
                        if old is not None:
                            for captured in old["runs"].values():
                                authenticate(captured)
                        reason = "collection_budget_exhausted" if deadline <= started else None
                        lease = trace_budget.acquire(seed=missing[0] if len(missing) == 1 else None) if reason is None else None
                        if lease is None:
                            reason = reason or "trace_capacity_exhausted"
                            state.update(status="excluded", reason=reason)
                            diagnostics.append({"code": "worker_timeout" if reason == "collection_budget_exhausted" else reason,
                                                "case_id": case["case_id"], "pass": pass_number, "reason": reason,
                                                "detail": "case/collection capacity exhausted"})
                            if old is not None:
                                release_pair(old)
                                queued.pop(index)
                            continue
                        old = queued.pop(index, None)
                        pair = {"index": index, "started": started, "deadline": deadline, "width": width,
                                "seed_cap": seed_cap if args.case_timeout is None else args.case_timeout,
                                "pass": pass_number, "lease": lease, "stability_seed": stability_seed(old) if old else 170,
                                "seed_deadlines": {}, "leases": (old["leases"] if old else []) + [lease],
                                "runs": dict(old["runs"]) if old else {},
                                "attempts": dict(old["attempts"]) if old else {}, "pending": width}
                        if old:
                            state["reused_seeds"] = sorted(pair["runs"])
                            for captured in pair["runs"].values():
                                captured["attempt"]["reused_in_pass"] = pass_number
                        if 51 in missing and 85 in pair["runs"]:
                            pair["required_hit"] = pair["runs"][85]["attempt"].get("fault_hit_id", _NO_REQUIRED_HIT)
                            state["stability_fallback"].update(status="running", reason="patch_not_reached")
                        state["status"] = "running"
                        state.setdefault("started_seconds", started - (budget.expires - budget.seconds))
                        pairs[index] = pair
                        for perturb in missing[:width]:
                            futures[pool.submit(seed_worker, index, perturb)] = (index, perturb)
                        next_outcome = "normal" if case["outcome"] == "target_crash" else "target_crash"
                    if not futures:
                        continue
                    budget.remaining()
                    done, _ = wait(futures, timeout=min(.02, budget.remaining()), return_when=FIRST_COMPLETED)
                    for future in sorted(done, key=futures.__getitem__):
                        index, perturb = futures.pop(future)
                        captured, diagnostic = future.result()
                        if captured is not None:
                            authenticate(captured)
                        pair = pairs[index]
                        pair["pending"] -= 1
                        if pair.get("aligning"):
                            hit = pair["required_hit"]
                            valid = captured is not None and hit in captured["attempt"].get("snapshot_hits", ())
                            if valid:
                                authenticate(pair["runs"][170])
                                pair["runs"][170] = captured
                            state = states[index]
                            state["stability_alignment"] = {"status": "aligned" if valid else "partial", "hit_id": hit}
                            if not valid:
                                state["stability_alignment"]["reason"] = diagnostic["reason"] if diagnostic else "required_hit_missing"
                                case_diagnostics[index].append({"code": "stability_alignment_partial", "case_id": state["case_id"],
                                                                **state["stability_alignment"]})
                            pair["aligning"] = False
                        elif captured is not None:
                            pair["runs"][perturb] = captured
                        if perturb == 51:
                            fallback = states[index]["stability_fallback"]
                            fallback.update(status="complete" if captured is not None else "unavailable")
                            if diagnostic is not None:
                                fallback["reason"] = diagnostic["reason"]
                        if diagnostic is not None:
                            case_diagnostics[index].append(diagnostic)
                        if (args.require_stability and pair["width"] == 1 and perturb == 85 and captured is not None
                                and stability_seed(pair) == 170 and 170 not in pair["runs"]):
                            pair["pending"] += 1
                            futures[pool.submit(seed_worker, index, 170)] = (index, 170)
                        if not pair["pending"] and (not args.require_stability or not alternate(index) and not alignment(index)):
                            finish_pair(index)
            finally:
                if pairs or queued:
                    # Drain all writers before rollback, including queued survivors.
                    pool.stop()
                    pool.executor.shutdown(wait=True, cancel_futures=True)
                    try:
                        for index in list(pairs):
                            finish_pair(index, interrupted=True)
                        for index, pair in list(queued.items()):
                            states[index].update(status="excluded", reason="collection_budget_exhausted")
                            release_pair(pair)
                            queued.pop(index)
                    finally:
                        for pair in (*pairs.values(), *queued.values()):
                            for lease in pair["leases"]:
                                lease.close()
                    # An I/O/identity error during deadline drain remains fatal.
                    for future in sorted(futures, key=futures.__getitem__):
                        if not future.cancelled():
                            error = future.exception()
                            if error is not None:
                                raise error
            for index in range(len(selected)):
                runs.extend(completed.get(index, ()))
                plan["diagnostics"].extend(sorted(case_diagnostics.get(index, ()),
                                                   key=lambda diagnostic: (diagnostic.get("pass", 1),
                                                                           diagnostic.get("perturb", 0))))
                if states[index]["outcome"] == "target_crash":
                    target_capture_failures.extend(
                        attempt["capture_status"] for attempt in states[index]["attempts"]
                        if "capture_status" in attempt)
            completed.clear()
            if trace_budget.exhausted:
                collection["status"] = "trace_capacity_exhausted"
                for state in states:
                    if state["status"] == "pending":
                        state.update(status="excluded", reason="trace_capacity_exhausted")
                plan["diagnostics"].append({"code": "collection_trace_capacity_exhausted",
                                            "completed_cases": counts["completed"],
                                            "retained_bytes": trace_budget.retained,
                                            "limit_bytes": trace_budget.limit})
            else:
                collection["status"] = "budget_exhausted" if budget.collection_remaining() <= 0 else "complete"
    if collection["status"] == "budget_exhausted":
        plan["diagnostics"].append({"code": "collection_budget_exhausted", "phase": "collection",
                                    "completed_cases": counts["completed"]})
    budget.phase = "identity"
    if _sha256(original) != digest:
        raise AnalysisError("original artifact changed during analysis")
    if args.concrete_run and not args.stream and not getattr(args, "frozen_view", None) and _concrete_source(concrete_run) != source_identity:
        raise AnalysisError("concrete producer changed during observation planning")
    budget.phase = "analysis"
    if not any(run["outcome"] == "target_crash" for run in runs):
        plan["analysis_status"] = (target_capture_failures[0] if target_capture_failures
                                   else "missing_target_crash")
        plan["diagnostics"].append({"code": "insufficient_complete_cases"})
    else:
        from .observation_plan import _allocator_routes

        # An arbitrary indirect CALL may resolve directly into a DSO, bypassing
        # every instrumented main-image entry. Only proved direct/tail-wrapper
        # routes certify automatic heap metadata; payload probing is separate.
        allocator_returns = {ret for _, ret, _ in _allocator_routes(
            frozen, required_returns=set())[1]}
        diagnostics = plan["diagnostics"]
        collection["analysis_started_seconds"] = time.monotonic() - (budget.expires - budget.seconds)

        def checkpoint(analysis):
            # The analyzer publishes only complete candidate-value checks. A
            # later hard deadline must not erase these already useful slots.
            plan.update({key: list(value) if isinstance(value, list) else value
                         for key, value in analysis.items()},
                        diagnostics=diagnostics + analysis["diagnostics"])
            if _collection_partial(collection):
                plan.update(analysis_completeness="partial", discovery_complete=False)

        analysis = plan_observations(runs, artifact_orig_sha256=digest,
                                     patch_location=args.patch_location, fault_reference=reference,
                                     max_slots=args.max_slots, allocator_returns=allocator_returns,
                                     require_stability=args.require_stability,
                                     max_events=args.max_events, max_objects=args.max_objects,
                                     deadline=budget.expires - min(.1, budget.seconds / 100),
                                     checkpoint=checkpoint)
        checkpoint(analysis)
    runs.clear()
    budget.remaining()


def _collection_partial(collection):
    if collection["status"] in ("budget_exhausted", "total_budget_exhausted", "trace_capacity_exhausted"):
        return True
    if collection.get("representative_probe", {}).get("status") == "partial":
        return True
    return any(state.get("status") == "partial" or "stability_fallback" in state
               or state.get("stability_alignment", {}).get("status") == "partial"
               or state.get("status") == "excluded" and any(
                   token in state.get("reason", "") for token in ("timeout", "budget", "capacity"))
               for state in collection["cases"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline opt-in fault-to-patch observation planning (no patch execution).")
    parser.add_argument("--binary", type=Path, required=True, help="local original x86-64 ELF")
    parser.add_argument("--patch-location", type=_address, required=True, help="original ELF hexadecimal PC")
    parser.add_argument("--fault-reference", type=_address,
                        help="main-image fault PC (defaults to committed representative fault with --stream)")
    parser.add_argument("--concrete-run", type=Path, help="br-gen-con original-only run (completed unless --stream)")
    parser.add_argument("--frozen-view", type=Path, help="immutable selected SYSTEM input view (no live waiting)")
    parser.add_argument("--stream", action="store_true",
                        help="wait for one committed planning snapshot without waiting for producer completion")
    parser.add_argument("--wait-timeout", type=float,
                        help="stream wait ceiling in seconds, separate from --timeout (default: 7200)")
    parser.add_argument("--subject-timeout", type=float,
                        help="remaining subject seconds at entry; bounds explicit --timeout; "
                             "default analysis gets at most 25%% of what remains")
    parser.add_argument("--crash-input", type=Path, action="append", default=[])
    parser.add_argument("--normal-input", type=Path, action="append", default=[])
    parser.add_argument("--test-cmd", help="shell-quoted argv, not a shell command; @@ substitutes the input")
    parser.add_argument("--output-dir", type=Path, default=Path("observation-analysis"), help="new private output directory")
    parser.add_argument("--timeout", type=float,
                        help="planning wall-time budget in seconds (default: 1800; maximum: 3600); "
                             "collection reserves "
                             "min(60, timeout/4) seconds for analysis")
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1),
                        help="parallel replay workers (default: up to 4 CPUs)")
    parser.add_argument("--require-stability", action="store_true",
                        help="require paired seed 85 and 170 (51 after a site miss), with timeout retries; "
                             "default: one seed-85 pass per case")
    parser.add_argument("--config", type=Path,
                        help="subject config.env providing BINRADAR_OBS_* limits")
    parser.add_argument("--case-timeout", type=float,
                        help="hard seconds per input within the total budget (default: 60 per seed); "
                             "explicit values also cap the probe, cover both seeds in paired mode "
                             "and disable the paired 300-second per-seed retry")
    parser.add_argument("--max-events", type=int)
    parser.add_argument("--max-objects", type=int)
    parser.add_argument("--max-shadow-bytes", type=int)
    parser.add_argument("--total-trace-bytes", type=int)
    parser.add_argument("--max-decompressed-trace-bytes", type=int)
    parser.add_argument("--max-slots", type=int, default=64)
    args = parser.parse_args(argv)
    explicit_timeout = args.timeout is not None
    if args.timeout is None:
        args.timeout = 1800
    started = time.monotonic()
    if not args.stream and not args.frozen_view and args.fault_reference is None:
        parser.error("--fault-reference is required without --stream")
    if args.frozen_view and args.stream:
        parser.error("--frozen-view cannot be combined with --stream")
    if args.stream and not args.concrete_run:
        parser.error("--stream requires --concrete-run")
    if not args.stream and args.wait_timeout is not None:
        parser.error("--wait-timeout requires --stream")
    if not args.stream and not args.frozen_view and args.subject_timeout is not None:
        parser.error("--subject-timeout requires --stream or --frozen-view")
    if args.wait_timeout is None:
        args.wait_timeout = 7200
    if (not math.isfinite(args.wait_timeout) or args.wait_timeout <= 0
            or args.subject_timeout is not None
            and (not math.isfinite(args.subject_timeout) or args.subject_timeout <= 0)):
        parser.error("invalid streaming wait/subject budget")
    if (args.concrete_run or args.frozen_view) and (args.crash_input or args.normal_input):
        parser.error("use a concrete run or explicit inputs, not both")
    if not args.concrete_run and not args.frozen_view and not args.crash_input:
        parser.error("at least one crash input is required")
    try:
        configured = (_load_observation_config(args.config)
                      if args.config is not None else {})
    except ValueError as error:
        parser.error(str(error))
    if args.case_timeout is None:
        args.case_timeout = configured.get("case_timeout")
    if args.max_events is None:
        args.max_events = configured.get("max_events", _DEFAULT_MAX_EVENTS)
    if args.max_objects is None:
        args.max_objects = configured.get("max_objects", _DEFAULT_MAX_OBJECTS)
    if args.max_shadow_bytes is None:
        args.max_shadow_bytes = configured.get("max_shadow_bytes", _DEFAULT_MAX_SHADOW_BYTES)
    if args.total_trace_bytes is None:
        args.total_trace_bytes = configured.get("total_trace_bytes")
    if args.max_decompressed_trace_bytes is None:
        args.max_decompressed_trace_bytes = configured.get("max_decompressed_trace_bytes")
    if (not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 3600
            or (args.case_timeout is not None and
                (not isinstance(args.case_timeout, (int, float))
                 or not math.isfinite(args.case_timeout) or args.case_timeout <= 0))
            or args.workers < 1
            or type(args.max_events) is not int or not 1 <= args.max_events <= _MAX_CONFIGURED_LIMIT
            or type(args.max_objects) is not int or not 1 <= args.max_objects <= _MAX_CONFIGURED_LIMIT
            or type(args.max_shadow_bytes) is not int
            or not 1 <= args.max_shadow_bytes <= _MAX_CONFIGURED_LIMIT
            or (args.total_trace_bytes is not None and
                (type(args.total_trace_bytes) is not int
                 or not _MIN_NATIVE_TRACE_BYTES <= args.total_trace_bytes <= _MAX_CONFIGURED_TRACE_BYTES))
            or (args.max_decompressed_trace_bytes is not None and
                (type(args.max_decompressed_trace_bytes) is not int
                 or not 1 <= args.max_decompressed_trace_bytes <= _MAX_CONFIGURED_TRACE_BYTES))
            or not 1 <= args.max_slots <= 64):
        parser.error("invalid timeout/worker/event/object/shadow/trace/slot budget")
    output = args.output_dir.absolute()
    try:
        output.mkdir(parents=True, mode=0o700, exist_ok=False)
    except OSError as error:
        parser.error(f"output directory must be new: {error}")
    failed = False
    supplied = hex(args.fault_reference) if args.fault_reference is not None else None
    plan = {"schema_version": 1, "artifact_orig_sha256": None,
            "patch_location": hex(args.patch_location), "fault_reference": supplied,
            "supplied_fault_reference": supplied, "native_fault_reference": None,
            "analysis_status": "execution_error", "unobservable_reason": None,
            "diagnostics": [], "rejected_candidates": [],
            "alloc_hooks": [], "slots": [], "cooccurrence_groups": [],
            "collection": {"timeout_seconds": args.timeout, "workers": args.workers,
                           "case_timeout_seconds": args.case_timeout,
                           "config": str(args.config.absolute()) if args.config is not None else None,
                           "max_events": args.max_events,
                           "max_objects": args.max_objects,
                           "max_shadow_bytes": args.max_shadow_bytes,
                           "total_trace_bytes": (args.total_trace_bytes if args.total_trace_bytes is not None
                                                 else _MAX_TRACE_BYTES),
                           "max_decompressed_trace_bytes": (
                               args.max_decompressed_trace_bytes if args.max_decompressed_trace_bytes is not None
                               else _MAX_DECOMPRESSED_TRACE_BYTES),
                           "cases": []}}
    budget = _Budget(args.timeout)
    plan["collection"].update(status="not_started", analysis_reserve_seconds=budget.analysis_reserve,
                              budget_seconds=args.timeout - budget.analysis_reserve,
                              first_pass_seconds=args.case_timeout if args.case_timeout is not None else _FIRST_PASS_SECONDS,
                              require_stability=args.require_stability,
                              retry_pass_seconds=_RETRY_PASS_SECONDS if args.require_stability and args.case_timeout is None else None)
    reader = None
    analysis_started = None
    try:
        ready = True
        if args.frozen_view:
            args._frozen_snapshot = _frozen_snapshot(args, plan, output)
            if args.fault_reference is None:
                args.fault_reference = args._frozen_snapshot["selected"][0]["fault"]
                plan["fault_reference"] = hex(args.fault_reference)
                plan["concrete_snapshot"]["fault_reference"] = plan["fault_reference"]
            if args.subject_timeout is not None:
                remaining = args.subject_timeout - (time.monotonic() - started)
                if remaining <= 0:
                    raise PlanningTimeout("subject budget exhausted during frozen admission")
                seconds = min(args.timeout, remaining if explicit_timeout else remaining / 4)
                budget = _Budget(seconds)
                plan["collection"].update(timeout_seconds=seconds,
                                          analysis_reserve_seconds=budget.analysis_reserve,
                                          budget_seconds=seconds - budget.analysis_reserve)
        elif args.stream:
            pinned = _wait_for_snapshot(args, plan, started)
            ready = pinned is not None
            if ready:
                reader, args._stream_snapshot = pinned
                if args.fault_reference is None:
                    # Sampling puts the authenticated representative first, never a later crash.
                    args.fault_reference = args._stream_snapshot['selected'][0]['fault']
                    plan['fault_reference'] = hex(args.fault_reference)
                    plan['concrete_snapshot']['fault_reference'] = plan['fault_reference']
                seconds = args.timeout
                if args.subject_timeout is not None:
                    remaining = args.subject_timeout - (time.monotonic() - started)
                    if remaining <= 0:
                        raise PlanningTimeout("subject budget exhausted while waiting for planning snapshot")
                    seconds = min(seconds, remaining if explicit_timeout else remaining / 4)
                budget = _Budget(seconds)
                plan["collection"].update(timeout_seconds=seconds,
                                          analysis_reserve_seconds=budget.analysis_reserve,
                                          budget_seconds=seconds - budget.analysis_reserve)
        if ready:
            analysis_started = time.monotonic()
            with budget:
                _collect(args, output, plan, budget)
    except (PlanningTimeout, subprocess.TimeoutExpired) as error:
        plan["collection"]["status"] = "total_budget_exhausted"
        if budget.phase == "analysis" and plan["analysis_status"] in ("ok", "no_additional_separating_slot"):
            plan.update(analysis_completeness="partial", discovery_complete=False)
        else:
            plan.update(analysis_status="timeout", unobservable_reason=None,
                        alloc_hooks=[], slots=[], cooccurrence_groups=[])
        plan["diagnostics"].append({"code": "planning_timeout", "phase": budget.phase, "detail": str(error)})
    except (OSError, ValueError, TypeError, KeyError, ELFError, subprocess.SubprocessError) as error:
        failed = True
        plan["collection"]["status"] = "failed"
        plan.update(analysis_status="execution_error", unobservable_reason=None,
                    alloc_hooks=[], slots=[], cooccurrence_groups=[])
        plan["diagnostics"].append({"reason": type(error).__name__, "detail": str(error)})
    if reader is not None or getattr(args, "_frozen_view", None) is not None:
        try:
            # Appends are allowed; identity replacement/invalidation is not.
            # Validate continuity without ingesting or hashing any later input.
            if args.frozen_view:
                args._frozen_view.validate(verify_inputs=False)
            else:
                reader.stream_metadata()
        except (OSError, ValueError, TypeError, KeyError) as error:
            failed = True
            plan["collection"]["status"] = "failed"
            plan.update(analysis_status="execution_error", unobservable_reason=None,
                        alloc_hooks=[], slots=[], cooccurrence_groups=[])
            plan["diagnostics"].append({"code": "concrete_source_invalidated", "detail": str(error)})
    for state in plan["collection"]["cases"]:
        if state["status"] in ("running", "pending"):
            reason = ("execution_error" if failed else "collection_budget_exhausted"
                      if plan["collection"]["status"] == "total_budget_exhausted"
                      else plan["collection"].get("representative_probe", {}).get("reason", "capture_error"))
            state.update(status="excluded", reason=reason)
            for attempt in state["attempts"]:
                if attempt["status"] == "running":
                    attempt.update(status="interrupted", reason=reason)
    if _collection_partial(plan["collection"]):
        plan.update(analysis_completeness="partial", discovery_complete=False)
    usable = [state["case_id"] for state in plan["collection"]["cases"]
              if not failed and state["status"] in ("complete", "partial")]
    if "corpus_inventory" in plan:
        plan["corpus_inventory"]["usable_ids"] = usable
        plan["corpus_counts"]["usable_by_outcome"] = {
            outcome: sum(state["case_id"] in usable and state["outcome"] == outcome
                         for state in plan["collection"]["cases"])
            for outcome in ("target_crash", "normal")}
    if "concrete_snapshot" in plan:
        plan["concrete_snapshot"]["usable_ids"] = usable
        plan["concrete_snapshot"]["target_reproduced_at_site"] = (
            plan["native_fault_reference"] is not None
            and any(state["case_id"] in usable and state["outcome"] == "target_crash"
                    for state in plan["collection"]["cases"]))
        plan["concrete_snapshot"]["target_only"] = (
            (bool(args._frozen_snapshot["groups"][0]) and not args._frozen_snapshot["groups"][1]
             if args.frozen_view else
             plan["planning_wait"]["status"] == "ready"
             and plan["planning_wait"]["targets"] > 0
             and plan["planning_wait"]["normals"] == 0)
            and bool(plan["concrete_snapshot"]["sampled_ids"]))
    plan["collection"]["elapsed_seconds"] = (time.monotonic() - analysis_started
                                                if analysis_started is not None else 0.0)
    if args.stream or args.frozen_view:
        plan["elapsed_seconds"] = time.monotonic() - started
    if "analysis_started_seconds" in plan["collection"]:
        plan["collection"]["analysis_elapsed_seconds"] = (plan["collection"]["elapsed_seconds"]
                                                        - plan["collection"]["analysis_started_seconds"])
    temporary = output / "observation-plan.json.part"
    temporary.write_text(json.dumps(plan, sort_keys=True, indent=2) + "\n")
    temporary.replace(output / "observation-plan.json")
    print(json.dumps({"analysis_status": plan["analysis_status"], "slots": len(plan["slots"]),
                      "plan": str(output / "observation-plan.json")}, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
