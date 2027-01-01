import subprocess
import hashlib
import heapq
import json
import re
import struct
import os
import signal
import shlex
import shutil
import tempfile
from contextlib import contextmanager
import logging
import time
import threading
import fcntl
from dataclasses import dataclass, field
from pathlib import Path
from typing import (Any, Callable, Dict, List, NamedTuple, Optional, Sequence,
                    Set, TextIO, Tuple)

import sbsv

from . import logger
from . import paths

from . import binradar_evidence
from . import binradar_utils, qasan_execution
from .binradar_feedback_capture import CaptureJournal
from .branch_runs import BranchRuns, COMPACT_BRANCH_THRESHOLD
from .binradar_input_schedule import InputScore, split_score
from .binradar_taosc_predicates import (
    CACHED_SNAPSHOT_MAX_STACK_SIZE,
    CachedSnapshot,
    GenericEnvironments,
    ParsedPredicate,
    PredicateFamily,
    cached_predicate_matches,
    evaluate_cached_branch,
    evaluate_cached_predicate,
    load_runtime_manifest,
    RUNTIME_MANIFEST_NAME,
    parse_cached_snapshots,
    predicate_descriptor,
    prepare_generic_environments,
    predicate_stack_bytes,
)

TRACER_FAULT_VALID_SOURCES = frozenset(("guest-signal", "provenance-access", "syscall-request"))
TRACER_FAULT_SOURCES = frozenset((*TRACER_FAULT_VALID_SOURCES, "unavailable",
                                  "legacy-unvalidated"))

#: Host signals that mean the tracer process was cancelled rather than
#: reporting a genuine guest fault.  QEMU re-raises a guest fault as a
#: negative return code too (SIGSEGV/SIGBUS/SIGABRT), so a negative code
#: alone is not a cancellation; only these externally delivered
#: termination signals are.
TRACER_CANCELLATION_SIGNALS = frozenset((
    signal.SIGTERM, signal.SIGINT, signal.SIGHUP,
    signal.SIGQUIT, signal.SIGKILL))


def tracer_execution_cancelled(exit_code: int) -> bool:
    """True when ``exit_code`` is a host cancellation signal.

    ``execute_await`` reports ``success=True`` for a process terminated by an
    external signal, and the tracer's signal path can salvage the interrupted
    guest pc as a valid-looking ``guest-signal`` reference at its kill PC.
    That is not a fault identity, so a caller must reject the run explicitly
    instead of reading whatever the salvaged output happens to claim.  A
    genuine guest SIGSEGV must stay usable and is not cancelled here.
    """
    return exit_code < 0 and -exit_code in TRACER_CANCELLATION_SIGNALS

# Version 1 is the historical probe row. Version 2 deliberately stores the
# reference's validity and provenance separately, so address zero is no longer
# overloaded as an unavailable value.
PROBE_RESULT_SCHEMA_V1 = (
    "[probe-info] [exit: str] [patch-loc: hex] [func-entry: hex] "
    "[patch-hit: int] [func-hit: int] [fault-addr: hex] "
    "[tracer-fault-addr: hex] [patch-func-candidates: list[str]] "
    "[stacktrace: list[str]]")
PROBE_RESULT_SCHEMA_V2 = (
    "[probe-info] [version: int] [exit: str] [patch-loc: hex] "
    "[func-entry: hex] [patch-hit: int] [func-hit: int] "
    "[fault-addr: hex] [tracer-fault-valid: bool] "
    "[tracer-fault-source: str] [tracer-fault-addr: hex] "
    "[patch-func-candidates: list[str]] [stacktrace: list[str]]")


CONCRETE_INPUT_QUANTUM_SECONDS = 1.0
CONCRETE_EXECUTION_POLICY = "round-robin-v1"


@dataclass(slots=True)
class ConcreteInputSweep:
    """Unfinished candidate indices; never owns a capture or environment."""

    remaining: int
    bits: bytearray = field(init=False, repr=False)
    cursor: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        self.bits = bytearray(b"\xff") * ((self.remaining + 7) // 8)
        if self.remaining % 8:
            self.bits[-1] = (1 << (self.remaining % 8)) - 1

    def discard(self, index: int) -> None:
        byte, offset = divmod(index, 8)
        mask = 1 << offset
        if self.bits[byte] & mask:
            self.bits[byte] &= ~mask
            self.remaining -= 1

    def pending_indices(self):
        """Iterate pending indices without copying the candidate population."""
        for byte in range(self.cursor // 8, len(self.bits)):
            value = self.bits[byte]
            while value:
                bit = value & -value
                value ^= bit
                yield byte * 8 + bit.bit_length() - 1

    def pop(self) -> int:
        # Every earlier index has already been consumed or grouped. Advance
        # monotonically so a noncached sweep visits each bit at most once.
        while not self.bits[self.cursor // 8]:
            self.cursor = (self.cursor // 8 + 1) * 8
        byte = self.cursor // 8
        value = self.bits[byte]
        index = byte * 8 + (value & -value).bit_length() - 1
        self.discard(index)
        self.cursor = index + 1
        return index


MEMCHECK_POLICY = "coverage-v9"
PROBE_RESULT_SCHEMA_V3 = PROBE_RESULT_SCHEMA_V2.replace(
    "[tracer-fault-addr: hex]", "[tracer-fault-addr: hex] "
    "[tracer-fault-image: str] [tracer-fault-image-offset: hex] "
    "[memcheck-policy: str]")


# Independent of tracer memcheck policy and wire version: this observation is
# emitted by the QASAN runner, never inferred from a tracer finding. Historical
# v3 rows without these fields remain readable but cannot authorize concrete
# malicious feedback.
CONCRETE_ORACLE = "qasan-main-v2"
CONCRETE_ORACLE_FIELDS = (
    "[concrete-oracle: str] [concrete-fault-valid: bool]")
PROBE_RESULT_SCHEMA_V4 = (PROBE_RESULT_SCHEMA_V3 + " " + CONCRETE_ORACLE_FIELDS
                          + " [raw-fault-addr: hex] [concrete-fault-source: str]")

#: Serialization version of a freshly written ``[probe-info]`` row.  Readers
#: must compare against this constant instead of a literal so a future bump
#: cannot leave a "legacy" branch behind.
CURRENT_PROBE_RESULT_VERSION = 4


def concrete_fault_addr_from_row(row: Any) -> Optional[int]:
    """Only current, explicitly proved concrete instruction identities qualify."""
    if (_row_field(row, "version") != 4
            or _row_field(row, "exit") != "crash"
            or _row_field(row, "concrete-oracle") != CONCRETE_ORACLE
            or _row_field(row, "concrete-fault-valid") is not True):
        return None
    source = _row_field(row, "concrete-fault-source")
    address = _row_field(row, "fault-addr")
    raw = _row_field(row, "raw-fault-addr")
    if (source not in ("native", "relocated")
            or type(address) is not int or type(raw) is not int
            or not 0 <= address <= 0xffffffffffffffff
            or not 0 <= raw <= 0xffffffffffffffff
            or (source == "native" and address != raw)):
        return None
    return address


def concrete_testcase_eligible(exit_info: str, fault_addr: Optional[int],
                               poc_fault_addr: Optional[int]) -> bool:
    """Use the same baseline fault gate for admission and verification."""
    return (exit_info != "crash"
            or (fault_addr is not None and poc_fault_addr is not None
                and fault_addr == poc_fault_addr))


def concrete_candidate_digest(patches: Sequence[int]) -> str:
    """Stable identity of the fixed configured candidate universe."""
    ids = sorted(patches)
    if any(type(patch) is not int or patch <= 0 for patch in ids) \
            or len(ids) != len(set(ids)):
        raise ValueError("invalid concrete scheduling candidate IDs")
    return hashlib.sha256(json.dumps(ids, separators=(",", ":")).encode()).hexdigest()


def concrete_schedule_header(patches: Sequence[int], context: Dict[str, Any]) -> str:
    """Hex JSON avoids SBSV bracket ambiguities in environment provenance."""
    encoded = json.dumps(context, sort_keys=True, separators=(",", ":")).encode().hex()
    return ("[minimizer] [schedule] [version 1] [policy append-novelty-v1] "
            f"[candidates {concrete_candidate_digest(patches)}] "
            f"[candidate-count {len(patches)}] [context {encoded}]")


def concrete_result_parsers() -> Tuple[sbsv.parser, ...]:
    parsers = []
    for schema in (PROBE_RESULT_SCHEMA_V4,
                   PROBE_RESULT_SCHEMA_V3 + " " + CONCRETE_ORACLE_FIELDS,
                   PROBE_RESULT_SCHEMA_V3, PROBE_RESULT_SCHEMA_V2,
                   PROBE_RESULT_SCHEMA_V1):
        parser = sbsv.parser()
        parser.add_schema("[testcase] [result] [id: int] [file: str] "
                          + schema.removeprefix("[probe-info] ")
                          + " [pid: int] [br: list[int]]")
        parsers.append(parser)
    for schema in ("[exit: str] [fault-addr: hex] [pid: int] [br: list[int]]",
                   "[exit: str] [fault-addr: hex]"):
        parser = sbsv.parser()
        parser.add_schema("[testcase] [result] [id: int] [file: str] " + schema)
        parsers.append(parser)
    return tuple(parsers)


_RUN_ROWS = sbsv.parser()
_RUN_ROWS.add_schema("[testcase] [result] [id: int] [file: str] "
                     + PROBE_RESULT_SCHEMA_V4.removeprefix("[probe-info] ")
                     + " [pid: int] [br-rle: str]")
_RUN_ROWS.add_schema("[patch-res] [pid: int] [br-rle: str]")


def _parse_run_row(line: str):
    # SBSV tolerates extra fields; never let two vectors or a malformed
    # compact row fall through to a less specific historical schema.
    if len(re.findall(r"\[\s*br(?:-rle)?(?=\s|\])", line)) != 1:
        raise ValueError("ambiguous branch vector")
    row = _RUN_ROWS.parse_line_detached(line)
    if row is not None:
        branches = BranchRuns.decode(row.data.pop("br-rle"))
        if row.schema_name == "testcase$result" and len(branches) != row["patch-hit"]:
            raise ValueError("branch run/probe hit mismatch")
        row.data["br"] = branches
    return row


def parse_concrete_result_row(line: str, parsers: Sequence[sbsv.parser]) -> Any:
    """Decode optional scheduling separately from the concrete oracle schema."""
    line, score = split_score(line)
    if "[br-rle" in line:
        row = _parse_run_row(line)
        if row is None or row.schema_name != "testcase$result":
            return None
        if score is not None:
            row.data.update(score.as_dict())
        return row
    parse_error = None
    for parser in parsers:
        try:
            row = parser.parse_line_detached(line)
        except ValueError as exc:
            parse_error = exc
            continue
        if row is not None and row.schema_name == "testcase$result":
            if score is not None:
                row.data.update(score.as_dict())
            return row
    if score is not None or parse_error is not None:
        raise ValueError("Malformed concrete testcase result") from parse_error
    return None


def tracer_memcheck_policy_acknowledged(log: str) -> bool:
    """Require the runtime acknowledgement, not an inherited configuration."""
    parser = sbsv.parser()
    parser.add_schema("[memcheck] [policy: str]")
    rows = parser.loads(log)["memcheck"]
    return bool(rows) and all(row["policy"] == MEMCHECK_POLICY for row in rows)


@dataclass(frozen=True)
class TracerFaultReference:
    """Tracer-observed instruction identity used by BINRADAR FINAL."""

    address: int
    source: str
    image_id: Optional[str] = None
    image_offset: Optional[int] = None
    signal: int = 0
    callee_image_id: Optional[str] = None
    callee_image_offset: Optional[int] = None

    def __post_init__(self) -> None:
        if self.source not in TRACER_FAULT_SOURCES:
            raise ValueError(f"unsupported tracer fault source: {self.source!r}")
        if self.address < 0:
            raise ValueError("tracer fault address must be non-negative")
        if (type(self.signal) is not int or not 0 <= self.signal <= 0xffff
                or (self.signal and self.source != "guest-signal")):
            raise ValueError("invalid tracer fault signal")
        if self.image_id is not None and self.callee_image_id is not None:
            raise ValueError("only a main caller can carry a callee site")
        for image, offset in ((self.image_id, self.image_offset),
                              (self.callee_image_id, self.callee_image_offset)):
            if (image is None) != (offset is None):
                raise ValueError("fault image and offset must be supplied together")
            if image is None:
                continue
            if not isinstance(image, str) or not re.fullmatch(r"[0-9a-f]{64}", image):
                raise ValueError("fault image must be 64 lowercase hex digits")
            if type(offset) is not int or not 0 <= offset <= 0xffffffffffffffff:
                raise ValueError("fault image offset must be an unsigned u64")
            if not self.valid:
                raise ValueError("unavailable fault reference cannot carry an image")

    @property
    def exact_fault_key(self) -> tuple:
        return (self.source, self.identity_key, self.signal,
                self.callee_image_id, self.callee_image_offset)

    def same_fault(self, other: "TracerFaultReference") -> bool:
        return (self.valid and other.valid and (self.source != "guest-signal" or self.signal > 0)
                and self.exact_fault_key == other.exact_fault_key)

    @property
    def identity_key(self) -> tuple:
        return (("image", self.image_id, self.image_offset)
                if self.image_id is not None else ("main", self.address))

    @property
    def valid(self) -> bool:
        return self.source in TRACER_FAULT_VALID_SOURCES


def _row_field(row: Any, name: str, default: Any = None) -> Any:
    """Read an SBSV field from either version of a probe row."""
    try:
        return row[name]
    except (KeyError, TypeError):
        return default


def decode_fault_image_fields(row: Any, image_field: str = "image",
                              offset_field: str = "image-offset", *,
                              required: bool = True) -> Tuple[Optional[str], Optional[int]]:
    image = _row_field(row, image_field)
    offset = _row_field(row, offset_field)
    if image is None and offset is None and not required:
        return None, None
    if image is None or offset is None:
        raise ValueError("missing fault image/offset pair")
    if image == "none":
        if offset != 0:
            raise ValueError("main fault reference must use image-offset zero")
        return None, None
    if (not isinstance(image, str) or len(image) != 64
            or any(c not in "0123456789abcdef" for c in image)):
        raise ValueError("fault image must be 64 lowercase hex digits")
    if type(offset) is not int or not 0 <= offset <= 0xffffffffffffffff:
        raise ValueError("fault image offset must be an unsigned u64")
    return image, offset


def _exact_fault_fields(row, prefix, valid, source):
    signal = _row_field(row, prefix + "signal")
    image, offset = decode_fault_image_fields(row, prefix + "callee-image", prefix + "callee-offset")
    if (type(signal) is not int or (signal > 0) != (valid and source == "guest-signal")
            or (not valid and (signal or image is not None or source != "unavailable"))):
        raise ValueError("invalid signal or callee for tracer fault reference")
    return signal, image, offset


def decode_snapshot_fault_reference(row: Any) -> Optional[TracerFaultReference]:
    version = _row_field(row, "version")
    if version not in (2, 3, 4):
        raise ValueError(f"unsupported snapshot fault reference version: {version!r}")
    if version == 2 and (_row_field(row, "image") is not None
                         or _row_field(row, "image-offset") is not None):
        raise ValueError("historical snapshot cannot carry fault image fields")
    image, offset = decode_fault_image_fields(row, required=version in (3, 4))
    exact = _exact_fault_fields(row, "", row["valid"], row["source"]) if version == 4 else ()
    if not row["valid"]:
        if row["address"] != 0 or image is not None:
            raise ValueError("invalid snapshot fault reference carries identity")
        return None
    reference = TracerFaultReference(row["address"], row["source"], image, offset, *exact)
    if not reference.valid:
        raise ValueError("invalid snapshot fault reference source")
    return reference


FINDING_STOP_SCHEMA = (
    "[snapshot] [finding-stop] [version: int] [process-outcome: str] [entrypoint-hit: int]")


def read_snapshot_finding_stop(log: str) -> bool:
    """Authenticate a completed oracle stop, never a pending finding diagnostic."""
    stopped = False
    for line in log.splitlines(keepends=True):
        if not line.strip().startswith("[snapshot] [finding-stop]"):
            continue
        if (not line.endswith("\n") or stopped or re.fullmatch(
                r"\[snapshot\] \[finding-stop\] \[version 1\] "
                r"\[process-outcome unknown\] \[entrypoint-hit (?:0|[1-9][0-9]*)\]",
                line.strip()) is None):
            raise ValueError("invalid completed snapshot finding-stop record")
        stopped = True
    if stopped and "[snapshot] [exit]" in log:
        raise ValueError("finding stop cannot claim guest process completion")
    return stopped


def read_snapshot_fault_reference(log: str, *, require_current: bool = False) -> Optional[TracerFaultReference]:
    """Dispatch on the wire version before applying its exact field schema."""
    prefix = "[snapshot] [fault-reference]"
    header = sbsv.parser()
    header.add_schema(prefix + " [version: int]")
    historical = sbsv.parser()
    historical.add_schema(prefix + " [version: int] [valid: bool] "
                          "[source: str] [address: hex]")
    spatial = sbsv.parser()
    schema = (prefix + " [version: int] [valid: bool] [source: str] [address: hex] "
              "[image: str] [image-offset: hex]")
    spatial.add_schema(schema)
    current = sbsv.parser()
    current.add_schema(schema + " [signal: int] [callee-image: str] [callee-offset: hex]")
    if require_current and "[tracer] [host-fault]" in log:
        raise ValueError("host fault cannot authorize a current snapshot reference")
    reference = None
    reference_seen = False
    for line in log.splitlines(keepends=True):
        if not line.strip().startswith(prefix):
            continue
        if require_current and reference_seen:
            raise ValueError("duplicate current snapshot fault reference")
        reference_seen = True
        if require_current and not line.endswith("\n"):
            raise ValueError("incomplete current snapshot fault reference")
        version = header.parse_line_detached(line)["version"]
        if version not in (2, 3, 4):
            raise ValueError(f"unsupported snapshot fault reference version: {version!r}")
        if require_current and version != 4:
            raise ValueError("historical snapshot cannot authorize current memcheck policy; start a fresh run")
        if version == 2 and ("[image " in line or "[image-offset " in line):
            raise ValueError("historical snapshot cannot carry fault image fields")
        if version < 4 and any(field in line for field in ("[signal ", "[callee-image ", "[callee-offset ")):
            raise ValueError("historical snapshot cannot carry exact fault fields")
        if version == 4 and re.findall(r"\[([\w-]+) ", line) != [
                "version", "valid", "source", "address", "image", "image-offset",
                "signal", "callee-image", "callee-offset"]:
            raise ValueError("invalid snapshot fault reference fields")
        row = {2: historical, 3: spatial, 4: current}[version].parse_line_detached(line)
        reference = decode_snapshot_fault_reference(row)
    if require_current:
        stopped = read_snapshot_finding_stop(log)
        finding = reference is not None and reference.source in (
            "provenance-access", "syscall-request")
        if stopped != finding:
            raise ValueError("current finding reference requires a completed finding-stop record")
    return reference


def _stacktrace_from_row(entries: List[Any]) -> List[Tuple[int, str]]:
    stacktrace: List[Tuple[int, str]] = []
    for entry in entries:
        if not entry:
            continue
        if isinstance(entry, dict):
            stacktrace.append((entry["addr"], entry.get("symbol") or ""))
            continue
        addr, symbol = str(entry).split(":", 1)
        stacktrace.append((int(addr, 16), symbol))
    return stacktrace


def _decode_tracer_fault_reference(row: Any) -> Optional[TracerFaultReference]:
    """Decode v2 fields, rejecting invalid claims rather than promoting them."""
    version = _row_field(row, "version")
    if version not in (2, 3, 4):
        raise ValueError(f"unsupported probe result version: {version!r}")
    valid = bool(_row_field(row, "tracer-fault-valid", False))
    source = _row_field(row, "tracer-fault-source", "unavailable")
    address = int(_row_field(row, "tracer-fault-addr", 0))
    if version == 2 and (_row_field(row, "tracer-fault-image") is not None
                         or _row_field(row, "tracer-fault-image-offset") is not None):
        raise ValueError("historical probe cannot carry fault image fields")
    image_id, image_offset = decode_fault_image_fields(
        row, "tracer-fault-image", "tracer-fault-image-offset",
        required=version in (3, 4))
    exact = (_exact_fault_fields(row, "tracer-fault-", valid, source)
             if _row_field(row, "memcheck-policy") == MEMCHECK_POLICY else ())
    if not valid:
        if image_id is not None:
            raise ValueError("invalid tracer reference carries a fault image")
        if address != 0:
            raise ValueError(
                "invalid tracer fault reference must use address zero")
        return None
    if source not in TRACER_FAULT_VALID_SOURCES:
        raise ValueError(f"invalid tracer fault source for valid row: {source!r}")
    return TracerFaultReference(address, source, image_id, image_offset, *exact)


def _decode_legacy_tracer_fault_reference(address: int) -> Optional[TracerFaultReference]:
    if address == 0:
        return None
    return TracerFaultReference(address, "legacy-unvalidated")


def _probe_reference_fields(
        reference: Optional[TracerFaultReference]) -> Tuple[bool, str, int]:
    if reference is None:
        return False, "unavailable", 0
    if reference.source == "legacy-unvalidated":
        raise ValueError(
            "legacy-unvalidated tracer fault references cannot be "
            "serialized as fresh probe data")
    if not reference.valid:
        return False, "unavailable", 0
    return True, reference.source, reference.address


def _probe_version(row: Any) -> Optional[int]:
    try:
        return int(row["version"])
    except (KeyError, TypeError):
        return None


def addr_in_e9_ranges(addr: int, exclude_ranges: str) -> bool:
    """True if addr lies inside one of the canonical half-open
    0x<start>-0x<end> E9 exclude ranges (trampoline/reserve/loader pages).
    Shared by the verifier and binradar-test.py's qasan probes."""
    address = binradar_utils.e9_relative_address(addr)
    for part in exclude_ranges.split(","):
        try:
            ranges = binradar_utils.parse_e9_relative_ranges(part.strip())
        except ValueError:
            continue
        if any(start <= address < end for start, end in ranges):
            return True
    return False


class CachedPredicateSet(NamedTuple):
    """Outcome of validating `.brcached` coverage for a candidate set.

    ``predicates`` is None when the cached artifact cannot execute every
    requested id; ``reason`` then names the failing precondition. The
    setup filter, concrete verifier, BINRADAR tracer selection, and
    `--target-patches all` expansion share this one check so they can
    never disagree about which artifact owns which candidate id.
    """
    predicates: Optional[Dict[int, ParsedPredicate]]
    family: Optional[PredicateFamily]
    reason: str


def load_cached_predicate_set(manifest: Path, cached_binary: Path,
                              patch_kind: str, brcache_stack_size: int,
                              patches: List[int], *,
                              allow_empty: bool = False) -> CachedPredicateSet:
    """Validate that `.brcached` + `brpatches.sbsv` cover ``patches``.

    ``patches`` are the runtime candidate ids that must be executable on the
    cached artifact. Returns the parsed manifest on success, otherwise an
    explanation of the first failing precondition. ``allow_empty`` is for
    patch-zero capture, which still requires a valid artifact and manifest.
    """
    if not patches and not allow_empty:
        return CachedPredicateSet(None, None, "no candidate patches")
    if not manifest.is_file():
        return CachedPredicateSet(None, None, f"{RUNTIME_MANIFEST_NAME} missing")
    if not cached_binary.is_file():
        return CachedPredicateSet(
            None, None, f"{cached_binary.name} missing")
    try:
        from .observation_plan import artifact_observation_environment
        runtime = load_runtime_manifest(manifest, include_source_lines=False)
        family, predicates = runtime.family, runtime.predicates
        artifact_observation_environment(cached_binary, expected_binding=runtime.observation)
    except ValueError as e:
        return CachedPredicateSet(None, None, str(e))
    if patch_kind and patch_kind != family.value:
        return CachedPredicateSet(
            None, None,
            f"manifest family {family.value} != configured family "
            f"{patch_kind}")
    missing = [patch for patch in patches if patch not in predicates]
    if missing:
        return CachedPredicateSet(
            None, None,
            f"missing runtime patch ids {missing[:8]}"
            + (" (truncated)" if len(missing) > 8 else ""))
    if not 0 <= brcache_stack_size <= CACHED_SNAPSHOT_MAX_STACK_SIZE:
        return CachedPredicateSet(
            None, None, f"invalid cache stack size {brcache_stack_size}")
    if family == PredicateFamily.CWE805_ERM:
        required_stack_size = max(
            (predicate_stack_bytes(predicates[patch]) for patch in patches),
            default=0,
        )
        if brcache_stack_size < required_stack_size:
            return CachedPredicateSet(
                None, None,
                f"CWE-805 cache stack size {brcache_stack_size} does not "
                f"cover required {required_stack_size} byte(s)")
    return CachedPredicateSet(predicates, family, "")


class BinRadarProbeResult:
    # Keep the concrete v4 schema independent of tracer policy. Only a v9
    # PROBE has the additional fault fields, after the concrete record.
    exact_line_parser = sbsv.parser()
    exact_line_parser.add_schema(PROBE_RESULT_SCHEMA_V4 + " [tracer-fault-signal: int] "
                                 "[tracer-fault-callee-image: str] [tracer-fault-callee-offset: hex]")
    exact_line_parser.add_schema("[main-image] [load-bias: hex]")
    exact_line_parser.add_schema("[file-trace] [need-file-hook: bool]")
    current_line_parser: sbsv.parser = sbsv.parser()
    current_line_parser.add_schema(PROBE_RESULT_SCHEMA_V4)
    current_line_parser.add_schema("[main-image] [load-bias: hex]")
    v3_oracle_line_parser: sbsv.parser = sbsv.parser()
    v3_oracle_line_parser.add_schema(PROBE_RESULT_SCHEMA_V3 + " " + CONCRETE_ORACLE_FIELDS)
    v3_oracle_line_parser.add_schema("[file-trace] [need-file-hook: bool]")
    current_line_parser.add_schema("[file-trace] [need-file-hook: bool]")
    line_parser: sbsv.parser = sbsv.parser()
    line_parser.add_schema(PROBE_RESULT_SCHEMA_V3)
    line_parser.add_schema("[file-trace] [need-file-hook: bool]")
    v2_line_parser: sbsv.parser = sbsv.parser()
    v2_line_parser.add_schema(PROBE_RESULT_SCHEMA_V2)
    v2_line_parser.add_schema("[file-trace] [need-file-hook: bool]")
    legacy_line_parser: sbsv.parser = sbsv.parser()
    legacy_line_parser.add_schema(PROBE_RESULT_SCHEMA_V1)
    legacy_line_parser.add_schema("[file-trace] [need-file-hook: bool]")

    def __init__(
            self, patch_loc: int, patch_func_entry: int,
            stacktrace: List[Tuple[int, str]], exit_info: str,
            patch_hit_cnt: int, patch_func_hit_cnt: int, fault_addr: int,
            patch_func_candidates: List[Tuple[int, int]],
            tracer_fault_reference: Optional[TracerFaultReference] = None,
            memcheck_policy: Optional[str] = None,
            concrete_oracle: Optional[str] = None,
            concrete_fault_valid: bool = False,
            raw_fault_addr: Optional[int] = None,
            concrete_fault_source: str = "unavailable",
            load_bias: Optional[int] = None):
        self.load_bias = load_bias
        self.patch_loc = patch_loc
        self.patch_func_entry = patch_func_entry
        self.stacktrace = stacktrace
        self.exit_info = exit_info
        self.patch_hit_cnt = patch_hit_cnt
        self.patch_func_hit_cnt = patch_func_hit_cnt
        self.fault_addr = fault_addr
        self.patch_func_candidates = patch_func_candidates
        self.tracer_fault_reference = tracer_fault_reference
        self.memcheck_policy = memcheck_policy
        self.concrete_oracle = concrete_oracle
        self.concrete_fault_valid = concrete_fault_valid
        self.raw_fault_addr = fault_addr if raw_fault_addr is None else raw_fault_addr
        self.concrete_fault_source = concrete_fault_source
        self._probe_serialization_version = 4
        self.need_file_hook = False

    @property
    def concrete_fault_addr(self) -> Optional[int]:
        """QASAN main-image instruction identity, not a tracer reference."""
        if (self._probe_serialization_version == 4
                and self.concrete_fault_source in ("native", "relocated")
                and (self.concrete_fault_source != "native"
                     or self.fault_addr == self.raw_fault_addr)
                and 0 <= self.raw_fault_addr <= 0xffffffffffffffff
                and self.concrete_oracle == CONCRETE_ORACLE
                and self.concrete_fault_valid and self.exit_info == "crash"
                and 0 <= self.fault_addr <= 0xffffffffffffffff):
            return self.fault_addr
        return None
    
    def require_current_memcheck_policy(self) -> None:
        """Historical probes are readable, but cannot authorize live phases."""
        if (self._probe_serialization_version != 4
                or self.memcheck_policy != MEMCHECK_POLICY):
            raise ValueError(
                "probe has an old, absent, or mismatched memcheck policy; "
                "start a fresh run with --run-id n to regenerate PROBE "
                "without rewriting historical data")

    @staticmethod
    def get_parser() -> sbsv.parser:
        parser = sbsv.parser()
        parser.add_schema("[patch-info] [set: bool] [location: hex]")
        parser.add_schema("[main-image] [load-bias: hex]")
        parser.add_schema("[exit] [result: str]")
        parser.add_schema("[qemu-exit] [kind: str] [detail: str]")
        # symbol is nullable: the stacktrace probe emits an empty [symbol ]
        # token for unsymbolizable addresses (e.g. E9 trampoline PCs), which
        # sbsv rejects for a non-nullable str key (crashed CVE-2014-8128 run
        # br-fo-all-timeout during MINIMIZER).
        parser.add_schema("[stacktrace] [idx: int] [addr: hex] [symbol?: str]")
        parser.add_schema("[patch-cov] [location: hex] [covered: bool] [hits: int]")
        parser.add_schema("[patch-func] [location: hex] [entry: hex] [hits: int]")
        parser.add_schema("[fault-addr] [idx: int] [addr: hex] [symbol?: str]")
        return parser
    
    @staticmethod
    def get_parser_for_file_trace() -> sbsv.parser:
        parser = sbsv.parser()
        parser.add_schema("[patch-func-entry] [set] [set: bool]")
        parser.add_schema("[file-trace] [open] [path: str] [fd: int] [gid: int] [offset: int] [seekable: bool] [after_patch: bool]")
        parser.add_schema("[file-trace] [read] [syscall: int] [fd: int] [gid: int] [offset: int] [seekable: bool] [bytes: int] [after_patch: bool]")
        # parser.add_schema("[file-trace] [pread64] [syscall: int] [fd: int] [gid: int] [offset: int] [requested_offset: int] [bytes: int] [after_patch: bool]")
        parser.add_schema("[file-trace] [lseek] [fd: int] [gid: int] [offset: int] [whence: int] [new_offset: int] [seekable: bool] [succ: bool] [after_patch: bool]")
        parser.add_schema("[file-trace] [dup] [old_fd: int] [new_fd: int] [gid: int] [offset: int] [seekable: bool] [after_patch: bool]")
        parser.add_schema("[file-trace] [fcntl-dup] [fd: int] [cmd: str] [new_fd: int] [gid: int] [offset: int] [seekable: bool] [after_patch: bool]")
        parser.add_schema("[file-trace] [close] [fd: int] [gid: int] [offset: int] [result: int] [after_patch: bool]")
        parser.add_schema("[file-trace] [group-close] [gid: int] [after_patch: bool]")
        return parser
    
    @staticmethod
    def from_log(log: str) -> Optional["BinRadarProbeResult"]:
        parser = BinRadarProbeResult.get_parser()
        result = parser.loads(log)
        if len(result["patch-info"]) == 0:
            logger.error("Patch info not found in the log.")
            return None
        patch_info = result["patch-info"][-1]
        if not patch_info["set"]:
            logger.error("Patch was not set during execution.")
            return None
        patch_loc = patch_info["location"]
        if len(result["exit"]) == 0:
            logger.error("No exit info found in the log.")
            return None
        
        exit_info = result["exit"][-1]
        exit_result = exit_info["result"]
        
        stacktrace = []
        if len(result["stacktrace"]) > 0:
            stacktrace = [(entry["addr"], entry["symbol"] or "") for entry in result["stacktrace"]]
        patch_hit_cnt = 0
        if len(result["patch-cov"]) != 0:
            patch_cov_info = result["patch-cov"][-1]
            patch_hit_cnt = patch_cov_info["hits"]
        
        # New peers convert main-image fault/owner PCs to ELF coordinates.
        # Coverage is reported at the actual runtime hook, independently of
        # the ELF patch-info argument. Never assume a fixed PIE address.
        images = result["main-image"]
        load_bias = None
        if images:
            load_bias = images[-1]["load-bias"]
            if (len(images) != 1 or not result["patch-cov"]
                    or not 0 <= load_bias <= 0xffffffffffffffff - patch_loc
                    or patch_cov_info["location"] != patch_loc + load_bias
                    or patch_cov_info["covered"] != (patch_hit_cnt > 0)):
                logger.error("QASAN main image and patch coverage disagree")
                return None

        patch_funcs = list()
        if len(result["patch-func"]) != 0:
            patch_funcs = result["patch-func"]

        patch_func_entry = 0
        patch_func_hit_cnt = 0
        patch_func_candidates = list()
        if len(patch_funcs) != 0:
            for func_info in patch_funcs:
                if func_info["hits"] > 0:
                    patch_func_candidates.append((func_info["entry"], func_info["hits"]))
            patch_func_info = patch_funcs[-1]
            patch_func_entry = patch_func_info["entry"]
            patch_func_hit_cnt = patch_func_info["hits"]

        fault_addr = 0
        if len(result["fault-addr"]) != 0:
            fault_addr_info = result["fault-addr"][-1]
            fault_addr = fault_addr_info["addr"]
        # binradar-trace.c emits fault-addr only for a resolved main-image
        # instruction/caller. Require its runtime exit acknowledgment too;
        # an absent address is not a valid PC-zero observation.
        expected_kind = {"crash": "crash", "ok": "end"}.get(exit_result)
        acknowledged = (bool(result["qemu-exit"]) and expected_kind is not None
                        and result["qemu-exit"][-1]["kind"] == expected_kind)
        concrete_oracle = CONCRETE_ORACLE if acknowledged else None
        concrete_fault_valid = (acknowledged and exit_result == "crash"
                                and bool(result["fault-addr"]))

        return BinRadarProbeResult(
            patch_loc=patch_loc,
            load_bias=load_bias,
            patch_func_entry=patch_func_entry,
            stacktrace=stacktrace,
            exit_info=exit_result,
            patch_hit_cnt=patch_hit_cnt,
            patch_func_hit_cnt=patch_func_hit_cnt,
            fault_addr=fault_addr,
            patch_func_candidates=patch_func_candidates,
            concrete_oracle=concrete_oracle,
            concrete_fault_valid=concrete_fault_valid,
            raw_fault_addr=fault_addr,
            concrete_fault_source="native" if concrete_fault_valid else "unavailable",
        )
    
    @staticmethod
    def from_sbsv(sbsv_file: str) -> Optional["BinRadarProbeResult"]:
        with open(sbsv_file, "r", encoding="utf-8") as f:
            data = f.read()
        result = None
        for parser in (BinRadarProbeResult.exact_line_parser, BinRadarProbeResult.current_line_parser,
                       BinRadarProbeResult.v3_oracle_line_parser,
                       BinRadarProbeResult.line_parser,
                       BinRadarProbeResult.v2_line_parser,
                       BinRadarProbeResult.legacy_line_parser):
            try:
                result = parser.loads(data)
            except ValueError:
                continue
            if result["probe-info"]:
                break
        if result is None:
            raise ValueError("unreadable probe result")
        if len(result["probe-info"]) == 0:
            logger.error("Probe info not found in the log.")
            return None
        if len(result["file-trace"]) == 0:
            logger.error("File trace info not found in the log.")
            return None
        probe_info = result["probe-info"][-1]
        version = _probe_version(probe_info)
        if version is None:
            tracer_fault_reference = _decode_legacy_tracer_fault_reference(
                probe_info["tracer-fault-addr"])
        elif version in (2, 3, 4):
            tracer_fault_reference = _decode_tracer_fault_reference(probe_info)
        else:
            raise ValueError(f"unsupported probe result version: {version}")
        patch_func_candidates = []
        for func in probe_info["patch-func-candidates"]:
            if not func:
                continue
            entry, hits = func.split(":", 1)
            patch_func_candidates.append((int(entry, 16), int(hits)))
        probe_result = BinRadarProbeResult(
            patch_loc=probe_info["patch-loc"],
            patch_func_entry=probe_info["func-entry"],
            stacktrace=_stacktrace_from_row(probe_info["stacktrace"]),
            exit_info=probe_info["exit"],
            patch_hit_cnt=probe_info["patch-hit"],
            patch_func_hit_cnt=probe_info["func-hit"],
            fault_addr=probe_info["fault-addr"],
            patch_func_candidates=patch_func_candidates,
            tracer_fault_reference=tracer_fault_reference,
            memcheck_policy=(_row_field(probe_info, "memcheck-policy")
                             if version in (3, 4) else None),
            concrete_oracle=(_row_field(probe_info, "concrete-oracle")
                             if version in (3, 4) else None),
concrete_fault_valid=(_row_field(probe_info, "concrete-fault-valid", False)
if version in (3, 4) else False),
                    raw_fault_addr=_row_field(probe_info, "raw-fault-addr", probe_info["fault-addr"]),
                    concrete_fault_source=_row_field(probe_info, "concrete-fault-source", "unavailable"),
        )
        if version == 4 and result["main-image"]:
            probe_result.load_bias = result["main-image"][-1]["load-bias"]
        probe_result.need_file_hook = result["file-trace"][-1]["need-file-hook"]
        probe_result._probe_serialization_version = version or 1
        return probe_result
        
    def update_with_file_trace(self, log: str):
        parser = BinRadarProbeResult.get_parser_for_file_trace()
        result = parser.loads(log)
        if len(result["patch-func-entry"]["set"]) == 0:
            raise ValueError("Patch func entry info not found in the log.")
        if not result["patch-func-entry"]["set"][-1]["set"]:
            raise ValueError("Patch func entry was not set during execution.")
        # Check file trace
        open_file_desc_read_after_patch_func = dict()  # gid -> bool
        for trace in parser.get_result_in_order():
            if self.need_file_hook:
                break
            if trace.get_name() == "file-trace$open":
                path = trace["path"]
                after_patch = trace["after_patch"]
                gid = trace["gid"]
                seekable = trace["seekable"]
                # We only care about files opened before hitting the patch func entry
                if not seekable or after_patch:
                    continue
                open_file_desc_read_after_patch_func[gid] = False
            elif trace.get_name() == "file-trace$read":
                gid = trace["gid"]
                seekable = trace["seekable"]
                if not seekable:
                    continue
                after_patch = trace["after_patch"]
                if gid in open_file_desc_read_after_patch_func:
                    if after_patch:
                        open_file_desc_read_after_patch_func[gid] = True
                        self.need_file_hook = True
                        break
            elif trace.get_name() == "file-trace$lseek":
                gid = trace["gid"]
                offset = trace["offset"]
                whence = trace["whence"]
                seekable = trace["seekable"]
                if not seekable:
                    continue
                after_patch = trace["after_patch"]
                if gid in open_file_desc_read_after_patch_func:
                    if after_patch:
                        if open_file_desc_read_after_patch_func[gid]:
                            # Already read: need reset
                            self.need_file_hook = True
                            break
                        else:
                            if whence != 1:
                                # No need to reset
                                del open_file_desc_read_after_patch_func[gid]
                            else:
                                # Need to reset
                                self.need_file_hook = True
                                break

    def serialize(self) -> str:
        if getattr(self, "_probe_serialization_version", 1) != 4:
            raise ValueError(
                "legacy probe results cannot be serialized as fresh data")
        valid, source, address = _probe_reference_fields(
            self.tracer_fault_reference)
        valid_text = "true" if valid else "false"
        extra = ""
        if self.memcheck_policy == MEMCHECK_POLICY:
            ref = self.tracer_fault_reference if valid else None
            if ref and ref.source == "guest-signal" and not ref.signal:
                raise ValueError("current guest-signal reference requires a target signal")
            extra = (f" [tracer-fault-signal {ref.signal if ref else 0}]"
                     f" [tracer-fault-callee-image {ref.callee_image_id if ref and ref.callee_image_id else 'none'}]"
                     f" [tracer-fault-callee-offset {ref.callee_image_offset if ref and ref.callee_image_id else 0:x}]")
        return (
            f"[version 4] [exit {self.exit_info}] [patch-loc {self.patch_loc:x}] "
            f"[func-entry {self.patch_func_entry:x}] [patch-hit {self.patch_hit_cnt}] "
            f"[func-hit {self.patch_func_hit_cnt}] [fault-addr {self.fault_addr:x}] "
            f"[tracer-fault-valid {valid_text}] [tracer-fault-source {source}] "
            f"[tracer-fault-addr {address:x}] "
            f"[tracer-fault-image {self.tracer_fault_reference.image_id if valid and self.tracer_fault_reference.image_id is not None else 'none'}] "
            f"[tracer-fault-image-offset {self.tracer_fault_reference.image_offset if valid and self.tracer_fault_reference.image_offset is not None else 0:x}] "
            f"[memcheck-policy {self.memcheck_policy or 'unavailable'}] "
            f"[patch-func-candidates [{'] ['.join([f'{entry:x}:{hits}' for entry, hits in self.patch_func_candidates])}]] "
            f"[stacktrace [{'] ['.join([f'{addr:x}:{symbol}' for addr, symbol in self.stacktrace])}]] "
            f"[concrete-oracle {self.concrete_oracle or 'unavailable'}] "
            f"[concrete-fault-valid {'true' if self.concrete_fault_addr is not None else 'false'}] "
            f"[raw-fault-addr {self.raw_fault_addr:x}] "
            f"[concrete-fault-source {self.concrete_fault_source}]{extra}")

    def serialize_file_trace_result(self) -> str:
        return f"[need-file-hook {self.need_file_hook}]"
    
    @classmethod
    def deserialize(cls, data: str) -> Optional["BinRadarProbeResult"]:
        for line in data.splitlines():
            res = None
            for parser in (cls.exact_line_parser, cls.current_line_parser, cls.v3_oracle_line_parser, cls.line_parser,
                           cls.v2_line_parser, cls.legacy_line_parser):
                try:
                    res = parser.parse_line_detached(line)
                except ValueError:
                    continue
                if res is not None:
                    break
            if res is None:
                continue
            if res.get_name() == "probe-info":
                version = _probe_version(res)
                if version is None:
                    tracer_fault_reference = _decode_legacy_tracer_fault_reference(
                        res["tracer-fault-addr"])
                elif version in (2, 3, 4):
                    tracer_fault_reference = _decode_tracer_fault_reference(res)
                else:
                    raise ValueError(f"unsupported probe result version: {version}")
                patch_func_candidates = []
                for func in res["patch-func-candidates"]:
                    if not func:
                        continue
                    entry, hits = func.split(":", 1)
                    patch_func_candidates.append((int(entry, 16), int(hits)))
                probe_result = cls(
                    patch_loc=res["patch-loc"],
                    patch_func_entry=res["func-entry"],
                    stacktrace=_stacktrace_from_row(res["stacktrace"]),
                    exit_info=res["exit"],
                    patch_hit_cnt=res["patch-hit"],
                    patch_func_hit_cnt=res["func-hit"],
                    fault_addr=res["fault-addr"],
                    patch_func_candidates=patch_func_candidates,
                    tracer_fault_reference=tracer_fault_reference,
                    memcheck_policy=(_row_field(res, "memcheck-policy")
                                     if version in (3, 4) else None),
                    concrete_oracle=(_row_field(res, "concrete-oracle")
                                     if version in (3, 4) else None),
concrete_fault_valid=(_row_field(res, "concrete-fault-valid", False)
if version in (3, 4) else False),
                    raw_fault_addr=_row_field(res, "raw-fault-addr", res["fault-addr"]),
                    concrete_fault_source=_row_field(res, "concrete-fault-source", "unavailable"),
                )
                probe_result._probe_serialization_version = (
                    version or 1)
                return probe_result
            if res.get_name() == "file-trace":
                tmp = cls(
                    patch_loc=0,
                    patch_func_entry=0,
                    stacktrace=[],
                    exit_info="",
                    patch_hit_cnt=0,
                    patch_func_hit_cnt=0,
                    fault_addr=0,
                    patch_func_candidates=[],
                )
                tmp.need_file_hook = res["need-file-hook"]
                return tmp
        return None
    
    def patch_hit(self) -> bool:
        return self.patch_hit_cnt > 0

    def patch_func_hit(self) -> bool:
        return self.patch_func_hit_cnt > 0
    
    def multi_patch_func(self) -> bool:
        return len(self.patch_func_candidates) > 1

    def is_crash(self) -> bool:
        return self.exit_info == "crash"
    
    def is_timeout(self) -> bool:
        return self.exit_info == "timeout"
    
    def is_normal_exit(self) -> bool:
        return self.exit_info == "ok"


PATCH_RLE_MAGIC = 0x4C525242  # little-endian "BRRL"
PATCH_RLE_VERSION = 1
PATCH_RLE_HEADER = struct.Struct("<IIIIII")
PATCH_RLE_ENTRY = struct.Struct("<IIIIQ")
PATCH_RLE_MAP_BYTES = 1024 * 1024


def read_patch_rle(raw: bytes) -> Optional[List[Tuple[int, int, int, int]]]:
    """Decode a guest PATCH_RLE_FD shared-memory buffer.

    Returns None when the guest did not initialize the buffer (magic == 0, e.g.
    an unpatched original or legacy binary). Raises ValueError on malformed
    headers, invalid entries, or overflow.
    """
    if len(raw) < PATCH_RLE_HEADER.size:
        return None
    magic, version, entry_count, capacity, overflow, reserved = PATCH_RLE_HEADER.unpack_from(raw, 0)
    if magic == 0:
        return None
    if (magic != PATCH_RLE_MAGIC or version != PATCH_RLE_VERSION
            or overflow != 0 or reserved != 0
            or capacity == 0 or entry_count > capacity):
        raise ValueError("malformed-patch-rle-header")
    expected_bytes = PATCH_RLE_HEADER.size + entry_count * PATCH_RLE_ENTRY.size
    if len(raw) < expected_bytes:
        raise ValueError("truncated-patch-rle-payload")
    entries: List[Tuple[int, int, int, int]] = []
    offset = PATCH_RLE_HEADER.size
    for _ in range(entry_count):
        pid, v, branch, entry_reserved, count = PATCH_RLE_ENTRY.unpack_from(raw, offset)
        offset += PATCH_RLE_ENTRY.size
        if entry_reserved != 0 or count == 0:
            raise ValueError("malformed-patch-rle-entry")
        entries.append((pid, branch, v, count))
    return entries


def read_patch_rle_file(stream) -> Optional[List[Tuple[int, int, int, int]]]:
    """Read only the populated prefix of an open PATCH_RLE_FD file."""
    stream.seek(0)
    header = stream.read(PATCH_RLE_HEADER.size)
    if len(header) < PATCH_RLE_HEADER.size:
        return None
    magic, version, entry_count, capacity, overflow, reserved = PATCH_RLE_HEADER.unpack(header)
    if magic == 0:
        return None
    if (magic != PATCH_RLE_MAGIC or version != PATCH_RLE_VERSION
            or overflow != 0 or reserved != 0
            or capacity == 0 or entry_count > capacity):
        raise ValueError("malformed-patch-rle-header")
    payload = stream.read(entry_count * PATCH_RLE_ENTRY.size)
    if len(payload) != entry_count * PATCH_RLE_ENTRY.size:
        raise ValueError("truncated-patch-rle-payload")
    return read_patch_rle(header + payload)


def format_patch_rle_rows(entries: Sequence[Tuple[int, int, int, int]]) -> bytes:
    """Serialize decoded RLE entries as compact [patch-rle] SBSV lines."""
    if not entries:
        return b""
    return "".join(
        f"[patch-rle] [id {pid}] [br {branch}] [v {v}] [n {count}]\n"
        for pid, branch, v, count in entries
    ).encode("ascii")


class BinRadarPatchResult:
    line_parser: sbsv.parser = sbsv.parser()
    line_parser.add_schema("[patch] [id: int] [br: int]")
    line_parser.add_schema("[patch-rle] [id: int] [br: int] [v: int] [n: int]")
    line_parser.add_schema("[patch-res] [pid: int] [br: list[int]]")
    
    def __init__(self, patch_id: int, br_selection: Sequence[int]):
        self.patch_id = patch_id
        self.br_selection = br_selection

    @classmethod
    def runs_from_log(
        cls,
        log: str,
        *,
        strict: bool = False,
        expected_patch_id: Optional[int] = None,
        allowed_branches: Tuple[int, ...] = (0, 1, 2),
    ) -> Optional[Tuple[int, List[Tuple[int, int]], int]]:
        """Parse [patch] and [patch-rle] rows into merged (branch, count) runs.

        Returns (patch_id, runs, total_hits) or None when no patch rows exist.
        When ``strict`` is True, rejects unparsed lines, mixed patch IDs,
        out-of-range branches, or non-positive run lengths with ValueError.
        """
        patch_id: Optional[int] = None
        runs: List[Tuple[int, int]] = []
        total_hits = 0
        for line in log.splitlines():
            res = cls.line_parser.parse_line_detached(line)
            if res is None:
                if strict:
                    raise ValueError("malformed-patch-row")
                continue
            name = res.get_name()
            if name == "patch":
                row_id = res["id"]
                br = res["br"]
                count = 1
            elif name == "patch-rle":
                row_id = res["id"]
                br = res["br"]
                count = res["n"]
            else:
                if strict:
                    raise ValueError("unexpected-patch-row")
                continue
            if (type(row_id) is not int or type(br) is not int
                    or type(count) is not int or count <= 0):
                if strict:
                    raise ValueError("malformed-patch-row")
                continue
            if strict and br not in allowed_branches:
                raise ValueError("invalid-patch-branch")
            if expected_patch_id is not None and row_id != expected_patch_id:
                if strict:
                    raise ValueError("patch-id-mismatch")
            if patch_id is None:
                patch_id = row_id
            elif row_id != patch_id:
                if strict:
                    raise ValueError("multiple-patch-ids")
                logger.warning(f"Multiple patch results found in the log. Using the first one with id {patch_id}.")
                continue
            if runs and runs[-1][0] == br:
                runs[-1] = (br, runs[-1][1] + count)
            else:
                runs.append((br, count))
            total_hits += count
        if patch_id is None:
            return None
        return patch_id, runs, total_hits

    @classmethod
    def from_log(cls, log: str) -> Optional["BinRadarPatchResult"]:
        try:
            parsed = cls.runs_from_log(log, strict=True)
            if parsed is None:
                return None
            patch_id, runs, total = parsed
            if total > COMPACT_BRANCH_THRESHOLD:
                return cls(patch_id, BranchRuns(runs))
        except ValueError:
            return None
        return cls(patch_id, [br for br, count in runs for _ in range(count)])

    def serialize(self) -> str:
        if isinstance(self.br_selection, BranchRuns):
            return f"[pid {self.patch_id}] [br-rle {self.br_selection.encode()}]"
        return f"[pid {self.patch_id}] [br [{'] ['.join(map(str, self.br_selection))}]]"

    @classmethod
    def deserialize(cls, data: str) -> Optional["BinRadarPatchResult"]:
        for line in data.splitlines():
            res = (_parse_run_row(line) if "[br-rle" in line
                   else cls.line_parser.parse_line_detached(line))
            if res is not None and res.get_name() == "patch-res":
                return cls(patch_id=res["pid"], br_selection=res["br"])
        return None

    def crashed(self) -> bool:
        """True if the patch itself crashed at the patch site (br 2),
        e.g. a division/modulo by zero in the predicate."""
        return 2 in self.br_selection


class BinRadarCachedRun:
    def __init__(self, patch_id: int, snapshots: List[CachedSnapshot]):
        self.patch_id = patch_id
        self.snapshots = snapshots

    @property
    def br_selection(self) -> List[int]:
        return [snapshot.branch for snapshot in self.snapshots]


class BinRadarQemuRunner:
    dir: str
    binary: str
    test_cmd: str
    patch_loc: str
    _MAPPED_SUFFIXES = (".brpatched", ".brcached", ".brgpatched")
    # E9 metadata per artifact, keyed by the suffix without its dot:
    # (exclude_ranges, [relocated-call records]).  All prefixed values are
    # stored; the executed binary's path selects the proper one.
    e9_metadata: Dict[str, Tuple[str, List[str]]]
    patch_kind: str
    brcache_stack_size: int
    brcache_max_bytes: Optional[str] = None
    exec_timeout: float
    run_results: Optional[binradar_utils.ExecutionResult]
    def __init__(self, dir: str, binary: str, test_cmd: str, patch_loc: str,
                 e9_metadata: Optional[Dict[str, Tuple[str, List[str]]]] = None,
                 patch_kind: str = "", brcache_stack_size: int = 0,
                 exec_timeout: float = binradar_utils.QEMU_EXEC_TIMEOUT_DEFAULT,
                 limits: Optional[qasan_execution.Limits] = None):
        self.limits = limits or qasan_execution.Limits.from_env({})
        self.exec_timeout = binradar_utils.parse_positive_timeout(
            "BINRADAR_QEMU_EXEC_TIMEOUT", exec_timeout)
        self.dir = dir
        self.binary = binary
        self.test_cmd = test_cmd
        self.patch_loc = patch_loc
        self.e9_metadata = e9_metadata if e9_metadata is not None else {}
        self.patch_kind = patch_kind
        self.brcache_stack_size = brcache_stack_size
        self.run_results = None
        self._instruction_maps: Dict[str, Dict[int, int]] = {}
        self._instruction_native_ranges: Dict[str, List[Tuple[int, int]]] = {}
        self._instruction_entrypoints: Dict[str, int] = {}
        self._digest_scope = object()  # Never retain the runner itself in the digest LRU.
        self._instruction_hashes: Dict[str, Tuple[str, str]] = {}
        self._observation_cache: Dict[str, Tuple[tuple, Dict[str, str]]] = {}
    
    @staticmethod
    def from_workdir(dir: str) -> "BinRadarQemuRunner":
        env = binradar_utils.load_env(os.path.join(dir, "binradar.env"))
        return BinRadarQemuRunner.from_env(dir, env)
    
    @classmethod
    def from_env(cls, dir: str, env: Dict[str, str]) -> "BinRadarQemuRunner":
        from .binradar_config import resolve_brcache_max_capture_bytes

        e9_metadata: Dict[str, Tuple[str, List[str]]] = {}
        for artifact in binradar_utils.E9_METADATA_PREFIXES:
            exclude_ranges, relocated_calls_str = \
                binradar_utils.get_e9_metadata(env, artifact)
            records: List[str] = []
            for record in relocated_calls_str.split(","):
                record = record.strip()
                if record:
                    fields = [f"0x{int(field, 0):x}"
                              for field in record.split(":")]
                    records.append(":".join(fields))
            e9_metadata[artifact] = (exclude_ranges, records)
        runner = cls(
            dir=dir,
            binary=env["BINARY"],
            test_cmd=env["TEST_CMD"],
            patch_loc=env["PATCH_LOC"],
            e9_metadata=e9_metadata,
            patch_kind=env.get("BINRADAR_PATCH_KIND", ""),
            brcache_stack_size=int(env.get("BRCACHE_STACK_SIZE", "0"), 0),
            limits=qasan_execution.Limits.from_env(env),
            exec_timeout=binradar_utils.parse_positive_timeout(
                "BINRADAR_QEMU_EXEC_TIMEOUT",
                env.get("BINRADAR_QEMU_EXEC_TIMEOUT",
                        binradar_utils.QEMU_EXEC_TIMEOUT_DEFAULT)),
        )
        runner.brcache_max_bytes = resolve_brcache_max_capture_bytes(env)
        return runner

    def e9_metadata_for_binary(self, binary_path: str) -> Tuple[str, List[str]]:
        """(exclude_ranges, relocated-call records) of the artifact the
        given binary path belongs to.  Original binaries have no E9
        metadata; each rewritten artifact selects its own values."""
        for suffix in self._MAPPED_SUFFIXES:
            if binary_path.endswith(suffix):
                return self.e9_metadata.get(suffix[1:], ("", []))
        return "", []
    
    def _observation_environment(self, binary: str, expected_binding: Optional[dict]) -> Dict[str, str]:
        from .native_exec import cached_sha256, file_version
        from .observation_plan import artifact_observation_environment, cleared_observation_environment

        artifact = Path(binary)
        if artifact.suffix == '.orig':
            return cleared_observation_environment()
        original = Path(self.original_binary())
        key = os.path.abspath(binary)
        hashes = (cached_sha256(artifact, scope=self._digest_scope),
                  cached_sha256(original, scope=self._digest_scope))
        if key in self._instruction_hashes and self._instruction_hashes[key] != hashes:
            raise ValueError(f"E9 instruction identity changed for {binary}; rerun binradar-setup")

        def metadata_version(path: Path):
            try:
                return file_version(path.lstat())
            except FileNotFoundError:
                return None

        # Keep the fresh manifest binding in this key. A changed header must
        # be checked against the plan even when both ELF files are unchanged.
        version = (hashes, metadata_version(Path(binary + '.brobs.json')),
                   metadata_version(artifact.parent / 'observation-plan.json'),
                   tuple(sorted(expected_binding.items())) if expected_binding is not None else None)
        cached = self._observation_cache.get(key)
        if cached is not None and cached[0] == version:
            return cached[1]
        environment = artifact_observation_environment(
            artifact, original=original, expected_binding=expected_binding,
            known_digests={artifact.name: hashes[0], original.name: hashes[1]})
        self._observation_cache[key] = version, environment
        return environment

    def get_env_for_exec(self, patch_id: str, patch_fd: Optional[int] = None,
                         binary: Optional[str] = None, *,
                         expected_binding: Optional[dict] = None) -> Dict[str, str]:
        env = os.environ.copy()
        env.pop("BINRADAR_REPLAY_NO_OBSERVATION_LIMIT", None)
        env.pop("BINRADAR_REPLAY_STRICT_AUDIT", None)
        env.pop("BRCACHE_MAX_CAPTURE_BYTES", None)
        env.pop("BRCACHE_MAX_BYTES", None)
        # env["LC_ALL"] = "C"
        env["AFL_USE_QASAN"] = "1"
        library = paths.qasan_library()
        if library.is_file():
            env["AFL_PATH"] = str(library.parent)
        selected_binary = binary if binary is not None else self.patched_binary()
        env.update(self._observation_environment(selected_binary, expected_binding))
        if selected_binary == self.original_binary():
            # Original probes must not borrow instrumentation scope or capture
            # channels from a parent executing an E9-patched/cached artifact.
            for key in ("AFL_QEMU_INST_RANGES", "AFL_QEMU_EXCLUDE_RANGES",
                        "AFL_QEMU_INST_START", "AFL_QEMU_INST_END",
                        "E9_EXCLUDE_RANGES", "E9_RELOCATED_CALL_JUMPS",
                        "E9_RELOCATED_INSTRUCTIONS", "E9_ORIGINAL_ENTRYPOINT", "PATCH_FD",
                        "PATCH_RLE_FD", "PATCH_CACHED_FD", "TAOSC_PRED", "BRCACHE_STACK_SIZE",
                        "__AFL_SHM_ID"):
                env.pop(key, None)
        env["PATCH_ID"] = patch_id
        if patch_fd is not None:
            env["PATCH_FD"] = str(patch_fd)
        # QASAN load/store checks are only generated for instrumented blocks
        # (afl_must_instrument), and the E9 trampoline/reserve pages are
        # outside the main image.  With the no-patch path (PATCH_ID=0, or a
        # predicate taking branch 0) the patch stub re-executes the relocated
        # copy of the patch-site instruction there, which would go unchecked:
        # the crash disappears or shifts to a later site.  Re-include the
        # artifact's E9 pages via QEMU's partial-instrumentation ranges (the
        # E9_EXCLUDE_RANGES hex-interval syntax is exactly what the
        # AFL_QEMU_INST_RANGES parser expects).  The original binary has no
        # E9 metadata and is left untouched.
        ranges, _ = self.e9_metadata_for_binary(selected_binary)
        if ranges:
            env["AFL_QEMU_INST_RANGES"] = ranges
        return env

    def _original_executable_metadata(self) -> Tuple[List[Tuple[int, int]], int]:
        """Read executable segments and entry from the authenticated original ELF."""
        with open(self.original_binary(), "rb") as stream:
            header = stream.read(64)
            if len(header) < 52 or header[:4] != b"\x7fELF" or header[5] not in (1, 2):
                raise ValueError("original binary has no valid ELF header")
            endian = "<" if header[5] == 1 else ">"
            if header[4] == 2:
                if len(header) != 64:
                    raise ValueError("truncated ELF64 header")
                entry = struct.unpack_from(endian + "Q", header, 24)[0]
                phoff = struct.unpack_from(endian + "Q", header, 32)[0]
                size, count = struct.unpack_from(endian + "HH", header, 54)
                fmt = endian + "IIQQQQQQ"
            elif header[4] == 1:
                entry = struct.unpack_from(endian + "I", header, 24)[0]
                phoff = struct.unpack_from(endian + "I", header, 28)[0]
                size, count = struct.unpack_from(endian + "HH", header, 42)
                fmt = endian + "IIIIIIII"
            else:
                raise ValueError("unsupported original ELF class")
            if size < struct.calcsize(fmt) or count == 0 or count == 0xffff:
                raise ValueError("unsupported original ELF program headers")
            ranges = []
            for index in range(count):
                stream.seek(phoff + index * size)
                record = stream.read(struct.calcsize(fmt))
                if len(record) != struct.calcsize(fmt):
                    raise ValueError("truncated original ELF program header")
                fields = struct.unpack(fmt, record)
                if header[4] == 2:
                    kind, flags, _, address, _, _, length, _ = fields
                else:
                    kind, _, address, _, _, length, flags, _ = fields
                if kind == 1 and flags & 1 and length:
                    if address + length > 0x10000000000000000:
                        raise ValueError("overflowed original executable segment")
                    ranges.append((address, address + length))
            if not ranges:
                raise ValueError("original binary has no executable segments")
            return ranges, entry

    def load_instruction_map(self, binary: str) -> Dict[int, int]:
        """Validate each artifact and its original once, before any execution."""
        key = os.path.abspath(binary)
        if key in self._instruction_maps:
            return self._instruction_maps[key]
        from .native_exec import cached_sha256
        try:
            def unique_object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
                result = {}
                for name, value in pairs:
                    if name in result:
                        raise ValueError(f"duplicate E9 map field: {name}")
                    result[name] = value
                return result

            with open(binary + ".e9map.json", encoding="utf-8") as stream:
                data = json.load(stream, object_pairs_hook=unique_object)
            if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
                raise ValueError("unsupported E9 instruction map version")
            for field, path in (("artifact-sha256", binary),
                                ("original-sha256", self.original_binary())):
                digest = data.get(field)
                if (not isinstance(digest, str) or len(digest) != 64
                        or any(c not in "0123456789abcdef" for c in digest)):
                    raise ValueError(f"invalid {field}")
                if cached_sha256(Path(path), scope=self._digest_scope) != digest:
                    raise ValueError(f"{field} mismatch")
            native_ranges, original_entrypoint = self._original_executable_metadata()
            entries = data.get("instructions")
            if not isinstance(entries, list):
                raise ValueError("instructions must be a list")
            mapping: Dict[int, int] = {}
            ranges, _ = self.e9_metadata_for_binary(binary)
            if not ranges:
                raise ValueError("artifact E9 ranges missing")
            relative_ranges = binradar_utils.parse_e9_relative_ranges(ranges)
            for entry in entries:
                if not isinstance(entry, dict) or set(entry) != {"relocated", "original"}:
                    raise ValueError("malformed instruction identity")
                relocated, original = entry["relocated"], entry["original"]
                if any(type(pc) is not int or not 0 <= pc <= 0xffffffffffffffff
                       for pc in (relocated, original)):
                    raise ValueError("instruction PCs must be uint64 integers")
                relative_relocated = binradar_utils.e9_relative_address(relocated)
                relative_original = binradar_utils.e9_relative_address(original)
                if (not any(start <= relative_relocated < end for start, end in relative_ranges)
                        or any(start <= relative_original < end for start, end in relative_ranges)
                        or not any(start <= original < end for start, end in native_ranges)):
                    raise ValueError("instruction identity disagrees with artifact E9 ranges")
                if relocated in mapping:
                    raise ValueError("duplicate or conflicting instruction identity")
                mapping[relocated] = original
        except (OSError, ValueError, TypeError) as exc:
            raise ValueError(
                f"E9 instruction identity metadata unavailable for {binary}: {exc}; "
                "rerun binradar-setup to regenerate the artifact and its .e9map.json") from exc
        self._instruction_native_ranges[key] = native_ranges
        self._instruction_entrypoints[key] = original_entrypoint
        self._instruction_hashes[key] = data["artifact-sha256"], data["original-sha256"]
        self._instruction_maps[key] = mapping
        return mapping

    def tracer_instruction_pairs(self, binary: str) -> str:
        """Prepare artifact-bound exact identities before constructing an environment."""
        if not binary.endswith(self._MAPPED_SUFFIXES):
            return ""
        return ",".join(f"{raw:x}:{original:x}" for raw, original in
                        sorted(self.load_instruction_map(binary).items(),
                               key=lambda pair: binradar_utils.e9_relative_address(pair[0])))

    def tracer_original_entrypoint(self, binary: str) -> str:
        """Bind the signal root to the original ELF, not E9's loader entry.

        Both tracers install the root only after this exact PC executes.
        Instruction maps already authenticate both ELF files; no new sidecar
        field or guessed patch-site/function address is needed.
        """
        if not binary.endswith((*self._MAPPED_SUFFIXES, ".patched")):
            return ""
        # The Single observer passes a basename as guest argv[0], but binds
        # its private .patched/.brpatched copies by their worker paths.
        if not os.path.dirname(binary):
            binary = os.path.join(self.dir, binary)
        self.load_instruction_map(binary)
        key = os.path.abspath(binary)
        entry = self._instruction_entrypoints[key]
        ranges, _ = self.e9_metadata_for_binary(binary)
        if (entry == 0 or addr_in_e9_ranges(entry, ranges)
                or not any(start <= entry < end
                           for start, end in self._instruction_native_ranges[key])):
            raise ValueError("original ELF entrypoint is not executable outside E9 ranges")
        return f"{entry:x}"

    def concrete_fault_identity(self, fault_addr: int,
                                binary: Optional[str] = None) -> Tuple[int, str]:
        """Return exact canonical PC and proof source; never borrow call metadata."""
        binary = binary if binary is not None else self.patched_binary()
        if not binary.endswith(self._MAPPED_SUFFIXES):
            return fault_addr, "native"
        mapping = self.load_instruction_map(binary)
        if fault_addr < 0:
            fault_addr = binradar_utils.e9_encoded_address(fault_addr)
        if fault_addr in mapping:
            return mapping[fault_addr], "relocated"
        ranges, _ = self.e9_metadata_for_binary(binary)
        if (not addr_in_e9_ranges(fault_addr, ranges)
                and (fault_addr == 0 or any(start <= fault_addr < end
                     for start, end in self._instruction_native_ranges[os.path.abspath(binary)]))):
            return fault_addr, "native"
        return fault_addr, "unavailable"

    def normalize_fault_addr(self, fault_addr: int,
                             binary: Optional[str] = None) -> int:
        """Canonical PC for diagnostics; decisions must also require provenance."""
        return self.concrete_fault_identity(fault_addr, binary)[0]

    def _normalize_probe(self, probe: BinRadarProbeResult, binary: str) -> None:
        probe.raw_fault_addr = probe.fault_addr
        if probe.concrete_fault_valid:
            probe.fault_addr, probe.concrete_fault_source = self.concrete_fault_identity(
                probe.raw_fault_addr, binary)
            probe.concrete_fault_valid = probe.concrete_fault_source != "unavailable"
        else:
            probe.concrete_fault_source = "unavailable"

    def original_binary(self) -> str:
        return os.path.join(self.dir, f"{self.binary}.orig")

    def patched_binary(self) -> str:
        return os.path.join(self.dir, f"{self.binary}.brpatched")

    def cached_binary(self) -> str:
        return os.path.join(self.dir, f"{self.binary}.brcached")

    def get_qemu_stacktrace_command_for_binary(
        self, binary: str, input_file: str, patch_func_entry: int = 0,
    ) -> List[str]:
        cmd = [paths.QASAN_QEMU_BIN, "--input", input_file,
               "--patch-loc", self.patch_loc, "--asan", "host"]
        if patch_func_entry != 0:
            cmd += ["--patch-func-entry", f"0x{patch_func_entry:x}"]
        original_entry = self.tracer_original_entrypoint(binary)
        if original_entry:
            from .qasan_compat import E9_OPTION, require_options
            require_options(paths.QASAN_QEMU_BIN, (E9_OPTION,))
            cmd += [E9_OPTION, f"0x{original_entry}"]
        _, relocated_calls = self.e9_metadata_for_binary(binary)
        for addr in relocated_calls:
            cmd += ["--e9-relocated-call", addr]
        cmd += [binary, "--"] + shlex.split(self.test_cmd)
        return cmd

    def get_qemu_stacktrace_command(
        self, use_patched_bin: bool, input_file: str,
        patch_func_entry: int = 0,
    ) -> List[str]:
        binary = self.patched_binary() if use_patched_bin \
            else self.original_binary()
        return self.get_qemu_stacktrace_command_for_binary(
            binary, input_file, patch_func_entry)


    def test_with_original(self, testcase: str, verbose: bool = True) -> Optional[BinRadarProbeResult]:
        return self._original_probe(testcase, 0, self.exec_timeout, verbose)

    def _original_probe(self, testcase: str, entry: int, timeout: float,
                        verbose: bool) -> Optional[BinRadarProbeResult]:
        self.run_results = None
        command = self.get_qemu_stacktrace_command(False, testcase, patch_func_entry=entry)
        env = self.get_env_for_exec(patch_id="0", binary=self.original_binary())
        if verbose:
            logger.info(f"Executing command: cd {self.dir} && {shlex.join(command)}")
        result = qasan_execution.execute(command, cwd=self.dir, env=env,
                                         timeout=timeout, limits=self.limits)
        self.run_results = result
        if not result.success:
            reason = result.failure_reason or f"exit {result.exit_code}"
            logger.error(f"Failed original QASAN probe on {testcase}: {reason}; "
                         f"command: {shlex.join(command)}")
            return None
        return BinRadarProbeResult.from_log(result.stderr)
    
    def test_with_file_trace(
        self, testcase: str, patch_func_entry: int, verbose: bool = True,
        timeout: Optional[float] = None,
    ) -> Optional[BinRadarProbeResult]:
        timeout = (self.exec_timeout if timeout is None
                   else binradar_utils.parse_positive_timeout(
                       "file-trace timeout", timeout))
        return self._original_probe(testcase, patch_func_entry, timeout, verbose)

    def _test_with_capture(
        self, binary: str, patch_id: str, testcase: str,
        verbose: bool = False, extra_env: Optional[Dict[str, str]] = None,
        capture_cached: bool = False,
        base_env: Optional[Dict[str, str]] = None,
        expected_binding: Optional[dict] = None,
    ) -> Tuple[Optional[BinRadarProbeResult], Optional[bytes],
               Optional[bytes]]:
        """Run one probe and drain the patch text and cached binary channels.

        PATCH_FD carries legacy rows or flushed runs, followed by the shared
        RLE tail after exit. Cached artifacts write BRCH separately. Invalid
        branch evidence returns None, distinct from an empty branch channel.
        """
        command = self.get_qemu_stacktrace_command_for_binary(binary, testcase)
        # Keep ownership explicit even when pipe creation, spawning, or a
        # host cancellation raises before execute_await can clean up.
        self.run_results = None
        owned_fds: Set[int] = set()
        readers: List[threading.Thread] = []
        cache_chunks: List[bytes] = []
        try:
            with tempfile.TemporaryFile() as rle_file:
                os.ftruncate(rle_file.fileno(), PATCH_RLE_MAP_BYTES)
                patch_rfd, patch_wfd = os.pipe()
                owned_fds.update((patch_rfd, patch_wfd))
                env = (self.get_env_for_exec(patch_id=patch_id, binary=binary,
                                             expected_binding=expected_binding)
                       if base_env is None else dict(base_env))
                env["PATCH_ID"] = patch_id
                env["PATCH_FD"] = str(patch_wfd)
                env["PATCH_RLE_FD"] = str(rle_file.fileno())
                env.pop("PATCH_CACHED_FD", None)
                pipe_write_fds = [patch_wfd]
                pass_fds = [patch_wfd, rle_file.fileno()]
                cache_rfd = None
                if capture_cached:
                    cache_rfd, cache_wfd = os.pipe()
                    owned_fds.update((cache_rfd, cache_wfd))
                    env["PATCH_CACHED_FD"] = str(cache_wfd)
                    pipe_write_fds.append(cache_wfd)
                    pass_fds.append(cache_wfd)
                if extra_env is not None:
                    env.update(extra_env)
                env.pop("BRCACHE_MAX_CAPTURE_BYTES", None)
                env.pop("BRCACHE_MAX_BYTES", None)
                if capture_cached and self.brcache_max_bytes is not None:
                    env["BRCACHE_MAX_BYTES"] = self.brcache_max_bytes
                with qasan_execution.spawn(
                        command, limits=self.limits, env=env, cwd=self.dir,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        pass_fds=tuple(pass_fds)) as run:
                    for fd in pipe_write_fds:
                        os.close(fd)
                        owned_fds.remove(fd)
                    patch_thread, patch_chunks = binradar_utils.create_pipe_reader_thread(
                        patch_rfd, verbose=verbose)
                    readers.append(patch_thread)
                    owned_fds.remove(patch_rfd)
                    if cache_rfd is not None:
                        cache_thread, cache_chunks = binradar_utils.create_pipe_reader_thread(cache_rfd)
                        readers.append(cache_thread)
                        owned_fds.remove(cache_rfd)
                    result = binradar_utils.execute_await(
                        run.process, timeout=self.exec_timeout, verbose=verbose)
                self.run_results = run.classify(result)
                rle_entries = None
                rle_error = None
                if result.success:
                    try:
                        rle_entries = read_patch_rle_file(rle_file)
                    except ValueError as exc:
                        rle_error = str(exc)
        finally:
            for fd in owned_fds:
                os.close(fd)
            for reader in readers:
                reader.join()
        if not result.success:
            reason = result.failure_reason or f"exit {result.exit_code}"
            logger.error(f"Failed to run probe on {binary} (patch_id={patch_id}, "
                         f"testcase={testcase}): {reason}; "
                         f"command: {shlex.join(command)}")
            return None, None, None
        probe = BinRadarProbeResult.from_log(result.stderr)
        if probe is not None:
            self._normalize_probe(probe, binary)
        cached_data = b"".join(cache_chunks) if capture_cached else None
        if rle_error is not None:
            logger.warning(f"Patch RLE channel rejected on {binary}: {rle_error}")
            return probe, None, cached_data
        patch_data = b"".join(patch_chunks)
        if rle_entries is not None:
            patch_data += format_patch_rle_rows(rle_entries)
        return probe, patch_data, cached_data

    def test_with_patched(
        self, patch_id: str, testcase: str, verbose: bool = False,
    ) -> Tuple[Optional[BinRadarProbeResult], Optional[BinRadarPatchResult]]:
        probe, data, _ = self._test_with_capture(
            self.patched_binary(), patch_id, testcase, verbose)
        if probe is None or data is None:
            return None, None
        patch_result = BinRadarPatchResult.from_log(
            data.decode(errors="replace"))
        if (patch_result is None or patch_result.patch_id != int(patch_id)
                or len(patch_result.br_selection) != probe.patch_hit_cnt):
            return None, None
        return probe, patch_result

    def test_with_cached(
        self, patch_id: int, predicate: ParsedPredicate, testcase: str,
        verbose: bool = False,
    ) -> Tuple[Optional[BinRadarProbeResult], Optional[BinRadarCachedRun]]:
        from .binradar_taosc_predicates import load_runtime_observation, validate_predicate_observations
        binding = load_runtime_observation(Path(self.dir) / RUNTIME_MANIFEST_NAME)
        validate_predicate_observations(predicate, binding["count"])
        probe, patch_data, cached_data = self._test_with_capture(
            self.cached_binary(), "0", testcase, verbose,
            {
                "TAOSC_PRED": predicate_descriptor(predicate),
                "BRCACHE_STACK_SIZE": str(self.brcache_stack_size),
            },
            capture_cached=True, expected_binding=binding)
        if probe is None or patch_data is None or cached_data is None:
            return probe, None
        snapshots, error = parse_cached_snapshots(
            cached_data, expected_observation_count=binding["count"],
            expected_observation_plan_crc32=binding["plan_crc32"])
        if error is not None:
            logger.warning(f"Cached capture rejected: {error}")
            return probe, None
        if any(snapshot.patch_id != 0
               or snapshot.is_CWE805 != (not isinstance(predicate, str))
               for snapshot in snapshots):
            logger.warning("Cached capture runtime id or predicate family mismatch")
            return probe, None
        if any(len(snapshot.stack) != self.brcache_stack_size
               for snapshot in snapshots):
            logger.warning("Cached capture stack size mismatch")
            return probe, None
        if probe.patch_hit_cnt != len(snapshots):
            logger.warning(
                f"Cached capture hit mismatch: probe={probe.patch_hit_cnt} "
                f"snapshots={len(snapshots)}")
            return probe, None
        patch_result = (BinRadarPatchResult.from_log(patch_data.decode(errors="replace"))
                        if patch_data else BinRadarPatchResult(0, []))
        if (patch_result is None or patch_result.patch_id != 0
                or len(patch_result.br_selection) != len(snapshots)
                or any(branch != state.branch for branch, state in
                       zip(patch_result.br_selection, snapshots))):
            logger.warning(
                "Cached capture branch mismatch between PATCH_FD and "
                "PATCH_CACHED_FD")
            return probe, None
        return probe, BinRadarCachedRun(patch_id, snapshots)


@dataclass(slots=True, eq=False)
class Testcase:
    id: int
    filename: str
    exit: str
    fault_addr: int
    br: Sequence[int]


class BinRadarConcreteVerifierResult:
    patch_verified: Dict[int, bool]
    patch_verdict_counts: Dict[int, int]
    patch_confidence: Dict[int, float]
    accept_evidences: Dict[int, int]
    total_evidences: Dict[int, int]
    feedback: Dict[int, Dict[str, Any]]
    feedback_counts: Dict[int, int]
    stop_reason: Optional[str]
    def __init__(self, results: dict):
        self.patch_verified = dict()
        self.patch_verdict_counts = dict()
        self.patch_confidence = dict()
        self.accept_evidences = dict()
        self.total_evidences = dict()
        self.feedback = dict()
        self.feedback_counts = dict()
        stopped_rows = results.get("verifier", {}).get("stopped", [])
        self.stop_reason = (stopped_rows[-1]["reason"]
                            if stopped_rows else None)
        for res in results["verifier-result"]:
            patch_id = res["patch"]
            verified = res["res"] == "verified"
            self.patch_verified[patch_id] = verified
            self.patch_verdict_counts[patch_id] = (
                self.patch_verdict_counts.get(patch_id, 0) + 1)
        for evidence in results.get("verifier-confidence", []):
            patch_id = evidence["patch"]
            accepted = evidence["accept-evidences"]
            total = evidence["total-evidences"]
            self.accept_evidences[patch_id] = accepted
            self.total_evidences[patch_id] = total
            # Recompute instead of trusting the serialized score so the
            # in-memory value always follows the metric definition.
            self.patch_confidence[patch_id] = (
                accepted / total if total > 0 else 0.0)
        for feedback in results.get("verifier-feedback", []):
            patch_id = feedback["patch"]
            self.feedback_counts[patch_id] = self.feedback_counts.get(patch_id, 0) + 1
            self.feedback[patch_id] = dict(feedback.data)
            if feedback["security-res"] == "rejected":
                self.patch_verified[patch_id] = False
        
        # Legacy verifier files have verdict rows but no confidence rows.
        # Represent their unknown evidence as the documented 0/0 score.
        for patch_id in self.patch_verified:
            self.accept_evidences.setdefault(patch_id, 0)
            self.total_evidences.setdefault(patch_id, 0)
            self.patch_confidence.setdefault(patch_id, 0.0)

    def require_complete_verdicts(self, patches: List[int]) -> None:
        """Require exactly one verifier verdict for every candidate patch.

        FINAL must never interpret an absent verdict as acceptance. Missing,
        unexpected, or duplicate rows indicate an incomplete/corrupt verifier
        stream and make finalization fail closed.
        """
        expected = set(patches)
        actual = set(self.patch_verified)
        missing = sorted(expected - actual)
        unexpected = sorted(actual - expected)
        duplicates = sorted(
            patch for patch, count in self.patch_verdict_counts.items()
            if count != 1)
        if missing or unexpected or duplicates:
            raise ValueError(
                "Verifier result coverage mismatch: "
                f"missing patches {missing}; "
                f"unexpected patches {unexpected}; "
                f"duplicate patches {duplicates}")

    def require_complete_feedback(self, patches: List[int]) -> None:
        """Require exactly one machine-readable feedback row per patch."""
        expected = set(patches)
        actual = set(self.feedback_counts)
        missing = sorted(expected - actual)
        unexpected = sorted(actual - expected)
        duplicates = sorted(
            patch for patch, count in self.feedback_counts.items()
            if count != 1)
        if missing or unexpected or duplicates:
            raise ValueError(
                "Verifier feedback coverage mismatch: "
                f"missing patches {missing}; unexpected patches {unexpected}; "
                f"duplicate patches {duplicates}")

    @classmethod
    def from_sbsv(cls, sbsv_file: str) -> Optional["BinRadarConcreteVerifierResult"]:
        parser = sbsv.parser()
        parser.add_schema(
            "[verifier-result] [res: str] [patch: int] [testcase?: str]")
        parser.add_schema(
            "[verifier-confidence] [patch: int] [score: float] "
            "[accept-evidences: int] [total-evidences: int]")
        parser.add_schema(
            "[verifier-feedback] [patch: int] [feedback-res: str] "
            "[feedback-reason: str] [security-res: str] "
            "[patch-crashed: int] [crash-fail: int] [crash-pass: int] "
            "[no-crash-fail: int] [no-crash-pass-same-br: int] "
            "[behavior-diff: int] [accept-evidences: int] "
            "[total-evidences: int]")
        parser.add_schema("[verifier] [stopped] [reason: str]")
        with open(sbsv_file, "r", encoding="utf-8") as f:
            result = parser.load(f)
        if "verifier-result" not in result:
            logger.error("Verifier result not found in the sbsv file.")
            return None
        return cls(result)

    @classmethod
    def from_file(
            cls, result_file: str
    ) -> Optional["BinRadarConcreteVerifierResult"]:
        """Load compact verifier evidence or a legacy SBSV result."""
        if not result_file.endswith(".br"):
            return cls.from_sbsv(result_file)
        evidence = binradar_evidence.read_verifier(result_file)
        instance = cls.__new__(cls)
        instance.patch_verified = {}
        instance.patch_verdict_counts = {}
        instance.patch_confidence = {}
        instance.accept_evidences = {}
        instance.total_evidences = {}
        instance.feedback = {}
        instance.feedback_counts = {}
        instance.stop_reason = evidence.stop_reason
        for patch, record in evidence.patches.items():
            instance.patch_verified[patch] = (
                record.verified and not record.security_rejected)
            instance.patch_verdict_counts[patch] = 1
            instance.accept_evidences[patch] = record.accept_evidences
            instance.total_evidences[patch] = record.total_evidences
            instance.patch_confidence[patch] = (
                record.accept_evidences / record.total_evidences
                if record.total_evidences else 0.0)
            if record.has_feedback:
                counts = record.observations
                if counts.get("patch-crashed", 0):
                    reason = "patch-crashed"
                elif counts.get("no-crash-fail", 0):
                    reason = "no-crash-fail"
                elif counts.get("crash-fail", 0):
                    reason = "crash-fail-security-rejection"
                else:
                    reason = "eligible"
                instance.feedback_counts[patch] = 1
                instance.feedback[patch] = {
                    "patch": patch,
                    "feedback-res": (
                        "accepted" if record.feedback_accepted
                        else "rejected"),
                    "feedback-reason": reason,
                    "security-res": (
                        "rejected" if record.security_rejected
                        else "verified"),
                    "patch-crashed": counts.get("patch-crashed", 0),
                    "crash-fail": counts.get("crash-fail", 0),
                    "crash-pass": counts.get("crash-pass", 0),
                    "no-crash-fail": counts.get("no-crash-fail", 0),
                    "no-crash-pass-same-br": counts.get(
                        "no-crash-pass-same-br", 0),
                    "behavior-diff": counts.get(
                        "no-crash-confidence-diff-br", 0),
                    "accept-evidences": record.accept_evidences,
                    "total-evidences": record.total_evidences,
                }
        return instance


class _VerifierTimeout(TimeoutError):
    """The verifier's own wall-clock evidence budget was exhausted."""


class BinRadarConcreteVerifier:
    dir: str
    run_dir: str
    probe_result: BinRadarProbeResult
    runner: BinRadarQemuRunner
    patched_binary: str
    dispatched_count: int
    patches: List[int]
    feedback_mode: bool
    start_time: float
    logger: logging.Logger
    minimized_dir: str
    cached_predicates: Dict[int, ParsedPredicate]
    cache_family: Optional[PredicateFamily]
    accept_evidences: Dict[int, int]
    total_evidences: Dict[int, int]
    observation_counts: Dict[int, Dict[str, int]]
    security_rejected: Set[int]
    feedback_hard_rejected: Set[int]
    wall_time_reached_logged: bool
    def __init__(self, dir: str, run_dir: str, runner: BinRadarQemuRunner, probe_result: BinRadarProbeResult, patched_binary: str, patches: List[int], feedback_mode: bool = False, patched_binary_patches: Optional[List[int]] = None, input_schedule: str = "fifo", *, poc_input: Optional[str] = None):
        from .native_exec import safe_input_suffix

        if input_schedule not in ("fifo", "novelty"):
            raise ValueError(f"invalid concrete input schedule: {input_schedule!r}")
        self.input_schedule = input_schedule
        self.input_suffix = safe_input_suffix(poc_input)
        self.dir = dir
        self.run_dir = run_dir
        self.minimized_dir = os.path.join(run_dir, "minimized")
        self.runner = runner
        self.probe_result = probe_result
        self.patched_binary = patched_binary
        self.patches = patches
        self.feedback_mode = feedback_mode
        self.dispatched_count = 0
        self.accept_evidences = {patch: 0 for patch in patches}
        self.total_evidences = {patch: 0 for patch in patches}
        self.observation_counts = {patch: {} for patch in patches}
        self.security_rejected = set()
        self.feedback_hard_rejected = set()
        self.wall_time_reached_logged = False
        self.stop_reason: Optional[str] = None
        self.verdicts: Dict[int, Tuple[str, str]] = {}
        self.result_file = os.path.join(run_dir, "verifier.br")
        Path(self.result_file).unlink(missing_ok=True)
        self.start_time = time.time()
        # Human diagnostics stay separate from the compact canonical result.
        log_file = os.path.join(run_dir, "verifier.log")
        self.logger = logging.getLogger(f"{__name__}.{id(self)}")
        self.logger.propagate = False
        self.logger.setLevel(logging.DEBUG)
        fh = logging.FileHandler(log_file, mode="w")
        fh.setLevel(logging.DEBUG)
        fmt = logging.Formatter("%(asctime)s - %(message)s")
        fh.setFormatter(fmt)
        self.logger.addHandler(fh)

        self.cached_predicates = {}
        self.cache_family = None
        # Candidate ids compiled into ``patched_binary`` (.brpatched). Ids
        # outside this set have no table entry there and would silently
        # evaluate as the false predicate, so they may only ever run on the
        # cached artifact. ``None`` means every patch is executable there
        # (single-candidate and specialized runs, and a plain top-30 run).
        self.patched_binary_patches = (
            None if patched_binary_patches is None
            else set(patched_binary_patches))
        # Feedback captures states even for a compiled singleton. Cached-only
        # survivors also need this path: .brpatched cannot execute their ids.
        cache_needed = feedback_mode or len(patches) > 1 or any(
            not self._patched_executable(patch) for patch in patches)
        if cache_needed:
            coverage = load_cached_predicate_set(
                Path(dir) / RUNTIME_MANIFEST_NAME,
                Path(runner.cached_binary()), runner.patch_kind,
                runner.brcache_stack_size, patches)
            if coverage.predicates is None:
                self.logger.warning(
                    f"[verifier-cache] [disabled] [reason {coverage.reason}]")
            else:
                self.cache_family = coverage.family
                self.cached_predicates = coverage.predicates
        self.capture_journal = (CaptureJournal(
            run_dir, "verifier", workdir=dir, candidates=patches)
            if feedback_mode else None)

    def _patched_executable(self, patch: int) -> bool:
        """True when ``patch`` may run on the .brpatched artifact."""
        return (self.patched_binary_patches is None
                or patch in self.patched_binary_patches)
    
    def _testcase_from_result_row(self, row: Dict[str, Any]) -> Optional[Testcase]:
        id = row["id"]
        filename = row["file"]
        exit = row["exit"]
        fault_addr = row["fault-addr"]
        if not concrete_testcase_eligible(
                exit, concrete_fault_addr_from_row(row),
                self.probe_result.concrete_fault_addr):
            self.logger.debug(f"[testcase] [skip-fault-diff] [id {id}] [file {filename}] [fault-addr {fault_addr:x}] [original-fault-addr {self.probe_result.fault_addr:x}]")
            return None
        return Testcase(
            id=id,
            filename=filename,
            exit=exit,
            fault_addr=fault_addr,
            br=row["br"],
        )

    def _record_observation(self, patch: int, name: str) -> bool:
        """Apply one group decision, preserving each member's own history."""
        if name == "unobserved":
            return False
        counts = self.observation_counts.get(patch)
        if counts is None:
            counts = self.observation_counts[patch] = {}
        counts[name] = counts.get(name, 0) + 1
        if name in ("patch-crashed", "no-crash-fail", "crash-fail"):
            self._record_evidence(patch, False)
            self.security_rejected.add(patch)
            # A persistent target failure may still provide learning evidence.
            if name == "crash-fail":
                return not self.feedback_mode
            self.feedback_hard_rejected.add(patch)
            return True
        if name in ("crash-pass", "no-crash-pass-same-br"):
            self._record_evidence(patch, True)
        elif name == "no-crash-confidence-diff-br":
            self._record_evidence(patch, False)
        return False

    def _record_evidence(self, patch: int, accepted: bool) -> None:
        self.total_evidences[patch] = self.total_evidences.get(patch, 0) + 1
        if accepted:
            self.accept_evidences[patch] = self.accept_evidences.get(patch, 0) + 1

    def confidence(self, patch: int) -> float:
        total = self.total_evidences.get(patch, 0)
        if total == 0:
            return 0.0
        return self.accept_evidences.get(patch, 0) / total

    @staticmethod
    def _raise_if_timed_out(deadline: Optional[float]) -> None:
        if deadline is not None and time.monotonic() >= deadline:
            raise _VerifierTimeout("Verifier phase timed out")

    def mark_wall_time_reached(self) -> None:
        """Serialize the partial-evidence marker exactly once.

        The reason string is the canonical wall-clock-cutoff name shared with
        ``binradar.py`` (which compares it as ``stop_reason``) and with
        ``binradar-collect-results.py``. It is deliberately not a failure
        label: reaching the configured budget is a graceful stop.
        """
        if self.wall_time_reached_logged:
            return
        self.stop_reason = binradar_utils.WALL_TIME_REACHED
        self.logger.info(
            f"[verifier] [stopped] [reason {self.stop_reason}]")
        self.wall_time_reached_logged = True
        # The verifier may have finished early after rejecting every patch
        # while its paired minimizer kept running until the shared deadline.
        # Replace the already-complete artifact so resumed FINAL observes the
        # late cutoff too. During an in-verifier timeout, pending verdicts are
        # filled immediately after this call and the normal terminal write
        # handles serialization.
        if set(self.verdicts) == set(self.patches):
            self._write_results()

    def _log_result(self, patch: int, result: str, testcase: str) -> None:
        if patch in self.verdicts:
            raise ValueError(f"duplicate verifier verdict for patch {patch}")
        self.verdicts[patch] = (result, testcase)

    def _write_results(self) -> None:
        expected = set(self.patches)
        actual = set(self.verdicts)
        if actual != expected:
            raise ValueError(
                "verifier verdict coverage mismatch before serialization: "
                f"missing {sorted(expected - actual)}; "
                f"unexpected {sorted(actual - expected)}")
        records = []
        for patch in self.patches:
            verdict, testcase = self.verdicts[patch]
            records.append(binradar_evidence.VerifierPatchResult(
                patch=patch,
                verified=(verdict == "verified"
                          and patch not in self.security_rejected),
                accept_evidences=self.accept_evidences.get(patch, 0),
                total_evidences=self.total_evidences.get(patch, 0),
                observations=dict(self.observation_counts.get(patch, {})),
                testcase=testcase,
                has_feedback=self.feedback_mode,
                feedback_accepted=(
                    self.feedback_mode
                    and patch not in self.feedback_hard_rejected),
                security_rejected=(patch in self.security_rejected),
            ))
        binradar_evidence.write_verifier(
            self.result_file, records, self.stop_reason)
        self.logger.info(
            f"[verifier] [summary] [patches {len(records)}] "
            f"[verified {sum(record.verified for record in records)}] "
            f"[rejected {sum(not record.verified for record in records)}] "
            f"[result verifier.br]")

    def _test_result(
        self, patch: int, testcase: Testcase, result: BinRadarProbeResult,
        patch_result: Optional[BinRadarPatchResult],
    ) -> bool:
        """Classify and log the actual execution, never an inferred member."""
        name = "unobserved"
        detail = ""
        baseline_crash = testcase.exit == "crash"
        if patch_result is not None and patch_result.crashed():
            name = "patch-crashed"
        elif result.is_crash():
            detail = f" [fault-addr {result.fault_addr:x}]"
            fault = result.concrete_fault_addr
            if fault is None or fault != self.probe_result.concrete_fault_addr:
                name = "crash-skip-diff-addr" if baseline_crash else "no-crash-skip-diff-addr"
                detail += f" [original-fault-addr {self.probe_result.fault_addr:x}]"
            else:
                name = "crash-fail" if baseline_crash else "no-crash-fail"
        elif result.is_normal_exit():
            if baseline_crash:
                name = "crash-pass"
            elif patch_result is None:
                self.logger.error(f"Failed to get patch result for {testcase.filename} with patch {patch}.")
            elif testcase.br == patch_result.br_selection:
                name = "no-crash-pass-same-br"
            else:
                name = "no-crash-confidence-diff-br"
        elif result.is_timeout():
            name = "crash-timeout" if baseline_crash else "no-crash-timeout"
        if name != "unobserved":
            self.logger.info(f"[verifier] [{name}] [patch {patch}] "
                             f"[id {testcase.id}] [file {testcase.filename}]{detail}")
        self._last_observation = name
        return self._record_observation(patch, name)

    def _test_testcase(self, patch: int, testcase: Testcase,
                       deadline: Optional[float] = None) -> bool:
        """Run one candidate normally and return whether it is rejected."""
        self._raise_if_timed_out(deadline)
        self.logger.info(f"[testcase] [try] [patch {patch}] [id {testcase.id}] / {self.dispatched_count}: [file {testcase.filename}]")
        if not self._patched_executable(patch):
            if self.capture_journal is not None:
                self.capture_journal.skip(
                    testcase.id, testcase.filename, [patch],
                    "not-run-no-executable-artifact")
            return False
        result, patch_result = self.run_testcase_patched(patch, testcase)
        if not self.feedback_mode:
            self._raise_if_timed_out(deadline)
        rejected = False
        observation = "attempted-unusable"
        if result is None:
            self.logger.error(f"Failed to run the test case {testcase.filename} with patched binary.")
        else:
            rejected = self._test_result(patch, testcase, result, patch_result)
            observation = self._last_observation
        if self.capture_journal is not None:
            self.capture_journal.record(
                testcase.id, testcase.filename, representative=patch,
                members=[patch], probe=result,
                branches=(patch_result.br_selection if patch_result else None),
                artifact=self.runner.patched_binary(),
                state_reason="noncached-execution",
                observation=observation)
        return rejected

    def _cached_branches(
        self, patch: int, snapshots: List[CachedSnapshot],
        environments: Optional[GenericEnvironments] = None,
    ) -> Optional[List[int]]:
        predicate = self.cached_predicates.get(patch)
        if predicate is None:
            return None
        try:
            return evaluate_cached_predicate(
                predicate, snapshots, environments)
        except (IndexError, ValueError) as e:
            self.logger.warning(
                f"[verifier-cache] [predicate-error] [patch {patch}] "
                f"[reason {e}]")
            return None

    def _cached_matches(
        self, patch: int, snapshots: List[CachedSnapshot], expected: List[int],
        environments: Optional[GenericEnvironments] = None,
        start_index: int = 0,
    ) -> Optional[bool]:
        predicate = self.cached_predicates.get(patch)
        if predicate is None:
            return None
        try:
            return cached_predicate_matches(
                predicate, snapshots, expected, environments, start_index)
        except (IndexError, ValueError) as e:
            self.logger.warning(
                f"[verifier-cache] [predicate-error] [patch {patch}] "
                f"[reason {e}]")
            return None

    def _cached_first_branch(
        self, patch: int, snapshot: CachedSnapshot,
        environment: Optional[Sequence[int]] = None,
    ) -> Optional[int]:
        predicate = self.cached_predicates.get(patch)
        if predicate is None:
            return None
        try:
            return evaluate_cached_branch(predicate, snapshot, environment)
        except (IndexError, ValueError) as e:
            self.logger.warning(
                f"[verifier-cache] [predicate-error] [patch {patch}] "
                f"[reason {e}]")
            return None

    def _test_testcase_quantum(
        self, patches: Sequence[int], testcase: Testcase,
        sweep: ConcreteInputSweep, active: Set[int],
        deadline: Optional[float] = None,
        on_rejected: Optional[Callable[[int], None]] = None,
    ) -> None:
        """Advance one sweep, yielding only between atomic representative groups.

        Candidate indices refer to the verifier's shared immutable universe.
        Complete-vector equivalence and first-hit acceleration are local to
        this turn: no captured snapshots or prepared environments survive it.
        The quantum never interrupts a child or an equivalence group. Immediate
        rejection callbacks retain conclusive evidence if a later child fails.
        """
        quantum_end = time.monotonic() + CONCRETE_INPUT_QUANTUM_SECONDS
        journal = self.capture_journal
        if journal is not None:
            journal.start(testcase.id, testcase.filename)

        def record_rejection(patch: int) -> None:
            if on_rejected is not None:
                on_rejected(patch)

        def skip_rejected(first: int, pending=None) -> Optional[int]:
            # On a representative scan, peek but don't pop the next active
            # index: the append can itself cross a deadline. In an atomic
            # equivalence scan, hand that index back to the same iterator's
            # caller. Commit consumed skips even on timeout/cancellation.
            batch = [first]
            try:
                indices = sweep.pending_indices() if pending is None else pending
                for index in indices:
                    patch = patches[index]
                    if patch in active:
                        return index
                    if pending is None:
                        self._raise_if_timed_out(deadline)
                        if worked and time.monotonic() >= quantum_end:
                            break
                    sweep.discard(index)
                    batch.append(patch)
                    if len(batch) == 4096:
                        break
                return None
            finally:
                journal.skip(testcase.id, testcase.filename, batch,
                             "not-run-global-reject")

        first_branches: Optional[Dict[int, int]] = {}
        first_state = None
        worked = False
        while sweep.remaining:
            self._raise_if_timed_out(deadline)
            if worked and time.monotonic() >= quantum_end:
                break
            representative = patches[sweep.pop()]
            if representative not in active:
                if journal is not None:
                    skip_rejected(representative)
                continue
            worked = True
            if self.cache_family is None:
                if self._test_testcase(representative, testcase, deadline):
                    record_rejection(representative)
                continue
            self.logger.info(
                f"[verifier-cache] [miss] [patch {representative}] "
                f"[id {testcase.id}] [file {testcase.filename}]")
            result, cached = self.run_testcase_cached(
                representative, testcase)
            if not self.feedback_mode:
                self._raise_if_timed_out(deadline)
            if result is None or cached is None:
                if journal is not None:
                    journal.record(
                        testcase.id, testcase.filename,
                        representative=representative, members=[], probe=result,
                        branches=None, artifact=self.runner.cached_binary(),
                        state_reason="invalid-cached-capture",
                        observation="attempted-unusable")
                self.logger.warning(
                    f"[verifier-cache] [fallback] [patch {representative}] "
                    f"[id {testcase.id}]")
                if self._test_testcase(representative, testcase, deadline):
                    record_rejection(representative)
                continue

            observed = cached.br_selection
            environments = prepare_generic_environments(cached.snapshots)
            evaluated = self._cached_branches(
                representative, cached.snapshots, environments)
            if evaluated is None or evaluated != observed:
                if journal is not None:
                    journal.record(
                        testcase.id, testcase.filename,
                        representative=representative, members=[], probe=result,
                        branches=observed, artifact=self.runner.cached_binary(),
                        state_reason="runtime-mismatch",
                        observation="attempted-unusable")
                self.logger.warning(
                    f"[verifier-cache] [runtime-mismatch] "
                    f"[patch {representative}] [id {testcase.id}]")
                if self._test_testcase(representative, testcase, deadline):
                    record_rejection(representative)
                continue

            if observed and first_branches is not None:
                known_first = first_branches.get(representative)
                if ((known_first is not None and known_first != observed[0])
                        or (first_state is not None and not first_state.same_inputs(cached.snapshots[0]))):
                    self.logger.warning(
                        "[verifier-cache] [first-hit-changed] "
                        f"[patch {representative}] [id {testcase.id}] "
                        "disabling branch-signature cache")
                    first_branches = None
                    first_state = None
                else:
                    first_state = cached.snapshots[0]
                    first_branches[representative] = observed[0]

            representative_result = BinRadarPatchResult(
                representative, observed)
            if self._test_result(
                    representative, testcase, result,
                    representative_result):
                record_rejection(representative)
            observation = self._last_observation
            members = [representative] if journal is not None else None

            equivalent = 0
            pending = sweep.pending_indices()
            for index in pending:
                if not self.feedback_mode:
                    self._raise_if_timed_out(deadline)
                patch = patches[index]
                if patch not in active:
                    sweep.discard(index)
                    if journal is None:
                        continue
                    index = skip_rejected(patch, pending)
                    if index is None:
                        continue
                    patch = patches[index]
                start_index = 0
                if observed and first_branches is not None:
                    first_branch = first_branches.get(patch)
                    if first_branch is None:
                        environment = (environments[0]
                                       if environments else None)
                        first_branch = self._cached_first_branch(
                            patch, cached.snapshots[0], environment)
                        if first_branch is not None:
                            first_branches[patch] = first_branch
                    if first_branch is not None:
                        if first_branch != observed[0]:
                            continue
                        start_index = 1
                matches = self._cached_matches(
                    patch, cached.snapshots, observed, environments,
                    start_index)
                if matches:
                    sweep.discard(index)
                    equivalent += 1
                    if members is not None:
                        members.append(patch)
                    if self._record_observation(patch, observation):
                        record_rejection(patch)
            if journal is not None:
                journal.record(
                    testcase.id, testcase.filename,
                    representative=representative, members=members,
                    probe=result, branches=observed, artifact=self.runner.cached_binary(),
                    snapshots=cached.snapshots, observation=observation)
            if equivalent:
                self.logger.info(
                    f"[verifier-cache] [group] "
                    f"[representative {representative}] "
                    f"[members {equivalent + 1}] "
                    f"[id {testcase.id}]")

    @contextmanager
    def _testcase_input(self, testcase: Testcase):
        source = Path(self.minimized_dir) / testcase.filename
        if source.suffix == self.input_suffix:
            yield str(source)
            return
        # Queue names are evidence identifiers, not the subject's file format.
        # A fresh copy also prevents a cached child from changing fallback bytes.
        with tempfile.TemporaryDirectory(dir=self.run_dir) as temporary:
            staged = Path(temporary).resolve() / f".cur_input{self.input_suffix}"
            shutil.copyfile(source, staged)
            yield str(staged)

    def run_testcase_patched(self, patch_id: int, testcase: Testcase) -> Tuple[Optional[BinRadarProbeResult], Optional[BinRadarPatchResult]]:
        if not self._patched_executable(patch_id):
            # An id past the .brpatched compile cap has no predicate table
            # entry there and would evaluate as the false predicate, which is
            # a rejection for a reason unrelated to the candidate's
            # semantics. Never execute it on that artifact: an unusable
            # execution records no evidence and does not reject.
            self.logger.error(
                f"[verifier-cache] [fallback-unavailable] [patch {patch_id}] "
                f"[id {testcase.id}] not compiled into .brpatched and no "
                f"usable cached capture; no evidence recorded")
            return None, None
        with self._testcase_input(testcase) as input_path:
            result, patch_result = self.runner.test_with_patched(str(patch_id), input_path)
        if result is None:
            self.logger.error(f"Failed to run the test case {testcase.filename} with patched binary.")
            return None, None
        return result, patch_result

    def run_testcase_cached(self, patch_id: int, testcase: Testcase) -> Tuple[Optional[BinRadarProbeResult], Optional[BinRadarCachedRun]]:
        predicate = self.cached_predicates.get(patch_id)
        if predicate is None:
            return None, None
        with self._testcase_input(testcase) as input_path:
            return self.runner.test_with_cached(patch_id, predicate, input_path)

    def _validate_schedule_header(self, line: str) -> None:
        """Authenticate the fixed candidate/artifact namespace before replay."""
        pattern = (r"\[minimizer\] \[schedule\] \[version ([0-9]+)\] "
                   r"\[policy append-novelty-v1\] \[candidates ([0-9a-f]{64})\] "
                   r"\[candidate-count ([0-9]+)\] \[context ([0-9a-f]+)\]"
                   r"(?: \[time [0-9]+\])?\s*")
        start = line.index("[minimizer] [schedule]")
        match = re.fullmatch(pattern, line[start:])
        if match is None or match[1] != "1":
            raise ValueError("malformed or unsupported concrete schedule header")
        if (match[2] != concrete_candidate_digest(self.patches)
                or int(match[3]) != len(self.patches)):
            raise ValueError("concrete schedule candidate scope mismatch")

        def unique_object(pairs):
            result = {}
            for name, value in pairs:
                if name in result:
                    raise ValueError("duplicate concrete schedule context field")
                result[name] = value
            return result

        try:
            context = json.loads(bytes.fromhex(match[4]), object_pairs_hook=unique_object)
        except (ValueError, UnicodeError) as exc:
            raise ValueError("malformed concrete schedule context") from exc
        if not isinstance(context, dict):
            raise ValueError("malformed concrete schedule context")
        for name in ("artifact_sha256", "qemu_sha256", "descriptor_digest"):
            value = context.get(name)
            if name == "descriptor_digest" and value == "none":
                continue
            if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
                raise ValueError(f"invalid concrete schedule {name}")
        settings = context.get("coverage_settings")
        if isinstance(settings, str):
            try:
                settings = json.loads(settings, object_pairs_hook=unique_object)
            except ValueError as exc:
                raise ValueError("invalid concrete schedule coverage settings") from exc
        if (type(context.get("map_bytes")) is not int
                or context["map_bytes"] != 65536
                or not isinstance(settings, dict)
                or any(not isinstance(key, str) or (value is not None and not isinstance(value, str))
                       for key, value in settings.items())
                or not isinstance(context.get("patch_reason"), str)
                or not isinstance(context.get("backend"), str)):
            raise ValueError("invalid concrete schedule capture context")
        cached = context["descriptor_digest"] != "none"
        if cached:
            # Local import keeps the capture owner out of verifier's import cycle.
            from .binradar_input_features import descriptor_digest
            coverage = load_cached_predicate_set(
                Path(self.dir) / RUNTIME_MANIFEST_NAME, Path(self.runner.cached_binary()),
                self.runner.patch_kind, self.runner.brcache_stack_size, self.patches)
            if coverage.predicates is None or descriptor_digest({
                    patch: coverage.predicates[patch] for patch in self.patches
            }) != context["descriptor_digest"]:
                raise ValueError("concrete schedule predicate descriptor mismatch")
        artifact = self.runner.cached_binary() if cached else self.runner.patched_binary()
        for path, key in ((artifact, "artifact_sha256"),
                          (paths.QASAN_QEMU_BIN, "qemu_sha256")):
            digest = hashlib.sha256()
            with open(path, "rb") as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest() != context[key]:
                raise ValueError(f"concrete schedule {key} mismatch")

    def run_verification_streaming(self, minimizer_result_file: str,
                                   poll_interval: float = 0.2,
                                   minimizer_thread: Optional[threading.Thread] = None,
                                   minimizer_exc_queue: Optional[Any] = None,
                                   timeout: Optional[float] = None) -> bool:
        """Ingest committed rows before each round-robin input work quantum.

        The heap orders service round before the immutable novelty/FIFO key;
        fresh inputs start at round zero and unfinished sweeps advance a round.
        A fast complete sweep retains the original score/publication ordering.
        A quantum may overrun by its atomic representative and equivalence
        group, including both cached and fallback children at unchanged limits.
        Scheduled standalone replay adopts the stored policy; live novelty runs
        require its header and complete scores. Normal producer completion
        drains both new and resumed work. The shared live cutoff stops dispatch,
        whereas historical stopped files replay within the standalone budget.
        """
        deadline = (time.monotonic() + timeout
                    if timeout is not None and timeout > 0 else None)
        parser = sbsv.parser()
        result_parsers = concrete_result_parsers()
        parser.add_schema("[minimizer] [done] [time: int]")
        parser.add_schema("[minimizer] [stopped] [reason: str] [time: int]")
        patches = tuple(self.patches)
        pending_patches = set(patches)
        pending: List[Tuple[int, Tuple[int, int, int, int], Testcase,
                            Optional[ConcreteInputSweep]]] = []
        never_started = resumable = 0
        self.logger.info(
            f"[scheduler] [execution-policy {CONCRETE_EXECUTION_POLICY}] "
            f"[input-quantum-seconds {CONCRETE_INPUT_QUANTUM_SECONDS}]")
        done_seen = False
        stop_reason: Optional[str] = None
        scheduled = False
        last_sequence = -1
        rows_seen = admitted = completed = 0
        inflight = False
        timed_out = False
        terminal_reason = "exhausted"
        dead_without_marker = False

        def raise_worker_failure() -> None:
            if minimizer_exc_queue is not None and not minimizer_exc_queue.empty():
                raise minimizer_exc_queue.get_nowait()

        def record_rejection(patch: int, testcase: Testcase) -> None:
            if patch in pending_patches:
                self._log_result(patch, "rejected", testcase.filename)
                pending_patches.remove(patch)

        try:
            waited = 0.0
            while not os.path.exists(minimizer_result_file):
                self._raise_if_timed_out(deadline)
                raise_worker_failure()
                if minimizer_thread is None:
                    raise RuntimeError(f"Minimizer results not found: {minimizer_result_file}")
                if not minimizer_thread.is_alive():
                    raise RuntimeError("Minimizer ended without writing a terminal marker")
                if waited >= 60:
                    raise RuntimeError(f"Minimizer results not found: {minimizer_result_file}")
                time.sleep(poll_interval)
                waited += poll_interval
            with open(minimizer_result_file, "rb") as source:
                offset = 0
                while True:
                    self._raise_if_timed_out(deadline)
                    raise_worker_failure()
                    source.seek(offset)
                    fcntl.flock(source, fcntl.LOCK_EX)
                    try:
                        # Freeze the boundary: an active producer cannot keep
                        # the reader ingesting forever instead of dispatching.
                        end = os.fstat(source.fileno()).st_size
                        if end < offset:
                            raise RuntimeError("minimizer stream was truncated")
                        data = source.read(end - offset)
                    finally:
                        fcntl.flock(source, fcntl.LOCK_UN)
                    complete = data.rfind(b"\n") + 1
                    offset += complete
                    torn = complete != len(data)
                    for line in data[:complete].decode("utf-8").splitlines():
                        self._raise_if_timed_out(deadline)
                        if "[minimizer] [baseline]" in line:
                            raise ValueError(
                                "concrete verifier cannot consume an original-only baseline stream")
                        if "[testcase] [original-result]" in line:
                            raise ValueError(
                                "concrete verifier cannot consume original-result rows")
                        if "[minimizer] [schedule]" in line:
                            if scheduled or rows_seen or done_seen or stop_reason is not None:
                                raise ValueError("duplicate or late concrete schedule header")
                            self._validate_schedule_header(line)
                            scheduled = True
                            continue
                        row = parse_concrete_result_row(line, result_parsers)
                        if row is None:
                            row = parser.parse_line_detached(line)
                        if row is None:
                            continue
                        if row.schema_name == "testcase$result":
                            if done_seen or stop_reason is not None:
                                raise ValueError("testcase published after minimizer terminal marker")
                            score = (InputScore.from_row(row.data)
                                     if "schedule-version" in row.data else None)
                            if scheduled != (score is not None):
                                raise ValueError("missing score or schedule header in concrete stream")
                            if (not scheduled and minimizer_thread is not None
                                    and self.input_schedule == "novelty"):
                                raise ValueError("live novelty stream has no schedule header")
                            if score is not None:
                                if score.seq <= last_sequence:
                                    raise ValueError("duplicate or decreasing scheduling sequence")
                                last_sequence = score.seq
                            rows_seen += 1
                            testcase = self._testcase_from_result_row(row.data)
                            if testcase is not None:
                                key = score.heap_key if score is not None else (0, 0, 0, rows_seen)
                                heapq.heappush(pending, (0, key, testcase, None))
                                admitted += 1
                                never_started += 1
                        elif row.schema_name == "minimizer$done":
                            done_seen = True
                        elif row.schema_name == "minimizer$stopped":
                            stop_reason = row["reason"]
                            if stop_reason != binradar_utils.WALL_TIME_REACHED:
                                raise RuntimeError(f"Minimizer stopped for unsupported reason: {stop_reason}")
                    raise_worker_failure()
                    writer_alive = minimizer_thread is not None and minimizer_thread.is_alive()
                    terminal = done_seen or stop_reason is not None
                    timed_out = stop_reason is not None
                    if torn and (terminal or not writer_alive):
                        raise RuntimeError("minimizer.sbsv contains an unterminated line")
                    if (done_seen and minimizer_thread is not None
                            and self.input_schedule == "novelty" and not scheduled):
                        raise ValueError("live novelty stream has no schedule header")
                    if minimizer_thread is None and not terminal:
                        raise RuntimeError("minimizer.sbsv does not contain a terminal minimizer marker")
                    if not writer_alive and not terminal:
                        # The writer may have published its marker after the
                        # captured boundary. Re-read once after observing exit.
                        if dead_without_marker:
                            raise RuntimeError("Minimizer ended without writing a terminal marker")
                        dead_without_marker = True
                        continue
                    if stop_reason is not None and minimizer_thread is not None:
                        timed_out = True
                        break
                    if not pending_patches:
                        terminal_reason = "all-rejected"
                        break
                    if pending:
                        self._raise_if_timed_out(deadline)
                        raise_worker_failure()
                        service_round, key, testcase, sweep = heapq.heappop(pending)
                        if sweep is None:
                            sweep = ConcreteInputSweep(len(patches))
                            self.dispatched_count += 1
                            never_started -= 1
                            action = "dispatch"
                        else:
                            resumable -= 1
                            action = "resume"
                        inflight = True
                        self.logger.info(
                            f"[scheduler] [{action}] [seq {key[3]}] [id {testcase.id}] "
                            f"[service-round {service_round}] "
                            f"[score-patch-outcomes {-key[0]}] "
                            f"[score-patch-signatures {-key[1]}] [score-edges {-key[2]}] "
                            f"[pending {never_started}] [resumable {resumable}]")
                        self._test_testcase_quantum(
                            patches, testcase, sweep, pending_patches, deadline,
                            on_rejected=lambda patch, testcase=testcase:
                                record_rejection(patch, testcase))
                        if not pending_patches:
                            if self.capture_journal is not None:
                                skipped = [patches[index]
                                           for index in sweep.pending_indices()]
                                if skipped:
                                    self.capture_journal.skip(
                                        testcase.id, testcase.filename, skipped,
                                        "not-run-global-reject")
                            sweep.remaining = 0
                        if sweep.remaining:
                            resumable += 1
                            heapq.heappush(pending, (service_round + 1, key, testcase, sweep))
                            self.logger.info(
                                f"[scheduler] [yield] [seq {key[3]}] [id {testcase.id}] "
                                f"[service-round {service_round}] "
                                f"[remaining {sweep.remaining}] "
                                f"[pending {never_started}] [resumable {resumable}]")
                        else:
                            completed += 1
                        inflight = False
                        # Re-ingest committed rows and check producer/cutoff
                        # state before every next turn, including a resume.
                        continue
                    if terminal:
                        timed_out = stop_reason is not None
                        break
                    time.sleep(poll_interval)
            if not timed_out:
                self._raise_if_timed_out(deadline)
        except _VerifierTimeout:
            timed_out = True
        except BaseException:
            if self.capture_journal is not None:
                self.capture_journal.finish("error")
            raise

        if timed_out:
            terminal_reason = binradar_utils.WALL_TIME_REACHED
            self.mark_wall_time_reached()
        self.logger.info(
            f"[scheduler] [stop] [reason {terminal_reason}] [admitted {admitted}] "
            f"[dispatched {self.dispatched_count}] [completed {completed}] "
            f"[pending {never_started}] [resumable {resumable}] "
            f"[inflight {int(inflight)}]")
        for patch in patches:
            if patch in pending_patches:
                self._log_result(
                    patch, "rejected" if patch in self.security_rejected
                    else "verified", "")
        self._write_results()
        if self.capture_journal is not None:
            if terminal_reason == "all-rejected":
                for _, _, testcase, sweep in pending:
                    if sweep is not None:
                        skipped = [patches[index]
                                   for index in sweep.pending_indices()]
                        if skipped:
                            self.capture_journal.skip(
                                testcase.id, testcase.filename, skipped,
                                "not-run-global-reject")
            self.capture_journal.finish(terminal_reason)
        return timed_out
