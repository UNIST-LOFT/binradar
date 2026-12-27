"""Single-writer concrete feedback journals and lossless ordered BRCH storage.

Baseline and verifier own separate per-input journals. Only complete records
reference atomically published, content-addressed states; a torn final journal
line never becomes evidence. Raw state never lives in suspended input sweeps.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
from bisect import bisect_left
from collections.abc import Mapping, Sequence

import sbsv

from .branch_runs import BranchRuns
from .binradar_taosc_predicates import (
    CachedSnapshot, CACHED_SNAPSHOT_HEADER, CACHED_SNAPSHOT_MAGIC,
    CACHED_SNAPSHOT_VERSION, CACHED_SNAPSHOT_FLAG_CWE805, CACHED_SNAPSHOT_FLAG_HAS_OBS,
    RUNTIME_MANIFEST_NAME, load_runtime_observation,
    CACHED_SNAPSHOT_MAX_STACK_SIZE, CACHED_SNAPSHOT_REGS,
)

VERSION = 1
BINS = ("crash-fail", "crash-pass", "no-crash-pass-same-br",
        "no-crash-confidence-diff-br", "no-crash-fail", "patch-crashed")
_TOKEN = re.compile(r"[A-Za-z0-9_.:-]+\Z")
_ID_RANGE = re.compile(r"([1-9][0-9]{0,9})(?:-([1-9][0-9]{0,9}))?(?:,|\Z)")
_DIGEST = re.compile(r"[0-9a-f]{64}")
# Neither two-bit branch in a hex digit may be 3.
_BRANCH_DIGITS = re.compile(r"[01245689a]+")
_MAX_LINE_BYTES = 64 * 1024 * 1024
_FIELDS = {
    "input": dict(case=int, file=str, sha256=str),
    "skip": dict(members=str, reason=str),
    "trace": dict(key=str, representative=int, members=str, artifact=str,
                  artifact_name=str, hits=int, branches=str, state_sha256=str,
                  capture_id=int, state_reason=str, observation=str, outcome=str,
                  oracle=str, fault_valid=bool, fault_addr=int, fault_source=str,
                  raw_fault_addr=int, fault_image=str, fault_offset=int),
}
_PARSER = sbsv.parser(ignore_unknown=False)
for _kind, _fields in _FIELDS.items():
    _PARSER.add_schema(f"[{_kind}]" + "".join(
        f" [{key}: {kind.__name__}]" for key, kind in _fields.items()))


def file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def encode_ids(ids) -> str:
    ordered = sorted(ids)
    if any(type(value) is not int or value < 1 for value in ordered):
        raise ValueError("feedback members must be positive integer ids")
    parts = []
    start = previous = None
    for value in ordered:
        if previous is not None and value == previous:
            raise ValueError("duplicate feedback member")
        if previous is not None and value == previous + 1:
            previous = value
            continue
        if previous is not None:
            parts.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = value
    if previous is not None:
        parts.append(str(start) if start == previous else f"{start}-{previous}")
    return ",".join(parts) or "none"


def _id_ranges(text: str, *, canonical: bool = False):
    if text == "none":
        return
    if not text or text.endswith(","):
        raise ValueError("invalid feedback member range")
    previous = pos = 0
    while pos < len(text):
        part = _ID_RANGE.match(text, pos)
        if part is None:
            raise ValueError("invalid feedback member range")
        start = int(part[1])
        end = int(part[2]) if part[2] else start
        if start <= previous or end < start or end > 0xffffffff:
            raise ValueError("unordered feedback member range")
        if canonical and ((part[2] and end == start) or (previous and start == previous + 1)):
            raise ValueError("noncanonical feedback member range")
        yield start, end
        previous, pos = end, part.end()


def parse_id_ranges(text: str) -> list[tuple[int, int]]:
    """Validate sorted inclusive ranges without expanding their members."""
    return list(_id_ranges(text))


def decode_ids(text: str, *, universe: set[int] | None = None) -> list[int]:
    result = []
    for start, end in _id_ranges(text):
        # A corrupt range must not allocate gigabytes before membership checks.
        if universe is None and end - start > 1_000_000:
            raise ValueError("feedback range requires a candidate universe")
        if universe is not None and end - start + 1 > len(universe):
            raise ValueError("feedback range exceeds candidate universe")
        for value in range(start, end + 1):
            if universe is not None and value not in universe:
                raise ValueError("feedback member outside candidate universe")
            result.append(value)
    return result


def pack_branches(branches: Sequence[int] | None, *, captured: bool = False) -> tuple[int, str]:
    if branches is None:
        return -1, "none"
    # Complete BRCH still carries one state per hit. Keep its dense two-bit
    # format for offline evaluators; uncaptured runs can be arbitrarily long.
    if not captured and isinstance(branches, BranchRuns):
        return len(branches), "rle:" + branches.encode()
    packed = bytearray((len(branches) + 3) // 4)
    for index, branch in enumerate(branches):
        if type(branch) is not int or branch not in (0, 1, 2):
            raise ValueError("invalid feedback branch")
        packed[index // 4] |= branch << (2 * (index % 4))
    return len(branches), packed.hex() or "none"


def validate_branches(hits: int, packed: str, *, captured: bool = False) -> BranchRuns | None:
    """Validate either encoding without expanding hits; retain decoded runs if present."""
    if type(hits) is not int or hits < -1:
        raise ValueError("invalid feedback hit count")
    if packed.startswith("rle:"):
        runs = BranchRuns.decode(packed[4:])
        if captured or len(runs) != hits:
            raise ValueError("invalid feedback branch runs for capture or hit count")
        return runs
    if hits <= 0:
        if packed != "none":
            raise ValueError("empty feedback vector has bytes")
        return
    if len(packed) != 2 * ((hits + 3) // 4):
        raise ValueError("invalid packed feedback vector length")
    if _BRANCH_DIGITS.fullmatch(packed) is None:
        raise ValueError("invalid packed feedback branch")
    if hits % 4 and int(packed[-2:], 16) >> (2 * (hits % 4)):
        raise ValueError("nonzero feedback vector padding")


def unpack_branches(hits: int, packed: str) -> Sequence[int] | None:
    runs = validate_branches(hits, packed)
    if runs is not None:
        return runs
    if hits <= 0:
        return None if hits == -1 else []
    raw = bytes.fromhex(packed)
    return [(raw[i // 4] >> (2 * (i % 4))) & 3 for i in range(hits)]


def _atomic_json(path: Path, value) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".part-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def concrete_result(probe) -> dict:
    outcome = {"ok": "normal", "crash": "crash", "timeout": "timeout"}.get(
        probe.exit_info if probe is not None else None, "unusable")
    fault = probe.concrete_fault_addr if probe is not None else None
    return {
        "outcome": outcome,
        "oracle": getattr(probe, "concrete_oracle", None) or "unavailable",
        "fault_valid": fault is not None,
        "fault_addr": fault if fault is not None else 0,
        "fault_source": getattr(probe, "concrete_fault_source", "unavailable")
                        if fault is not None else "unavailable",
        "raw_fault_addr": getattr(probe, "raw_fault_addr", 0) if probe is not None else 0,
        "fault_image": "none", "fault_offset": 0,
    }


def write_mutation_context(run_dir: str, *, workdir: str, artifact: str,
                           candidates: Sequence[int], input_file: str,
                           configuration_file: str = "binradar.env") -> None:
    """Pin the actual tracer target before its mutation phase starts."""
    root = Path(run_dir) / "feedback-capture"
    root.mkdir(parents=True, exist_ok=True)
    from .observation_plan import load_observation_binding
    binding = load_observation_binding(Path(workdir))
    if load_runtime_observation(Path(workdir) / RUNTIME_MANIFEST_NAME) != binding:
        raise ValueError("mutation capture observation plan mismatch")
    from .binradar_verifier import MEMCHECK_POLICY
    context = {"version": VERSION, "memcheck_policy": MEMCHECK_POLICY,
               "observation": binding, "candidates": encode_ids(candidates),
               "artifact": file_sha256(artifact), "artifact_name": Path(artifact).name,
               "input_sha256": file_sha256(input_file)}
    for name in (RUNTIME_MANIFEST_NAME, configuration_file):
        path = Path(workdir) / name
        context[name] = file_sha256(path) if path.is_file() else None
    _atomic_json(root / "mutation.json", context)


def _quoted_name(name: str) -> str:
    if not name or name in (".", "..") or "/" in name or "\0" in name:
        raise ValueError("invalid feedback basename")
    return f'"{name}"' if _TOKEN.fullmatch(name) else sbsv.escape_str(name, quote=True)


def _input_line(case: int, name: str, digest: str) -> str:
    return f"[input] [case {case}] [file {_quoted_name(name)}] [sha256 {digest}]\n"


def _skip_line(members: str, reason: str) -> str:
    return f"[skip] [members {members}] [reason {reason}]\n"


def _trace_line(row: Mapping, quoted_artifact: str) -> str:
    if (not _TOKEN.fullmatch(row['oracle']) or not _TOKEN.fullmatch(row['fault_source'])
            or row['fault_image'] != 'none' or row['fault_offset'] != 0
            or type(row['fault_addr']) is not int or type(row['raw_fault_addr']) is not int
            or not 0 <= row['fault_addr'] < 1 << 64 or not 0 <= row['raw_fault_addr'] < 1 << 64):
        raise ValueError("invalid concrete feedback fault fields")
    valid = "true" if row["fault_valid"] else "false"
    return (f"[trace] [key {row['key']}] [representative {row['representative']}] "
            f"[members {row['members']}] [artifact {row['artifact']}] "
            f"[artifact_name {quoted_artifact}] [hits {row['hits']}] [branches {row['branches']}] "
            f"[state_sha256 {row['state_sha256']}] [capture_id {row['capture_id']}] "
            f"[state_reason {row['state_reason']}] [observation {row['observation']}] "
            f"[outcome {row['outcome']}] [oracle {row['oracle']}] [fault_valid {valid}] "
            f"[fault_addr {row['fault_addr']}] [fault_source {row['fault_source']}] "
            f"[raw_fault_addr {row['raw_fault_addr']}] [fault_image none] [fault_offset 0]\n")


class CaptureJournal:
    """One producer's append-only observations, bounded to one group in memory."""

    def __init__(self, run_dir: str, channel: str, *, workdir: str,
                 candidates: Sequence[int], context: Mapping | None = None):
        if channel not in ("baseline", "verifier"):
            raise ValueError("invalid feedback capture channel")
        self.run_dir = Path(run_dir)
        self.root = self.run_dir / "feedback-capture"
        self.directory = self.root / channel
        self.channel = channel
        self.candidates = set(candidates)
        candidate_ranges = encode_ids(candidates)
        self._inputs: dict[int, str] = {}
        self._sequences: dict[int, int] = {}
        self._artifacts: dict[str, tuple[str, str]] = {}
        self._finished = False
        self.root.mkdir(parents=True, exist_ok=True)
        if self.directory.exists():
            shutil.rmtree(self.directory)
        self.directory.mkdir()
        (self.root / "states").mkdir(exist_ok=True)
        work = Path(workdir)
        from .observation_plan import load_observation_binding
        self.observation = load_observation_binding(work)
        if (work / RUNTIME_MANIFEST_NAME).is_file() and load_runtime_observation(work / RUNTIME_MANIFEST_NAME) != self.observation:
            raise ValueError("feedback capture observation plan mismatch")
        context = dict(context or {})
        if "observation" in context and context["observation"] != self.observation:
            raise ValueError("feedback context observation plan mismatch")
        context["observation"] = self.observation
        header = {"version": VERSION, "channel": channel,
                  "candidates": candidate_ranges, "context": dict(context or {})}
        for name in (RUNTIME_MANIFEST_NAME, "binradar.env"):
            path = work / name
            header[name] = file_sha256(path) if path.is_file() else None
        _atomic_json(self.directory / "header.json", header)

    def _append(self, case: int, line: str) -> None:
        if self._finished:
            raise RuntimeError("feedback journal already finalized")
        data = line.encode("utf-8")
        if len(data) > _MAX_LINE_BYTES:
            raise ValueError("feedback journal row too long")
        with (self.directory / f"{case}.sbsv").open("ab") as stream:
            stream.write(data)

    def start(self, case: int, filename: str) -> None:
        if type(case) is not int or case < 0:
            raise ValueError("invalid feedback testcase id")
        existing = self._inputs.get(case)
        if existing is not None:
            if existing != filename:
                raise ValueError("feedback testcase id changed filename")
            return
        if not filename or Path(filename).name != filename or filename in (".", ".."):
            raise ValueError("feedback testcase must be a minimized basename")
        digest = file_sha256(self.run_dir / "minimized" / filename)
        self._append(case, _input_line(case, filename, digest))
        self._inputs[case] = filename
        self._sequences[case] = 0

    def _states(self, snapshots: Sequence[CachedSnapshot], branches) -> tuple[str, int]:
        if branches is None or len(snapshots) != len(branches):
            raise ValueError("feedback capture/vector length mismatch")
        fd, temporary = tempfile.mkstemp(prefix=".part-", dir=self.root / "states")
        digest = hashlib.sha256()
        capture_id = -1
        family = None
        stack_size = 0
        try:
            with os.fdopen(fd, "wb") as stream:
                def emit(data):
                    stream.write(data)
                    digest.update(data)
                for state, branch in zip(snapshots, branches, strict=True):
                    if state.branch != branch or state.branch not in (0, 1, 2):
                        raise ValueError("feedback capture/vector branch mismatch")
                    if capture_id == -1:
                        capture_id = state.patch_id
                        family = state.is_CWE805
                        stack_size = len(state.stack)
                    if state.patch_id != capture_id or state.is_CWE805 != family:
                        raise ValueError("feedback capture id/family changed")
                    if len(state.registers) != 16 or len(state.stack) != stack_size \
                            or stack_size > CACHED_SNAPSHOT_MAX_STACK_SIZE:
                        raise ValueError("invalid feedback register/stack capture")
                    if state.is_CWE805 and len(state.clamps) != 256:
                        raise ValueError("feedback CWE805 capture needs all clamps")
                    count = len(state.observation_values)
                    if (count != self.observation["count"]
                            or state.observation_plan_crc32 != self.observation["plan_crc32"]
                            or len(state.observation_status) != count
                            or any(type(code) is not int or code not in range(5) for code in state.observation_status)
                            or any(type(value) is not int or not 0 <= value < (1 << 64) for value in state.observation_values)
                            or any(code != 0 and value != 0 for code, value in zip(state.observation_status, state.observation_values))):
                        raise ValueError("invalid feedback observation capture")
                    emit(CACHED_SNAPSHOT_HEADER.pack(
                        CACHED_SNAPSHOT_MAGIC, CACHED_SNAPSHOT_VERSION,
                        state.patch_id, state.branch, stack_size,
                        (CACHED_SNAPSHOT_FLAG_CWE805 if state.is_CWE805 else 0)
                        | (CACHED_SNAPSHOT_FLAG_HAS_OBS if count else 0),
                        count, state.observation_plan_crc32))
                    if state.is_CWE805:
                        nonzero = [(index, begin, end)
                                   for index, (begin, end) in enumerate(state.clamps)
                                   if begin or end]
                        emit(struct.pack("<I", len(nonzero)))
                        for entry in nonzero:
                            emit(struct.pack("<IQQ", *entry))
                    emit(CACHED_SNAPSHOT_REGS.pack(*state.registers))
                    emit(state.stack)
                    emit(bytes(state.observation_status) + bytes((-count) % 8))
                    emit(struct.pack("<" + "Q" * count, *state.observation_values))
                stream.flush()
                os.fsync(stream.fileno())
            hexdigest = digest.hexdigest()
            os.replace(temporary, self.root / "states" / f"{hexdigest}.brch")
            return hexdigest, capture_id
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def record(self, case: int, filename: str, *, representative: int,
               members: Sequence[int], probe, branches: Sequence[int] | None,
               artifact: str, snapshots: Sequence[CachedSnapshot] | None = None,
               state_reason: str | None = None, observation: str = "unobserved") -> str:
        self.start(case, filename)
        if state_reason is None:
            state_reason = "none" if snapshots is not None else "not-captured"
        if type(representative) is not int or representative < 0:
            raise ValueError("invalid feedback representative")
        if not set(members) <= self.candidates:
            raise ValueError("feedback group outside candidate universe")
        member_ranges = encode_ids(members)
        if not _TOKEN.fullmatch(state_reason) or not _TOKEN.fullmatch(observation):
            raise ValueError("invalid feedback observation/reason token")
        if (snapshots is not None) != (state_reason == "none"):
            raise ValueError("inconsistent feedback capture availability")
        hits, vector = pack_branches(branches, captured=snapshots is not None)
        state_hash, capture_id = (self._states(snapshots, branches)
                                 if snapshots is not None else ("none", -1))
        artifact = os.path.realpath(artifact)
        if artifact not in self._artifacts:
            self._artifacts[artifact] = file_sha256(artifact), _quoted_name(Path(artifact).name)
        artifact_hash, quoted_name = self._artifacts[artifact]
        sequence = self._sequences[case] + 1
        key = f"c{case}-{self.channel[0]}{sequence}"
        record = concrete_result(probe)
        record.update(key=key, representative=representative, members=member_ranges,
                      artifact=artifact_hash, hits=hits, branches=vector,
                      state_sha256=state_hash, capture_id=capture_id,
                      state_reason=state_reason, observation=observation)
        self._append(case, _trace_line(record, quoted_name))
        self._sequences[case] = sequence
        return key

    def skip(self, case: int, filename: str, members: Sequence[int], reason: str) -> None:
        if not members:
            return
        self.start(case, filename)
        if not set(members) <= self.candidates or not _TOKEN.fullmatch(reason):
            raise ValueError("invalid feedback skipped group")
        self._append(case, _skip_line(encode_ids(members), reason))

    def finish(self, reason: str) -> None:
        if not _TOKEN.fullmatch(reason):
            raise ValueError("invalid feedback terminal reason")
        _atomic_json(self.directory / "terminal.json", {"reason": reason})
        self._finished = True


def read_header(run_dir: str | Path, channel: str) -> dict | None:
    path = Path(run_dir) / "feedback-capture" / channel / "header.json"
    if not path.exists():
        return None
    value = json.loads(path.read_text())
    if (not isinstance(value, dict) or value.get("version") != VERSION
            or value.get("channel") != channel or not isinstance(value.get("context"), dict)):
        raise ValueError("invalid feedback capture header")
    return value


def _legacy_record(pairs):
    row = dict(pairs)
    kind = row.get("kind")
    fields = _FIELDS.get(kind) if isinstance(kind, str) else None
    if (not fields or len(row) != len(pairs) or len(row) != len(fields) + 1
            or any(type(row.get(key)) is not kind for key, kind in fields.items())):
        raise ValueError("invalid or duplicate feedback capture fields")
    return row


def _claim_members(row: Mapping, bounds: list[int]) -> None:
    # Sorted, disjoint inclusive intervals. Merge neighbours as they arrive:
    # even a long run of historical singleton skips only needs two endpoints.
    representative = row.get("representative")
    included = representative is None or row["members"] == "none"
    for start, end in _id_ranges(row["members"], canonical=True):
        if not included and start <= representative <= end:
            included = True
        pos = bisect_left(bounds, start)
        if pos % 2 or (pos < len(bounds) and bounds[pos] <= end):
            raise ValueError("duplicate concrete feedback candidate observation")
        left = pos and bounds[pos - 1] + 1 == start
        right = pos < len(bounds) and bounds[pos] == end + 1
        if left and right:
            del bounds[pos - 1:pos + 1]
        elif left:
            bounds[pos - 1] = end
        elif right:
            bounds[pos] = start
        else:
            bounds[pos:pos] = start, end
    if not included:
        raise ValueError("feedback representative outside observed group")


def _check_trace(row: Mapping, expected_key: str) -> None:
    captured = row["state_sha256"] != "none"
    if (row["key"] != expected_key or row["representative"] < 0
            or not _DIGEST.fullmatch(row["artifact"])
            or row["outcome"] not in ("normal", "crash", "timeout", "unusable")
            or not _TOKEN.fullmatch(row["state_reason"]) or not _TOKEN.fullmatch(row["observation"])
            or captured != (row["state_reason"] == "none")
            or captured and (not _DIGEST.fullmatch(row["state_sha256"]) or row["hits"] < 0)):
        raise ValueError("invalid or duplicate feedback capture trace")
    if captured and row["hits"]:
        if not 0 <= row["capture_id"] <= 0xffffffff:
            raise ValueError("invalid feedback capture id")
    elif row["capture_id"] != -1:
        raise ValueError("unexpected feedback capture id")
    validate_branches(row["hits"], row["branches"], captured=captured)


def read_case(run_dir: str | Path, channel: str, case: int):
    """Stream committed groups. Only an absent SBSV journal permits legacy JSONL."""
    if channel not in ("baseline", "verifier") or type(case) is not int or case < 0:
        raise ValueError("invalid feedback journal identity")
    path = Path(run_dir) / "feedback-capture" / channel / f"{case}.sbsv"
    legacy = False
    try:
        stream = path.open("rb")
    except FileNotFoundError:
        if path.is_symlink():
            raise
        try:
            stream = path.with_suffix(".jsonl").open("rb")
        except FileNotFoundError:
            return
        legacy = True
    sequence = 0
    bounds = []
    with stream:
        for number, raw in enumerate(iter(lambda: stream.readline(_MAX_LINE_BYTES + 1), b""), 1):
            if len(raw) > _MAX_LINE_BYTES:
                raise ValueError("feedback journal row too long")
            if not raw.endswith(b"\n"):
                break  # Do not decode a torn UTF-8 character or a partial record.
            if legacy:
                row = json.loads(raw, object_pairs_hook=_legacy_record)
                if not isinstance(row, dict):
                    raise ValueError("invalid feedback capture record")
                kind = row["kind"]
            else:
                line = raw.decode("utf-8")
                row = _PARSER.parse_line_detached(line, number)
                if row is None:
                    raise ValueError("invalid feedback capture record")
                kind = row.schema_name
                row["kind"] = kind
            if (number == 1) != (kind == "input"):
                raise ValueError("missing or duplicate feedback input")
            if kind == "input":
                if row["case"] != case or not _DIGEST.fullmatch(row["sha256"]):
                    raise ValueError("invalid feedback input identity")
                canonical = _input_line(case, row["file"], row["sha256"])
            elif kind == "skip":
                if row["members"] == "none" or not _TOKEN.fullmatch(row["reason"]):
                    raise ValueError("invalid feedback skipped group")
                canonical = _skip_line(row["members"], row["reason"])
            else:
                sequence += 1
                _check_trace(row, f"c{case}-{channel[0]}{sequence}")
                canonical = _trace_line(row, _quoted_name(row["artifact_name"]))
            # SBSV normally ignores surplus fields and unbracketed text. Exact
            # re-encoding also rejects duplicate keys and noncanonical scalars.
            if not legacy and canonical != line:
                raise ValueError("noncanonical or duplicate feedback capture fields")
            if kind != "input":
                _claim_members(row, bounds)
            yield row
