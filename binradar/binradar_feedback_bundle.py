"""Versioned Taosc handoff reader: normalized SBSV plus ordered BRCH payloads.

No inferred visit labels or synthesized execution outcomes. ``iter_rows`` is
streaming; ``load_bundle`` builds a convenient index without loading raw states.
"""
from __future__ import annotations

import hashlib
import json
import re
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import sbsv
from .binradar_capture import read_capture_bytes
from .binradar_feedback_capture import (
    BINS, decode_ids, file_sha256, parse_id_ranges, unpack_branches, validate_branches,
)
from .binradar_taosc_predicates import (
    RUNTIME_MANIFEST_NAME,
    parse_cached_snapshots, load_runtime_predicates, evaluate_cached_predicate,
)

VERSION = 1
SCHEMAS = {
    "feedback": "[feedback] [version: int] [candidates: str] [metadata: str] [metadata-sha256: str] [bins: str] [semantics: str]",
    "input": "[input] [key: str] [domain: str] [file: str] [sha256: str] [baseline: str] [label: str] [mutation: str]",
    "trace": "[trace] [key: str] [input: str] [representative: int] [artifact: str] [outcome: str] [fault-valid: bool] [fault-source: str] [fault-addr: hex] [fault-image: str] [fault-offset: hex] [hits: int] [branches: str] [state: str] [state-sha256: str] [state-reason: str] [capture-id: int] [sidecar: str]",
    "observation": "[observation] [input: str] [trace: str] [members: str] [bin: str]",
    "coverage": "[coverage] [input: str] [status: str] [not-run: str] [unusable: str] [skipped: str]",
    "predicate": "[predicate] [id: int] [tid: int] [concrete: str] [concrete-counts: str] [mutation: str] [mutation-counts: str]",
    "excluded": "[excluded] [id: int] [reason: str] [concrete-counts: str] [mutation-counts: str]",
    "done": "[done] [inputs: int] [traces: int] [observations: int] [predicates: int] [excluded: int]",
}
_FIELDS = {name: re.findall(r"\[([\w-]+): (int|str|hex|bool)\]", schema)
           for name, schema in SCHEMAS.items()}
_TRACE_STOP_FIELDS = [("finding-stopped", "bool"), ("process-outcome", "str")]
_TRACE_STOP_SCHEMA = SCHEMAS["trace"] + " [finding-stopped: bool] [process-outcome: str]"
_TRACE_EXACT_FIELDS = [("fault-signal", "int"), ("fault-callee-image", "str"), ("fault-callee-offset", "hex")]
_TRACE_EXACT_SCHEMA = _TRACE_STOP_SCHEMA + "".join(f" [{key}: {kind}]" for key, kind in _TRACE_EXACT_FIELDS)
_CLASSES = {"ground-truth-equivalent", "subset", "superset", "mixed", "insufficient-evidence"}
_OBSERVATIONS = set(BINS) | {"ignored-other-fault", "unclassified", "unusable", "no-observation"}


def write_row(stream, name: str, **values) -> None:
    fields = _FIELDS[name]
    if name == "trace" and "finding-stopped" in values:
        fields = fields + _TRACE_STOP_FIELDS
        if "fault-signal" in values:
            fields = fields + _TRACE_EXACT_FIELDS
    if set(values) != {key for key, _ in fields}:
        raise ValueError(f"incorrect {name} feedback fields")
    parts = [f"[{name}]"]
    for key, kind in fields:
        value = values[key]
        if kind == "bool":
            if type(value) is not bool:
                raise ValueError(f"invalid feedback boolean {key}")
            value = str(value).lower()
        elif kind in ("int", "hex"):
            if type(value) is not int or (kind == "hex" and not 0 <= value <= 0xffffffffffffffff):
                raise ValueError(f"invalid feedback integer {key}")
            value = f"{value:x}" if kind == "hex" else str(value)
        elif not isinstance(value, str) or not value or re.search(r"[\[\]\r\n]", value):
            raise ValueError(f"unsafe feedback token {key}")
        parts.append(f"[{key} {value}]")
    stream.write(" ".join(parts) + "\n")


def iter_rows(path: str | Path) -> Iterator[tuple[str, dict]]:
    parser = sbsv.parser()
    for schema in SCHEMAS.values():
        parser.add_schema(schema)
    stop_parser = sbsv.parser()
    stop_parser.add_schema(_TRACE_STOP_SCHEMA)
    exact_parser = sbsv.parser()
    exact_parser.add_schema(_TRACE_EXACT_SCHEMA)
    counts = {"inputs": 0, "traces": 0, "observations": 0, "predicates": 0, "excluded": 0}
    plurals = {"input": "inputs", "trace": "traces", "observation": "observations",
               "predicate": "predicates", "excluded": "excluded"}
    header = done = False
    with open(path, encoding="utf-8") as source:
        for line in source:
            if not line.endswith("\n") or done:
                raise ValueError("incomplete or trailing feedback rows")
            match = re.match(r"\[([a-z-]+)\]", line)
            if match is None or match[1] not in SCHEMAS:
                raise ValueError("unknown feedback row")
            name = match[1]
            # The schema parser permits extras. The interchange contract does not.
            tokens = re.findall(r"\[([^\[\]]*)\]", line)
            keys = [token.split(" ", 1)[0] for token in tokens[1:]]
            fields = _FIELDS[name]
            row_parser = parser
            if name == "trace" and "fault-signal" in keys and "finding-stopped" not in keys:
                raise ValueError("exact mutation trace lacks finding-stop state")
            if name == "trace" and "finding-stopped" in keys:
                fields = fields + _TRACE_STOP_FIELDS
                row_parser = stop_parser
                if "fault-signal" in keys:
                    fields = fields + _TRACE_EXACT_FIELDS
                    row_parser = exact_parser
            if (keys != [key for key, _ in fields]
                    or re.sub(r"\[[^\[\]]*\]", "", line).strip()):
                raise ValueError("invalid/duplicate feedback fields")
            parsed = row_parser.parse_line_detached(line)
            if parsed is None:
                raise ValueError("malformed feedback row")
            row = dict(parsed.data)
            if not header:
                if (name != "feedback" or row["version"] != VERSION
                        or row["semantics"] != "observed"
                        or row["bins"] != ",".join(BINS)):
                    raise ValueError("unsupported feedback contract")
                header = True
            elif name == "feedback":
                raise ValueError("duplicate feedback header")
            if name in plurals:
                counts[plurals[name]] += 1
            if name == "done":
                if row != counts:
                    raise ValueError("feedback completion count mismatch")
                done = True
            yield name, row
    if not header or not done:
        raise ValueError("feedback bundle has no complete terminal record")


def _bundle_path(root: Path, relative: str) -> Path:
    """Resolve every target afresh beneath the loader's canonical root."""
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError("feedback path escapes bundle")
    resolved = (root / path).resolve()
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("feedback file unavailable or outside bundle")
    return resolved


def _counts(value: str) -> list[int]:
    if re.fullmatch(r"[0-9]+(?:,[0-9]+){5}", value) is None:
        raise ValueError("invalid feedback observation counters")
    return [int(item) for item in value.split(",")]


def observed_class(counts: list[int]) -> str:
    if counts[4] or counts[5] or not counts[1] or not (counts[2] or counts[3]):
        return "insufficient-evidence"
    return (("mixed" if counts[3] else "subset") if counts[0]
            else ("superset" if counts[3] else "ground-truth-equivalent"))


def _bitmap(bounds):
    """Pack half-open candidate-index intervals without enumerating members."""
    result = bytearray((bounds[-1] + 7) // 8 if bounds else 0)
    for offset in range(0, len(bounds), 2):
        start, stop = bounds[offset], bounds[offset + 1]
        first, last = start // 8, (stop - 1) // 8
        if first == last:
            result[first] |= ((1 << (stop - start)) - 1) << (start % 8)
        else:
            result[first] |= (0xff << (start % 8)) & 0xff
            result[first + 1:last] = b"\xff" * (last - first - 1)
            result[last] |= (1 << ((stop - 1) % 8 + 1)) - 1
    return bytes(result)


class _MemberSet:
    """Immutable packed membership; the integer mask is load-time scratch only."""
    __slots__ = ("_mask", "bitmap", "bounds", "data")

    def __init__(self, data, bitmap):
        self.data = data
        self.bitmap = bitmap
        self.bounds = None if bitmap else memoryview(data).cast("I")
        self._mask = None

    def __bool__(self):
        return bool(self.data)

    def contains(self, index):
        if index < 0:
            return False
        if self.bounds is None:
            return index // 8 < len(self.data) and bool(self.data[index // 8] & (1 << (index % 8)))
        return bool(bisect_right(self.bounds, index) & 1)

    def mask(self):
        if self._mask is None:
            self._mask = int.from_bytes(self.data if self.bitmap else _bitmap(self.bounds), "little")
        return self._mask


class _MemberPool:
    """Intern both original spellings and canonical sets within one bundle."""
    def __init__(self, ordered):
        self.positions = {patch: index for index, patch in enumerate(ordered)}
        self.texts = {}
        self.values = {}

    def intern(self, row, field):
        text = row[field]
        entry = self.texts.get(text)
        if entry is None:
            bounds = array("I")
            for start, end in parse_id_ranges(text):
                first, last = self.positions.get(start), self.positions.get(end)
                # Endpoint presence alone would accept a range spanning a hole.
                if first is None or last is None or last - first != end - start:
                    raise ValueError("feedback member outside candidate universe")
                if bounds and bounds[-1] == first:
                    bounds[-1] = last + 1
                else:
                    bounds.extend((first, last + 1))
            bitmap = bool(bounds) and (bounds[-1] + 7) // 8 < len(bounds) * bounds.itemsize
            data = _bitmap(bounds) if bitmap else bounds.tobytes()
            key = (bitmap, data)
            members = self.values.get(key)
            if members is None:
                members = self.values[key] = _MemberSet(data, bitmap)
            entry = self.texts[text] = (text, members)
        # Share equal strings too, without changing public row spellings.
        row[field] = entry[0]
        return entry[1]


class _BitCounts:
    """Bit-sliced counters: each integer plane holds one bit for every candidate."""
    def __init__(self):
        self.bins = [[] for _ in BINS]

    def add(self, bin_index, members):
        planes = self.bins[bin_index]
        bit = 0
        carry = members
        while carry:
            if bit == len(planes):
                planes.append(carry)
                break
            previous = planes[bit]
            planes[bit] ^= carry
            carry &= previous
            bit += 1

    def validate(self, ordered, bundle, domain):
        width = (len(ordered) + 7) // 8
        bins = [[(1 << bit, plane.to_bytes(width, "little"))
                 for bit, plane in enumerate(planes) if plane]
                for planes in self.bins]
        for index, patch in enumerate(ordered):
            byte, mask = index // 8, 1 << (index % 8)
            actual = [sum(weight for weight, bits in planes if bits[byte] & mask)
                      for planes in bins]
            row = bundle.predicates.get(patch) or bundle.excluded[patch]
            if _counts(row[domain + "-counts"]) != actual:
                raise ValueError("feedback summary disagrees with observations")


@dataclass
class FeedbackBundle:
    root: Path
    metadata: dict
    selected: set[int]
    inputs: dict[str, dict] = field(default_factory=dict)
    traces: dict[str, dict] = field(default_factory=dict)
    observations: list[dict] = field(default_factory=list)
    coverage: dict[str, dict] = field(default_factory=dict)
    predicates: dict[int, dict] = field(default_factory=dict)
    excluded: dict[int, dict] = field(default_factory=dict)
    _member_sets: dict[str, tuple[str, _MemberSet]] = field(default_factory=dict, repr=False)
    _candidate_ids: array = field(default_factory=lambda: array("I"), repr=False)
    _runtime: tuple[str, dict] | None = field(default=None, init=False, repr=False, compare=False)

    def observations_for(self, predicate_id: int) -> Iterator[dict]:
        """Yield this candidate's evidence in file order, without ID expansion.

        Includes ignored/unusable observations and globally excluded candidates;
        callers collecting counter contributions should filter by BINS.
        """
        if predicate_id not in self.selected:
            raise ValueError("predicate outside feedback scope")
        index = bisect_left(self._candidate_ids, predicate_id)
        for row in self.observations:
            if self._member_sets[row["members"]][1].contains(index):
                yield row

    def states(self, trace_key: str):
        trace = self.traces[trace_key]
        if trace["state-reason"] != "none" or trace["state"] == "none":
            raise ValueError("feedback trace has no complete state capture")
        path = _bundle_path(self.root, trace["state"])
        raw = read_capture_bytes(path)
        if hashlib.sha256(raw).hexdigest() != trace["state-sha256"]:
            raise ValueError("feedback state checksum mismatch")
        from .binradar_taosc_predicates import load_runtime_observation
        from .observation_plan import load_observation_binding
        binding = load_runtime_observation(self.root / RUNTIME_MANIFEST_NAME)
        if (binding != self.metadata.get("state", {}).get("observation")
                or binding != load_observation_binding(self.root)):
            raise ValueError("feedback observation plan binding mismatch")
        snapshots, error = parse_cached_snapshots(
            raw, expected_observation_count=binding["count"],
            expected_observation_plan_crc32=binding["plan_crc32"])
        branches = unpack_branches(trace["hits"], trace["branches"])
        if (error is not None or branches is None
                or [state.branch for state in snapshots] != branches
                or any(state.patch_id != trace["capture-id"] for state in snapshots)):
            raise ValueError(f"feedback state/vector/id mismatch: {error or trace_key}")
        return snapshots

    def evaluate(self, predicate_id: int, trace_key: str) -> list[int]:
        """Offline guard values only, never a new execution outcome."""
        if predicate_id not in self.selected:
            raise ValueError("predicate outside feedback scope")
        manifest = _bundle_path(self.root, RUNTIME_MANIFEST_NAME)
        expected = self.metadata.get("files", {}).get(RUNTIME_MANIFEST_NAME)
        if expected is None or file_sha256(manifest) != expected:
            raise ValueError("feedback descriptor manifest checksum mismatch")
        # Reauthenticate the file on every lookup, but parse a given table once.
        if self._runtime is None or self._runtime[0] != expected:
            _, predicates = load_runtime_predicates(manifest)
            self._runtime = (expected, predicates)
        else:
            predicates = self._runtime[1]
        if predicate_id not in predicates:
            raise ValueError("feedback predicate has no supported descriptor")
        return evaluate_cached_predicate(predicates[predicate_id], self.states(trace_key))


def load_bundle(path: str | Path) -> FeedbackBundle:
    path = Path(path)
    if path.is_dir():
        path = path / "feedback.sbsv"
    path = path.parent.resolve() / path.name
    rows = iter_rows(path)
    _, header = next(rows)
    metadata_path = _bundle_path(path.parent, header["metadata"])
    if file_sha256(metadata_path) != header["metadata-sha256"]:
        raise ValueError("feedback metadata checksum mismatch")
    metadata = json.loads(metadata_path.read_text())
    if not isinstance(metadata, dict) or metadata.get("version") != VERSION:
        raise ValueError("unsupported feedback metadata")
    for relative, digest in metadata["files"].items():
        if file_sha256(_bundle_path(path.parent, relative)) != digest:
            raise ValueError("feedback artifact checksum mismatch")
    selected = set(decode_ids(header["candidates"]))
    ordered = array("I", sorted(selected))
    pool = _MemberPool(ordered)
    bundle = FeedbackBundle(path.parent, metadata, selected,
                            _member_sets=pool.texts, _candidate_ids=ordered)

    for name, row in rows:
        if name == "input":
            if row["key"] in bundle.inputs or row["domain"] not in ("concrete", "mutation"):
                raise ValueError("invalid/duplicate feedback input")
            bundle.inputs[row["key"]] = row
        elif name == "trace":
            if row["key"] in bundle.traces or row["input"] not in bundle.inputs:
                raise ValueError("invalid/duplicate feedback trace")
            validate_branches(row["hits"], row["branches"], captured=row["state"] != "none")
            if row["outcome"] not in ("normal", "crash", "timeout", "unusable"):
                raise ValueError("invalid feedback outcome")
            if row["outcome"] != "crash" and row["fault-valid"]:
                raise ValueError("normal feedback trace carries a fault")
            domain = bundle.inputs[row["input"]]["domain"]
            policy = metadata["oracles"]["mutation_policy"] if domain == "mutation" else None
            current_mutation = policy in ("coverage-v8", "coverage-v9")
            if (policy == "coverage-v9") != ("fault-signal" in row):
                raise ValueError("mutation trace fault identity does not match policy")
            if policy == "coverage-v9":
                from .binradar_verifier import decode_snapshot_fault_reference
                ref = decode_snapshot_fault_reference({
                    "version": 4, "valid": row["fault-valid"], "source": row["fault-source"],
                    "address": row["fault-addr"], "image": row["fault-image"],
                    "image-offset": row["fault-offset"], "signal": row["fault-signal"],
                    "callee-image": row["fault-callee-image"], "callee-offset": row["fault-callee-offset"]})
                if (ref is not None) != (row["outcome"] == "crash"):
                    raise ValueError("mutation trace has inconsistent crash identity")
            if current_mutation and "finding-stopped" not in row:
                raise ValueError("current mutation trace lacks explicit finding-stop state")
            if "finding-stopped" in row:
                finding = (row["outcome"] == "crash" and row["fault-valid"]
                           and row["fault-source"] in ("provenance-access", "syscall-request"))
                if (row["process-outcome"] not in ("normal", "crash", "unknown")
                        or (row["finding-stopped"] and (not finding or row["process-outcome"] != "unknown"))
                        or (current_mutation and row["finding-stopped"] != finding)
                        or (row["process-outcome"] == "normal" and row["outcome"] != "normal")
                        or (row["process-outcome"] == "crash" and row["outcome"] != "crash")):
                    raise ValueError("inconsistent feedback finding-stop/process outcome")
            if (row["state"] == "none") != (row["state-reason"] != "none"):
                raise ValueError("inconsistent feedback state availability")
            bundle.traces[row["key"]] = row
        elif name == "observation":
            trace = bundle.traces.get(row["trace"])
            members = pool.intern(row, "members")
            representative = pool.positions.get(trace["representative"]) if trace else None
            if (trace is None or trace["input"] != row["input"] or not members
                    or row["bin"] not in _OBSERVATIONS
                    or (trace["representative"] and
                        (representative is None or not members.contains(representative)))):
                raise ValueError("invalid feedback observation join")
            bundle.observations.append(row)
        elif name == "coverage":
            if row["input"] not in bundle.inputs or row["input"] in bundle.coverage:
                raise ValueError("invalid/duplicate feedback input coverage")
            if row["status"] not in ("complete", "partial", "unavailable"):
                raise ValueError("invalid feedback coverage status")
            covered = 0
            for key in ("not-run", "unusable", "skipped"):
                members = pool.intern(row, key).mask()
                if covered & members:
                    raise ValueError("overlapping feedback coverage groups")
                covered |= members
            bundle.coverage[row["input"]] = row
        elif name in ("predicate", "excluded"):
            patch = row["id"]
            if patch not in selected or patch in bundle.predicates or patch in bundle.excluded:
                raise ValueError("invalid/duplicate feedback candidate")
            concrete, mutation = _counts(row["concrete-counts"]), _counts(row["mutation-counts"])
            if name == "predicate":
                if (row["tid"] < 1 or any(concrete[4:]) or any(mutation[4:])
                        or any(row[key] not in _CLASSES for key in ("concrete", "mutation"))
                        or row["concrete"] != observed_class(concrete)
                        or row["mutation"] != observed_class(mutation)):
                    raise ValueError("invalid feedback predicate classification")
                bundle.predicates[patch] = row
            else:
                bundle.excluded[patch] = row
    if set(bundle.coverage) != set(bundle.inputs):
        raise ValueError("feedback input coverage missing")
    if set(bundle.predicates) | set(bundle.excluded) != selected:
        raise ValueError("feedback candidate coverage missing")
    input_hashes = {}
    for item in bundle.inputs.values():
        if item["file"] != "none":
            relative = item["file"]
            if relative not in input_hashes:
                input_hashes[relative] = file_sha256(_bundle_path(bundle.root, relative))
            if input_hashes[relative] != item["sha256"]:
                raise ValueError("feedback input checksum mismatch")
        elif item["sha256"] != "none":
            raise ValueError("missing feedback input carries checksum")
        baseline = item["baseline"]
        if baseline != "none" and (baseline not in bundle.traces
                                   or bundle.traces[baseline]["input"] != item["key"]
                                   or bundle.traces[baseline]["representative"] != 0):
            raise ValueError("feedback baseline join mismatch")
    observations = {key: [] for key in bundle.inputs}
    universe = (1 << len(ordered)) - 1
    counts = {domain: _BitCounts() for domain in ("concrete", "mutation")}
    for row in bundle.observations:
        observations[row["input"]].append(row)
    for key, item in bundle.inputs.items():
        observed = usable = 0
        for row in observations[key]:
            members = pool.texts[row["members"]][1].mask()
            if observed & members:
                raise ValueError("duplicate candidate/input feedback observation")
            observed |= members
            if row["bin"] in BINS:
                usable |= members
                counts[item["domain"]].add(BINS.index(row["bin"]), members)
        coverage = bundle.coverage[key]
        missing, unusable, skipped = [pool.texts[coverage[field]][1].mask()
                                      for field in ("not-run", "unusable", "skipped")]
        expected_status = ("complete" if not (missing or unusable or skipped) else
                           "partial" if observed else "unavailable")
        if (observed & (missing | skipped) or usable & unusable
                or (observed | missing | skipped) != universe
                or (usable | unusable) != observed
                or coverage["status"] != expected_status):
            raise ValueError("feedback coverage disagrees with observations")
    for domain, counter in counts.items():
        counter.validate(ordered, bundle, domain)
    for members in pool.values.values():
        members._mask = None
    return bundle
