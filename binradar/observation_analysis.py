"""Bounded observation planning from schema-2 semantic traces.

Incomplete captures fail closed; explicit unknown effects invalidate only the
origins they reach. Every emitted slot retains fully explained evidence.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import json
import re
from time import monotonic
from typing import Callable

from .observation_plan import rsp_scalar_offset


_REGS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
_WIDTHS = (8, 4, 2, 1)
_MAX_EVENTS = 2_000_000
_MAX_SNAPSHOT_BRANCHES = 1024
_MAX_OBJECTS = 65536
_MAX_CONFIGURED_LIMIT = 2_147_483_647
_MAX_BYTES = 16 * 1024 * 1024
_MAX_SNAPSHOT_PAYLOADS = 4096
_TRACE_HEADER_FIELDS = {"kind", "schema_version", "architecture", "excluded_global_ranges",
                        "capture_mode"}
_MAX_SEGMENTS = 65536
_MAX_SNAPSHOT_SEGMENTS = 4096
_MAX_SPARSE_REGIONS = _MAX_OBJECTS + 2
_MAX_RETAINED_SPARSE_REGIONS = _MAX_SPARSE_REGIONS * 16
# One-byte live allocations fit the byte budget; retired metadata is bounded
# by the native quarantine, not the historical 2048-allocation high-water mark.
_MAX_REGIONS = _MAX_BYTES + 2048 + 2
_MAX_WORK = 65536
_MAX_CANDIDATES = 8192
_MAX_SEARCH = 8192
_MAX_POINTER_CELLS = 256
_MAX_UNRESOLVED = 1024
_MAX_SHADOW_DIAGNOSTICS = 32
_CHECKPOINT_INTERVAL = 2.0
_ROLE = {"direct_fault": 0, "control_dep": 1, "addr_dep": 2}
_U64 = (1 << 64) - 1
_HEX = re.compile(r"[0-9a-fA-F]*")


class _BudgetExpired(Exception):
    pass


class _Reject(Exception):
    def __init__(self, code):
        self.code = code


def _integer(value, minimum=0, maximum=_U64):
    if type(value) is not int or not minimum <= value <= maximum:
        raise _Reject("malformed_trace")
    return value


def _ids(value):
    if not isinstance(value, list) or len(value) > 256:
        raise _Reject("malformed_trace")
    for item in value:
        _integer(item, maximum=65535)
    return value


def _interval(record, key="addr", minimum=1):
    addr = _integer(record[key])
    # Effect intervals carry no payload. A large mapping change is not a
    # large snapshot; only _parse_regions bounds retained guest bytes.
    size = _integer(record["size"], minimum, _U64)
    if addr + size > _U64 + 1:
        raise _Reject("malformed_trace")
    return addr, addr + size


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _object_region_limits(max_objects: int | None) -> tuple[int, int, int]:
    # The unconfigured path honors the module constants (including tests that
    # tighten them), which already encode the default object ceiling.
    if max_objects is None:
        return _MAX_REGIONS, _MAX_SPARSE_REGIONS, _MAX_RETAINED_SPARSE_REGIONS
    objects = _integer(max_objects, 1, _MAX_CONFIGURED_LIMIT)
    max_sparse_regions = objects + 2
    max_retained_sparse_regions = max_sparse_regions * 16
    max_regions = max(_MAX_REGIONS, objects + 2048 + 2)
    return max_regions, max_sparse_regions, max_retained_sparse_regions


def resolve_snapshot_payloads(records, check=lambda: None, *, max_events: int | None = None,
                              max_objects: int | None = None) -> list[dict]:
    """Normalize schema-2 dense payload references without copying event bodies.

    Legacy/normalized lists are returned unchanged. Extended lists retain their
    event dictionaries and immutable hex strings; only the header and referenced
    patch/region metadata are copied. Malformed extensions raise _Reject; callers
    reading native captures may convert that exception, never filesystem errors.
    Definition storage and logical snapshot bytes have independent existing
    byte limits, so sharing cannot bypass the decoded snapshot budget.
    """
    max_events = _MAX_EVENTS if max_events is None else _integer(
        max_events, 1, _MAX_CONFIGURED_LIMIT)
    max_regions, _, _ = _object_region_limits(max_objects)
    if not isinstance(records, list):
        raise _Reject("malformed_trace")
    header = records[0] if records else None
    extended = isinstance(header, dict) and "snapshot_payloads" in header
    if extended and (type(header["snapshot_payloads"]) is not int or
                     header["snapshot_payloads"] != 1):
        raise _Reject("malformed_trace")
    if extended and (header.get("kind") != "header" or
                     type(header.get("schema_version")) is not int or
                     header["schema_version"] != 2 or
                     set(header) - _TRACE_HEADER_FIELDS - {"snapshot_payloads"}):
        raise _Reject("unsupported_trace_schema")
    # Snapshot collection bypasses the full-event budget and retains only a
    # bounded branch window, plus an optional fault and terminal signal.
    event_limit = (_MAX_SNAPSHOT_BRANCHES + 2
                   if isinstance(header, dict) and header.get("capture_mode") == "snapshot"
                   else max_events)
    if extended and len(records) > event_limit + 1026 + _MAX_SNAPSHOT_PAYLOADS:
        raise _Reject("window_overflow")
    payloads = {}
    definition_bytes = logical_bytes = 0
    seen_patch = False
    normalized = None
    if extended:
        clean_header = dict(header)
        del clean_header["snapshot_payloads"]
        normalized = [clean_header]
    for index in range(1, len(records)):
        if index % 256 == 1:
            check()
        record = records[index]
        if not isinstance(record, dict):
            if extended:
                raise _Reject("malformed_trace")
            continue
        if record.get("kind") == "snapshot_payload":
            if not extended or seen_patch:
                raise _Reject("malformed_trace")
            if set(record) != {"kind", "id", "size", "data", "init"}:
                raise _Reject("malformed_trace")
            payload_id = _integer(record["id"], 1)
            if payload_id in payloads:
                raise _Reject("malformed_trace")
            if len(payloads) >= _MAX_SNAPSHOT_PAYLOADS:
                raise _Reject("snapshot_capacity")
            size = _integer(record["size"], 1, _MAX_BYTES)
            definition_bytes += size
            if definition_bytes > _MAX_BYTES:
                raise _Reject("snapshot_capacity")
            data, init = record["data"], record["init"]
            if not isinstance(data, str) or not isinstance(init, str):
                raise _Reject("malformed_trace")
            if len(data) != size * 2 or len(init) != ((size + 7) // 8) * 2:
                raise _Reject("incomplete_snapshot")
            if _HEX.fullmatch(data) is None or _HEX.fullmatch(init) is None:
                raise _Reject("malformed_trace")
            payloads[payload_id] = record
            continue
        replacement = record
        if record.get("kind") == "patch":
            seen_patch = True
            regions = record.get("regions")
            if extended and (not isinstance(regions, list) or len(regions) > max_regions):
                raise _Reject("snapshot_capacity" if isinstance(regions, list) else "malformed_trace")
            copied_regions = None
            for region_index, region in enumerate(regions if isinstance(regions, list) else ()):
                if region_index % 256 == 0:
                    check()
                if not isinstance(region, dict):
                    if extended:
                        raise _Reject("malformed_trace")
                    continue
                if "payload_id" in region:
                    if (not extended or region.get("state", "live") != "live" or
                            region.get("kind") not in ("heap", "global", "stack") or
                            {"data", "init", "segments"}.intersection(region)):
                        raise _Reject("malformed_trace")
                    payload_id = _integer(region["payload_id"], 1)
                    payload = payloads.get(payload_id)
                    size = _integer(region.get("size"), 1, _MAX_BYTES)
                    if payload is None or payload["size"] != size:
                        raise _Reject("malformed_trace")
                    if copied_regions is None:
                        copied_regions = list(regions)
                    resolved = dict(region)
                    del resolved["payload_id"]
                    resolved.update(data=payload["data"], init=payload["init"])
                    copied_regions[region_index] = resolved
                    logical_bytes += size
                elif extended:
                    if "segments" in region:
                        segments = region["segments"]
                        if not isinstance(segments, list) or len(segments) > _MAX_SEGMENTS:
                            raise _Reject("malformed_trace")
                        for segment_index, segment in enumerate(segments):
                            if segment_index % 256 == 0:
                                check()
                            if not isinstance(segment, dict) or not isinstance(segment.get("data"), str):
                                raise _Reject("malformed_trace")
                            logical_bytes += len(segment["data"]) // 2
                    elif not (region.get("state", "live") == "freed" and
                              region.get("data") == "" and region.get("init") == ""):
                        logical_bytes += _integer(region.get("size"))
                if logical_bytes > _MAX_BYTES:
                    raise _Reject("snapshot_capacity")
            if copied_regions is not None:
                replacement = dict(record, regions=copied_regions)
        if normalized is not None:
            normalized.append(replacement)
    return records if normalized is None else normalized


@dataclass
class _Segment:
    offset: int
    data: bytes
    init: bytes


@dataclass
class _Region:
    kind: str
    base: int
    size: int
    segments: tuple
    state: str
    site: int | None
    object_id: int
    generation: int
    pointers: tuple
    lifetime_known: bool = True
    ordinal: int = 0
    sparse: bool = False

    def __post_init__(self):
        self._offsets = tuple(segment.offset for segment in self.segments)
        self.captured_size = sum(len(segment.data) for segment in self.segments)

    def read(self, offset, width, *, initialization=True):
        """Return a scalar and init proof, or None for any uncaptured byte."""
        index = bisect_right(self._offsets, offset) - 1
        if index < 0:
            return None
        value, initialized, shift = 0, True, 0
        while width:
            if index >= len(self.segments):
                return None
            segment = self.segments[index]
            local = offset - segment.offset
            if not 0 <= local < len(segment.data):
                return None
            count = min(width, len(segment.data) - local)
            value |= int.from_bytes(memoryview(segment.data)[local:local + count], "little") << shift
            if initialization:
                initialized &= all(segment.init[i >> 3] & (1 << (i & 7))
                                   for i in range(local, local + count))
            offset += count
            width -= count
            shift += count * 8
            index += 1
        return value, initialized

    def captured_ranges(self, start, end):
        """Yield contiguous captured intersections in absolute coordinates."""
        index = max(0, bisect_right(self._offsets, start - self.base) - 1)
        lo = hi = None
        for index in range(index, len(self.segments)):
            segment = self.segments[index]
            begin = max(start, self.base + segment.offset)
            stop = min(end, self.base + segment.offset + len(segment.data))
            if begin >= end:
                break
            if begin >= stop:
                continue
            if hi == begin:
                hi = stop
            else:
                if lo is not None:
                    yield lo, hi
                lo, hi = begin, stop
        if lo is not None:
            yield lo, hi


@dataclass
class _Visit:
    hit: int
    regs: tuple
    bias: int
    regions: list
    events: list
    outcome: str
    case: str
    perturb: int
    hidden_base: int = 528
    saved_base: int = 1404
    saved_limit: int = 65536
    architectural_live_ins: tuple = ()
    excluded_global_ranges: tuple = ()
    harmless_live_ins: frozenset = frozenset()
    records_loader: Callable | None = None
    capture_complete: bool = True

    def excluded_global(self, addr, width):
        return any(addr < self.bias + end and self.bias + start < addr + width
                   for start, end in self.excluded_global_ranges)

    def __post_init__(self):
        self._shadow_gap = False
        if any(r.kind == "global" and r.base < self.bias for r in self.regions):
            raise _Reject("invalid_global_range")
        self._live = sorted((r for r in self.regions if r.state == "live"),
                            key=lambda r: r.base)
        self._bases = [r.base for r in self._live]
        self._retired = sorted((r for r in self.regions if r.state == "freed"),
                               key=lambda r: (r.generation, r.object_id), reverse=True)
        self._edges = {}
        self._pointers = {}
        self._access_paths = None
        sites = defaultdict(list)
        for region in self.regions:
            if region.kind == "heap" and region.site is not None:
                sites[region.site].append(region)
        self._sites = {}
        for site, objects in sites.items():
            latest = max(objects, key=lambda r: (r.generation, r.object_id))
            self._sites[site] = (latest if sum(
                (r.generation, r.object_id) == (latest.generation, latest.object_id)
                for r in objects) == 1 else None)

    def region(self, addr):
        # Live regions do not overlap; retired allocations can overlap on reuse.
        index = bisect_right(self._bases, addr) - 1
        if index >= 0:
            region = self._live[index]
            if addr < region.base + region.size:
                return region
        return next((r for r in self._retired
                     if r.base <= addr < r.base + r.size), None)

    def identity(self, region, offset, width):
        if region.kind == "global":
            return ("global", region.base + offset - self.bias, width)
        if region.kind == "stack":
            return ("stack", region.base + offset - self.regs[4], width)
        return ("heap", region.site, region.ordinal, offset, width)

    def read(self, addr, width):
        if self.excluded_global(addr, width):
            return "EXCLUDED_GLOBAL", None, None
        if addr < 0 or addr > _U64 or addr + width > _U64 + 1:
            return "UNMAPPED", None, None
        region = self.region(addr)
        if region is None:
            return "UNMAPPED", None, None
        if not region.lifetime_known:
            return "UNKNOWN_LIFETIME", None, None
        if region.state == "freed":
            return "FREED", None, None
        off = addr - region.base
        if off + width > region.size:
            return "OOB", None, None
        captured = region.read(off, width)
        if captured is None:
            return "UNCAPTURED", None, None
        value, initialized = captured
        if not initialized:
            self._shadow_gap = True
        return "OK", value, self.identity(region, off, width)

    def captured_ranges(self, start, end):
        index = max(0, bisect_right(self._bases, start) - 1)
        for index in range(index, len(self._live)):
            region = self._live[index]
            if region.base >= end:
                break
            yield from region.captured_ranges(start, end)

    def captured_cells(self, start, end):
        for lo, hi in self.captured_ranges(start, end):
            yield from range(lo + (-lo) % 8, hi, 8)

    def memory_chunks(self, start, end):
        # Keep the consumer's original 8/4/2/1 partition, including chunks
        # crossing gaps; never split a missing consumer into readable fragments.
        if end - start <= 8:
            while start < end:
                width = next(w for w in _WIDTHS if w <= end - start)
                yield start, width
                start += width
            return
        previous = None
        for lo, hi in self.captured_ranges(start, end):
            cursor = start + ((lo - start) // 8) * 8
            while cursor < hi:
                width = next(w for w in _WIDTHS if w <= end - cursor)
                if cursor + width > lo and cursor != previous:
                    yield cursor, width
                    previous = cursor
                cursor += width

    def pointer_leaf(self, addr, width):
        region = self.region(addr)
        if region is None:
            return False
        off = addr - region.base
        index = bisect_left(region.pointers, off + width)
        if index and off < region.pointers[index - 1] + 8:
            return True
        # Reject fragments of an untagged, aligned live pointer as well.
        start = (addr // 8) * 8
        for cell in self.captured_cells(start, addr + width):
            status, value, _ = self.read(cell, 8)
            if status == "OK" and self.region(value) is not None:
                return True
        return False


def _parse_regions(records, check=lambda: None, *, captured_bytes=0,
                   segment_count=0, sparse_count=0, max_objects: int | None = None):
    max_regions, max_sparse_regions, max_retained_sparse_regions = _object_region_limits(max_objects)
    if not isinstance(records, list) or len(records) > max_regions:
        raise _Reject("snapshot_capacity")
    regions = []
    total = captured_bytes
    visit_segments = visit_sparse_regions = 0
    for index, record in enumerate(records):
        if index % 256 == 0:
            check()
        if "payload_id" in record:
            raise _Reject("malformed_trace")
        kind = record["kind"]
        if kind not in ("heap", "global", "stack"):
            raise _Reject("unsupported_region")
        state = record.get("state", "live")
        if state not in ("live", "freed") or (kind != "heap" and state != "live"):
            raise _Reject("malformed_trace")
        sparse = "segments" in record
        if sparse and (state != "live" or "data" in record or "init" in record):
            raise _Reject("malformed_trace")
        base = _integer(record["base"])
        size = _integer(record["size"], 0 if kind == "heap" else 1,
                        _U64 if sparse or state == "freed" else _MAX_BYTES)
        if base + size > _U64 + 1:
            raise _Reject("malformed_trace")
        if kind == "stack" and size > 4096:
            raise _Reject("snapshot_capacity")
        if sparse:
            encoded = record["segments"]
            if not isinstance(encoded, list):
                raise _Reject("malformed_trace")
            segment_count += len(encoded)
            sparse_count += 1
            visit_segments += len(encoded)
            visit_sparse_regions += 1
            if (segment_count > _MAX_SEGMENTS or visit_segments > _MAX_SNAPSHOT_SEGMENTS or
                    visit_sparse_regions > max_sparse_regions or
                    sparse_count > max_retained_sparse_regions):
                raise _Reject("snapshot_capacity")
        else:
            encoded = [{"offset": 0, "data": record["data"], "init": record["init"]}]
        validated = []
        previous_end = 0
        for segment_index, segment in enumerate(encoded):
            if segment_index % 256 == 0:
                check()
            if not isinstance(segment, dict) or (sparse and set(segment) != {"offset", "data", "init"}):
                raise _Reject("malformed_trace")
            offset = _integer(segment["offset"])
            data_text, init_text = segment["data"], segment["init"]
            if not isinstance(data_text, str) or not isinstance(init_text, str):
                raise _Reject("malformed_trace")
            captured = len(data_text) // 2 if sparse else size
            if not sparse and state == "freed" and not data_text and not init_text:
                captured = 0
            if sparse and (not captured or offset < previous_end or offset + captured > size):
                raise _Reject("malformed_trace")
            total += captured
            if total > _MAX_BYTES:
                raise _Reject("snapshot_capacity")
            # Reject oversized/ambiguous encodings before allocating decoded
            # bytes; whitespace must not shorten a nominally exact payload.
            if (len(data_text) != captured * 2 or
                    len(init_text) != ((captured + 7) // 8) * 2):
                raise _Reject("incomplete_snapshot")
            if (_HEX.fullmatch(data_text) is None or _HEX.fullmatch(init_text) is None):
                raise _Reject("malformed_trace")
            previous_end = offset + captured
            if captured:
                validated.append((offset, data_text, init_text))
        pointers = record.get("pointer_offsets", [])
        if not isinstance(pointers, list) or len(pointers) > _MAX_BYTES // 8:
            raise _Reject("malformed_trace")
        for pointer in pointers:
            _integer(pointer, maximum=max(size - 8, 0))
            if pointer + 8 > size:
                raise _Reject("malformed_trace")
        site = record.get("alloc_pc")
        if site is not None:
            _integer(site)
        lifetime_known = record.get("lifetime_known", True)
        if type(lifetime_known) is not bool:
            raise _Reject("malformed_trace")
        object_id = _integer(record.get("object_id", 0))
        generation = _integer(record.get("generation", 0))
        segments = tuple(_Segment(offset, bytes.fromhex(data), bytes.fromhex(init))
                         for offset, data, init in validated)
        regions.append(_Region(kind, base, size, segments, state, site, object_id,
                               generation, tuple(sorted(set(pointers))), lifetime_known,
                               sparse=sparse))
    # Overlap is legitimate only for allocator reuse with distinct generations.
    ordered = sorted(regions, key=lambda r: (r.base, r.size))
    active = []
    for region in ordered:
        active = [other for other in active if other.base + other.size > region.base]
        for other in active:
            if (region.kind != "heap" or other.kind != "heap" or
                    (region.state == "live" and other.state == "live")):
                raise _Reject("overlapping_snapshot_regions")
        active.append(region)
    sites = defaultdict(list)
    for region in regions:
        if region.kind == "heap":
            sites[region.site].append(region)
    for objects in sites.values():
        for ordinal, region in enumerate(sorted(objects, key=lambda r: (
                r.object_id, r.generation))):
            region.ordinal = ordinal
    return regions


def _spans(value):
    if not isinstance(value, list) or len(value) > 256:
        raise _Reject("malformed_trace")
    for span in value:
        _interval(span)
    return value


def _event(record):
    kind = record["kind"]
    _integer(record["pc"])
    if record.get("status", "ok") != "ok":
        raise _Reject(str(record["status"]))
    if kind in ("def", "summary"):
        _integer(record["dst"], maximum=65535)
        _ids(record["src"])
        if kind == "summary":
            _spans(record["mem"])
        else:
            width = _integer(record.get("width", 8), 1, 8)
            if width not in _WIDTHS:
                raise _Reject("unsupported_width")
    elif kind == "external_input":
        _integer(record["dst"], maximum=65535)
        if record["source"] != "post_patch_io_state":
            raise _Reject("malformed_trace")
    elif kind == "parallel_def":
        destinations = _ids(record["dst"])
        if not destinations or len(set(destinations)) != len(destinations):
            raise _Reject("malformed_trace")
        _ids(record["src"])
    elif kind == "unknown":
        reason = record["reason"]
        if not isinstance(reason, str) or not reason or len(reason) > 256:
            raise _Reject("malformed_trace")
        _ids(record["regs"])
        _spans(record["mem"])
        for key in ("all_regs", "all_mem", "lifetime"):
            if type(record[key]) is not bool:
                raise _Reject("malformed_trace")
        for key in ("opcode", "helper"):
            if key in record and (not isinstance(record[key], str) or len(record[key]) > 256):
                raise _Reject("malformed_trace")
    elif kind == "load":
        _interval(record)
        if record["size"] not in _WIDTHS:
            raise _Reject("unsupported_width")
        _integer(record["dst"], maximum=65535)
        _ids(record["addr_regs"])
    elif kind in ("store", "overwrite", "sys_read"):
        _interval(record)
        _ids(record["src"])
        if kind == "store":
            _ids(record["addr_regs"])
        if kind == "sys_read" and record["src"]:
            raise _Reject("malformed_trace")
    elif kind == "copy":
        _interval(record, "src_addr")
        _interval(record, "dst_addr")
    elif kind == "branch":
        _ids(record["src"])
        if type(record["taken"]) is not bool:
            raise _Reject("malformed_trace")
    elif kind in ("alloc", "free"):
        _integer(record["addr"])
        _integer(record["object_id"])
        _integer(record["generation"])
        _ids(record["src"])
        if kind == "alloc":
            _interval(record, minimum=0)
            if "dst" in record:
                _integer(record["dst"], maximum=65535)
            if ("old_addr" in record) != ("preserved_size" in record):
                raise _Reject("malformed_trace")
            if "old_addr" in record:
                old = _integer(record["old_addr"])
                preserved = _integer(record["preserved_size"], maximum=record["size"])
                if old + preserved > _U64 + 1:
                    raise _Reject("malformed_trace")
    elif kind == "fault":
        _ids(record["regs"])
        if not isinstance(record["fault_kind"], str) or not record["fault_kind"]:
            raise _Reject("malformed_trace")
        _spans(record["mem"])
        if ("object_id" in record) != ("generation" in record):
            raise _Reject("malformed_trace")
        for key in ("object_id", "generation"):
            if key in record:
                _integer(record[key])
    else:
        raise _Reject("unsupported_event")
    for key in ("addr_regs", "size_regs"):
        if key in record:
            _ids(record[key])
    if "signed" in record and type(record["signed"]) is not bool:
        raise _Reject("malformed_trace")


def _parse_run(run, patch_location, fault_reference, check=lambda: None, *, records=None,
               max_events=None, max_objects=None):
    max_events = _MAX_EVENTS if max_events is None else _integer(
        max_events, 1, _MAX_CONFIGURED_LIMIT)
    if max_objects is not None:
        _integer(max_objects, 1, _MAX_CONFIGURED_LIMIT)
    stability_only = run.get("stability_only", False)
    if (type(stability_only) is not bool or (stability_only and run.get("perturb") not in (51, 170))
            or (run.get("perturb") == 51 and not stability_only)):
        raise _Reject("malformed_run")
    if (not isinstance(run["case_id"], str) or not run["case_id"] or
            len(run["case_id"]) > 256 or run["outcome"] not in ("target_crash", "normal") or
            type(run["perturb"]) is not int or run["perturb"] not in (51, 85, 170)):
        raise _Reject("malformed_run")
    if records is None:
        records = run["records"]
    if not isinstance(records, list):
        raise _Reject("window_overflow")
    # Reader-normalized and legacy records need no second payload scan. The
    # ordinary event/region validators reject unmarked definitions/references.
    if records and isinstance(records[0], dict) and "snapshot_payloads" in records[0]:
        records = resolve_snapshot_payloads(records, check, max_events=max_events,
                                            max_objects=max_objects)
    if (not records or not isinstance(records[0], dict) or
            records[0].get("kind") != "header" or
            type(records[0].get("schema_version")) is not int or
            records[0]["schema_version"] != 2 or
            set(records[0]) - _TRACE_HEADER_FIELDS):
        raise _Reject("unsupported_trace_schema")
    mode = records[0].get("capture_mode")
    if (("capture_mode" in records[0] and mode not in ("full", "snapshot")) or
            (mode == "snapshot" and run["outcome"] == "target_crash" and not stability_only)):
        raise _Reject("malformed_trace")
    event_limit = _MAX_SNAPSHOT_BRANCHES if mode == "snapshot" else max_events
    # The snapshot fault is outside the native branch budget; framing allows
    # the header, end and up to 1024 retained patch snapshots in either mode.
    if len(records) > event_limit + 1026 + (mode == "snapshot"):
        raise _Reject("window_overflow")
    architecture = records[0].get("architecture", {
        "scratch_base": 16, "hidden_base": 528, "saved_base": 1404, "saved_limit": 65536})
    if (not isinstance(architecture, dict) or
            set(architecture) != {"scratch_base", "hidden_base", "saved_base", "saved_limit"}):
        raise _Reject("malformed_trace")
    if (_integer(architecture["scratch_base"]) != 16 or
            _integer(architecture["hidden_base"]) != 528):
        raise _Reject("malformed_trace")
    hidden_base = architecture["hidden_base"]
    saved_base = _integer(architecture["saved_base"], hidden_base + 1, 65535)
    saved_limit = _integer(architecture["saved_limit"], saved_base + 1, 65536)
    excluded = records[0].get("excluded_global_ranges", [])
    if not isinstance(excluded, list) or len(excluded) > 256:
        raise _Reject("malformed_trace")
    for span in excluded:
        if not isinstance(span, list) or len(span) != 2:
            raise _Reject("malformed_trace")
        _integer(span[0])
        _integer(span[1], span[0] + 1, _U64 + 1)
    excluded = tuple(tuple(span) for span in excluded)
    if records[-1].get("kind") != "end":
        raise _Reject("incomplete_capture")
    if records[-1].get("status") != "ok":
        raise _Reject(str(records[-1].get("status", "incomplete_capture")))
    if "stopped_at_finding" in records[-1] and (
            records[-1]["stopped_at_finding"] is not True or mode != "full"
            or stability_only or run["outcome"] != "target_crash"):
        raise _Reject("malformed_trace")
    sampling = None
    if "sampling" in records[-1]:
        sampling = records[-1]["sampling"]
        if (not isinstance(sampling, dict) or
                set(sampling) - {"total_visits", "retained_visits", "policy"}):
            raise _Reject("malformed_trace")
        if "policy" in sampling and (sampling["policy"] != "geometric" or mode != "snapshot"):
            raise _Reject("malformed_trace")
        total = _integer(sampling["total_visits"], 1)
        retained = _integer(sampling["retained_visits"], 1)
        if retained >= total:
            raise _Reject("malformed_trace")
    visits = []
    fault_count = 0
    events = 0
    snapshot_bytes = snapshot_segments = sparse_regions = 0
    for record_index in range(1, len(records) - 1):
        if record_index % 256 == 1:
            check()
        record = records[record_index]
        if not isinstance(record, dict):
            raise _Reject("malformed_trace")
        if record.get("status", "ok") != "ok":
            raise _Reject(str(record["status"]))
        if record["kind"] == "patch":
            if fault_count:
                raise _Reject("malformed_event_order")
            hit = _integer(record["hit_id"])
            if sampling is not None and hit >= total:
                raise _Reject("malformed_trace")
            if visits and hit <= visits[-1].hit:
                raise _Reject("malformed_visit_order")
            if len(visits) >= 1024:
                raise _Reject("visit_capacity")
            if _integer(record["pc"]) != patch_location:
                raise _Reject("patch_location_mismatch")
            regs = record["regs"]
            if not isinstance(regs, list) or len(regs) != 16:
                raise _Reject("malformed_trace")
            for reg in regs:
                _integer(reg)
            capture_complete = record.get("capture_complete", True)
            if type(capture_complete) is not bool:
                raise _Reject("malformed_trace")
            regions = _parse_regions(record["regions"], check, captured_bytes=snapshot_bytes,
                                     segment_count=snapshot_segments, sparse_count=sparse_regions,
                                     max_objects=max_objects)
            if capture_complete and any(region.state == "live" and
                                        region.captured_size != region.size for region in regions):
                raise _Reject("incomplete_snapshot")
            snapshot_bytes += sum(region.captured_size for region in regions)
            snapshot_segments += sum(len(region.segments) for region in regions if region.sparse)
            sparse_regions += sum(region.sparse for region in regions)
            live_ins = record.get("architectural_live_ins", [])
            if not isinstance(live_ins, list) or len(live_ins) > saved_base - hidden_base:
                raise _Reject("malformed_trace")
            fixed = {}
            seen_live_ins = set()
            for live_in in live_ins:
                reg = _integer(live_in["reg"], hidden_base, saved_base - 1)
                if reg in seen_live_ins or live_in["kind"] not in ("fixed", "non_gpr"):
                    raise _Reject("malformed_trace")
                seen_live_ins.add(reg)
                if live_in["kind"] == "fixed":
                    value = _integer(live_in["value"])
                    if value == 0 and live_in.get("proof") == "x86_64_flat_segment_base":
                        fixed[reg] = value
            bias = _integer(record["load_bias"])
            if any(bias + end > _U64 + 1 for _, end in excluded):
                raise _Reject("malformed_trace")
            visits.append(_Visit(hit, tuple(regs), bias,
                                 regions, [], run["outcome"], run["case_id"], run["perturb"],
                                 hidden_base, saved_base, saved_limit, tuple(fixed.items()), excluded,
                                 capture_complete=capture_complete))
        else:
            if not visits or fault_count:
                raise _Reject("malformed_event_order")
            _event(record)
            if mode == "snapshot" and record["kind"] not in ("branch", "fault"):
                raise _Reject("malformed_trace")
            if mode != "snapshot" or record["kind"] != "fault":
                events += 1
            if events > event_limit:
                raise _Reject("window_overflow")
            visits[-1].events.append(record)
            if record["kind"] == "fault":
                fault_count += 1
                if not stability_only and record["pc"] != fault_reference:
                    raise _Reject("fault_reference_mismatch")
    if sampling is not None and (len(visits) != retained or not visits or
                                 (sampling.get("policy") != "geometric" and visits[-1].hit != total - 1)):
        raise _Reject("malformed_trace")
    if not visits:
        raise _Reject("patch_not_visited")
    if stability_only:
        # Replay supplies snapshots, never slicing or outcome evidence.
        for visit in visits:
            visit.events = []
    elif fault_count != (run["outcome"] == "target_crash"):
        raise _Reject("fault_outcome_mismatch")
    return visits


# Labels keep expression cooccurrence (group) separate from completeness
# (origin). Each fault input is independent; a branch's operands stay together.
# Memory spans are half-open and split exactly at overlapping writes.
def _slice(visit, normals, check=lambda: None):
    events = visit.events
    fault = events[-1]
    registers = defaultdict(set)
    # Each live interval has exactly one owner, even across many pages.
    mem_small = defaultdict(list)
    mem_multi = []
    mem_count = 0
    postread = set()
    unresolved = set()
    metadata = []
    lifetime_barrier = False
    lifetime_hazards = {}
    lifetime_work = 0

    def label(role, group, origin, width=8, signed=False):
        return role, group, width, signed, origin

    def add_mem(lo, hi, dep):
        nonlocal mem_count
        page = lo >> 12
        bucket = mem_small[page] if page == (hi - 1) >> 12 else mem_multi
        bucket.append((lo, hi, dep))
        mem_count += 1

    def iter_mem():
        for bucket in mem_small.values():
            yield from bucket
        yield from mem_multi

    def take_bucket(bucket, start, end, hits):
        # Order is immaterial. Swap out hits without copying unaffected spans.
        i = 0
        while i < len(bucket):
            span = bucket[i]
            if span[0] < end and start < span[1]:
                if hits is None:
                    hits = []
                hits.append(span)
                bucket[i] = bucket[-1]
                bucket.pop()
            else:
                i += 1
        return hits

    def take_mem(start, end):
        # Detach all hits before adding any pre-event bytes (e.g. memmove).
        nonlocal mem_count
        hits = None
        first, last = start >> 12, (end - 1) >> 12
        if first == last:
            bucket = mem_small.get(first)
            if bucket:
                hits = take_bucket(bucket, start, end, hits)
                if not bucket:
                    del mem_small[first]
        else:
            pages = range(first, last + 1) if last - first < len(mem_small) else list(mem_small)
            for page in pages:
                if first <= page <= last and (bucket := mem_small.get(page)):
                    hits = take_bucket(bucket, start, end, hits)
                    if not bucket:
                        del mem_small[page]
        if mem_multi:
            hits = take_bucket(mem_multi, start, end, hits)
        if hits:
            mem_count -= len(hits)
        return hits

    for reg in fault["regs"]:
        registers[reg].add(label("direct_fault", "fault", "fault:reg:%d" % reg))
    for field, role in (("addr_regs", "addr_dep"), ("size_regs", "direct_fault")):
        for reg in fault.get(field, ()):
            registers[reg].add(label(role, "fault", "fault:%s:%d" % (field, reg)))
    reg_work = sum(map(len, registers.values()))
    for index, span in enumerate(fault["mem"]):
        start, end = _interval(span)
        add_mem(start, end, label("direct_fault", "fault", "fault:mem:%d" % index))
    object_label = label("direct_fault", "fault", "fault:object")
    object_pending = "object_id" in fault
    branches = [(i, event) for i, event in enumerate(events) if event["kind"] == "branch"]
    selected = {i for i, _ in branches[-16:]}
    divergences = set()
    for normal in normals:
        other = [event for event in normal.events if event["kind"] == "branch"]
        for index, (i, branch) in enumerate(branches):
            if index >= len(other) or (branch["pc"], branch["taken"]) != (
                    other[index]["pc"], other[index]["taken"]):
                selected.add(i)
                divergences.add(i)
                break

    branch_counts = defaultdict(int)
    branch_origins = {}
    for index, event in branches:
        pc = event["pc"]
        if index in selected:
            branch_origins[index] = "%x:%d" % (pc, branch_counts[pc])
        branch_counts[pc] += 1

    def pop_reg(reg):
        nonlocal reg_work
        deps = registers.pop(reg, None)
        if deps:
            reg_work -= len(deps)
        return deps

    def pop_regs(ids):
        deps = None
        for reg in ids:
            prev = pop_reg(reg)
            if prev:
                if deps is None:
                    deps = prev
                else:
                    deps.update(prev)
        return deps

    def add_regs(ids, deps, role=None):
        nonlocal reg_work
        if not deps or not ids:
            return
        if role:
            deps = {(role, *dep[1:]) for dep in deps}
        for reg in ids:
            current = registers[reg]
            before = len(current)
            current.update(deps)
            reg_work += len(current) - before

    def unknown(deps, reason, pc):
        for dep in deps:
            unresolved.add((dep[4], reason, pc))

    def lifetime_unknown(deps, addr, size):
        # (0, 0) means no recovered target, not a one-byte object at zero.
        for dep in deps:
            for reason, pc, spans in lifetime_hazards.get(dep[4], ()):
                if (not spans or
                        (size and any(addr < end and start < addr + size for start, end in spans)) or
                        (not size and addr and any(start <= addr < end for start, end in spans))):
                    unknown((dep,), reason, pc)

    for index in range(len(events) - 2, -1, -1):
        if index % 256 == 0:
            check()
        event = events[index]
        kind = event["kind"]
        if kind in ("def", "load", "summary", "external_input"):
            deps = pop_reg(event["dst"])
            if not deps:
                continue
            if kind == "def":
                if "width" in event or "signed" in event:
                    deps = {(role, group, event.get("width", width), event.get("signed", signed), origin)
                            for role, group, width, signed, origin in deps}
                add_regs(event["src"], deps)
            elif kind == "load":
                start, size = event["addr"], event["size"]
                for role, group, _, _, origin in deps:
                    add_mem(start, start + size, label(role, group, origin, size, event.get("signed", False)))
                add_regs(event["addr_regs"], deps, "addr_dep")
            elif kind == "summary":
                add_regs(event["src"], deps)
                for span in event["mem"]:
                    lo, hi = _interval(span)
                    for dep in deps:
                        add_mem(lo, hi, dep)
            else:
                postread.update((*dep[:2], "io_state") for dep in deps)
        elif kind == "parallel_def":
            # All outputs must be removed before reading aliased inputs.
            deps = pop_regs(event["dst"])
            if not deps:
                continue
            add_regs(event["src"], deps)
        elif kind == "branch":
            if index not in selected:
                continue
            origin = "branch:" + branch_origins[index]
            group = ("divergence:" if index in divergences else "branch:") + branch_origins[index]
            add_regs(event["src"], {label("control_dep", group, origin)})
        elif kind == "unknown":
            affected = pop_regs(list(registers) if event["all_regs"] else event["regs"])
            if mem_count and event["all_mem"]:
                if affected is None:
                    affected = set()
                affected.update(dep for _, _, dep in iter_mem())
                mem_small.clear()
                mem_multi.clear()
                mem_count = 0
            elif mem_count:
                for span in event["mem"]:
                    start = span["addr"]
                    hits = take_mem(start, start + span["size"])
                    if hits:
                        if affected is None:
                            affected = set()
                        affected.update(dep for _, _, dep in hits)
                    if not mem_count:
                        break
            if not affected and not event["lifetime"]:
                continue
            if event["lifetime"]:
                if affected is None:
                    affected = set()
                spans = () if event["all_mem"] else tuple(_interval(span) for span in event["mem"])
                lifetime_barrier |= not spans
                hazard = event["reason"], event["pc"], spans
                pending = {dep for deps in registers.values() for dep in deps}
                pending.update(dep for _, _, dep in iter_mem())
                if object_pending:
                    pending.add(object_label)
                    if not spans:
                        affected.add(object_label)
                for dep in pending:
                    hazards = lifetime_hazards.setdefault(dep[4], set())
                    if hazard not in hazards:
                        hazards.add(hazard)
                        lifetime_work += 1
                # A bounded mapping transition invalidates only intersecting
                # objects, not every heap lifetime in the visit.
                for lo, hi, dep in iter_mem():
                    if any(r.kind == "heap" and lo < r.base + r.size and r.base < hi
                           and (not spans or any(r.base < end and start < r.base + r.size
                                                for start, end in spans))
                           for r in visit.regions):
                        affected.add(dep)
            unknown(affected, event["reason"], event["pc"])
        elif kind in ("store", "overwrite", "copy", "sys_read", "alloc"):
            if not mem_count and kind != "alloc":
                continue
            start = event["dst_addr"] if kind == "copy" else event["addr"]
            end = start + event["size"]
            hits = take_mem(start, end) if mem_count and start < end else None
            if not hits and kind != "alloc":
                continue
            transferred = set() if hits else ()
            for lo, hi, dep in hits or ():
                a, b = max(lo, start), min(hi, end)
                if lo < a:
                    add_mem(lo, a, dep)
                if b < hi:
                    add_mem(b, hi, dep)
                if kind == "copy":
                    offset = event["src_addr"] - start
                    add_mem(a + offset, b + offset, dep)
                    transferred.add(dep)
                elif kind == "alloc" and "old_addr" in event:
                    prefix_end = min(b, start + event["preserved_size"])
                    if a < prefix_end:
                        offset = event["old_addr"] - start
                        add_mem(a + offset, prefix_end + offset, dep)
                    if prefix_end < b:
                        transferred.add(dep)
                elif kind == "sys_read":
                    postread.add((*dep[:2], "syscall"))
                else:
                    transferred.add(dep)
            if transferred:
                if kind in ("store", "overwrite"):
                    add_regs(event["src"], transferred)
                add_regs(event.get("addr_regs"), transferred, "addr_dep")
                add_regs(event.get("size_regs"), transferred)
            if kind == "alloc":
                deps = pop_reg(event.get("dst"))
                if object_pending and (event["object_id"], event["generation"]) == (
                        fault["object_id"], fault["generation"]):
                    if deps is None:
                        deps = set()
                    deps.add(object_label)
                    object_pending = False
                if deps:
                    deps.update(transferred)
                else:
                    deps = transferred
                lifetime_unknown(deps, start, event["size"])
                add_regs(event["src"], deps)
        elif kind == "free":
            if not object_pending or (event["object_id"], event["generation"]) != (
                    fault["object_id"], fault["generation"]):
                continue
            add_regs(event["src"], {object_label}, "addr_dep")
        if mem_count + reg_work + len(unresolved) + lifetime_work > _MAX_WORK:
            raise _Reject("slice_capacity")
    for reg in list(registers):
        if reg >= 16:
            deps = pop_reg(reg)
            if reg in visit.harmless_live_ins:
                continue
            reason = ("undefined_scratch_dependency" if reg < visit.hidden_base else
                      "unobservable_non_gpr_live_in" if reg < visit.saved_base else
                      "undefined_saved_argument_dependency" if reg < visit.saved_limit else
                      "undefined_register_dependency")
            unknown(deps, reason, fault["pc"])
        elif (region := visit.region(visit.regs[reg])) is not None:
            lifetime_unknown(registers[reg], region.base, region.size)
    memory = list(iter_mem())
    for lo, hi, dep in memory:
        if dep[4] not in lifetime_hazards or not visit.pointer_leaf(lo, hi - lo):
            continue
        # Explicit pointer tags may be unaligned; also cover inferred aligned
        # pointers whose byte fragments are part of this dependency.
        region = visit.region(lo)
        tagged = (region.base + off for off in region.pointers
                  if lo < region.base + off + 8 and region.base + off < hi) if region else ()
        for cells in (visit.captured_cells(lo // 8 * 8, hi), tagged):
            for cell in cells:
                status, value, _ = visit.read(cell, 8)
                target = visit.region(value) if status == "OK" else None
                if target is not None:
                    lifetime_unknown((dep,), target.base, target.size)
        # Unknown tagged pointer values remain unsafe across an unbounded
        # transition even when no target object can be recovered.
        lifetime_unknown((dep,), 0, 0)
    if object_pending:
        for region in visit.regions:
            if region.kind == "heap" and (region.object_id, region.generation) == (
                    fault["object_id"], fault["generation"]):
                metadata.append((region.base, object_label))
    for reg, deps in registers.items():
        region = visit.region(visit.regs[reg])
        if region is not None and not region.lifetime_known:
            unknown(deps, "unknown_object_lifetime", fault["pc"])
    for lo, hi, dep in memory:
        if any(not region.lifetime_known and lo < region.base + region.size and region.base < hi
               for region in visit.regions):
            unknown((dep,), "unknown_object_lifetime", fault["pc"])
    for target, dep in metadata:
        region = visit.region(target)
        if region is not None:
            lifetime_unknown((dep,), region.base, region.size)
            if not region.lifetime_known:
                unknown((dep,), "unknown_object_lifetime", fault["pc"])
    return registers, memory, metadata, postread, unresolved, lifetime_barrier


def _pointer_cells(visit, region, check=lambda: None):
    # Tagged (possibly unaligned) cells come first. Aligned discovery visits
    # captured intervals only; giant object extents never become scan bounds.
    aligned = (addr - region.base
               for lo, hi in region.captured_ranges(region.base, region.base + region.size)
               for addr in range(lo + (-lo) % 8, min(hi, region.base + region.size - 7), 8))
    edges = 0
    for tagged, offsets in ((True, region.pointers), (False, aligned)):
        for index, off in enumerate(offsets):
            if index % 256 == 0:
                check()
            if not tagged and region.pointers:
                index = bisect_left(region.pointers, off)
                if index < len(region.pointers) and region.pointers[index] == off:
                    continue
            if visit.excluded_global(region.base + off, 8):
                continue
            captured = region.read(off, 8, initialization=False)
            if captured is None:
                continue
            value, _ = captured
            if visit.excluded_global(value, 1):
                continue
            index = bisect_right(visit._bases, value) - 1
            target = visit._live[index] if index >= 0 else None
            if (target is not None and value < target.base + target.size and
                    target.kind in ("heap", "global", "stack")):
                yield off, value
                edges += 1
                if edges >= _MAX_POINTER_CELLS:
                    return


def _path_rank(slot):
    kind = slot["kind"]
    if kind in ("global", "reg") or rsp_scalar_offset(slot) is not None:
        return 0, 0
    root = slot["root"]["kind"]
    depth = len(slot["offsets"])
    stack_register = root == "reg" and slot["root"]["reg"] in ("rsp", "rbp")
    tier = (4 if stack_register else
            1 if root == "reg" and depth <= 1 else
            2 if root == "global" and depth <= 1 else
            3 if root in ("reg", "global") else 4 if root == "stack" else 5)
    return tier, depth


def _bounded_offset(region, offset):
    return (-64 if region.kind == "heap" else 0) <= offset <= 4096


class _AccessPaths:
    """One incremental, shortest-path forest per snapshot, shared by all leaves."""

    def __init__(self, visit, allocator_returns, check):
        self.visit = visit
        self.allocator_returns = allocator_returns
        self.check = check
        self.by_region = defaultdict(list)
        self.limited = False
        self.walk = self._walk()

    def edges(self, region):
        key = id(region)
        if key not in self.visit._edges:
            edges = tuple(_pointer_cells(self.visit, region, self.check))
            self.visit._edges[key] = edges
            if len(edges) == _MAX_POINTER_CELLS:
                self.limited = True
        return self.visit._edges[key]

    def _roots(self):
        visit = self.visit
        for reg, value in enumerate(visit.regs):
            if visit.region(value) is not None and not visit.excluded_global(value, 1):
                yield {"kind": "reg", "reg": _REGS[reg]}, value
        for region in sorted(visit.regions, key=lambda r: (r.kind, r.base)):
            self.check()
            if region.state != "live" or region.kind not in ("global", "stack"):
                continue
            for off, value in self.edges(region):
                if region.kind == "global":
                    root = {"kind": "global", "rva": hex(region.base + off - visit.bias)}
                else:
                    offset = region.base + off - visit.regs[4]
                    if not 0 <= offset <= 4096 - 8:
                        continue
                    root = {"kind": "stack", "offset": offset}
                yield root, value
        for site, latest in sorted(visit._sites.items()):
            if latest is not None and (self.allocator_returns is None or site in self.allocator_returns):
                yield {"kind": "alloc_site", "site_pc": hex(site), "selection": "last"}, latest.base

    def _walk(self):
        queue = deque()
        seen = set()

        def add(root_id, root, pointer, offsets):
            marker = root_id, pointer
            if marker in seen:
                return None
            if len(seen) >= _MAX_SEARCH:
                self.limited = True
                return None
            seen.add(marker)
            obj = self.visit.region(pointer)
            if obj is None:
                return None
            entry = (root_id, root, pointer, offsets, obj)
            queue.append(entry)
            self.by_region[id(obj)].append((root, pointer, offsets))
            return entry

        # Visit every direct root before spending the search budget on children.
        # Duplicate edges are collapsed when enqueued, not after path explosion.
        for root_id, (root, pointer) in enumerate(self._roots()):
            self.check()
            entry = add(root_id, root, pointer, ())
            if entry is not None:
                yield entry
            elif len(seen) >= _MAX_SEARCH:
                break
        while queue:
            self.check()
            root_id, root, pointer, offsets, obj = queue.popleft()
            if len(offsets) >= 4 or obj.state != "live":
                continue
            for off, value in self.edges(obj):
                offset = obj.base + off - pointer
                if not _bounded_offset(obj, offset):
                    continue
                entry = add(root_id, root, value, offsets + (offset,))
                if entry is not None:
                    yield entry

    def paths(self, region):
        yield from self.by_region.get(id(region), ())
        if self.walk is not None:
            for _, root, pointer, offsets, obj in self.walk:
                if obj is region:
                    yield root, pointer, offsets
            self.walk = None
        if self.limited:
            raise _Reject("search_capacity")


def _paths(visit, target, width, signed, *, metadata=False, allocator_returns=None,
           check=lambda: None):
    """Yield bounded root-relative paths; share graph discovery across targets."""
    region = visit.region(target)
    if region is None or visit.excluded_global(target, width):
        return
    if not metadata and region.kind == "global":
        if target + width <= region.base + region.size:
            yield {"kind": "global", "rva": hex(target - visit.bias),
                   "width": width, "signed": signed}
        return
    if metadata and region.kind != "heap":
        return
    # Offer the cheap direct read first. Even identical GPR layouts say nothing
    # about where pointers stored in a stack cell or another object lead.
    direct = region.kind == "stack" and 0 <= target - visit.regs[4] <= 4096 - width
    if direct:
        yield {"kind": "deref_chain", "root": {"kind": "reg", "reg": "rsp"},
               "offsets": [target - visit.regs[4]], "width": width, "signed": signed}
    if visit._access_paths is None:
        visit._access_paths = _AccessPaths(visit, allocator_returns, check)
    for root, pointer, offsets in visit._access_paths.paths(region):
        if direct and not offsets and root.get("reg") == "rsp":
            continue
        if metadata:
            for operation in ("obj_size", "obj_remaining", "is_live"):
                yield {"kind": "heap_meta", "root": root, "offsets": list(offsets),
                       "meta_op": operation, "width": 8, "signed": False}
        elif (len(offsets) <= 3 and target + width <= region.base + region.size and
              _bounded_offset(region, target - pointer)):
            yield {"kind": "deref_chain", "root": root,
                   "offsets": [*offsets, target - pointer],
                   "width": width, "signed": signed}


def _root_pointer(visit, root):
    kind = root["kind"]
    if kind == "reg":
        return "OK", visit.regs[_REGS.index(root["reg"])]
    if kind == "global":
        addr = visit.bias + int(root["rva"], 16)
    elif kind == "stack":
        addr = visit.regs[4] + root["offset"]
    else:
        site = int(root["site_pc"], 16)
        if site not in visit._sites:
            return "UNMAPPED", None
        latest = visit._sites[site]
        if latest is None:
            return "AMBIGUOUS_ALLOC_SITE", None
        return "OK", latest.base
    status, value, _ = visit.read(addr, 8)
    return status, value


def _resolve_pointer(visit, root, steps):
    key = (tuple(root.items()), tuple(steps))
    cached = visit._pointers.get(key)
    if cached is not None:
        status, pointer, shadow_gap = cached
        visit._shadow_gap |= shadow_gap
        return status, pointer
    status, pointer = _root_pointer(visit, root)
    if status == "OK":
        for offset in steps:
            if pointer == 0:
                status = "NULL"
                break
            pointed = visit.region(pointer)
            if pointed is not None and not pointed.lifetime_known:
                status = "UNKNOWN_LIFETIME"
                break
            if pointed is not None and not _bounded_offset(pointed, offset):
                status = "UNBOUNDED_OFFSET"
                break
            status, pointer, _ = visit.read(pointer + offset, 8)
            if status != "OK":
                break
        if status == "OK":
            if visit.excluded_global(pointer, 1):
                status = "EXCLUDED_GLOBAL"
            elif pointer == 0:
                status = "NULL"
            else:
                pointed = visit.region(pointer)
                if pointed is not None and not pointed.lifetime_known:
                    status = "UNKNOWN_LIFETIME"
    visit._pointers[key] = status, pointer, visit._shadow_gap
    return status, pointer


def _evaluate(visit, slot):
    visit._shadow_gap = False
    width = slot["width"]
    kind = slot["kind"]
    if kind == "reg":
        value = visit.regs[_REGS.index(slot["root"]["reg"])]
        if visit.region(value) is not None:
            return "POINTER_VALUE", None, None
        value &= (1 << (width * 8)) - 1
        identity = ("reg", slot["root"]["reg"], width)
    else:
        if kind == "global":
            addr = visit.bias + int(slot["rva"], 16)
        elif (offset := rsp_scalar_offset(slot)) is not None:
            addr = visit.regs[4] + offset
            stack = visit.region(addr)
            # The discovery snapshot can stop before the end of the window.
            # Its missing suffix is not evidence of a failed guest read.
            if stack is None or stack.kind != "stack" or addr + width > stack.base + stack.size:
                return "UNCAPTURED", None, None
        else:
            steps = slot["offsets"] if kind == "heap_meta" else slot["offsets"][:-1]
            status, pointer = _resolve_pointer(visit, slot["root"], steps)
            if status != "OK":
                return status, None, None
            if kind == "heap_meta":
                region = visit.region(pointer)
                if region is None or region.kind != "heap":
                    return "UNMAPPED", None, None
                # Size/liveness alias per object; remaining size also depends
                # on the interior pointer, even when the object is unchanged.
                offset = pointer - region.base if slot["meta_op"] == "obj_remaining" else 0
                identity = visit.identity(region, offset, 8) + (slot["meta_op"],)
                if region.state == "freed":
                    return "FREED", None, identity
                if slot["meta_op"] == "is_live":
                    return "OK", 1, identity
                value = region.size if slot["meta_op"] == "obj_size" else region.base + region.size - pointer
                return "OK", value, identity
            pointed = visit.region(pointer)
            if pointed is not None and not _bounded_offset(pointed, slot["offsets"][-1]):
                return "UNBOUNDED_OFFSET", None, None
            addr = pointer + slot["offsets"][-1]
        status, value, identity = visit.read(addr, width)
        if status != "OK":
            return status, None, None
        if visit.pointer_leaf(addr, width):
            return "POINTER_VALUE", None, None
    if slot["signed"] and value & (1 << (width * 8 - 1)):
        value -= 1 << (width * 8)
    return "OK", value, identity


def _scalar_gprs(visit):
    # Layout addresses are not scalar-GPR differences. Region-kind tags also
    # keep heap, global and stack pointers distinct from each other and scalars.
    return tuple(("pointer", region.kind) if (region := visit.region(value)) is not None
                 else value for value in visit.regs)


def _separation(visits, values, indexes):
    """Score target-enriched equalities/validity with one any-hit vote per case.

    Like observation_atoms, repeated visits cannot outvote another case. Merely
    finding two unequal cross-outcome visits is not population separation.
    """
    cases = ({}, {})
    buckets = {}
    for index in indexes:
        visit = visits[index]
        population = int(visit.outcome == "normal")
        case_bits = cases[population]
        bit = 1 << case_bits.setdefault(visit.case, len(case_bits))
        status, value = values[index][:2]
        token = ("OK", value) if status == "OK" else ("INVALID",)
        masks = buckets.setdefault(token, [0, 0])
        masks[population] |= bit
    target_count, normal_count = map(len, cases)
    if not target_count or not normal_count:
        return 0, False
    best = 0
    for target, normal in buckets.values():
        best = max(best, target.bit_count() * normal_count - normal.bit_count() * target_count)
    # Downstream validity predicates distinguish OK from unavailable, not the
    # particular unavailable status. Mixed value/availability candidates remain
    # useful even when only their readable values are target-enriched.
    invalid = buckets.get(("INVALID",), (0, 0))
    availability = invalid[0].bit_count() * normal_count != invalid[1].bit_count() * target_count
    return best, availability


def _allocation_stack(selected, slots, contexts, visits, pairs, primary_indexes, *,
                      max_slots, allocator_returns, options, report, check, candidate_limit):
    """Append certified recipes only; all discovery evidence stays out of the plan."""
    report.update(eligibility=[], matches=[], cells_scanned=0, initialized_cells=0,
                  non_pointer_cells=0, exact_matches=0, unique_offsets=0,
                  selected=[], exclusions={}, fault_kinds={})
    for visit, _, _ in contexts:
        kind = visit.events[-1].get("fault_kind", "unknown")
        report["fault_kinds"][kind] = report["fault_kinds"].get(kind, 0) + 1
    exclusions = report["exclusions"]

    def exclude(reason):
        exclusions[reason] = exclusions.get(reason, 0) + 1

    bounds = [(i, entry) for i, entry in enumerate(selected)
              if entry["slot"]["kind"] == "heap_meta"
              and entry["slot"].get("meta_op") in ("obj_remaining", "obj_size")]
    bounds.sort(key=lambda item: (item[1]["slot"]["meta_op"] != "obj_remaining",
                                  *_path_rank(item[1]["slot"]), item[1]["key"]))
    if not slots or len(slots) >= max_slots or not bounds:
        exclude("no_capacity_or_retained_bound")
        return
    if allocator_returns is None:
        exclude("allocator_evidence_unavailable")
        return
    if candidate_limit <= 0:
        exclude("candidate_capacity")
        return
    executable = options.get("executable_ranges", ())

    def non_scalar(visit, addr, width):
        if visit.pointer_leaf(addr, width):
            return True
        # A low half of a relocated return address is not a scalar. Compare
        # the containing full word, in original-image coordinates.
        start = addr // 8 * 8
        for cell in range(start, addr + width, 8):
            region = visit.region(cell)
            captured = region.read(cell - region.base, 8) if region else None
            if captured is not None and any(lo <= captured[0] - visit.bias < hi
                                            for lo, hi in executable):
                return True
        return False

    eligible = []
    hypotheses = {}
    visit_ids = {(v.case, v.perturb, v.hit): index for index, v in enumerate(visits)}
    for visit, unresolved, lifetime_barrier in contexts:
        check()
        fault = visit.events[-1]
        row = {"case_id": visit.case, "hit_id": visit.hit,
               "fault_kind": fault.get("fault_kind"), "quality": fault.get("quality"),
               "trigger": None, "reason": None}
        report["eligibility"].append(row)
        reason = None
        try:
            if fault.get("fault_kind") != "heap-buffer-overflow":
                reason = "wrong_fault_kind"
            elif _integer(fault.get("hit_id")) != visit.hit:
                reason = "wrong_fault_hit"
            else:
                width = _integer(fault.get("access_width"), 1)
                row["access_width"] = width
                if width <= 8:
                    # A scalar instruction's width is not a dynamic count,
                    # even if its dependency slice has an unresolved origin.
                    reason = "non_bulk_access"
                else:
                    row["trigger"] = "bulk"
                    base = _integer(fault.get("object_base"), 1)
                    size = _integer(fault.get("requested_size"))
                    offset = _integer(fault.get("tracked_offset"), -(1 << 63), (1 << 63) - 1)
                    addr = _integer(fault.get("access_addr"))
                    object_id = _integer(fault.get("object_id"), 1)
                    generation = _integer(fault.get("generation"), 1)
                    row["fault_time"] = {"object_base": base, "requested_size": size,
                                         "tracked_offset": offset, "access_addr": addr}
                    if fault.get("quality") not in ("tagged", "fallback"):
                        reason = "missing_fault_quality"
                    elif (base + size > _U64 + 1 or not 0 <= offset <= size or
                          base + offset != addr or addr + width > _U64 + 1):
                        reason = "inconsistent_fault_metadata"
                    elif lifetime_barrier or any(origin == "fault:object" for origin, _, _ in unresolved):
                        reason = "slice_lifetime_barrier"
                    elif (visit.case, 85, visit.hit) not in visit_ids:
                        reason = "unpaired_fault_visit"
                    else:
                        row["fault_time"]["remaining"] = size - offset
                        partners = []
                        for slot_id, entry in bounds:
                            if (visit.case, "fault") not in entry["origins"]:
                                continue
                            slot = entry["slot"]
                            visit._shadow_gap = False
                            status, pointer = _resolve_pointer(visit, slot["root"], slot["offsets"])
                            region = visit.region(pointer) if status == "OK" else None
                            if (region is None or region.kind != "heap" or region.state != "live"
                                    or not region.lifetime_known or visit._shadow_gap
                                    or region.site not in allocator_returns
                                    or (region.object_id, region.generation) != (object_id, generation)
                                    or region.base != base):
                                continue
                            partners.append((slot_id, entry))
                            row.setdefault("patch_time", []).append({
                                "slot_id": slot_id, "pointer": pointer,
                                "object_base": region.base, "object_size": region.size,
                                "remaining": region.base + region.size - pointer})
                        if not partners:
                            reason = "no_same_live_fault_object_bound"
                        else:
                            eligible.append((visit, width, partners))
        except _Reject:
            reason = "malformed_fault_metadata"
        if reason:
            row["reason"] = reason
            exclude(reason)
            continue
        expected = {width // scale: scale for scale in (1, 2, 4, 8) if width % scale == 0}
        rsp = visit.regs[4]
        stack = visit.region(rsp)
        if stack is None or stack.kind != "stack" or stack.state != "live":
            row["scan_reason"] = "missing_stack_prefix"
            continue
        end = min(rsp + 4096, stack.base + stack.size, _U64 + 1)
        # Stop at the first gap: the supplement has only readable-prefix
        # authority, unlike ordinary sliced (possibly unaligned) fields.
        prefix = next(stack.captured_ranges(rsp, end), None)
        if prefix is None or prefix[0] != rsp:
            row["scan_reason"] = "missing_stack_prefix"
            continue
        for cell_width in (4, 8):
            for addr in range(rsp + (-rsp) % cell_width, prefix[1] - cell_width + 1, cell_width):
                if report["cells_scanned"] % 64 == 0:
                    check()
                report["cells_scanned"] += 1
                captured = stack.read(addr - stack.base, cell_width)
                if captured is None or not captured[1]:
                    continue
                report["initialized_cells"] += 1
                if non_scalar(visit, addr, cell_width):
                    continue
                report["non_pointer_cells"] += 1
                scale = expected.get(captured[0])
                if scale is None:
                    continue
                report["exact_matches"] += 1
                key = addr - rsp, cell_width, scale
                if key not in hypotheses:
                    if len(hypotheses) >= candidate_limit:
                        exclude("candidate_capacity")
                        raise _Reject("candidate_capacity")
                    hypotheses[key] = set()
                hypotheses[key].add(visit.case)
    report["unique_offsets"] = len({key[0] for key in hypotheses})
    denominator = {visit.case for visit, _, _ in eligible}
    if not hypotheses:
        return
    certified = []
    for (offset, width, scale), cases in sorted(hypotheses.items()):
        check()
        slot = {"kind": "deref_chain", "root": {"kind": "reg", "reg": "rsp"},
                "offsets": [offset], "width": width, "signed": False}
        row = {"offset": offset, "width": width, "scale": scale,
               "support_cases": sorted(cases), "support": len(cases),
               "eligible_cases": len(denominator), "contradictory_cases": [],
               "missing_cases": [], "reason": None, "selected": False}
        report["matches"].append(row)
        # A source discovered on one fault is checked on every retained visit,
        # not only the visits which happened to match its learned width.
        values = []
        for index, visit in enumerate(visits):
            if index % 32 == 0:
                check()
            value = _evaluate(visit, slot)
            addr = visit.regs[4] + offset
            region = visit.region(addr)
            captured = region.read(addr - region.base, width) if region is not None else None
            reason = None
            if value[0] != "OK" or captured is None or non_scalar(visit, addr, width):
                reason = "speculative_unavailable_or_pointer"
            elif not captured[1]:
                reason = "speculative_uninitialized"
            if reason is not None:
                row["reason"] = row["reason"] or reason
                row["missing_cases"].append(visit.case)
            values.append(value)
        row["missing_cases"] = sorted(set(row["missing_cases"]))
        for visit, access_width, _ in eligible:
            status, value, _ = values[visit_ids[(visit.case, 85, visit.hit)]]
            if status == "OK" and visit.case not in row["missing_cases"] and value * scale != access_width:
                row["contradictory_cases"].append(visit.case)
        if row["reason"] is None and any(values[a][:2] != values[b][:2] for a, b in pairs):
            row["reason"] = "malloc_perturbation_inconsistent"
        if row["reason"]:
            exclude(row["reason"])
            continue
        # Keep one recipe across cases, resolving each run's own live object.
        partner_ids = set.intersection(*({slot_id for slot_id, _ in partners}
                                        for visit, _, partners in eligible if visit.case in cases))
        if not partner_ids:
            row["reason"] = "no_common_bound_route"
            exclude(row["reason"])
            continue
        # Each case contributes one any-hit activation and only on comparable
        # evidence. A known fire dominates another missing hit in that case;
        # otherwise every retained hit must be comparable to certify a nonfire.
        contrast_rows = []
        for slot_id, bound in [item for item in bounds if item[0] in partner_ids][:4]:
            states = {}
            for index in primary_indexes:
                visit = visits[index]
                bound_value = bound["values"][index]
                state = states.setdefault((visit.outcome, visit.case), [0, 0, False])
                state[1] += 1
                if bound_value[0] == "OK":
                    state[0] += 1
                    state[2] |= values[index][1] > bound_value[1] // scale
            summary = {"partner_slot": slot_id, "meta_op": bound["slot"]["meta_op"],
                       "target_known": 0, "normal_known": 0, "target_unknown": 0,
                       "normal_unknown": 0, "target_fires": 0, "normal_fires": 0,
                       "cases": []}
            known = set()
            fires = set()
            for (outcome, case), (known_hits, total_hits, fire) in sorted(states.items()):
                available = fire or known_hits == total_hits
                population = "normal" if outcome == "normal" else "target"
                summary[population + ("_known" if available else "_unknown")] += 1
                summary[population + "_fires"] += int(fire)
                summary["cases"].append({"case_id": case, "outcome": outcome,
                                         "known": available, "fires": fire,
                                         "comparable_hits": known_hits, "gap_hits": total_hits - known_hits})
                if available:
                    known.add((outcome, case))
                if fire:
                    fires.add((outcome, case))
            summary["available"] = bool(summary["normal_known"] and summary["target_known"])
            contrast_rows.append((summary, known, fires))
        row["contrast"] = [summary for summary, _, _ in contrast_rows]
        fingerprint = hashlib.sha256()
        for _, value, _ in values:
            fingerprint.update(value.to_bytes(8, "little"))
        certified.append((row, slot, fingerprint.digest(), contrast_rows))
    if not certified:
        return
    # Compare counts over common evidence for the same bound recipe. A gap
    # in an unrelated alternative bound must not erase usable normal controls.
    common_by_partner = {}
    for _, _, _, contrasts in certified:
        for summary, known, _ in contrasts:
            partner = summary["partner_slot"]
            if partner not in common_by_partner:
                common_by_partner[partner] = known.copy()
            else:
                common_by_partner[partner].intersection_update(known)
    for row, _, _, contrasts in certified:
        scored = []
        for summary, _, fires in contrasts:
            common = common_by_partner[summary["partner_slot"]]
            available = (any(outcome == "normal" for outcome, _ in common) and
                         any(outcome == "target_crash" for outcome, _ in common))
            target_fires = sum(outcome == "target_crash" for outcome, _ in fires & common)
            normal_fires = sum(outcome == "normal" for outcome, _ in fires & common)
            scored.append(((-target_fires, normal_fires) if available and options.get("contrast", True)
                           else (0, 0), summary["meta_op"] != "obj_remaining", summary["partner_slot"]))
        row["contrast_rank"], _, row["partner_slot"] = min(scored)
    certified.sort(key=lambda item: (-item[0]["support"], *item[0]["contrast_rank"],
                                     item[0]["offset"], item[0]["width"], item[0]["scale"]))
    # Defer empirically repeated copies until distinct hypotheses have had a
    # chance. Only overlapping narrow/wide equivalents are removed outright.
    distinct, repeated = [], []
    seen_values = set()
    overlapping = set()
    typed_sources = set()
    for rank, item in enumerate(certified, 1):
        row, slot, vector, _ = item
        row["rank"] = rank
        source = row["offset"], row["width"]
        if source in typed_sources:
            row["reason"] = "duplicate_typed_source"
            continue
        typed_sources.add(source)
        marker = row["offset"], vector
        if marker in overlapping:
            row["reason"] = "redundant_overlapping_width"
            continue
        overlapping.add(marker)
        (repeated if vector in seen_values else distinct).append(item)
        seen_values.add(vector)
    cap = min(options.get("max_additional_slots", 2), max_slots - len(slots))
    existing = {_canonical({key: slot[key] for key in ("kind", "root", "offsets", "width", "signed")}): slot["id"]
                for slot in slots if slot["kind"] == "deref_chain"}
    pending, pending_rows = [], []
    for row, slot, _, _ in distinct + repeated:
        check()
        key = _canonical(slot)
        if key in existing:
            row["reason"] = "existing_typed_source"
            row["slot_id"] = existing[key]
            continue
        if len(pending) >= cap:
            row["reason"] = "supplement_slot_cap"
            continue
        slot_id = len(slots) + len(pending)
        pending.append(dict(slot, id=slot_id, evidence_complete=True,
                            semantic_kind="size_or_index", signedness_source="inferred-unsigned",
                            label="inferred allocation size context"))
        pending_rows.append(row)
    # Until this last budget check, neither the plan nor the selected-report
    # inventory exposes any part of the proposed addition.
    check()
    slots.extend(pending)
    for row, slot in zip(pending_rows, pending):
        slot_id = slot["id"]
        row.update(selected=True, slot_id=slot_id)
        report["selected"].append({"slot_id": slot_id, "offset": row["offset"],
                                   "width": row["width"], "scale": row["scale"],
                                   "partner_slot": row["partner_slot"]})


def plan_observations(runs: list[dict], *, artifact_orig_sha256: str,
                      patch_location: int, fault_reference: int,
                      max_slots: int = 64, require_stability: bool = False,
                      max_events: int | None = None, max_objects: int | None = None,
                      allocator_returns: set[int] | None = None,
                      deadline: float | None = None,
                      checkpoint: Callable[[dict], None] | None = None,
                      allocation_aware_stack: bool = False,
                      _allocation_options: dict | None = None,
                      allocation_report: dict | None = None) -> dict:
    """Discover bounded fault-slice ingredients, including admissible K=0 plans.

    Seed 85 is required per case. A supplied partner checks stability; without
    one, discovery is partial or excluded if require_stability is set.
    Scalar-GPR collisions and
    case-weighted population separation rank paths, never gate slicing.
    Direct-fault bounds and varying direct values remain fallback ingredients
    without measured separation. Constant scalar/global paths with complete
    normal-contrast discovery are excluded; incomplete discovery or absent
    normals preserves direct-fault fallback without inventing separation votes.
    Initialization shadow gaps warn locally; empirical perturbation differences
    and unresolved dependencies exclude only affected candidates/origins.
    allocator_returns, when supplied, certifies main allocator-entry visibility:
    allocator-site roots and every sampled heap_meta object must use these exact
    return PCs. Payload roots need no allocator-site proof. Metadata preserves
    its allocator_ret_pcs for setup; DSO/unproved routes are explicit rejections.
    deadline is an absolute time.monotonic() deadline. checkpoint synchronously
    consumes a borrowed plan containing only fully evaluated slots; intermediate
    plans are explicitly partial. Neither callback nor deadline renews a budget.
    stability_only=True is restricted to perturbation 170 or alternate 51:
    completed patch snapshots validate values, never supply fault slices or
    outcome labels. Each case has at most one stability partner; the actual
    perturbation identity is never relabelled.
    Sampled captures explicitly limit discovery. Unpaired primary fault windows
    can discover paths, but only common-hit snapshots validate and rank them.
    A run may replace records with records_loader, a zero-argument callable
    returning fresh records from an authenticated immutable capture. Raw payload
    extensions and already normalized records are both accepted.
    Lazy runs retain snapshots/normal branches, reload each target once for
    slicing, then release its raw event objects. Loader failures propagate.
    Sparse regions preserve full extents with bounded captured segments. Partial
    visits require capture_complete=False and limit discovery; any missing leaf
    or pointer byte excludes the candidate, never supplying availability evidence.
    allocation_aware_stack explicitly enables a final offline width-matching
    supplement; ordinary callers retain identical plans. allocation_report is
    separate mutable comparison accounting, never serialized into the plan.
    _allocation_options is private sensitivity input: max_additional_slots (2,
    or offline-only 4), contrast (Boolean), and bound executable_ranges in
    original-image coordinates. No option grants additional trace/read authority.
    """
    if type(allocation_aware_stack) is not bool:
        raise ValueError("allocation_aware_stack must be Boolean")
    allocation_options = {} if _allocation_options is None else _allocation_options
    if (not isinstance(allocation_options, dict) or
            set(allocation_options) - {"max_additional_slots", "contrast", "executable_ranges"} or
            type(allocation_options.get("max_additional_slots", 2)) is not int or
            allocation_options.get("max_additional_slots", 2) not in (2, 4) or
            type(allocation_options.get("contrast", True)) is not bool):
        raise ValueError("invalid private allocation supplement options")
    for lo, hi in allocation_options.get("executable_ranges", ()):
        _integer(lo)
        _integer(hi, lo + 1, _U64 + 1)
    if allocation_report is not None and not isinstance(allocation_report, dict):
        raise ValueError("allocation_report must be a mutable dictionary")
    supplement_contexts = []
    supplement_report = {} if allocation_report is None else allocation_report
    _integer(patch_location)
    _integer(fault_reference)
    _integer(max_slots, maximum=64)
    if max_events is not None:
        _integer(max_events, 1, _MAX_CONFIGURED_LIMIT)
    if max_objects is not None:
        _integer(max_objects, 1, _MAX_CONFIGURED_LIMIT)
    if (not isinstance(artifact_orig_sha256, str) or len(artifact_orig_sha256) != 64 or
            any(c not in "0123456789abcdefABCDEF" for c in artifact_orig_sha256)):
        raise ValueError("artifact_orig_sha256 must be a SHA-256 hex digest")
    plan = {"schema_version": 1, "artifact_orig_sha256": artifact_orig_sha256.lower(),
            "patch_location": hex(patch_location), "fault_reference": hex(fault_reference),
            "analysis_status": "no_additional_separating_slot", "unobservable_reason": None,
            "analysis_completeness": "complete", "discovery_complete": True, "unresolved_origins": [],
            "alloc_hooks": [], "slots": [], "cooccurrence_groups": [],
            "diagnostics": [], "rejected_candidates": []}

    def order_unresolved():
        plan["unresolved_origins"].sort(key=lambda item: (
            item["case_id"], item["perturb"], item["hit_id"], item["origin"], item["reason"], item["pc"]))

    unchecked_stability = False

    def finish():
        # Missing perturbation checks limit the published evidence, but do
        # not turn fully observed constant values into unsampled contrasts.
        if unchecked_stability:
            plan.update(analysis_completeness="partial", discovery_complete=False)
        order_unresolved()
        if checkpoint is not None:
            checkpoint(plan)
        return plan

    diagnostic_seen = set()
    shadow_summary = {"code": "initialization_shadow_incomplete_summary",
                      "candidate_count": 0, "visit_count": 0,
                      "detail_count": 0, "omitted_candidate_count": 0}

    def diagnose(code, **context):
        diagnostic = {"code": code, **context}
        identity = _canonical(diagnostic)
        if identity not in diagnostic_seen:
            diagnostic_seen.add(identity)
            plan["diagnostics"].append(diagnostic)

    def limited(code, **context):
        plan["analysis_completeness"] = "partial"
        plan["discovery_complete"] = False
        diagnose(code, **context)

    def check():
        if deadline is not None and monotonic() >= deadline:
            raise _BudgetExpired

    def fail(code, **context):
        limited(code, **context)
        plan["analysis_status"] = code
        return finish()

    unresolved_seen = set()

    def record_unresolved(visit, origin, reason, pc):
        identity = (visit.case, visit.perturb, visit.hit, origin, reason, pc)
        if identity in unresolved_seen:
            return True
        plan["analysis_completeness"] = "partial"
        if len(plan["unresolved_origins"]) >= _MAX_UNRESOLVED:
            plan["discovery_complete"] = False
            diagnose("unresolved_origin_capacity")
            return False
        unresolved_seen.add(identity)
        plan["unresolved_origins"].append({"case_id": visit.case, "perturb": visit.perturb,
                                           "hit_id": visit.hit, "origin": origin,
                                           "reason": reason, "pc": pc})
        return True

    visits = []
    discovery_visits = []
    by_case = defaultdict(dict)
    excluded_cases = {}
    stability_cases = set()
    loading_records = False
    try:
        if not isinstance(runs, list) or not runs or len(runs) > 128:
            raise _Reject("corpus_capacity" if runs else "empty_corpus")
        for run in sorted(runs, key=lambda r: (r.get("case_id", ""), r.get("perturb", 0))):
            case, perturb = run["case_id"], run["perturb"]
            if not isinstance(case, str) or not case or len(case) > 256:
                raise _Reject("malformed_run")
            if type(perturb) is not int or perturb not in (51, 85, 170):
                raise _Reject("malformed_run")
            if perturb in by_case[case]:
                raise _Reject("duplicate_case_perturbation")
            loader = run.get("records_loader")
            if loader is not None:
                if not callable(loader) or "records" in run:
                    raise _Reject("malformed_run")
                # Loading/authentication errors are invocation failures, not
                # malformed evidence that can be silently excluded per case.
                loading_records = True
                records = loader()
                loading_records = False
            else:
                records = run.get("records")
            try:
                parsed = _parse_run(run, patch_location, fault_reference, check, records=records,
                                    max_events=max_events, max_objects=max_objects)
                if records[-1].get("stopped_at_finding"):
                    limited("stopped_at_finding", case_id=case, perturb=perturb)
                if perturb == 51:
                    limited("perturb_dependent_reachability", case_id=case, perturb=perturb)
                for visit in parsed:
                    if not visit.capture_complete:
                        limited("snapshot_byte_sampling", case_id=case, perturb=perturb, hit_id=visit.hit)
                sampling = records[-1].get("sampling")
                if sampling is not None:
                    limited("snapshot_sampling", case_id=case, perturb=perturb,
                            total_visits=sampling["total_visits"],
                            retained_visits=sampling["retained_visits"],
                            **({"policy": sampling["policy"]} if "policy" in sampling else {}))
                if run.get("stability_only", False):
                    stability_cases.add(case)
            except (_Reject, KeyError, TypeError, ValueError, AttributeError, OverflowError) as error:
                reason = error.code if isinstance(error, _Reject) else "malformed_trace"
                if (not require_stability and perturb in (51, 170)
                        and run.get("stability_only") is True):
                    diagnose("stability_unavailable", case_id=case, perturb=perturb, reason=reason)
                    continue
                excluded_cases.setdefault(case, reason)
                parsed = []
            if loader is not None:
                for visit in parsed:
                    if visit.outcome == "normal":
                        # Only normal branch order participates in divergence
                        # enrichment; scalar/memory operations are never used.
                        visit.events = [event for event in visit.events if event["kind"] == "branch"]
                    elif visit.events and visit.events[-1]["kind"] == "fault":
                        visit.records_loader = loader
                        visit.events = [visit.events[-1]]
                    else:
                        visit.events = []
            del records
            by_case[case][perturb] = parsed
        outcomes = defaultdict(int)
        for case, replays in by_case.items():
            reason = excluded_cases.get(case)
            if reason is None:
                if not require_stability and len(replays) == 1 and 85 in replays:
                    unchecked_stability = True
                    diagnose("stability_not_checked", case_id=case, perturb=85)
                    primary_discovery = left = replays[85]
                    right = ()
                elif set(replays) not in ({85, 170}, {51, 85}):
                    reason = "missing_perturbation_run"
                else:
                    partner = 170 if 170 in replays else 51
                    left, right = replays[85], replays[partner]
                    primary_discovery = left
                    stability_only = case in stability_cases
                    if not stability_only and left[-1].outcome != right[-1].outcome:
                        reason = "perturbation_outcome_mismatch"
                    elif [v.hit for v in left] != [v.hit for v in right]:
                        common = {v.hit for v in left} & {v.hit for v in right}
                        limited("perturbation_visit_mismatch", case_id=case)
                        if not common:
                            reason = "perturbation_visit_mismatch"
                        else:
                            left = replays[85] = [v for v in left if v.hit in common]
                            right = replays[partner] = [v for v in right if v.hit in common]
                            for visit in primary_discovery:
                                if (visit.hit not in common and visit.events and
                                        visit.events[-1]["kind"] == "fault"):
                                    limited("unpaired_fault_discovery", case_id=case,
                                            perturb=85, hit_id=visit.hit)
                    if stability_only:
                        for visit in right:
                            visit.outcome = left[-1].outcome
            if reason:
                excluded_cases[case] = reason
                limited(reason, case_id=case)
                continue
            # In paired cases only actual common-hit snapshots supply stability
            # checks and votes. A primary alone contributes its own visits once.
            discovery_visits.extend(primary_discovery)
            discovery_visits.extend(right)
            visits.extend(left)
            visits.extend(right)
            outcomes[left[-1].outcome] += 1
        for case in excluded_cases:
            del by_case[case]
        if any(count > 32 for count in outcomes.values()):
            raise _Reject("corpus_capacity")
    except _BudgetExpired:
        limited("analysis_budget_exhausted")
        return finish()
    except _Reject as error:
        return fail(error.code)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        if loading_records:
            raise
        return fail("malformed_trace")

    if not outcomes.get("target_crash"):
        if excluded_cases:
            return fail(next(iter(excluded_cases.values())))
        return fail("missing_target_crash")
    # A concrete value is harmless only with whole-slot producer proof at
    # every snapshot, including stability-only and unmatched discovery visits.
    fixed = dict(discovery_visits[0].architectural_live_ins)
    for visit in discovery_visits[1:]:
        evidence = dict(visit.architectural_live_ins)
        fixed = {reg: value for reg, value in fixed.items() if evidence.get(reg) == value}
    harmless = frozenset(fixed)
    for visit in discovery_visits:
        visit.harmless_live_ins = harmless
    collisions = defaultdict(list)
    normal_indexes = defaultdict(list)
    for index, visit in enumerate(visits):
        if visit.perturb == 85:
            collisions[_scalar_gprs(visit)].append(index)
        if visit.outcome == "normal":
            normal_indexes[visit.perturb].append(index)
    collision_groups = [indexes for indexes in collisions.values()
                        if {visits[i].outcome for i in indexes} == {"target_crash", "normal"}]
    paired_normals = {}
    for index, visit in enumerate(discovery_visits):
        if visit.outcome != "target_crash" or not visit.events or visit.events[-1]["kind"] != "fault":
            continue
        # One nearest normal supplies optional divergence enrichment; discovery
        # still uses the recent branches when no such partner exists.
        pool = normal_indexes[visit.perturb]
        nearest = min(pool, key=lambda i: (abs(visits[i].hit - visit.hit),
                                           visits[i].case, visits[i].hit), default=None)
        paired_normals[index] = [] if nearest is None else [visits[nearest]]
    candidates = {}
    postread = False
    post_io_state = False
    main_livein = False
    unreachable_targets = 0

    visit_indexes = {(v.case, v.perturb, v.hit): i for i, v in enumerate(visits)}
    pairs = [(visit_indexes[(case, 85, v.hit)], visit_indexes[(case, partner, v.hit)])
             for case, replays in by_case.items() for partner in replays if partner != 85
             for v in replays[85]]
    primary_indexes = [i for i, visit in enumerate(visits) if visit.perturb == 85]
    last_checkpoint = None
    last_publication = None

    def evaluate_entry(entry):
        slot = entry["slot"]
        values = []
        shadow_gaps = 0
        for index, visit in enumerate(visits):
            if index % 32 == 0:
                check()
            values.append(_evaluate(visit, slot))
            shadow_gaps += visit._shadow_gap
        check()
        statuses = {value[0] for value in values}
        reason = None
        if "UNCAPTURED" in statuses:
            reason = "uncaptured_snapshot_bytes"
        elif "UNKNOWN_LIFETIME" in statuses:
            reason = "unknown_object_lifetime"
        elif "EXCLUDED_GLOBAL" in statuses:
            reason = "excluded_global_range"
        elif "UNBOUNDED_OFFSET" in statuses:
            reason = "offset_out_of_bounds"
        elif "POINTER_VALUE" in statuses:
            reason = "pointer_value_not_scalar"
        elif "AMBIGUOUS_ALLOC_SITE" in statuses:
            reason = "ambiguous_alloc_site"
        elif any(values[a][:2] != values[b][:2] for a, b in pairs):
            reason = "malloc_perturbation_inconsistent"
        elif "OK" not in statuses:
            reason = "unavailable_all_visits"
        if reason:
            entry.update(reason=reason, values=values)
            return
        if slot["kind"] == "heap_meta":
            # Untracked freed objects are unavailable at runtime too; only
            # available values require a hookable allocation return site.
            sites = {value[2][1] for value in values
                     if value[0] == "OK" and value[2] is not None and value[2][0] == "heap"}
            if allocator_returns is not None and not sites <= allocator_returns:
                entry.update(reason="unsupported_runtime_allocator", values=values)
                return
            # Exact original return boundaries, not runtime heap addresses or
            # a claim that every allocation in this process is visible.
            entry["allocator_ret_pcs"] = [hex(site) for site in sorted(sites - {None})]
        separation = 0
        availability = False
        for indexes in collision_groups:
            score, differs = _separation(visits, values, indexes)
            separation += score
            availability |= differs
        population_score, population_availability = _separation(visits, values, primary_indexes)
        # The snapshot vector is immutable after evaluation; do not rebuild
        # its canonical identity at every synchronous checkpoint.
        identity = tuple((value[0], value[2]) if value[2] is not None else (value[0],)
                         for value in values)
        family = (tuple((status, *canonical[:3]) if canonical is not None else (status,)
                        for status, _, canonical in values)
                  if slot.get("meta_op") == "obj_remaining" else None)
        entry.update(values=values, identity=identity, metadata_family=family,
                     separation=separation,
                     availability=availability or population_availability,
                     population_score=population_score,
                     tier=1 if separation else 2 if population_score else 3)
        if shadow_gaps:
            shadow_summary["candidate_count"] += 1
            shadow_summary["visit_count"] += shadow_gaps
            if shadow_summary["detail_count"] < _MAX_SHADOW_DIAGNOSTICS:
                diagnose("initialization_shadow_incomplete", candidate=slot, visit_count=shadow_gaps)
                shadow_summary["detail_count"] += 1
            else:
                shadow_summary["omitted_candidate_count"] += 1
                if shadow_summary["omitted_candidate_count"] == 1:
                    plan["diagnostics"].append(shadow_summary)

    def publish(*, final=False):
        nonlocal last_publication
        accepted = []
        rejected = []
        for key, entry in sorted(candidates.items()):
            # An interrupted vector is never evidence, even for available hits.
            if "values" not in entry:
                continue
            reason = entry.get("reason")
            if reason == "unknown_object_lifetime":
                for visit, value in zip(visits, entry["values"]):
                    if value[0] == "UNKNOWN_LIFETIME":
                        for label in sorted(entry["labels"]):
                            record_unresolved(visit, label[4], reason, fault_reference)
            role = min((label[0] for label in entry["labels"]), key=_ROLE.__getitem__)
            if reason is None and entry["tier"] == 3 and outcomes.get("normal"):
                # Bounds metadata is meaningful direct-fault context even at
                # one invariant requested size. Constant scalar/global paths
                # with complete normal contrasts add no separation. Missing
                # visits/discovery coverage cannot establish that exclusion:
                # preserve proved direct-fault ingredients without inventing
                # value votes for an unmatched or omitted fault snapshot.
                direct_bounds = role == "direct_fault" and entry["slot"]["kind"] == "heap_meta"
                varying_direct = role == "direct_fault" and len({
                    value[:2] for value in entry["values"]}) > 1
                unmeasured_direct = role == "direct_fault" and not plan["discovery_complete"]
                if not direct_bounds and not varying_direct and not unmeasured_direct:
                    reason = "non_separating_populations"
            if reason == "unsupported_runtime_allocator":
                diagnose("unsupported_runtime_allocator", candidate=entry["slot"],
                         limitation="DSO-internal or otherwise unhooked allocations lack runtime heap metadata")
            if reason:
                rejected.append({"candidate": entry["slot"], "reason": reason})
                continue
            entry.update(role=role, key=key,
                         divergence=any(label[1].startswith("divergence:") for label in entry["labels"]))
            accepted.append(entry)
        if any(entry["tier"] < 3 for entry in accepted):
            retained = []
            for entry in accepted:
                if (entry["tier"] == 3 and entry["slot"].get("meta_op") == "is_live" and
                        all(value[:2] == ("OK", 1) for value in entry["values"])):
                    rejected.append({"candidate": entry["slot"], "reason": "constant_liveness_redundant"})
                else:
                    retained.append(entry)
            accepted = retained
        accepted.sort(key=lambda e: (e["tier"], -e["separation"], -e["population_score"],
                                    _ROLE[e["role"]], not e["divergence"],
                                    *_path_rank(e["slot"])[:2], -e["slot"]["width"], e["key"]))
        seen = {}
        unique = []
        remaining_families = set()
        for entry in accepted:
            identity = entry["identity"], entry["slot"]["signed"]
            if identity in seen:
                seen[identity]["origins"].update(entry["origins"])
                rejected.append({"candidate": entry["slot"], "reason": "canonical_duplicate"})
                continue
            seen[identity] = entry
            strength = (entry["tier"], -entry["separation"], -entry["population_score"],
                        _ROLE[entry["role"]], not entry["divergence"])
            family = entry["metadata_family"]
            marker = strength, family
            # A second interior remaining-size variant is still distinct
            # evidence, but cannot crowd out equally strong scalar consumers.
            entry["diversity_rank"] = int(family is not None and marker in remaining_families)
            if family is not None:
                remaining_families.add(marker)
            unique.append((strength, entry))
        if len(unique) > max_slots:
            unique.sort(key=lambda item: (*item[0], item[1]["diversity_rank"]))
        selected = []
        slots = []
        for _, entry in unique:
            if len(selected) >= max_slots:
                rejected.append({"candidate": entry["slot"], "reason": "slot_cap"})
                continue
            slots.append(dict(entry["slot"], id=len(selected), slice_role=entry["role"],
                              evidence_complete=True,
                              **({"allocator_ret_pcs": entry["allocator_ret_pcs"]}
                                 if entry["slot"]["kind"] == "heap_meta" else {}),
                              semantic_kind="size_or_index" if entry["slot"]["kind"] == "heap_meta" else "scalar",
                              nullable_observed=any(v[0] == "NULL" for v in entry["values"]),
                              availability_discriminating=entry["availability"],
                              separated_pair_count=entry["separation"], ranking_tier=entry["tier"],
                              population_score=entry["population_score"], signedness_source="dynamic-insn"))
            selected.append(entry)
        groups = defaultdict(set)
        for slot_id, entry in enumerate(selected):
            for origin in entry["origins"]:
                groups[origin].add(slot_id)
        sites = sorted({int(entry["slot"]["root"]["site_pc"], 16) for entry in selected
                        if entry["slot"].get("root", {}).get("kind") == "alloc_site"})
        plan.update(slots=slots, rejected_candidates=rejected,
                    cooccurrence_groups=[list(group) for group in sorted({
                        tuple(sorted(group)) for group in groups.values() if len(group) > 1})],
                    alloc_hooks=[{"site_id": i, "kind": "tracked_allocator", "ret_pc": hex(site)}
                                 for i, site in enumerate(sites)],
                    analysis_status="ok" if selected else "no_additional_separating_slot")
        if final:
            if allocation_aware_stack:
                try:
                    check()
                    _allocation_stack(selected, slots, supplement_contexts, visits, pairs,
                                      primary_indexes, max_slots=max_slots,
                                      allocator_returns=allocator_returns,
                                      options=allocation_options, report=supplement_report,
                                      check=check, candidate_limit=_MAX_CANDIDATES - len(candidates))
                except _BudgetExpired:
                    limited("analysis_budget_exhausted")
                    supplement_report["interrupted"] = "analysis_budget_exhausted"
                except _Reject as error:
                    limited(error.code)
                    supplement_report["interrupted"] = error.code
            if not selected and plan["unresolved_origins"]:
                diagnose("incomplete_dependencies")
            return finish()
        publication = (tuple((entry["key"], entry["role"], tuple(sorted(entry["origins"])))
                             for entry in selected), len(plan["diagnostics"]),
                       shadow_summary["candidate_count"], len(plan["unresolved_origins"]))
        if publication == last_publication:
            return
        last_publication = publication
        completeness, discovered = plan["analysis_completeness"], plan["discovery_complete"]
        plan.update(analysis_completeness="partial", discovery_complete=False)
        try:
            finish()
        finally:
            plan.update(analysis_completeness=completeness, discovery_complete=discovered)

    def admit(slot, label, origin):
        nonlocal last_checkpoint
        check()
        key = _canonical(slot)
        entry = candidates.get(key)
        if entry is None:
            if len(candidates) >= _MAX_CANDIDATES:
                raise _Reject("candidate_capacity")
            entry = candidates[key] = {"slot": slot, "labels": set(), "origins": set()}
        changed = label not in entry["labels"] or origin not in entry["origins"]
        entry["labels"].add(label)
        entry["origins"].add(origin)
        if "values" not in entry:
            evaluate_entry(entry)
        if changed and checkpoint is not None and "reason" not in entry:
            if last_checkpoint is None or monotonic() - last_checkpoint >= _CHECKPOINT_INTERVAL:
                publish()
                # The synchronous consumer can be expensive. Its elapsed time
                # must not make the very next admission publish again.
                last_checkpoint = monotonic()
        if len(candidates) >= _MAX_CANDIDATES:
            raise _Reject("candidate_capacity")
        return entry

    def paths(visit, *args, **kwargs):
        check()
        try:
            yield from _paths(visit, *args, allocator_returns=allocator_returns, check=check, **kwargs)
        except _Reject as error:
            limited(error.code, case_id=visit.case, perturb=visit.perturb, hit_id=visit.hit)

    metadata_paths = {}
    slice_groups = defaultdict(list)
    for index, visit in enumerate(discovery_visits):
        if visit.outcome == "target_crash" and visit.events and visit.events[-1]["kind"] == "fault":
            slice_groups[(visit.case, visit.hit)].append(index)
    def slice_window(visit, normals):
        if visit.records_loader is None:
            return _slice(visit, normals, check)
        # The loader authenticates the immutable capture before and after
        # decoding. Keep its event objects only until this one terminal window
        # has been reduced to slice targets; snapshots remain first-pass data.
        records = visit.records_loader()
        if not isinstance(records, list):
            raise _Reject("malformed_trace")
        if records and isinstance(records[0], dict) and "snapshot_payloads" in records[0]:
            records = resolve_snapshot_payloads(records, check, max_events=max_events,
                                                max_objects=max_objects)
        window = []
        collecting = False
        for index in range(1, len(records) - 1):
            if index % 256 == 1:
                check()
            record = records[index]
            if record["kind"] == "patch":
                collecting = record["hit_id"] == visit.hit
            elif collecting:
                window.append(record)
        if not window or window[-1] != visit.events[-1]:
            raise _Reject("malformed_trace")
        marker = visit.events
        visit.events = window
        try:
            return _slice(visit, normals, check)
        finally:
            visit.events = marker

    def prioritized_slices():
        prepared = []
        for indexes in slice_groups.values():
            slices = []
            incomplete = set()
            failed = False
            # Pair proofs before admitting either seed, but checkpoint direct
            # inputs immediately rather than waiting for every later slice.
            for index in indexes:
                visit = discovery_visits[index]
                try:
                    check()
                    sliced = slice_window(visit, paired_normals[index])
                except _Reject as error:
                    limited(error.code, case_id=visit.case, perturb=visit.perturb, hit_id=visit.hit)
                    failed = True
                    continue
                slices.append((index, sliced))
                if allocation_aware_stack and visit.perturb == 85:
                    supplement_contexts.append((visit, frozenset(sliced[4]), sliced[5]))
                for origin, reason, pc in sorted(sliced[4]):
                    incomplete.add(origin)
                    record_unresolved(visit, origin, reason, pc)
            if not failed:
                group = [(index, sliced, incomplete) for index, sliced in slices]
                prepared.extend(group)
                yield "direct_fault", group
        # No lower-priority target can consume the cap before all visits'
        # direct inputs have been considered.
        for role in sorted(_ROLE, key=_ROLE.__getitem__):
            if role != "direct_fault":
                yield role, prepared

    try:
        for role, slices in prioritized_slices():
            for index, sliced, incomplete in slices:
                check()
                visit = discovery_visits[index]
                registers, memory, metadata, origins, _, lifetime_barrier = sliced
                complete = lambda dep: dep[0] == role and dep[4] not in incomplete
                metadata = [(target, dep) for target, dep in metadata if complete(dep) and not lifetime_barrier]
                postread |= any(origin_role == role and role != "addr_dep" and source == "syscall"
                                for origin_role, _, source in origins)
                post_io_state |= any(origin_role == role and role != "addr_dep" and source == "io_state"
                                     for origin_role, _, source in origins)
                main_livein |= bool(metadata)
                for reg, labels in sorted(registers.items()):
                    for label in sorted(labels):
                        if not complete(label):
                            continue
                        if role != "addr_dep" and visit.region(visit.regs[reg]) is None:
                            main_livein = True
                        region = visit.region(visit.regs[reg])
                        if region is not None and region.kind == "heap" and not lifetime_barrier:
                            metadata.append((visit.regs[reg], label))
                for start, end, label in sorted(set(memory)):
                    if not complete(label):
                        continue
                    if role != "addr_dep":
                        main_livein = True
                    if not lifetime_barrier:
                        metadata.extend((max(start, region.base), label) for region in visit.regions
                                        if region.kind == "heap" and start < region.base + region.size
                                        and region.base < end)
                    for start, width in visit.memory_chunks(start, end):
                        check()
                        reachable = False
                        target_pointer = width == 8 and visit.pointer_leaf(start, width)
                        for slot in paths(visit, start, width, label[3] and width == label[2]):
                            reachable = True
                            entry = admit(slot, label, (visit.case, label[1]))
                            if entry is None:
                                continue
                            pointer_cell = (width == 8 and
                                            (target_pointer or any(entry["values"][visit_indexes[
                                                (normal.case, normal.perturb, normal.hit)]][0] == "POINTER_VALUE"
                                                for normal in paired_normals[index])))
                            if pointer_cell and not lifetime_barrier:
                                root = ({"kind": "global", "rva": slot["rva"]}
                                        if slot["kind"] == "global" else slot["root"])
                                offsets = [] if slot["kind"] == "global" else slot["offsets"]
                                for operation in ("obj_size", "obj_remaining", "is_live"):
                                    pointer_slot = {"kind": "heap_meta", "root": root,
                                                    "offsets": offsets, "meta_op": operation,
                                                    "width": 8, "signed": False}
                                    admit(pointer_slot, label, (visit.case, label[1]))
                        unreachable_targets += not reachable
                metadata_targets = {}
                for target, label in metadata:
                    region = visit.region(target)
                    if region is None or visit.excluded_global(target, 8):
                        continue
                    key = id(visit), id(region)
                    if key not in metadata_targets:
                        metadata_targets[key] = (target, set())
                    metadata_targets[key][1].add(label)
                for key, (target, labels) in metadata_targets.items():
                    cached = metadata_paths.get(key)
                    if cached is None:
                        cached = metadata_paths[key] = []
                        source = paths(visit, target, 8, False, metadata=True)
                        discovering = True
                    else:
                        source = cached
                        discovering = False
                    for slot in source:
                        if discovering:
                            cached.append(slot)
                        for label in sorted(labels):
                            admit(slot, label, (visit.case, label[1]))
    except _BudgetExpired:
        limited("analysis_budget_exhausted")
    except _Reject as error:
        limited(error.code)
    if unreachable_targets:
        diagnose("unreachable_from_patch_roots", fragment_count=unreachable_targets,
                 max_depth=4, max_pointer_cells=_MAX_POINTER_CELLS)
    if postread:
        diagnose("ORIGIN_POST_PATCH_SYSCALL")
    if post_io_state:
        diagnose("ORIGIN_POST_PATCH_IO_STATE")
    if ((postread or post_io_state) and not main_livein and not plan["unresolved_origins"] and
            plan["discovery_complete"]):
        diagnose("post_patch_input_read" if postread else "post_patch_io_state")
        plan["unobservable_reason"] = "post-patch-input-read" if postread else "post-patch-io-state"
        # Address-only facts do not make newly read input observable upstream.
        candidates.clear()
        return publish(final=True)

    return publish(final=True)
