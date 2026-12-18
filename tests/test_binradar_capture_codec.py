"""Host-only v3/v4 framing and native/Python storage parity."""
from pathlib import Path
import hashlib
import struct
import subprocess
import zlib

import pytest

from binradar import binradar_capture as storage
from binradar import binradar_taosc_predicates as predicates

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def native():
    subprocess.run(["make", "-C", str(ROOT / "tracer/tests/osprey"), "cache-capture"],
                   check=True, capture_output=True, timeout=30)
    return ROOT / "tracer/tests/osprey/work/cache_capture"


def record(version=4, entries=(), *, cwe=True, branch=0, stack=b"stack", obs=True):
    flags = (2 if cwe else 0) | (8 if obs else 0)
    raw = predicates.CACHED_SNAPSHOT_HEADER.pack(
        predicates.CACHED_SNAPSHOT_MAGIC, version, 0, branch, len(stack), flags,
        2 if obs else 0, 19 if obs else 0)
    if cwe:
        if version == 3:
            clamps = [(0, 0)] * 256
            for index, begin, end in entries:
                clamps[index] = (begin, end)
            raw += predicates.CACHED_SNAPSHOT_CLAMPS.pack(*(v for pair in clamps for v in pair))
        else:
            raw += struct.pack("<I", len(entries))
            raw += b"".join(struct.pack("<IQQ", *entry) for entry in entries)
    registers = list(range(16))
    registers[2] = 1 << 63
    raw += predicates.CACHED_SNAPSHOT_REGS.pack(*registers) + stack
    if obs:
        raw += bytes([0, 4]) + bytes(6) + struct.pack("<QQ", 42, 0)
    return raw


def run_native(native, tmp_path, raw, *, compressed=False, cwe=True, stack=5, descriptor="p0"):
    source = tmp_path / ("source.brch.zlib" if compressed else "source.brch")
    source.write_bytes(zlib.compress(raw, 1) if compressed else raw)
    return subprocess.run([str(native), str(source), str(tmp_path / "stored"),
                           str(int(cwe)), str(stack), "2", "19", descriptor],
                          capture_output=True, timeout=3)


@pytest.mark.parametrize("version", [3, 4])
@pytest.mark.parametrize("second_version", [3, 4])
@pytest.mark.parametrize("entries", [(), ((255, 0, 9),),
    ((0, 0, 7), (128, 9, 0), (255, 4, 9)), tuple((i, i + 1, i + 3) for i in range(256))])
def test_sparse_preserves_slots_observations_and_evaluation(native, tmp_path, version, second_version, entries):
    raw = record(version, entries) + record(second_version, ((3, 8, 12),))
    states, error = predicates.parse_cached_snapshots(raw)
    assert error is None
    dense, error = predicates.parse_cached_snapshots(record(3, entries) + record(3, ((3, 8, 12),)))
    assert error is None and states == dense
    assert states[0].observation_values == (42, 0)
    for descriptor in ("p0", "c1p0", "c2p2q2"):
        result = run_native(native, tmp_path, raw, descriptor=descriptor)
        # A predicate trap is not reusable evidence; p0 and pointer predicates are total.
        if descriptor == "p0":
            expected = [0, 0]
        else:
            predicate = predicates.parse_predicate_descriptor(descriptor)
            expected = predicates.evaluate_cached_predicate(predicate, states)
        if 2 in expected:
            assert result.returncode == 1
        else:
            assert result.returncode == 0, result.stderr.decode()
            assert result.stderr.strip() == "".join(map(str, expected)).encode()
            assert predicates.parse_cached_snapshots(result.stdout) == (states, None)


@pytest.mark.parametrize("cwe", [False, True])
@pytest.mark.parametrize("compressed", [False, True])
def test_large_capture_storage_roundtrip(native, tmp_path, cwe, compressed):
    raw = record(entries=((255, 1, 2),), cwe=cwe, stack=bytes(1184)) * 100
    result = run_native(native, tmp_path, raw, compressed=compressed, cwe=cwe, stack=1184)
    assert result.returncode == 0, result.stderr.decode()
    stored = tmp_path / "stored.brch.zlib"
    assert stored.stat().st_size < len(raw) // 10
    assert storage.read_capture_bytes(stored) == raw
    assert predicates.parse_cached_snapshots(result.stdout) == predicates.parse_cached_snapshots(raw)


@pytest.mark.parametrize("raw", [
    record(entries=((256, 1, 2),)),
    record(entries=((3, 1, 2), (3, 4, 5))),
    record(entries=((3, 1, 2), (2, 4, 5))),
    record(entries=((3, 0, 0),)),
    record()[:40] + struct.pack("<I", 257),
    record()[:42],
    record(entries=((1, 2, 3),))[:-1],
    record() + record()[:45],
])
def test_malformed_sparse_stream_never_yields_prefix(native, tmp_path, raw):
    states, error = predicates.parse_cached_snapshots(raw)
    assert error and states == []
    assert run_native(native, tmp_path, raw).returncode == 1


@pytest.mark.parametrize("damage", ["truncated", "trailing", "concatenated", "corrupt"])
def test_incomplete_compression_is_rejected_by_both_readers(native, tmp_path, damage):
    data = zlib.compress(record() * 40)
    if damage == "truncated":
        data = data[:-1]
    elif damage == "trailing":
        data += b"tail"
    elif damage == "concatenated":
        data += zlib.compress(record())
    else:
        data = data[:-1] + bytes([data[-1] ^ 1])
    source = tmp_path / "bad.brch.zlib"
    source.write_bytes(data)
    with pytest.raises(ValueError, match="invalid-compressed"):
        storage.read_capture_bytes(source)
    result = subprocess.run([str(native), str(source), str(tmp_path / "stored"), "1", "5", "2", "19", "p0"],
                            capture_output=True, timeout=3)
    assert result.returncode == 1


@pytest.mark.parametrize('version', [3, 4])
def test_repeated_wire_prefix_preserves_values_and_rejects_partial_tail(version):
    first = record(version, ((0, 1, 4),), obs=False, stack=b'abc')
    other = record(version, ((0, 3, 5),), obs=False, branch=1, stack=b'ghi')
    raw = first + first[:-3] + b'def' + other + first
    states, error = predicates.parse_cached_snapshots(raw)
    assert error is None
    assert [(s.stack, s.branch, s.clamps[0]) for s in states] == [
        (b'abc', 0, (1, 4)), (b'def', 0, (1, 4)),
        (b'ghi', 1, (3, 5)), (b'abc', 0, (1, 4))]
    for tail in (first[:-1], first[:37], record(version, obs=False, stack=b'longer')):
        invalid, error = predicates.parse_cached_snapshots(raw + tail)
        assert error and not invalid


def test_batch_numeric_leaves_and_ordered_guards_match_scalar_at_boundaries():
    parse = predicates.parse_CWE805_predicate
    pointer = 's->rax >= i->begin && s->rax < i->end'
    overflow = '8 * s->rbx <= i->end - i->begin'
    expressions = [pointer, overflow, '1 * s->rbx < i->end - i->begin',
                   '2 * ((uint16_t *)s->rsp)[1] <= i->end - i->begin',
                   '((uint64_t *)s->rsp)[0] >= i->begin && ((uint64_t *)s->rsp)[0] < i->end',
                   f'({pointer}) || ({overflow})', f'({pointer}) && ({overflow})']
    empty, live = (0, 0), (100, 108)
    states = [predicates.CachedSnapshot(0, 0, (value, size) + (0,) * 14, clamps,
                                        value.to_bytes(8, 'little') + bytes(8))
              for clamps in ((empty,), (empty, live, live), (live, empty), ((200, 100),), ((21, 21),))
              for value in (99, 100, 107, 108, 1 << 18) for size in (0, 1, 8, 1 << 63)]
    for text in expressions:
        tree = parse(text)
        expected = [predicates.evaluate_cached_branch(tree, state) for state in states]
        assert predicates.evaluate_cached_predicate(tree, states) == expected


def test_compression_threshold_and_incompressible_fallback(tmp_path):
    for raw, expected in ((bytes(4095), ".brch"), (bytes(4096), ".brch.zlib"),
                          (hashlib.shake_256(b"fixture").digest(8192), ".brch")):
        suffix, data = storage.encode_capture_bytes(raw)
        assert suffix == expected
        path = tmp_path / ("capture" + suffix)
        path.write_bytes(data)
        assert storage.read_capture_bytes(path) == raw
