"""Interchange and publication guarantees for the shared runtime table."""
from dataclasses import replace

import pytest
import sbsv

from binradar import binradar_taosc_predicates as api


@pytest.fixture
def manifest(tmp_path):
    path = tmp_path / api.RUNTIME_MANIFEST_NAME
    api.write_runtime_predicates(path, api.PredicateFamily.GENERIC_ERM, [
        api.PredicateRecord(1, 7, "", "p0"),
        api.PredicateRecord(2, 0xffffffff, "", "=v0o0"),
    ], {"schema_version": 1, "count": 1, "plan_crc32": 0xffffffff, "plan_sha256": "f" * 64})
    return path


def test_runtime_table_is_ordered_sbsv_and_retains_physical_lines(manifest):
    parser = sbsv.parser(ignore_unknown=False)
    parser.add_schema("[manifest] [version: int] [kind: str] [count: int]")
    parser.add_schema("[observation] [schema_version: int] [count: int] [plan_crc32: int] [plan_sha256: str]")
    parser.add_schema("[predicate] [id: int] [source_line: int] [descriptor: str]")
    with manifest.open() as stream:
        rows = parser.load(stream)
    assert [row.schema_name for row in parser.data] == ["manifest", "observation", "predicate", "predicate"]
    assert rows["observation"] == [api.load_runtime_observation(manifest)]
    assert [(row["source_line"], row["descriptor"]) for row in rows["predicate"]] == [
        (7, "p0"), (0xffffffff, "=v0o0")]
    table = api.load_runtime_manifest(manifest)
    assert table.source_lines == {1: 7, 2: 0xffffffff}
    assert table.predicates == {1: "p0", 2: "=v0o0"}


@pytest.mark.parametrize("before,after", [
    (b"[version 3]", b"[version 2]"),
    (b"[count 2]", b"[count 1]"),
    (b"[count 2]", b"[count 3]"),
    (b"[count 2]", b"[count 1048577]"),
    (b"[count 2]", b"[count 2] [count 2]"),
    (b"[kind generic-erm]", b"[kind CWE805-erm]"),
    (b"[id 2]", b"[id 1]"),
    (b"[source_line 7]", b"[source_line 07]"),
    (b"[source_line 7]", b"[source_line 0]"),
    (b"[source_line 7]", b"[source_line 4294967296]"),
    (b"[plan_crc32 4294967295]", b"[plan_crc32 4294967296]"),
    (b"f" * 64, b"0" * 64),
    (b"[descriptor p0]", b"[descriptor p0] [ignored x]"),
    (b"[descriptor p0]", b"[descriptor p0\x00]"),
    (b"[descriptor p0]", b"[descriptor p" + b"0" * 4095 + b"]"),
    (b"[descriptor =v0o0]\n", b"[descriptor =v0o0]"),
    (b"[descriptor =v0o0]\n", b"[descriptor =v0o0]\n\n"),
])
def test_malformed_manifest_cannot_authorize_candidates(manifest, before, after):
    manifest.write_bytes(manifest.read_bytes().replace(before, after))
    with pytest.raises(ValueError):
        api.load_runtime_predicates(manifest)


def test_header_lookup_is_fresh_but_does_not_admit_a_partial_table(manifest):
    assert api.load_runtime_observation(manifest)["count"] == 1
    headers = manifest.read_bytes().splitlines(keepends=True)[:2]
    manifest.write_bytes(b"".join(headers).replace(b"f" * 64, b"a" * 64))
    assert api.load_runtime_observation(manifest)["plan_sha256"] == "a" * 64
    with pytest.raises(ValueError):
        api.load_runtime_manifest(manifest)


def test_late_write_failure_preserves_published_manifest(manifest):
    original = manifest.read_bytes()
    row = api.PredicateRecord(1, 2, "", "p0")
    with pytest.raises(ValueError, match="source line"):
        api.write_runtime_predicates(manifest, api.PredicateFamily.GENERIC_ERM,
                                     [row, replace(row, runtime_id=2, source_line=0)])
    assert manifest.read_bytes() == original
