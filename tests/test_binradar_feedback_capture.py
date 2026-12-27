"""Commit, identity, escaping and compatibility boundaries for concrete journals."""

import json
from types import SimpleNamespace

import pytest

from binradar.binradar_feedback_capture import CaptureJournal, read_case, unpack_branches


@pytest.fixture
def capture(tmp_path):
    filename = ' test]["x"\r\n\t\\\u03bb '
    artifact = tmp_path / 'demo] ["artifact"\\\n\u03bb'
    artifact.write_bytes(b"test")
    (tmp_path / "minimized").mkdir()
    (tmp_path / "minimized" / filename).write_bytes(b"case")
    journal = CaptureJournal(tmp_path, "verifier", workdir=tmp_path, candidates=range(1, 7))
    journal.start(7, filename)
    return journal, filename, artifact


def test_committed_groups_round_trip_including_escaped_names_and_torn_tail(capture, tmp_path):
    journal, name, artifact = capture
    journal.record(7, name, representative=1, members=[], branches=None, probe=None,
                   artifact=artifact, observation="attempted-unusable")
    journal.record(7, name, representative=1, members=[1], branches=[], probe=None,
                   artifact=artifact, snapshots=[])
    journal.skip(7, name, [4, 3, 2], "not-run-global-reject")
    probe = SimpleNamespace(exit_info="crash", concrete_oracle="qasan-main-v2",
                            concrete_fault_addr=0, concrete_fault_source="relocated",
                            raw_fault_addr=(1 << 64) - 1)
    journal.record(7, name, representative=6, members=[6, 5], branches=[2, 0, 1, 2, 1],
                   probe=probe, artifact=artifact)
    path = journal.directory / "7.sbsv"
    assert not path.with_suffix(".jsonl").exists()
    before_terminal = list(read_case(tmp_path, "verifier", 7))
    journal.finish("exhausted")
    with path.open("ab") as stream:
        stream.write(b'[trace] [artifact_name "\xce')
    rows = list(read_case(tmp_path, "verifier", 7))
    assert rows == before_terminal
    assert [row["kind"] for row in rows] == ["input", "trace", "trace", "skip", "trace"]
    assert rows[0]["file"] == name
    assert rows[3] == {"kind": "skip", "members": "2-4", "reason": "not-run-global-reject"}
    traces = [row for row in rows if row["kind"] == "trace"]
    assert all(row["artifact_name"] == artifact.name for row in traces)
    assert [row["key"] for row in traces] == ["c7-v1", "c7-v2", "c7-v3"]
    assert [unpack_branches(row["hits"], row["branches"]) for row in traces] == [
        None, [], [2, 0, 1, 2, 1]]
    assert traces[-1]["fault_valid"] is True and traces[-1]["fault_addr"] == 0
    assert traces[-1]["raw_fault_addr"] == (1 << 64) - 1


def test_complete_snapshot_vector_keeps_packed_encoding(capture, tmp_path):
    from binradar.binradar_taosc_predicates import CachedSnapshot
    from binradar.branch_runs import BranchRuns

    journal, name, artifact = capture
    vector = BranchRuns(((0, 4096), (1, 1)))
    states = [CachedSnapshot(1, 0, (0,) * 16)] * 4096 + [CachedSnapshot(1, 1, (0,) * 16)]
    journal.record(7, name, representative=1, members=[1], branches=vector, probe=None,
                   artifact=artifact, snapshots=states)
    _, trace = read_case(tmp_path, "verifier", 7)
    assert trace["branches"] == "00" * 1024 + "01"
    assert unpack_branches(trace["hits"], trace["branches"]) == vector
    path = journal.directory / "7.sbsv"
    path.write_text(path.read_text().replace(trace["branches"], "rle:0:4096,1:1"))
    with pytest.raises(ValueError, match="branch runs"):
        list(read_case(tmp_path, "verifier", 7))


@pytest.mark.parametrize("encoded", ["rle:0:4098", "rle:2:4097,1:0", "rle:0:4096,0:1", "rle:3:4097"])
def test_feedback_rejects_invalid_branch_runs(encoded):
    with pytest.raises(ValueError):
        unpack_branches(4097, encoded)


def test_legacy_jsonl_only_when_sbsv_absent(capture, tmp_path):
    journal, name, artifact = capture
    journal.record(7, name, representative=1, members=[1], branches=[1], probe=None,
                   artifact=artifact)
    path = journal.directory / "7.sbsv"
    expected = list(read_case(tmp_path, "verifier", 7))
    legacy = path.with_suffix(".jsonl")
    legacy.write_text("".join(json.dumps(row) + "\n" for row in expected) + '{"kind":')
    path.write_bytes(b"[invalid]\n")
    with pytest.raises(ValueError):
        list(read_case(tmp_path, "verifier", 7))
    path.write_bytes(b"[inp")
    assert list(read_case(tmp_path, "verifier", 7)) == []
    path.unlink()
    assert list(read_case(tmp_path, "verifier", 7)) == expected
    legacy.write_text('{"kind":"input",' + json.dumps(expected[0])[1:] + "\n")
    with pytest.raises(ValueError, match="duplicate"):
        list(read_case(tmp_path, "verifier", 7))


@pytest.mark.parametrize("bad", [
    "", "# comment", "[terminal] [reason exhausted]", "[skip] [members 2]",
    "[skip] [members 2] [reason x] [reason y]", "[skip] [members 2] [extra z] [reason x]",
    "[skip] [members 2] [reason x] trailing", "[skip] [members 2] [reason x]\r",
    "[skip] [members 4-2] [reason x]", "[skip] [members 2,2] [reason x]",
    "[skip] [members 1-3] [reason x]", "[skip] [members none] [reason x]",
    '[input] [case 7] [file "again"] [sha256 ' + "a" * 64 + "]",
])
def test_invalid_committed_row_fails_after_valid_prefix(capture, tmp_path, bad):
    journal, name, _ = capture
    journal.skip(7, name, [1], "rejected")
    with (journal.directory / "7.sbsv").open("ab") as stream:
        stream.write((bad + "\n").encode())
    rows = read_case(tmp_path, "verifier", 7)
    assert next(rows)["file"] == name
    assert next(rows)["members"] == "1"
    with pytest.raises(ValueError):
        next(rows)


@pytest.mark.parametrize("old,new", [
    ("[branches 01]", "[branches 03]"), ("[branches 01]", "[branches 05]"),
    ("[hits 1]", "[hits 01]"), ("[fault_valid false]", "[fault_valid 0]"),
    ("[key c7-v1]", "[key c7-v2]"), ("[members 1]", "[members 2]"),
    ("[state_reason not-captured]", "[state_reason none]"),
])
def test_invalid_trace_is_not_evidence(capture, tmp_path, old, new):
    journal, name, artifact = capture
    journal.record(7, name, representative=1, members=[1], branches=[1], probe=None,
                   artifact=artifact)
    path = journal.directory / "7.sbsv"
    path.write_text(path.read_text().replace(old, new))
    with pytest.raises(ValueError):
        list(read_case(tmp_path, "verifier", 7))
