"""Single-first selector contracts; no native build or target execution."""
from concurrent.futures import CancelledError
import hashlib
import json
import os
import sys
from pathlib import Path
from threading import Barrier, Event, Lock
import pytest

from binradar import patch_selection as selector
from binradar.patch_selection import SelectionError


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write(path: Path, data: bytes | str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    return path


def _identity(run: Path, *, location="0x401a82", **changes) -> Path:
    value = {"schema_version": 1, "kind": "original-only-minimizer", "binary": "fixture",
             "original_sha256": _sha(b"original"), "invocation": ["@@"],
             "patch_location": location,
             "poc": {"path": "input/poc/poc", "sha256": _sha(b"malicious")}, **changes}
    return _write(run / "original-identity.json", json.dumps(value))


def _case(case_id: int, filename: str, data: bytes, *, exit_info="crash",
          fault="401c30", location="401a82", hits=1) -> str:
    return (f"[testcase] [original-result] [id {case_id}] [file {filename}] "
            f"[input-sha256 {_sha(data)}] [version 4] [exit {exit_info}] "
            f"[patch-loc {location}] [func-entry 4018c0] [patch-hit {hits}] [func-hit 1] "
            f"[fault-addr {fault if exit_info == 'crash' else 0}] "
            f"[tracer-fault-valid false] [tracer-fault-source unavailable] "
            f"[tracer-fault-addr 0] [tracer-fault-image none] [tracer-fault-image-offset 0] "
            f"[memcheck-policy unavailable] [patch-func-candidates [4018c0:1]] "
            f"[stacktrace []] [concrete-oracle qasan-main-v2] "
            f"[concrete-fault-valid {'true' if exit_info == 'crash' else 'false'}] "
            f"[raw-fault-addr {fault if exit_info == 'crash' else 0}] [concrete-fault-source "
            f"{'native' if exit_info == 'crash' else 'unavailable'}] [time 1]")


@pytest.fixture
def subject(tmp_path):
    subject = tmp_path / "subject"
    subject.mkdir()
    _write(subject / "config.env", "POC_INPUT=input/poc/poc\nPOC_DIR=input/poc\n"
                                   "BINARY=fixture\nTEST_CMD=@@\n")
    source = subject / "workdir"
    _write(source / "args", "fixture @@\n")
    _write(source / "poc", "poc")
    _write(source / "input/poc/poc", b"malicious")
    _write(source / "weakness", "CWE-823\n")
    _write(source / "patch-format", "ERM CWE-823\n")
    _write(source / "fixture.orig", b"original")
    _write(source / "patch-location", "401a82\n")
    _write(source / "destinations", "401a1f\n401b59\n")
    _write(source / "trace/crash.address", "401c30\n")
    _write(source / "trace/qasan.log", "#0 0x401c30 in crash\n")
    _write(source / "generate-concrete.env",
           'BINARY="fixture"\nTEST_CMD="@@ "\nPATCH_LOC="0x401a82"\n'
           'POC_INPUT="input/poc/poc"\nPOC_DIR="input/poc"\n')
    run = source / "out" / "br-gen-con-00000"
    _write(run / "minimized/0_first", b"malicious")
    _write(run / "minimized/1_second", b"normal")
    _write(run / "minimizer.sbsv", "\n".join([
        "[minimizer] [baseline] [version 1] [baseline original]",
        _case(0, "0_first", b"malicious"),
        _case(1, "1_second", b"normal", exit_info="ok"),
        "[minimizer] [done]",
        "",
    ]))
    _identity(run)
    return subject, source, run


def test_metadata_accepts_native_init_without_local_patch_artifacts(subject):
    _, source, _ = subject
    metadata = selector._metadata(source)
    assert metadata["binary"] == "fixture"
    assert metadata["location_text"] == "0x401a82"
    assert metadata["destination"] == 0x401a1f
    assert metadata["destinations"] == [0x401a1f, 0x401b59]
    assert metadata["format"] == "ERM CWE-823"
    assert metadata["original_sha256"] == _sha(b"original")


@pytest.mark.parametrize("row", ["not-an-address", "-1", "10000000000000000", "40118e 401a1f"])
def test_upstream_destinations_reject_malformed_addresses(subject, row):
    _, source, _ = subject
    _write(source / "destinations", row + "\n")
    with pytest.raises(SelectionError, match="invalid hexadecimal address"):
        selector._metadata(source)


def test_metadata_uses_ordered_upstream_destinations(subject):
    _, source, _ = subject
    _write(source / "destinations", "401b59\n0\n401a1f\n401b59\n")
    metadata = selector._metadata(source)
    assert metadata["destination"] == 0x401b59
    assert metadata["destinations"] == [0x401b59, 0, 0x401a1f]


@pytest.mark.parametrize("changes", [
    {"schema_version": True}, {"schema_version": 1.0}, {"binary": None},
    {"invocation": "@@"}, {"invocation": [1]},
    {"original_sha256": "not-a-digest"}, {"original_sha256": int("1" * 64)},
    {"poc": {"path": "input/poc/poc", "sha256": int("1" * 64)}},
    {"patch_location": "401a82"},
    {"patch_location": "0x0"}, {"patch_location": "0x10000000000000000"},
    {"poc": {"sha256": _sha(b"malicious")}},
    {"poc": {"path": "input/poc/poc", "sha256": "not-a-digest"}},
])
def test_selector_rejects_shared_identity_shape(subject, changes):
    _, _, run = subject
    _identity(run, **changes)
    with pytest.raises(SelectionError, match="invalid producer original-only execution identity"):
        selector._execution_identity(run)


def test_selector_missing_identity_requests_regeneration(subject):
    _, _, run = subject
    (run / "original-identity.json").unlink()
    with pytest.raises(SelectionError, match="original-identity.json; regenerate original-only evidence"):
        selector._execution_identity(run)


def test_producer_identity_rejects_noncurrent_original(subject):
    _, source, run = subject
    _write(source / "fixture.orig", b"rebuilt")
    with pytest.raises(SelectionError, match="producer original-only identity"):
        selector._concrete(run, selector._metadata(source))


@pytest.mark.parametrize("terminal,expected", [("done", "done"),
                                               ("stopped", "wall-time-reached")])
def test_concrete_corpus_requires_current_terminal_marker(subject, terminal, expected):
    _, _, run = subject
    text = (run / "minimizer.sbsv").read_text().replace(
        "[minimizer] [done]",
        "[minimizer] [done]" if terminal == "done"
        else "[minimizer] [stopped] [reason wall-time-reached]")
    _write(run / "minimizer.sbsv", text)
    rows, marker = selector._concrete_rows(run, 0x401a82, check_inputs=True)
    assert marker == expected and len(rows) == 2
    _write(run / "minimizer.sbsv", text.replace("[minimizer] [done]", "")
           .replace("[minimizer] [stopped] [reason wall-time-reached]", ""))
    with pytest.raises(SelectionError, match="completed minimizer marker"):
        selector._concrete_rows(run, 0x401a82, check_inputs=True)


@pytest.mark.parametrize("field,value", [
    ("[patch-loc 401a82]", "[patch-loc 401000]"),
    ("[patch-hit 1]", "[patch-hit 0]"),
    ("[concrete-oracle qasan-main-v2]", "[concrete-oracle unknown]"),
])
def test_concrete_corpus_rejects_wrong_site_hit_oracle_or_fault(subject, field, value):
    _, _, run = subject
    text = (run / "minimizer.sbsv").read_text().replace(field, value, 1)
    _write(run / "minimizer.sbsv", text)
    with pytest.raises(SelectionError):
        selector._concrete_rows(run, 0x401a82, check_inputs=True)


def test_concrete_corpus_rejects_changed_inputs_and_duplicates(subject):
    _, _, run = subject
    _write(run / "minimized/0_first", b"changed")
    with pytest.raises(SelectionError, match="identity changed"):
        selector._concrete_rows(run, 0x401a82, check_inputs=True)
    _write(run / "minimized/0_first", b"malicious")
    text = (run / "minimizer.sbsv").read_text()
    row = text.splitlines()[1]
    _write(run / "minimizer.sbsv", text.replace(row, row + "\n" + row))
    with pytest.raises(SelectionError, match="duplicate concrete case"):
        selector._concrete_rows(run, 0x401a82, check_inputs=True)


def test_selector_keeps_completed_admission_separate_from_live_prefix(subject):
    from binradar.concrete_stream import ConcreteReader, ConcreteWriter, HEADER

    _, source, run = subject
    metadata = selector._metadata(source)
    completed = selector._concrete(run, metadata)
    manifest = run / "minimizer.sbsv"
    lines = manifest.read_bytes().splitlines(keepends=True)
    manifest.write_bytes(HEADER)
    writer = ConcreteWriter(run, json.loads((run / "original-identity.json").read_text()),
                            started_at=0.0)
    for raw, row in zip(lines[1:-1], completed["rows"]):
        with manifest.open("ab") as stream:
            stream.write(raw)
        writer.append(raw)
        writer.commit(row["sha256"])
    writer.publish()
    live = ConcreteReader(run)
    assert live.poll() == completed["rows"] and not live.closed
    with pytest.raises(SelectionError, match="completed minimizer marker"):
        selector._concrete(run, metadata)

    with manifest.open("ab") as stream:
        stream.write(lines[-1])
    writer.append(lines[-1])
    with pytest.raises(SelectionError, match="completed committed boundary"):
        selector._concrete(run, metadata)
    writer.close("done")
    assert selector._concrete(run, metadata) == completed
    assert live.poll() == [] and live.closed


@pytest.mark.parametrize("detail", ["missing-representative", "unusable-representative"])
def test_selector_preserves_representative_failure_diagnosis(subject, detail):
    from binradar.concrete_stream import ConcreteWriter, HEADER

    _, source, run = subject
    (run / "minimizer.sbsv").write_bytes(HEADER)
    identity = json.loads((run / "original-identity.json").read_text())
    writer = ConcreteWriter(run, identity, started_at=0.0)
    writer.unavailable(detail)
    with pytest.raises(SelectionError, match=rf"{detail}: representative PoC"):
        selector._concrete(run, selector._metadata(source))


def test_concrete_identity_changes_with_terminal_kind(subject):
    _, source, run = subject
    concrete = selector._concrete(run, selector._metadata(source))
    assert concrete["terminal"] == "done" and concrete["cases"] == 2
    changed = (run / "minimizer.sbsv").read_text().replace(
        "[minimizer] [done]", "[minimizer] [stopped] [reason wall-time-reached]")
    _write(run / "minimizer.sbsv", changed)
    other = selector._concrete(run, selector._metadata(source))
    assert other["terminal"] == "wall-time-reached"
    assert other["cases_sha256"] != concrete["cases_sha256"]


def test_observation_budget_derives_from_producer_case_wall_times(subject):
    _, _, run = subject
    # No timestamped rows: the floor applies.
    assert selector._observation_budget(run) == 180
    prefix = "[testcase] [try] [id 0] / 1: [file fuzzolic-tests/case.dat] [time 0]\n"
    header = (run / "minimizer.sbsv").read_text().splitlines()[0]
    rows = (run / "minimizer.sbsv").read_text().splitlines()
    cases = [line for line in rows if "[original-result]" in line]
    _write(run / "minimizer.sbsv", "\n".join([
        header,
        "2026-11-30 04:00:00,000 - " + prefix.rstrip("\n"),
        "2026-11-30 04:00:37,000 - " + cases[0],
        "2026-11-30 04:00:37,000 - " + prefix.replace("[time 0]", "[time 37000]").rstrip("\n"),
        "2026-11-30 04:00:39,000 - " + cases[1],
        "[minimizer] [done]",
        "",
    ]))
    # 37 seconds slowest case × 6 = 222, rounded up to 240 seconds.
    assert selector._observation_budget(run) == 240
    _write(run / "minimizer.sbsv", "\n".join([
        header,
        "2026-11-30 04:00:00,000 - " + prefix.rstrip("\n"),
        "2026-11-30 05:30:00,000 - " + cases[0],
        "[minimizer] [done]",
        "",
    ]))
    assert selector._observation_budget(run) == 3600


def test_explicit_observation_timeout_reaches_every_observation(
        tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    seen = []
    original = backend.observe

    def observe(workdir, settings, input_path, **kwargs):
        seen.append(settings["BINRADAR_QEMU_EXEC_TIMEOUT"])
        return original(workdir, settings, input_path, **kwargs)

    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(selector.parse_args([
        "--subject", str(subject_dir), "--workdir", str(source),
        "--concrete-run", str(run), "--output", str(output),
        "--observation-timeout", "321"]))
    assert seen and set(seen) == {"321"}


@pytest.mark.parametrize("option", ["--observation-timeout", "--evaluation-timeout"])
@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "-inf"])
def test_cli_rejects_invalid_observation_timeout(tmp_path, option, value):
    with pytest.raises(SystemExit):
        selector.parse_args(["--subject", str(tmp_path), "--workdir", str(tmp_path / "w"),
                             "--concrete-run", str(tmp_path / "c"), option, value])


def test_families_use_upstream_classification_not_reconstructed_signals():
    for family in selector.SINGLE_FORMATS:
        metadata = {"format": family, "weakness": family.split()[1],
                    "location": 0x401000, "native_crash": 0x401000}
        assert selector._single_family(metadata) == family
        expected = "ERM CWE-805" if metadata["weakness"] == "CWE-805" else "ERM generic"
        assert selector._erm_family(metadata) == expected
    assert selector._single_family({"format": "ERM CWE-823"}) is None
    assert selector._erm_family({"weakness": "CWE-823"}) == "ERM generic"


def _fake_selection(root: Path, *, kind="single", terminal="done", schema=5) -> dict:
    policy = "target-normal-v1" if schema == 4 else "target-normal-v2"
    binary = "fixture"
    _write(root / "fixture.orig", b"original")
    for name in ("fixture.brpatched", "fixture.brpatched.json"):
        _write(root / name, name.encode())
    environment = ('BINARY="fixture"\nTEST_CMD="@@"\nPATCH_LOC="0x401a82"\n'
                   'POC_INPUT="input/poc/poc"\nPOC_DIR="input/poc"\n')
    _write(root / "generate-concrete.env", environment)
    source = root.with_name(root.name + "-source")
    source_files = {
        "fixture.orig": b"original", "args": "fixture @@\n", "poc": "poc\n",
        "weakness": "CWE-617\n", "patch-format": "Single CWE-617\n",
        "patch-location": "401a82\n", "destinations": "401a1f\n",
        "generate-concrete.env": environment, "trace/crash.address": "401a82\n",
        "trace/qasan.log": "#0 0x401c30 in crash\n", "input/poc/poc": b"malicious",
    }
    for name, content in source_files.items():
        _write(source / name, content)
    _write(source / "config.env", environment)
    _write(root / "patch-selection.json", "{}")
    if kind == "erm":
        _write(root / "stack-size", "64\n")
    artifacts = {}
    for path in sorted(root.iterdir()):
        if path.is_file() and path.name != "patch-selection.json":
            artifacts[path.name] = {"path": path.name, "sha256": _sha(path.read_bytes())}
    probe = "[version 4]" + _case(0, "0_first", b"malicious").split("[version 4]", 1)[1].rsplit(" [time", 1)[0]
    original = {"id": 0, "input_sha256": _sha(b"malicious"),
                "status": "observed", "scope": "target", "diagnostics": [],
                "artifact_sha256": _sha(b"original"), "target_crash": True,
                "outcome": {"outcome": "crash", "fault_addr": 0x401c30, "fault_valid": True},
                "patch_hits": 1, "branches": None, "probe": probe}
    proof = {"schema_version": 2, "acceptance_policy": policy,
             "status": "accepted", "originals": [original],
             "observations": [{"id": 0, "input_sha256": _sha(b"malicious"), "scope": "target",
                               "original": selector._compact(original),
                               "candidate": {"outcome": "normal", "fault_addr": 0,
                                             "fault_valid": False, "patch_hits": 1,
                                             "branches": [1]}, "status": "repaired"}],
             "summary": {"repaired": 1, "preserved": 0, "diagnostic": 0,
                         "unavailable": 0, "rejected": 0, "required_unavailable": 0}}
    evaluation = _write(root / "evaluation.json", json.dumps(proof))
    artifacts["evaluation.json"] = {"path": "evaluation.json",
                                    "sha256": _sha(evaluation.read_bytes())}
    trial = _write(root / "trials/000-cwe-617/evaluation.json", json.dumps({
        **proof, "family": "Single CWE-617", "location": "0x401a82", "destination": "0x401a1f"}))
    artifacts["trials/000-cwe-617/evaluation.json"] = {
        "path": "trials/000-cwe-617/evaluation.json",
        "sha256": _sha(trial.read_bytes())}
    value = {"schema_version": schema, "acceptance_policy": policy,
             "kind": "single-first-selection", "status": "selected",
             "selection": kind, "binary": binary,
             "trials": [{"family": "Single CWE-617", "location": "0x401a82", "destination": "0x401a1f",
                         "status": "accepted", "reason": None,
                         "evaluation": artifacts["trials/000-cwe-617/evaluation.json"]}],
             "patch_format": "Single CWE-617" if kind == "single" else "ERM generic",
             "patch_location": "0x401a82", "patch_destination": "0x401a1f",
             "concrete_run": str(root / "concrete"),
             "concrete": {"path": str(root / "concrete"), "minimizer_sha256": "",
                          "location": "0x401a82", "binary": binary,
                          "original_sha256": _sha(b"original"), "cases": 1,
                          "terminal": terminal, "cases_sha256": ""},
             "source": {"workdir": str(source), "original_sha256": _sha(b"original"),
                        "weakness": "CWE-617", "patch_format": "Single CWE-617",
                        "native_crash": 0x401a82,
                        "configuration": {"subject": str(source),
                                          "artifact": selector._reference(source, source / "config.env")},
                        "artifacts": selector._source_references(source, binary)},
             "artifacts": artifacts,
             "verified": False, "binradar_verification": "not_run"}
    if schema == 5:
        value["normal_controls"] = 0
    value["stage"] = {"kind": "upstream-taosc-stage",
                      "status": "built" if kind == "single" else "prepared",
                      "guard_status": 0, "original_sha256": _sha(b"original"),
                      **{key: value[key] for key in ("binary", "patch_format",
                                                    "patch_location", "patch_destination")}}
    if kind == "single":
        value["evaluation"] = artifacts["evaluation.json"]
        value["publication"] = {"kind": "single-patch", "status": "published",
                                "artifact": artifacts["fixture.brpatched"],
                                "patch_format": value["patch_format"],
                                "patch_location": value["patch_location"],
                                "patch_destination": value["patch_destination"],
                                "verified": False, "binradar_verification": "not_run"}
    return value


def _fake_concrete(root: Path, value: dict) -> None:
    run = root / "concrete"
    _write(run / "fixture.orig", b"original")
    _write(run / "minimized/0_first", b"malicious")
    _write(run / "minimizer.sbsv", "\n".join([
        "[minimizer] [baseline] [version 1] [baseline original]",
        _case(0, "0_first", b"malicious"),
        "[minimizer] [done]" if value["concrete"]["terminal"] == "done"
        else "[minimizer] [stopped] [reason wall-time-reached]",
        "",
    ]))
    _identity(run)
    value["concrete"]["identity"] = selector._reference(run, run / "original-identity.json")
    rows, terminal = selector._concrete_rows(run, 0x401a82, check_inputs=True)
    value["concrete"].update(minimizer_sha256=_sha((run / "minimizer.sbsv").read_bytes()),
                             cases=len(rows), cases_sha256=selector._case_digest(rows, terminal))
    value["source_concrete"] = dict(value["concrete"])
    value["target"] = selector._target({**value["concrete"], "rows": rows},
                                        selector._metadata(Path(value["source"]["workdir"])))
    proof = json.loads((root / "evaluation.json").read_text())
    evidence = _write(root / "original-evidence.json", json.dumps({
        "schema_version": 2, "acceptance_policy": value["acceptance_policy"], "location": value["patch_location"],
        "target": value["target"], "observations": proof["originals"]}))
    value["original_evidence"] = value["artifacts"]["original-evidence.json"] = selector._reference(root, evidence)


@pytest.mark.parametrize("terminal", ["done", "wall-time-reached"])
def test_schema_four_erm_is_authenticated_without_mutation(tmp_path, terminal):
    root = tmp_path / "selected"
    value = _fake_selection(root, kind="erm", schema=4, terminal=terminal)
    _fake_concrete(root, value)
    _write(root / "patch-selection.json", json.dumps(value))
    before = {str(path.relative_to(tmp_path)): path.read_bytes()
              for path in tmp_path.rglob("*") if path.is_file()}
    assert selector.load_patch_selection(root, strict_verify=True) == value
    assert "normal_controls" not in value
    assert before == {str(path.relative_to(tmp_path)): path.read_bytes()
                      for path in tmp_path.rglob("*") if path.is_file()}


@pytest.mark.parametrize("damage", ["single", "schema-three", "policy", "source", "corpus", "artifact",
                                    "original-policy", "original-target", "trial-policy", "target", "count"])
def test_schema_four_admission_retains_erm_identity_and_original_proof_gates(tmp_path, damage):
    root = tmp_path / "selected"
    value = _fake_selection(root, kind="single" if damage == "single" else "erm", schema=4)
    _fake_concrete(root, value)
    if damage == "schema-three":
        value["schema_version"] = 3
    elif damage == "policy":
        value["acceptance_policy"] = "target-normal-v2"
    elif damage == "source":
        _write(Path(value["source"]["workdir"]) / "fixture.orig", b"changed original")
    elif damage == "corpus":
        _write(root / "concrete/minimized/0_first", b"changed input")
    elif damage == "artifact":
        _write(root / "stack-size", "32\n")
    elif damage.startswith("original-"):
        path = root / "original-evidence.json"
        proof = json.loads(path.read_text())
        if damage == "original-policy":
            proof["acceptance_policy"] = "target-normal-v2"
        else:
            proof["observations"][0]["target_crash"] = False
        _write(path, json.dumps(proof))
        value["original_evidence"] = value["artifacts"][path.name] = selector._reference(root, path)
    elif damage == "trial-policy":
        path = root / value["trials"][0]["evaluation"]["path"]
        proof = json.loads(path.read_text())
        proof["acceptance_policy"] = "target-normal-v2"
        _write(path, json.dumps(proof))
        reference = selector._reference(root, path)
        value["trials"][0]["evaluation"] = value["artifacts"][reference["path"]] = reference
    elif damage == "target":
        value["target"]["fault_addr"] += 1
    elif damage == "count":
        value["normal_controls"] = 1
    _write(root / "patch-selection.json", json.dumps(value))
    with pytest.raises(SelectionError):
        selector.load_patch_selection(root, strict_verify=True)


def test_selection_authentication_rejects_changed_artifacts_and_corpus(tmp_path):
    root = tmp_path / "selected"
    root.mkdir()
    value = _fake_selection(root)
    _fake_concrete(root, value)
    _write(root / "patch-selection.json", json.dumps(value))
    assert selector.load_patch_selection(root, strict_verify=True)["selection"] == "single"

    _write(root / "fixture.brpatched", b"tampered")
    with pytest.raises(SelectionError, match="checksum mismatch"):
        selector.load_patch_selection(root, strict_verify=True)
    _write(root / "fixture.brpatched", b"fixture.brpatched")
    _write(root / "concrete/minimized/0_first", b"changed")
    with pytest.raises(SelectionError, match="identity changed"):
        selector.load_patch_selection(root, strict_verify=True)


@pytest.mark.parametrize("missing", ["source_concrete", "source", "source.artifacts",
                                      "both", "empty-artifacts", "partial-artifacts"])
def test_selection_authentication_rejects_old_or_incomplete_source_binding(tmp_path, missing):
    root = tmp_path / "selected"
    root.mkdir()
    value = _fake_selection(root)
    _fake_concrete(root, value)
    if missing in ("source_concrete", "both"):
        del value["source_concrete"]
    if missing == "source":
        del value["source"]
    elif missing in ("source.artifacts", "both"):
        del value["source"]["artifacts"]
    elif missing == "empty-artifacts":
        value["source"]["artifacts"] = {}
    elif missing == "partial-artifacts":
        del value["source"]["artifacts"]["fixture.orig"]
    _write(root / "patch-selection.json", json.dumps(value))
    with pytest.raises(SelectionError, match="source concrete identity|source preparation identit"):
        selector.load_patch_selection(root, strict_verify=True)


def test_selection_authentication_rejects_format_and_verification_lies(tmp_path):
    root = tmp_path / "selected"
    root.mkdir()
    value = _fake_selection(root)
    _fake_concrete(root, value)
    value["verified"] = True
    _write(root / "patch-selection.json", json.dumps(value))
    with pytest.raises(SelectionError, match="verification"):
        selector.load_patch_selection(root, strict_verify=True)
    value["verified"] = False
    value["patch_format"] = "ERM generic"
    _write(root / "patch-selection.json", json.dumps(value))
    with pytest.raises(SelectionError, match="ERM format"):
        selector.load_patch_selection(root, strict_verify=True)


@pytest.mark.parametrize("argv,error", [
    ([], "--workdir"),
    (["--workdir", "w"], "--concrete-run"),
])
def test_cli_requires_explicit_preparation_and_corpus(tmp_path, argv, error):
    with pytest.raises(SystemExit) as raised:
        selector.parse_args(["--subject", str(tmp_path), *argv])
    assert raised.value.code == 2


def test_cli_defaults_output_beside_workdir(tmp_path):
    args = selector.parse_args(["--subject", str(tmp_path), "--workdir", str(tmp_path / "w"),
                               "--concrete-run", str(tmp_path / "c")])
    assert args.output == tmp_path / "w-patch"
    with pytest.raises(SystemExit):
        selector.parse_args(["--subject", str(tmp_path), "--workdir", str(tmp_path / "w"),
                             "--concrete-run", str(tmp_path / "c"), "--workers", "33"])


class FakeBackend:
    """Record selector calls; never build or execute a real patch."""

    def __init__(self, tmp_path, *, mode="accept", setup_rejected=(),
                 reject_actions=(), nonhits=(), guard_status=0):
        self.tmp_path = tmp_path
        self.mode = mode
        self.setup_rejected = set(setup_rejected)
        self.reject_actions = set(reject_actions)
        self.nonhits = set(nonhits)
        self.guard_status = guard_status
        self.stages = []
        self.setups = []
        self.observations = []

    def stage(self, workdir, format_text, location, destination, timeout, environment):
        self.stages.append((Path(workdir).name, format_text, location, destination))
        built = not format_text.startswith("ERM ")
        marker = {"kind": "upstream-taosc-stage", "guard_status": self.guard_status,
                  "status": "built" if built else "prepared",
                  "binary": "fixture", "patch_format": format_text,
                  "patch_location": location, "patch_destination": destination,
                  "original_sha256": _sha(b"original"), "verified": False}
        _write(Path(workdir) / "patch-format", format_text + "\n")
        _write(Path(workdir) / "patch-location", location.removeprefix("0x") + "\n")
        _write(Path(workdir) / "destinations", destination.removeprefix("0x") + "\n")
        _write(Path(workdir) / "patch-destination", destination.removeprefix("0x") + "\n")
        if format_text.endswith("CWE-805"):
            _write(Path(workdir) / "trace/malloc.calls", "0 400100\n1 400200\n")
            _write(Path(workdir) / "trace/malloc.returns", "400110\n")
            _write(Path(workdir) / "trace/private-trial-diagnostic", "not a dependency")
        if not built:
            _write(Path(workdir) / "stack-size", "64\n")
        if built:
            for suffix in ("patched", "brpatched", "brpatched.json"):
                _write(Path(workdir) / f"fixture.{suffix}", f"{suffix}:{destination}")
        return marker

    def setup(self, workdir, timeout, environment):
        self.setups.append(Path(workdir).name)
        raw_destination = (Path(workdir) / "patch-destination").read_text().strip()
        destination = f"0x{raw_destination.removeprefix('0x')}"
        total = 0 if raw_destination in self.setup_rejected or destination in self.setup_rejected else 1
        for suffix in ("e9map.json", "brobs.json"):
            _write(Path(workdir) / f"fixture.brpatched.{suffix}", f"{suffix}:{destination}")
        _write(Path(workdir) / "binradar.env",
               f'TOTAL_PATCHES="{total}"\nFILTER_TOTAL_PATCHES="{total}"\n')
        _write(Path(workdir) / "filter.sbsv",
               f"[filter] [res] [id 1] [pass {'true' if total else 'false'}] "
               f"[new-id {1 if total else -1}] (fixture)\n")
        return {"TOTAL_PATCHES": str(total), "FILTER_TOTAL_PATCHES": str(total)}

    def observe(self, workdir, settings, input_path, *, artifact, directory, patch_id=0,
                deadline=None):
        assert Path(workdir).is_dir() and self.tmp_path in Path(directory).parents
        original = artifact.endswith(".orig")
        if self.mode == "timeout":
            raise selector.ExecutionUnavailable("timeout")
        if self.mode == "unavailable":
            raise RuntimeError("observation-unavailable: fixture")
        content = Path(input_path).read_bytes()
        location = settings["PATCH_LOC"]
        self.observations.append((artifact, location, content))
        crash = content in (b"malicious", b"unrelated")
        fault = 0x401c30 if content == b"malicious" else 0x402bad if crash else 0
        hits = 0 if (location, content) in self.nonhits else 1
        rejected = not original and (self.mode == "reject"
                    or (self.mode == "accept-second" and workdir.name.endswith("0x401a1f"))
                    or (location, (Path(workdir) / "patch-destination").read_text().strip())
                    in self.reject_actions)
        if original and self.mode == "drift" and crash:
            fault = 0x402bad
        if not original:
            if content == b"malicious" and not rejected:
                crash, fault = False, 0
            if content == b"unrelated" and self.mode == "erase-other":
                crash, fault = False, 0
            if content == b"normal" and self.mode in ("unknown-normal", "new-crash"):
                crash, fault = True, 0 if self.mode == "unknown-normal" else 0x402bad
        outcome = "crash" if crash else "normal"
        if not original and self.mode == "trap":
            outcome = "trap"
        serialized = _case(0, "unused", content,
                           exit_info="crash" if crash else "ok", fault=f"{fault:x}",
                           location=location.removeprefix("0x"), hits=hits)
        probe = "[version 4]" + serialized.split("[version 4]", 1)[1].rsplit(" [time", 1)[0]
        return {"artifact_sha256": ("b" * 64 if not original and self.mode == "wrong-artifact"
                                    else _sha((Path(workdir) / artifact).read_bytes())),
                "input_sha256": ("c" * 64 if not original and self.mode == "wrong-input"
                                 else _sha(content)),
                "outcome": {"outcome": outcome, "fault_addr": fault,
                            "fault_valid": crash and fault != 0},
                "patch_hits": hits, "probe": probe,
                "branches": None if original else [1] if content == b"malicious" else [0]}


@pytest.fixture
def single_subject(subject):
    subject_dir, source, run = subject
    # Native init chooses Single at its direct fault site.
    _write(source / "patch-format", "Single CWE-823\n")
    _write(source / "patch-location", "401c30\n")
    _write(source / "trace/crash.address", "401c30\n")
    _write(source / "generate-concrete.env",
           'BINARY="fixture"\nTEST_CMD="@@ "\nPATCH_LOC="0x401c30"\n'
           'POC_INPUT="input/poc/poc"\nPOC_DIR="input/poc"\n')
    text = (run / "minimizer.sbsv").read_text().replace("patch-loc 401a82", "patch-loc 401c30")
    _write(run / "minimizer.sbsv", text)
    _identity(run, location="0x401c30")
    return subject_dir, source, run


def _select_args(subject_dir, source, run, output):
    return selector.parse_args(["--subject", str(subject_dir), "--workdir", str(source),
                                "--concrete-run", str(run), "--output", str(output)])


def _install(monkeypatch, backend):
    monkeypatch.setattr(selector, "_stage", backend.stage)
    monkeypatch.setattr(selector, "_setup", backend.setup)
    monkeypatch.setattr(selector, "observe", backend.observe)


def test_selector_publishes_accepted_single_and_authenticates_it(
        tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    before = {str(path.relative_to(source)): path.read_bytes()
              for path in source.rglob("*") if path.is_file()}
    output = tmp_path / "patch"
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    assert selector.select(_select_args(subject_dir, source, run, output)) == 0
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "single"
    assert saved["patch_format"] == "Single CWE-823"
    assert saved["patch_location"] == "0x401c30"
    assert saved["patch_destination"] == "0x401a1f"
    assert saved["trials"][0]["status"] == "accepted"
    assert saved["publication"]["artifact"]["path"] == "fixture.brpatched"
    assert (output / "evaluation.json").is_file()
    assert (output / "fixture.brpatched").read_text() == "brpatched:0x401a1f"
    for suffix in ("e9map.json", "brobs.json"):
        name = f"fixture.brpatched.{suffix}"
        assert saved["artifacts"][name]["sha256"] == _sha(f"{suffix}:0x401a1f".encode())
        assert (output / name).read_text() == f"{suffix}:0x401a1f"
    # Source preparation and the produced corpus stay byte-identical.
    after = {str(path.relative_to(source)): path.read_bytes()
             for path in source.rglob("*") if path.is_file()}
    assert after == before
    assert not (tmp_path / "patch" / "trials" / "000-cwe-823-0x401a1f" / "trials").exists()
    (output / "patch-selection.json").write_text(json.dumps(dict(saved, publication=None)))
    with pytest.raises(SelectionError, match="fixed publication"):
        selector.load_patch_selection(output)


@pytest.mark.parametrize("branches,selection", [([1], "erm"), ([0, 1], "erm"),
                                                ([1, 0], "erm"), ([0, 0], "single"),
                                                (None, "single")])
def test_normal_branch_evidence_controls_single_admission(
        tmp_path, monkeypatch, single_subject, branches, selection):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        result = backend.observe(*args, **kwargs)
        if kwargs["artifact"].endswith(".brpatched") and Path(args[2]).read_bytes() == b"normal":
            result["branches"] = branches
            result["patch_hits"] = len(branches) if branches is not None else 1
        return result
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == selection
    assert saved["normal_controls"] == 1
    if selection == "erm":
        status, reason = "rejected", "normal_repair_fired"
        assert [(trial["status"], trial["reason"]) for trial in saved["trials"]] == [(status, reason)]
        assert len(backend.setups) == 1


def test_normal_fire_stops_destinations_and_uses_erm(tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        result = backend.observe(*args, **kwargs)
        if (kwargs["artifact"].endswith(".brpatched") and Path(args[2]).read_bytes() == b"normal"
                and args[0].name.endswith("0x401a1f")):
            result["branches"] = [1]
        return result
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm" and saved["patch_destination"] == "0x401a1f"
    assert [trial["status"] for trial in saved["trials"]] == ["rejected"]
    assert len(backend.setups) == 1


@pytest.mark.parametrize("branches", [[True], [2], [], "0"])
def test_malformed_normal_branches_fail_without_publication(
        tmp_path, monkeypatch, single_subject, branches):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        result = backend.observe(*args, **kwargs)
        if kwargs["artifact"].endswith(".brpatched") and Path(args[2]).read_bytes() == b"normal":
            result["branches"] = branches
        return result
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved['selection'] == 'erm'
    assert all(trial['reason'] == 'trial-observation-invalid' for trial in saved['trials'])


@pytest.mark.parametrize("native", ["401c30", "401a82", "", None])
@pytest.mark.parametrize("normals", ["absent", "preserved", "fired"])
def test_assertion_single_uses_corpus_evidence_not_native_abort_frame(
        tmp_path, monkeypatch, single_subject, capsys, native, normals):
    subject_dir, source, run = single_subject
    _write(source / "weakness", "CWE-617\n")
    _write(source / "patch-format", "Single CWE-617\n")
    if native is None:
        (source / "trace/crash.address").unlink()
    else:
        _write(source / "trace/crash.address", native)
    if not native:
        _write(source / "trace/qasan.log", "QEMU-AddressSanitizer: ABRT\n"
               "#0 0x7fff1234 in __pthread_kill_implementation (libc.so.6)\n"
               "#1 0x7fff2345 in abort (libc.so.6)\n")
    if normals == "absent":
        _write(run / "minimizer.sbsv", "\n".join([
            "[minimizer] [baseline] [version 1] [baseline original]",
            _case(0, "0_first", b"malicious", location="401c30"), "[minimizer] [done]", ""]))
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        result = backend.observe(*args, **kwargs)
        if (normals == "fired" and kwargs["artifact"].endswith(".brpatched")
                and Path(args[2]).read_bytes() == b"normal"):
            result["branches"] = [1]
        return result
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["normal_controls"] == (0 if normals == "absent" else 1)
    report = json.loads(capsys.readouterr().out)
    assert report["warnings"] == (["no-normal-controls"] if normals == "absent" else [])
    assert saved["selection"] == ("erm" if normals == "fired" else "single")
    if normals == "fired":
        assert {trial["reason"] for trial in saved["trials"]} == {"normal_repair_fired"}


@pytest.mark.parametrize("damage", ["normal-fire", "normal-gap", "count", "old-policy", "old-schema"])
def test_saved_selection_cannot_bypass_normal_fire_policy(
        tmp_path, monkeypatch, single_subject, damage):
    subject_dir, source, run = single_subject
    _install(monkeypatch, FakeBackend(tmp_path))
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    if damage in ("normal-fire", "normal-gap"):
        evaluation = output / "evaluation.json"
        proof = json.loads(evaluation.read_text())
        proof["observations"][1]["candidate"]["branches"] = [1] if damage == "normal-fire" else None
        _write(evaluation, json.dumps(proof))
        saved["evaluation"] = saved["artifacts"]["evaluation.json"] = selector._reference(output, evaluation)
    elif damage == "count":
        saved["normal_controls"] = 0
    elif damage == "old-policy":
        saved["acceptance_policy"] = "target-normal-v1"
    else:
        saved["schema_version"] = 4
    _write(output / "patch-selection.json", json.dumps(saved))
    with pytest.raises(SelectionError):
        selector.load_patch_selection(output, strict_verify=True)


@pytest.mark.parametrize("count", [64, 23])
def test_rejected_cwe805_direct_jump_stops_after_one_setup(
        tmp_path, monkeypatch, single_subject, count):
    subject_dir, source, run = single_subject
    _write(source / "weakness", "CWE-805\n")
    _write(source / "patch-format", "Single CWE-805\n")
    _write(source / "destinations", "".join(f"{0x401a1f + i:x}\n" for i in range(count)))
    backend = FakeBackend(tmp_path, setup_rejected={"401a1f"})
    _install(monkeypatch, backend)

    def setup(*args):
        return {**backend.setup(*args), "BRPATCHED_CWE805_SITE": "direct-jump"}

    monkeypatch.setattr(selector, "_setup", setup)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm" and saved["patch_format"] == "ERM CWE-805"
    assert saved["patch_destination"] == "0x401a1f"
    assert len(backend.setups) == 1
    assert [stage[1] for stage in backend.stages] == ["Single CWE-805", "ERM CWE-805"]
    assert all(artifact == "fixture.orig" for artifact, _, _ in backend.observations)
    trial, = saved["trials"]
    assert (trial["status"], trial["reason"]) == ("rejected", "setup_rejected")
    proof = json.loads((output / trial["evaluation"]["path"]).read_text())
    assert proof["setup"] == {"TOTAL_PATCHES": "0", "site": "direct-jump",
                              "rejection_scope": "site", "skipped_destinations": count - 1}
    assert not (output / "fixture.brpatched").exists()


@pytest.mark.parametrize("weakness", ["CWE-823", "CWE-805"])
def test_selector_tries_next_destination_after_setup_rejection(
        tmp_path, monkeypatch, single_subject, weakness):
    subject_dir, source, run = single_subject
    _write(source / "weakness", weakness + "\n")
    _write(source / "patch-format", f"Single {weakness}\n")
    output = tmp_path / "patch"
    backend = FakeBackend(tmp_path, setup_rejected={"401a1f"})
    _install(monkeypatch, backend)
    assert selector.select(_select_args(subject_dir, source, run, output)) == 0
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["patch_destination"] == "0x401b59"
    assert [row["status"] for row in saved["trials"]] == ["rejected", "accepted"]
    assert saved["trials"][0]["reason"] == "setup_rejected"


@pytest.mark.parametrize("format_text", ["Single CWE-416", "ERM CWE-416", "ERM generic"])
@pytest.mark.parametrize("destination", ["401a1f", "0"])
def test_cwe416_init_prepares_generic_erm_without_single_or_allocator_stage(
        tmp_path, monkeypatch, subject, format_text, destination):
    subject_dir, source, run = subject
    _write(source / "weakness", "CWE-416\n")
    _write(source / "patch-format", format_text + "\n")
    _write(source / "destinations", destination + "\n")
    before = {str(path.relative_to(source)): path.read_bytes()
              for path in source.rglob("*") if path.is_file()}
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    assert selector.select(_select_args(subject_dir, source, run, output)) == 0
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm" and saved["patch_format"] == "ERM generic"
    assert saved["source"]["weakness"] == "CWE-416"
    assert saved["source"]["patch_format"] == format_text
    assert saved["patch_destination"] == f"0x{int(destination, 16):x}"
    assert saved["trials"] == [] and backend.setups == []
    assert [stage[1:] for stage in backend.stages] == [
        ("ERM generic", "0x401a82", saved["patch_destination"])]
    assert len(backend.observations) == 2
    assert all(artifact == "fixture.orig" for artifact, _, _ in backend.observations)
    assert (output / "stack-size").read_text().strip() == "64"
    assert not (output / "fixture.brpatched").exists()
    assert not list((output / "trace").glob("*.calls"))
    assert before == {str(path.relative_to(source)): path.read_bytes()
                      for path in source.rglob("*") if path.is_file()}
    _write(source / "weakness", "CWE-805\n")
    with pytest.raises(SelectionError, match="checksum mismatch"):
        selector.load_patch_selection(output, strict_verify=True)


@pytest.mark.parametrize("format_text", ["Single CWE-416", "ERM CWE-416"])
@pytest.mark.parametrize("mode,error", [("drift", "no reproduced target crash"),
                                         ("timeout", "no reproduced target crash")])
def test_cwe416_preparation_still_requires_reproduced_original_target(
        tmp_path, monkeypatch, subject, format_text, mode, error):
    subject_dir, source, run = subject
    _write(source / "weakness", "CWE-416\n")
    _write(source / "patch-format", format_text + "\n")
    backend = FakeBackend(tmp_path, mode=mode)
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    with pytest.raises(SelectionError, match=error):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.exists() and not backend.stages and not backend.setups


@pytest.mark.parametrize("weakness,format_text", [("CWE-805", "Single CWE-416"),
    ("CWE-823", "ERM CWE-416"), ("CWE-416", "Single CWE-805"), ("CWE-416", "ERM CWE-805")])
def test_cwe416_labels_cannot_reclassify_another_weakness(subject, weakness, format_text):
    _, source, _ = subject
    _write(source / "weakness", weakness + "\n")
    _write(source / "patch-format", format_text + "\n")
    with pytest.raises(SelectionError, match="patch-format disagrees"):
        selector._metadata(source)


def test_selector_falls_back_to_clean_erm_after_evidence_rejection(
        tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    output = tmp_path / "patch"
    backend = FakeBackend(tmp_path, mode="reject")
    _install(monkeypatch, backend)
    assert selector.select(_select_args(subject_dir, source, run, output)) == 0
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm"
    assert saved["patch_format"] == "ERM generic"
    assert "publication" not in saved
    assert [row["status"] for row in saved["trials"]] == ["rejected", "rejected"]
    assert {row["reason"] for row in saved["trials"]} == {"target_crash"}
    assert saved["stage"]["status"] == "prepared"
    assert not (output / "patch-stage.json").exists()
    assert not (output / "fixture.brpatched").exists()


def test_selector_reports_unavailable_evidence_without_publication(
        tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    output = tmp_path / "patch"
    backend = FakeBackend(tmp_path, mode="unavailable")
    _install(monkeypatch, backend)
    with pytest.raises(SelectionError, match="no reproduced target crash"):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.exists()
    assert not list(tmp_path.glob(".patch.*"))


def test_selector_refuses_existing_output_and_source_overlap(
        tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    output = tmp_path / "patch"
    output.mkdir()
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    with pytest.raises(SelectionError, match="output already exists"):
        selector.select(_select_args(subject_dir, source, run, output))
    with pytest.raises(SelectionError, match="outside the immutable source"):
        selector.select(_select_args(subject_dir, source, run, source / "nested"))
    assert backend.stages == [] and backend.setups == []


@pytest.mark.parametrize("change", [
    lambda text: text.replace("[version 4]", "[version 3]", 1),
    lambda text: text.replace("[patch-hit 1]", "[patch-hit not-an-int]", 1),
    lambda text: text.replace("[input-sha256 ", "[missing-sha256 ", 1),
    lambda text: text.replace("[concrete-fault-valid true]", "[concrete-fault-valid false]", 1),
    lambda text: text.replace("[fault-addr 401c30]", "[fault-addr 0]", 1),
    lambda text: text.replace("[raw-fault-addr 401c30]", "[raw-fault-addr 0]", 1),
    lambda text: text.replace("[concrete-fault-source native]", "[concrete-fault-source unavailable]", 1),
    lambda text: text.replace("[minimizer] [done]\n", "[minimizer] [done]\n[testcase] [original-result] garbage\n"),
    lambda text: text.rstrip("\n"),
])
def test_malformed_original_rows_never_drop_repair_obligations(subject, change):
    _, _, run = subject
    _write(run / "minimizer.sbsv", change((run / "minimizer.sbsv").read_text()))
    with pytest.raises(SelectionError):
        selector._concrete_rows(run, 0x401a82, check_inputs=True)


@pytest.mark.parametrize("mode,error", [("unknown-normal", "unknown crash fault"),
                                         ("trap", "observation unavailable"),
                                         ("drift", "no reproduced target crash"),
                                         ("wrong-artifact", "observation identity changed"),
                                         ("wrong-input", "observation identity changed")])
def test_unknown_candidate_and_original_fault_drift_are_operational_errors(
        tmp_path, monkeypatch, single_subject, mode, error):
    subject_dir, source, run = single_subject
    output = tmp_path / "patch"
    backend = FakeBackend(tmp_path, mode=mode)
    _install(monkeypatch, backend)
    if mode == 'drift':
        with pytest.raises(SelectionError, match=error):
            selector.select(_select_args(subject_dir, source, run, output))
        assert not output.exists()
    else:
        selector.select(_select_args(subject_dir, source, run, output))
        saved = selector.load_patch_selection(output, strict_verify=True)
        assert saved['selection'] == 'erm'
        assert all(trial['reason'] == 'invalid-observation' for trial in saved['trials'])
    assert not list(tmp_path.glob(".patch.*"))


def test_selector_tries_all_native_destinations_in_order(tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    _write(source / "destinations", "401a1f\n401b59\n402100\n")
    backend = FakeBackend(tmp_path, reject_actions={("0x401c30", "401a1f"),
                                                  ("0x401c30", "401b59")})
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "single" and saved["patch_destination"] == "0x402100"
    assert [stage[3] for stage in backend.stages] == ["0x401a1f", "0x401b59", "0x402100"]
    assert saved["concrete_run"] == str(run)
    assert not (output / "concrete").exists()


@pytest.mark.parametrize('branches,hits,stop', [
    ([1], 1, True), ([0, 1], 2, True), ({'rle': [[0, 8192], [1, 1]]}, 8193, True),
    ([0], 1, False), (None, 1, False), ([1], 2, False), ([True], 1, False),
    ({'rle': [[1, 1]]}, 8193, False),
])
@pytest.mark.parametrize('fault,reason', [(0x401c30, 'target_crash'), (0x402bad, 'other_crash')])
def test_normal_activation_before_crash_has_independent_site_scope(
        tmp_path, monkeypatch, single_subject, branches, hits, stop, fault, reason):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)

    def observe(workdir, settings, input_path, **kwargs):
        result = backend.observe(workdir, settings, input_path, **kwargs)
        if kwargs['artifact'].endswith('.brpatched') and input_path.name == '1_second':
            result.update(outcome={'outcome': 'crash', 'fault_addr': fault, 'fault_valid': True},
                          branches=branches, patch_hits=hits)
        return result

    monkeypatch.setattr(selector, 'observe', observe)
    output = tmp_path / 'patch'
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved['selection'] == 'erm'
    assert [row['reason'] for row in saved['trials']] == [reason] * (1 if stop else 2)
    proof = json.loads((output / saved['trials'][0]['evaluation']['path']).read_text())
    assert (proof['setup'].get('rejection_scope') == 'site') is stop
    if stop and reason == 'other_crash':
        assert saved['patch_destination'] == '0x401b59'


def test_normal_input_new_known_crash_rejects_single(tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    output = tmp_path / "patch"
    backend = FakeBackend(tmp_path, mode="new-crash")
    _install(monkeypatch, backend)
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm"
    assert [trial["reason"] for trial in saved["trials"]] == ["other_crash", "other_crash"]


def _append_case(run, case_id, filename, content, **changes):
    _write(run / "minimized" / filename, content)
    path = run / "minimizer.sbsv"
    _write(path, path.read_text().replace("[minimizer] [done]",
        _case(case_id, filename, content, location="401c30", **changes) + "\n[minimizer] [done]"))


@pytest.fixture
def other_subject(single_subject):
    _append_case(single_subject[2], 2, "2_other", b"unrelated", fault="402bad")
    return single_subject


@pytest.mark.parametrize('recover', [False, True])
def test_target_reproduction_gates_controls_without_reordering_proof(
        tmp_path, monkeypatch, other_subject, recover):
    subject_dir, source, run = other_subject
    _append_case(run, 7, '7_later', b'malicious')
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    started = []

    def observe(workdir, settings, input_path, **kwargs):
        if kwargs['artifact'].endswith('.orig'):
            started.append(input_path.name)
            if input_path.name == '0_first' or (input_path.name == '7_later' and not recover):
                raise selector.ExecutionUnavailable('timeout')
        return backend.observe(workdir, settings, input_path, **kwargs)

    monkeypatch.setattr(selector, 'observe', observe)
    output = tmp_path / 'patch'
    args = _select_args(subject_dir, source, run, output)
    args.workers = 1
    if not recover:
        with pytest.raises(SelectionError, match='no reproduced target crash'):
            selector.select(args)
        assert started == ['0_first', '7_later']
        assert not output.exists() and not backend.stages
        return
    selector.select(args)
    assert started == ['0_first', '7_later', '1_second', '2_other']
    assert selector.load_patch_selection(output, strict_verify=True)['selection'] == 'single'
    proof = json.loads((output / 'original-evidence.json').read_text())
    assert [(row['id'], row['status']) for row in proof['observations']] == [
        (0, 'unavailable'), (1, 'observed'), (2, 'observed'), (7, 'observed')]


@pytest.mark.parametrize("mode", ["accept", "erase-other", "change-other"])
def test_unrelated_crash_candidate_is_diagnostic_only(
        tmp_path, monkeypatch, other_subject, mode):
    subject_dir, source, run = other_subject
    output = tmp_path / "patch"
    backend = FakeBackend(tmp_path, mode=mode)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        result = backend.observe(*args, **kwargs)
        if mode == "change-other" and kwargs["artifact"].endswith(".brpatched") and Path(args[2]).read_bytes() == b"unrelated":
            result["outcome"]["fault_addr"] = 0x402bee
        return result
    monkeypatch.setattr(selector, "observe", observe)
    selector.select(_select_args(subject_dir, source, run, output))
    assert selector.load_patch_selection(output, strict_verify=True)["selection"] == "single"
    evaluation = json.loads((output / "evaluation.json").read_text())
    other = evaluation["observations"][2]
    assert other["status"] == "diagnostic" and other["reason"] == "non-target-crash"
    assert other["candidate"]["fault_addr"] == {"accept": 0x402bad, "erase-other": 0,
                                                "change-other": 0x402bee}[mode]
    assert evaluation["summary"] == {"repaired": 1, "preserved": 1, "diagnostic": 1,
                                     "unavailable": 0, "rejected": 0, "required_unavailable": 0}


@pytest.mark.parametrize("drift", ["normal", "target", "other", "site-miss"])
def test_unrelated_original_drift_does_not_reclassify_obligation(
        tmp_path, monkeypatch, other_subject, drift):
    subject_dir, source, run = other_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        result = backend.observe(*args, **kwargs)
        if kwargs["artifact"].endswith(".orig") and Path(args[2]).read_bytes() == b"unrelated":
            fault = {"normal": 0, "target": 0x401c30, "other": 0x402bee, "site-miss": 0x402bad}[drift]
            result["outcome"] = {"outcome": "crash" if fault else "normal",
                                 "fault_addr": fault, "fault_valid": bool(fault)}
            result["patch_hits"] = 0 if drift == "site-miss" else 1
            probe = _case(2, "2_other", b"unrelated", location="401c30", fault=f"{fault:x}",
                          exit_info="crash" if fault else "ok", hits=result["patch_hits"])
            result["probe"] = "[version 4]" + probe.split("[version 4]", 1)[1].rsplit(" [time", 1)[0]
        return result
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    assert selector.load_patch_selection(output, strict_verify=True)["selection"] == "single"
    proof = json.loads((output / "evaluation.json").read_text())
    original = proof["originals"][2]
    assert original["scope"] == "other-crash" and original["target_crash"] is False
    assert original["diagnostics"] == [{"normal": "original-outcome-drift",
        "target": "original-fault-drift", "other": "original-fault-drift",
        "site-miss": "original-site-miss"}[drift]]
    assert proof["observations"][2]["status"] == "diagnostic"
    assert proof["summary"]["repaired"] == 1


@pytest.mark.parametrize("original_timeout", [False, True])
@pytest.mark.parametrize("scope,case_id,filename", [
    ("target", 0, "0_first"), ("normal", 1, "1_second"), ("other-crash", 2, "2_other")])
def test_case_timeout_preserves_gap_and_continues_later_cases(
        tmp_path, monkeypatch, other_subject, original_timeout, scope, case_id, filename):
    subject_dir, source, run = other_subject
    if scope == "target":
        _append_case(run, 3, "3_target", b"malicious")
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    seen = []
    def observe(*args, **kwargs):
        original = kwargs["artifact"].endswith(".orig")
        name = Path(args[2]).name
        seen.append((original, name))
        if original == original_timeout and name == filename:
            raise selector.ExecutionUnavailable("timeout")
        return backend.observe(*args, **kwargs)
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "single"
    assert [trial["status"] for trial in saved["trials"]] == ["accepted"]
    proof = json.loads((output / saved["trials"][0]["evaluation"]["path"]).read_text())
    case = proof["observations"][case_id]
    assert case["scope"] == scope and case["status"] == "unavailable" and case["candidate"] is None
    assert case["reason"] == ("original-timeout" if original_timeout else "timeout")
    assert proof["summary"]["unavailable"] == 1
    assert proof["summary"]["required_unavailable"] == (0 if scope == "other-crash" else 1)
    if original_timeout:
        assert case["original"] is None and proof["originals"][case_id]["outcome"] is None
        assert (False, filename) not in seen
    else:
        assert case["original"] is not None
    assert (False, "1_second" if scope == "other-crash" else "2_other") in seen
    if scope == "target":
        assert proof["summary"]["repaired"] == 1 and (False, "3_target") in seen


@pytest.mark.parametrize("weakness,case_id,expected", [
    ("CWE-805", 3, "ERM CWE-805"), ("CWE-617", 0, "ERM generic")])
def test_candidate_diagnostic_overflow_falls_back_without_using_a_prefix(
        tmp_path, monkeypatch, other_subject, weakness, case_id, expected):
    subject_dir, source, run = other_subject
    _append_case(run, 3, "3_normal", b"another control", exit_info="ok", fault="0")
    _write(source / "weakness", weakness + "\n")
    _write(source / "patch-format", f"Single {weakness}\n")
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        if kwargs["artifact"].endswith(".brpatched") and Path(args[2]).name.startswith(f"{case_id}_"):
            raise selector.ExecutionUnavailable("observation-diagnostic-limit")
        return backend.observe(*args, **kwargs)
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == ("erm" if case_id == 0 else "single")
    if case_id == 0:
        assert saved["patch_format"] == expected
    assert [trial["status"] for trial in saved["trials"]] == (
        ["unavailable", "unavailable"] if case_id == 0 else ["accepted"])
    for trial in saved["trials"]:
        proof = json.loads((output / trial["evaluation"]["path"]).read_text())
        gap = proof["observations"][case_id]
        assert gap["candidate"] is None and gap["reason"] == "observation-diagnostic-limit"
        assert proof["summary"]["required_unavailable"] == 1


@pytest.mark.parametrize("reason", ["timeout", "observation-diagnostic-limit"])
def test_unavailable_trial_does_not_prevent_later_destination_acceptance(
        tmp_path, monkeypatch, single_subject, reason):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        if kwargs["artifact"].endswith(".brpatched") and Path(args[0]).name.endswith("0x401a1f"):
            raise selector.ExecutionUnavailable(reason)
        return backend.observe(*args, **kwargs)
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "single" and saved["patch_destination"] == "0x401b59"
    assert [trial["status"] for trial in saved["trials"]] == ["unavailable", "accepted"]


@pytest.mark.parametrize("reason", ["timeout", "observation-diagnostic-limit"])
def test_known_rejection_after_gap_is_not_unknown_or_acceptance(
        tmp_path, monkeypatch, single_subject, reason):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path, mode="new-crash")
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        if kwargs["artifact"].endswith(".brpatched") and Path(args[2]).name == "0_first":
            raise selector.ExecutionUnavailable(reason)
        return backend.observe(*args, **kwargs)
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    args.workers = 1
    selector.select(args)
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm"
    assert all(trial["status"] == "rejected" and trial["reason"] == "other_crash" for trial in saved["trials"])
    proof = json.loads((output / saved["trials"][0]["evaluation"]["path"]).read_text())
    assert [case["status"] for case in proof["observations"]] == ["unavailable", "rejected"]


@pytest.mark.parametrize("original,error", [
    (True, selector.ExecutionUnavailable("observation-diagnostic-limit")),
    (False, RuntimeError("observation-diagnostic-limit")),
    (True, RuntimeError("timeout")), (False, RuntimeError("timeout")),
    (True, selector.ExecutionUnavailable("missing-capture")),
    (False, selector.ExecutionUnavailable("missing-capture")),
])
def test_operational_execution_errors_remain_fatal_on_diagnostic_cases(
        tmp_path, monkeypatch, other_subject, original, error):
    subject_dir, source, run = other_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        if kwargs["artifact"].endswith(".orig") == original and Path(args[2]).name == "2_other":
            raise error
        return backend.observe(*args, **kwargs)
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    assert selector.load_patch_selection(output, strict_verify=True)['selection'] == 'single'
    proof = json.loads((output / 'evaluation.json').read_text())
    assert proof['observations'][2]['status'] == 'unavailable'


@pytest.mark.parametrize("reason", ["timeout", "observation-diagnostic-limit"])
@pytest.mark.parametrize("damage", ["repair-gap", "drop-gap", "scope", "summary", "policy", "old-schema"])
def test_saved_diagnostic_gap_cannot_hide_required_gaps(
        tmp_path, monkeypatch, other_subject, damage, reason):
    subject_dir, source, run = other_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def observe(*args, **kwargs):
        if kwargs["artifact"].endswith(".brpatched") and Path(args[2]).name == "2_other":
            raise selector.ExecutionUnavailable(reason)
        return backend.observe(*args, **kwargs)
    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    path = output / "evaluation.json"
    proof = json.loads(path.read_text())
    if damage == "repair-gap":
        proof["observations"][2]["status"] = "repaired"
    elif damage == "drop-gap":
        proof["observations"].pop()
    elif damage == "scope":
        proof["observations"][2]["scope"] = "normal"
    elif damage == "summary":
        proof["summary"]["unavailable"] = 0
    elif damage == "policy":
        proof["acceptance_policy"] = "ignore-all-timeouts"
    else:
        proof["schema_version"] = 1
    _write(path, json.dumps(proof))
    saved["evaluation"] = saved["artifacts"]["evaluation.json"] = selector._reference(output, path)
    _write(output / "patch-selection.json", json.dumps(saved))
    with pytest.raises(SelectionError, match="selected-site"):
        selector.load_patch_selection(output, strict_verify=True)


def test_single805_publishes_and_authenticates_allocator_pair(
        tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    _write(source / "weakness", "CWE-805\n")
    _write(source / "patch-format", "Single CWE-805\n")
    _write(source / "trace/qasan.log", "#0 0x400100 in __libqasan_malloc\n")
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    from binradar.binradar_taosc_predicates import parse_allocator_trace
    assert parse_allocator_trace(output / "trace").calls == [(0, "400100"), (1, "400200")]
    assert not (source / "trace/malloc.calls").exists()
    _write(output / "trace/malloc.returns", "400120\n")
    with pytest.raises(SelectionError, match="checksum mismatch"):
        selector.load_patch_selection(output, strict_verify=True)
    _write(output / "trace/malloc.returns", "400110\n")
    del saved["artifacts"]["trace/malloc.calls"]
    _write(output / "patch-selection.json", json.dumps(saved))
    with pytest.raises(SelectionError, match="allocator dependency"):
        selector.load_patch_selection(output, strict_verify=True)


@pytest.mark.parametrize("tamper", ["drop-source", "source-original", "source-log"])
def test_current_selection_keeps_source_preparation_and_corpus_bound(
        tmp_path, monkeypatch, single_subject, tamper):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    if tamper == "drop-source":
        del saved["source_concrete"]
        _write(output / "patch-selection.json", json.dumps(saved))
    elif tamper == "source-original":
        _write(source / "fixture.orig", b"new source original")
    else:
        _write(source / "trace/qasan.log", "different crash log")
    with pytest.raises(SelectionError, match="source concrete identity|checksum mismatch"):
        selector.load_patch_selection(output, strict_verify=True)


def test_same_site_missing_original_hit_remains_drift(tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path, nonhits={("0x401c30", b"normal")})
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    assert selector.load_patch_selection(output, strict_verify=True)['selection'] == 'single'
    proof = json.loads((output / 'original-evidence.json').read_text())
    assert proof['observations'][1]['reason'] == 'original-site-miss'


def test_source_evidence_change_during_selection_publishes_nothing(
        tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    original_observe = backend.observe

    def change_source(*args, **kwargs):
        result = original_observe(*args, **kwargs)
        if (kwargs["artifact"].endswith(".brpatched")
                and result["input_sha256"] == _sha(b"malicious")):
            path = run / "minimizer.sbsv"
            _write(path, path.read_text().replace("[minimizer] [done]",
                                                "[minimizer] [stopped] [reason wall-time-reached]"))
        return result

    monkeypatch.setattr(selector, "observe", change_source)
    output = tmp_path / "patch"
    with pytest.raises(SelectionError, match="source concrete evidence changed"):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.exists()


@pytest.mark.parametrize("fixture_name", ["subject", "single_subject"])
@pytest.mark.parametrize("normal_only", [False, True])
@pytest.mark.parametrize("damage", ["missing", "original", "binary", "command", "poc", "poc-path", "site"])
def test_all_selection_paths_require_authentic_producer_identity_before_work(
        tmp_path, monkeypatch, request, fixture_name, normal_only, damage):
    subject_dir, source, run = request.getfixturevalue(fixture_name)
    if normal_only:
        text = (run / "minimizer.sbsv").read_text()
        _write(run / "minimizer.sbsv", "\n".join(
            line for line in text.splitlines() if "[id 0]" not in line) + "\n")
    identity = run / "original-identity.json"
    if damage == "missing":
        identity.unlink()
    else:
        value = json.loads(identity.read_text())
        key, changed = {"original": ("original_sha256", _sha(b"another original")),
                        "binary": ("binary", "another"),
                        "command": ("invocation", ["--different", "@@"]),
                        "poc": ("poc", {"path": "input/poc/poc", "sha256": _sha(b"another poc")}),
                        "poc-path": ("poc", {"path": "input/poc/other", "sha256": _sha(b"malicious")}),
                        "site": ("patch_location", "0x402000")}[damage]
        value[key] = changed
        _write(identity, json.dumps(value))
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "not-created" / "patch"
    with pytest.raises(SelectionError, match="producer original"):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.parent.exists()
    assert not backend.observations and not backend.stages and not backend.setups


@pytest.mark.parametrize("damage", ["config-command", "args-command", "generation-command", "config-poc", "generation-poc"])
def test_selector_rejects_inconsistent_effective_invocation_before_work(
        tmp_path, monkeypatch, subject, damage):
    subject_dir, source, run = subject
    if damage.endswith("command"):
        path = (subject_dir / "config.env" if damage == "config-command" else
                source / "args" if damage == "args-command" else source / "generate-concrete.env")
        _write(path, path.read_text().replace("@@", "--different @@"))
    else:
        _write(source / "input/poc/other", b"malicious")
        path = subject_dir / "config.env" if damage == "config-poc" else source / "generate-concrete.env"
        _write(path, path.read_text().replace("input/poc/poc", "input/poc/other"))
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "not-created" / "patch"
    with pytest.raises(SelectionError, match="invocation|PoC"):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.parent.exists()
    assert not backend.observations and not backend.stages and not backend.setups


def test_selector_compares_parsed_invocations_not_whitespace_or_quoting(
        tmp_path, monkeypatch, subject):
    subject_dir, source, run = subject
    _write(source / "args", 'fixture --flag "two words" @@\n')
    path = source / "generate-concrete.env"
    _write(path, path.read_text().replace('TEST_CMD="@@ "', 'TEST_CMD="--flag \'two words\' @@"'))
    path = subject_dir / "config.env"
    _write(path, path.read_text().replace("TEST_CMD=@@", 'TEST_CMD=" --flag  two\\ words   @@ "'))
    _identity(run, invocation=["--flag", "two words", "@@"])
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    assert selector.load_patch_selection(output, strict_verify=True)["selection"] == "erm"
    assert len(backend.observations) == 2 and not backend.setups


@pytest.mark.parametrize("mode,error", [("drift", "no reproduced target crash"),
                                         ("unavailable", "no reproduced target crash"),
                                         ("timeout", "no reproduced target crash")])
def test_no_single_path_still_requires_fresh_original_replay(
        tmp_path, monkeypatch, subject, mode, error):
    subject_dir, source, run = subject
    backend = FakeBackend(tmp_path, mode=mode)
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    with pytest.raises(SelectionError, match=error):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.exists() and not backend.stages


@pytest.mark.parametrize("change", ["identity", "config"])
def test_no_single_path_rechecks_producer_and_configuration_before_publication(
        tmp_path, monkeypatch, subject, change):
    subject_dir, source, run = subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def mutate_after_stage(*args, **kwargs):
        marker = backend.stage(*args, **kwargs)
        path = run / "original-identity.json" if change == "identity" else subject_dir / "config.env"
        _write(path, path.read_text() + (" " if change == "identity" else "# changed\n"))
        return marker
    monkeypatch.setattr(selector, "_stage", mutate_after_stage)
    output = tmp_path / "patch"
    with pytest.raises(SelectionError, match="source concrete evidence changed|configuration changed"):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.exists()


@pytest.mark.parametrize("change", ["identity", "config"])
def test_saved_selection_rejects_changed_producer_identity_or_configuration(
        tmp_path, monkeypatch, subject, change):
    subject_dir, source, run = subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["source_concrete"]["identity"] == selector._reference(run, run / "original-identity.json")
    path = run / "original-identity.json" if change == "identity" else subject_dir / "config.env"
    _write(path, path.read_text() + (" " if change == "identity" else "# changed\n"))
    with pytest.raises(SelectionError, match="checksum mismatch|configuration identity changed"):
        selector.load_patch_selection(output, strict_verify=True)


@pytest.mark.parametrize("target", ["source", "corpus"])
def test_output_parent_alias_cannot_write_into_immutable_inputs(
        tmp_path, monkeypatch, single_subject, target):
    subject_dir, source, run = single_subject
    alias = tmp_path / "alias"
    alias.symlink_to(source if target == "source" else run, target_is_directory=True)
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    with pytest.raises(SelectionError, match="outside the immutable"):
        selector.select(_select_args(subject_dir, source, run, alias / "nested" / "patch"))
    assert not (alias / "nested").exists()
    assert not backend.observations and not backend.stages


@pytest.mark.parametrize("fixture_name", ["subject", "single_subject"])
def test_selection_without_target_crash_is_evidence_gap_not_acceptance(
        tmp_path, monkeypatch, request, fixture_name):
    subject_dir, source, run = request.getfixturevalue(fixture_name)
    path = run / "minimizer.sbsv"
    _write(path, "\n".join(line for line in path.read_text().splitlines()
                          if "[id 0]" not in line) + "\n")
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    with pytest.raises(SelectionError, match="no reproduced target crash"):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.exists() and not backend.stages
    assert not list(tmp_path.glob(".patch.*"))


@pytest.mark.parametrize("damage", ["empty", "drop-target", "not-fired", "wrong-probe", "summary"])
def test_same_site_selection_authenticates_complete_repair_proof(
        tmp_path, monkeypatch, single_subject, damage):
    subject_dir, source, run = single_subject
    _install(monkeypatch, FakeBackend(tmp_path))
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    evaluation = output / "evaluation.json"
    proof = json.loads(evaluation.read_text())
    if damage == "empty":
        proof = {"status": "accepted"}
    elif damage == "drop-target":
        proof["originals"].pop(0)
        proof["observations"].pop(0)
    elif damage == "not-fired":
        proof["observations"][0]["candidate"]["branches"] = [0]
    elif damage == "wrong-probe":
        proof["originals"][0]["probe"] = proof["originals"][0]["probe"].replace(
            "[patch-loc 401c30]", "[patch-loc 401a82]")
    else:
        proof["summary"]["repaired"] = 0
    _write(evaluation, json.dumps(proof))
    saved["evaluation"] = saved["artifacts"]["evaluation.json"] = selector._reference(output, evaluation)
    _write(output / "patch-selection.json", json.dumps(saved))
    with pytest.raises(SelectionError, match="selected-site"):
        selector.load_patch_selection(output, strict_verify=True)


@pytest.mark.parametrize("fixture_name", ["subject", "single_subject"])
@pytest.mark.parametrize("native_address", [None, "", "400abc\n"])
def test_representative_concrete_fault_is_canonical_not_native_diagnostic(
        tmp_path, monkeypatch, request, fixture_name, native_address):
    subject_dir, source, run = request.getfixturevalue(fixture_name)
    path = source / "trace/crash.address"
    if native_address is None:
        path.unlink()
    else:
        _write(path, native_address)
    before = {str(path.relative_to(source)): path.read_bytes()
              for path in source.rglob("*") if path.is_file()}
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["target"] == {
        "schema_version": 1, "oracle": "qasan-main-v2", "fault_addr": 0x401c30,
        "poc": {"path": "input/poc/poc", "sha256": _sha(b"malicious")},
        "representative_ids": [0],
        "producer_identity": selector._reference(run, run / "original-identity.json")}
    assert saved["source"]["native_crash"] == (0x400abc if native_address else None)
    assert saved["patch_location"] == ("0x401c30" if fixture_name == "single_subject" else "0x401a82")
    assert saved["patch_destination"] == "0x401a1f"
    assert saved["selection"] == ("single" if fixture_name == "single_subject" else "erm")
    assert before == {str(path.relative_to(source)): path.read_bytes()
                      for path in source.rglob("*") if path.is_file()}
    assert sorted(backend.observations[:2]) == sorted([
        ("fixture.orig", saved["patch_location"], b"malicious"),
        ("fixture.orig", saved["patch_location"], b"normal")])


@pytest.mark.parametrize("address", ["garbage", "0", "401c30 401c31", "10000000000000000"])
def test_nonempty_malformed_native_fault_is_not_ignored(subject, address):
    _, source, _ = subject
    _write(source / "trace/crash.address", address)
    with pytest.raises(SelectionError, match="address"):
        selector._metadata(source)


@pytest.mark.parametrize("damage", ["absent", "normal", "conflicting", "mixed"])
@pytest.mark.parametrize("fixture_name", ["subject", "single_subject"])
def test_representative_rows_are_required_consistent_crash_proof_before_work(
        tmp_path, monkeypatch, request, fixture_name, damage):
    subject_dir, source, run = request.getfixturevalue(fixture_name)
    location = selector._metadata(source)["location_text"].removeprefix("0x")
    rows = [_case(1, "1_second", b"normal", exit_info="ok", location=location)]
    if damage != "absent":
        rows.insert(0, _case(0, "0_first", b"malicious", location=location,
                             exit_info="ok" if damage == "normal" else "crash"))
    if damage in ("conflicting", "mixed"):
        _write(run / "minimized/2_duplicate", b"malicious")
        rows.append(_case(2, "2_duplicate", b"malicious", location=location,
                          fault="401c31", exit_info="ok" if damage == "mixed" else "crash"))
    if damage == "absent":
        # A different input crashing at even the native fault cannot designate the target.
        _write(run / "minimized/2_other", b"other")
        rows.append(_case(2, "2_other", b"other", location=location))
    _write(run / "minimizer.sbsv", "\n".join([
        "[minimizer] [baseline] [version 1] [baseline original]", *rows,
        "[minimizer] [done]", ""]))
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "not-created" / "patch"
    with pytest.raises(SelectionError, match="representative PoC"):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.parent.exists()
    assert not backend.observations and not backend.stages and not backend.setups


def test_every_consistent_representative_is_reobserved_before_preparation(
        tmp_path, monkeypatch, subject):
    subject_dir, source, run = subject
    _write(source / "trace/crash.address", "")
    _write(run / "minimized/2_duplicate", b"malicious")
    path = run / "minimizer.sbsv"
    _write(path, path.read_text().replace("[minimizer] [done]",
           _case(2, "2_duplicate", b"malicious") + "\n[minimizer] [done]"))
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def stage_after_originals(*args, **kwargs):
        assert len(backend.observations) == 3
        assert all(item[0] == "fixture.orig" for item in backend.observations)
        return backend.stage(*args, **kwargs)
    monkeypatch.setattr(selector, "_stage", stage_after_originals)
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    assert selector.load_patch_selection(output, strict_verify=True)["target"]["representative_ids"] == [0, 2]


@pytest.mark.parametrize("diagnostic", [
    "==123==ERROR: QEMU-AddressSanitizer: TERM on unknown address 0x401c30\n",
    "QEMU-AddressSanitizer: TIMEOUT\n",
    "timeout: sending signal TERM to command fixture\n",
])
@pytest.mark.parametrize("fixture_name", ["subject", "single_subject"])
def test_explicit_native_timeout_is_not_a_target_even_with_concrete_crash(
        tmp_path, monkeypatch, request, fixture_name, diagnostic):
    subject_dir, source, run = request.getfixturevalue(fixture_name)
    _write(source / "trace/qasan.log", diagnostic)
    _write(source / "trace/crash.address", "")
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    output = tmp_path / "not-created" / "patch"
    with pytest.raises(SelectionError, match="native QASAN baseline terminated or timed out"):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.parent.exists()
    assert not backend.observations and not backend.stages and not backend.setups


def test_unknown_weakness_with_real_concrete_crash_is_not_a_timeout(
        tmp_path, monkeypatch, subject):
    subject_dir, source, run = subject
    _write(source / "weakness", "Unknown\n")
    _write(source / "patch-format", "ERM generic\n")
    _write(source / "trace/crash.address", "")
    _install(monkeypatch, FakeBackend(tmp_path))
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    assert selector.load_patch_selection(output, strict_verify=True)["target"]["fault_addr"] == 0x401c30


@pytest.mark.parametrize("fixture_name", ["subject", "single_subject"])
@pytest.mark.parametrize("damage", ["old-schema", "schema-three", "policy", "missing-target",
                                    "fault", "poc", "representatives", "producer", "missing-originals",
                                    "empty-originals", "probe", "original-fault", "target-label",
                                    "original-target", "original-scope", "original-policy",
                                    "original-schema", "unavailable-with-outcome"])
def test_saved_target_and_original_proof_are_authenticated_for_both_families(
        tmp_path, monkeypatch, request, fixture_name, damage):
    subject_dir, source, run = request.getfixturevalue(fixture_name)
    _install(monkeypatch, FakeBackend(tmp_path))
    output = tmp_path / "patch"
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    if damage in ("old-schema", "schema-three"):
        saved["schema_version"] = 2 if damage == "old-schema" else 3
    elif damage == "policy":
        saved["acceptance_policy"] = "ignore-all-timeouts"
    elif damage == "missing-target":
        del saved["target"]
    elif damage == "fault":
        saved["target"]["fault_addr"] += 1
    elif damage == "poc":
        saved["target"]["poc"]["sha256"] = _sha(b"different")
    elif damage == "representatives":
        saved["target"]["representative_ids"] = [1]
    elif damage == "producer":
        saved["target"]["producer_identity"]["sha256"] = "0" * 64
    elif damage == "missing-originals":
        del saved["original_evidence"]
    else:
        path = output / "original-evidence.json"
        proof = json.loads(path.read_text())
        if damage == "empty-originals":
            proof["observations"] = []
        elif damage == "probe":
            proof["observations"][0]["probe"] = proof["observations"][0]["probe"].replace(
                "[concrete-oracle qasan-main-v2]", "[concrete-oracle unknown]")
        elif damage == "original-fault":
            proof["observations"][0]["outcome"]["fault_addr"] += 1
        elif damage == "target-label":
            proof["observations"][0]["target_crash"] = False
        elif damage == "original-scope":
            proof["observations"][0]["scope"] = "other-crash"
        elif damage == "original-policy":
            proof["acceptance_policy"] = "ignore-all-timeouts"
        elif damage == "original-schema":
            proof["schema_version"] = 1
        elif damage == "unavailable-with-outcome":
            proof["observations"][1].update(status="unavailable", reason="timeout")
        else:
            proof["target"]["fault_addr"] += 1
        _write(path, json.dumps(proof))
        # Rehashing attacker-controlled proof bytes must not bypass producer consistency.
        saved["original_evidence"] = saved["artifacts"]["original-evidence.json"] = selector._reference(output, path)
    _write(output / "patch-selection.json", json.dumps(saved))
    with pytest.raises(SelectionError, match="saved patch selection|target proof|original.*evidence"):
        selector.load_patch_selection(output, strict_verify=True)


def test_adjacent_reobserved_fault_remains_numeric_drift_error_before_preparation(
        tmp_path, monkeypatch, subject):
    subject_dir, source, run = subject
    _write(source / "trace/crash.address", "401c31\n")
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    def adjacent_fault(*args, **kwargs):
        result = backend.observe(*args, **kwargs)
        if result["outcome"]["outcome"] == "crash":
            result["outcome"]["fault_addr"] += 1
        return result
    monkeypatch.setattr(selector, "observe", adjacent_fault)
    output = tmp_path / "patch"
    with pytest.raises(SelectionError, match="no reproduced target crash"):
        selector.select(_select_args(subject_dir, source, run, output))
    assert not output.exists() and not backend.stages and not backend.setups


@pytest.mark.parametrize("timeout", [False, True])
def test_stage_command_reaps_detached_descendants(tmp_path, timeout):
    # Real harmless process tree: a child escapes the command's process group.
    # Successful commands must drain it too, not only timeout paths.
    code = (
        "import pathlib, subprocess, sys, time; "
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
        "start_new_session=True); "
        "pathlib.Path('child.pid').write_text(str(child.pid)); "
        + ("time.sleep(60)" if timeout else "sys.exit(0)")
    )
    if timeout:
        with pytest.raises(SelectionError, match="exceeded its timeout"):
            selector._run([sys.executable, "-c", code], cwd=tmp_path, timeout=0.5,
                          environment=dict(os.environ))
    else:
        selector._run([sys.executable, "-c", code], cwd=tmp_path, timeout=2,
                      environment=dict(os.environ))
    pid = int((tmp_path / "child.pid").read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    assert not list(tmp_path.glob(".command-*"))


def test_stage_failure_retains_real_diagnostic(tmp_path):
    with pytest.raises(SelectionError, match=r"binradar-setup failed \(7\): stage diagnostic"):
        selector._run([sys.executable, "-c",
                       "import sys; print('stage diagnostic', file=sys.stderr); sys.exit(7)"],
                      cwd=tmp_path, timeout=2, environment=dict(os.environ))


@pytest.mark.parametrize("mode", ["accept", "reject", "candidate-timeout"])
def test_guard_nonzero_requires_independent_rejection(tmp_path, monkeypatch, single_subject, mode):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path, mode=mode, guard_status=1)
    _install(monkeypatch, backend)
    if mode == "candidate-timeout":
        def observe(*args, **kwargs):
            if kwargs["artifact"].endswith(".brpatched"):
                raise selector.ExecutionUnavailable("timeout")
            return backend.observe(*args, **kwargs)
        monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    selector.select(args)
    saved = selector.load_patch_selection(output, strict_verify=True)
    if mode == "accept":
        assert saved["selection"] == "single"
        assert len(saved["trials"]) == 1 and saved["trials"][0]["status"] == "accepted"
        assert saved["stage"]["guard_status"] == 1
    else:
        assert saved["selection"] == "erm"
        assert {trial["reason"] for trial in saved["trials"]} == {
            "target_crash" if mode == "reject" else "no-target-repair"}
        assert {trial["status"] for trial in saved["trials"]} == {
            "rejected" if mode == "reject" else "unavailable"}


def test_evaluation_refills_while_slow_required_case_runs(tmp_path, monkeypatch):
    # The diagnostic leads corpus order but must wait for every required case.
    rows = [{"id": index, "original": {
        "exit": "crash" if index < 2 else "ok",
        "fault-addr": 2 if index == 0 else 1}} for index in range(100)]
    last_required_started, slow_required_finished = Event(), Event()
    active_lock = Lock()
    active = peak_active = 0

    def observe(workdir, metadata, row, original, directory, deadline):
        nonlocal active, peak_active
        with active_lock:
            active += 1
            peak_active = max(peak_active, active)
        try:
            if row["id"] == 1:
                assert last_required_started.wait(timeout=2), "required queue stalled behind slow case"
                slow_required_finished.set()
            elif row["id"] == rows[-1]["id"]:
                last_required_started.set()
            elif row["id"] == 0:
                assert slow_required_finished.is_set(), "diagnostic overtook required evidence"
            scope = selector._case_scope(row, metadata["target_fault"])
            case = {"id": row["id"], "scope": scope,
                    "status": {"target": "repaired", "normal": "preserved",
                               "other-crash": "diagnostic"}[scope]}
            if row["id"] == 2:
                case.update(status="unavailable", reason="timeout")
            return case
        finally:
            with active_lock:
                active -= 1

    monkeypatch.setattr(selector, "_observe_candidate", observe)
    result = selector._evaluate(tmp_path, {"target_fault": 1}, rows,
                                [{} for _ in rows], 2, tmp_path, 30)
    assert result["status"] == "accepted" and peak_active == 2
    assert [case["id"] for case in result["observations"]] == list(range(len(rows)))
    assert result["summary"] == {"repaired": 1, "preserved": 97, "diagnostic": 1,
                                 "unavailable": 1, "rejected": 0, "required_unavailable": 1}


def test_evaluation_drains_running_rejections_without_starting_more(tmp_path, monkeypatch):
    rows = [{"id": index, "original": {
        "exit": "crash" if index in (0, 3) else "ok",
        "fault-addr": 2 if index == 3 else 1}} for index in range(4)]
    slow_started, rejection_delivered = Event(), Event()
    started = []
    real_wait = selector.wait

    def wait(*args, **kwargs):
        result = real_wait(*args, **kwargs)
        rejection_delivered.set()
        return result

    def observe(workdir, metadata, row, original, directory, deadline):
        started.append(row["id"])
        if row["id"] == 0:
            slow_started.set()
            assert rejection_delivered.wait(timeout=2)
            return {"id": 0, "scope": "target", "status": "rejected",
                    "reason": "target_crash", "candidate": {"patch_hits": 1, "branches": [0]}}
        assert row["id"] == 1, "new case started after rejection"
        assert slow_started.wait(timeout=2)
        return {"id": 1, "scope": "normal", "status": "rejected", "reason": "normal_repair_fired"}

    monkeypatch.setattr(selector, "wait", wait)
    monkeypatch.setattr(selector, "_observe_candidate", observe)
    result = selector._evaluate(tmp_path, {"target_fault": 1}, rows,
                                [{} for _ in rows], 2, tmp_path, 30)
    assert sorted(started) == [0, 1]
    assert [case["id"] for case in result["observations"]] == [0, 1]
    assert result["reason"] == "target_crash" and result["rejected_id"] == 0
    assert selector._single_guard_never_fired(result)
    assert result["observations"][1]["reason"] == "normal_repair_fired"
    assert result["evaluation_timed_out"] is False


@pytest.mark.parametrize("error", [selector.RunnerInterrupted(), KeyboardInterrupt(), CancelledError()])
def test_evaluation_propagates_interrupt_and_cancellation_without_more_starts(
        tmp_path, monkeypatch, error):
    rows = [{"id": index, "original": {"exit": "ok"}} for index in range(3)]
    started = []

    def observe(workdir, metadata, row, original, directory, deadline):
        started.append(row["id"])
        raise error

    monkeypatch.setattr(selector, "_observe_candidate", observe)
    with pytest.raises(type(error)) as raised:
        selector._evaluate(tmp_path, {"target_fault": 1}, rows,
                           [{} for _ in rows], 1, tmp_path, 30)
    assert raised.value is error and started == [0]


def test_expired_evaluation_keeps_unstarted_obligations_and_original_gaps(tmp_path, monkeypatch):
    rows = [{"id": 0, "sha256": "target", "original": {"exit": "crash", "fault-addr": 1}},
            {"id": 1, "sha256": "normal", "original": {"exit": "ok"}},
            {"id": 2, "sha256": "other", "original": {"exit": "crash", "fault-addr": 2}}]
    originals = [{"status": "unavailable", "reason": "original-timeout"},
                 {"status": "observed", "outcome": {"outcome": "normal", "fault_addr": 0,
                                                     "fault_valid": False}},
                 {"status": "observed", "outcome": {"outcome": "crash", "fault_addr": 2,
                                                     "fault_valid": True}}]
    clock = iter([100.0, 101.0])
    monkeypatch.setattr(selector, "monotonic", lambda: next(clock, 101.0))

    def observe(*args, **kwargs):
        raise AssertionError("expired evaluation started a guest")

    monkeypatch.setattr(selector, "observe", observe)
    result = selector._evaluate(tmp_path, {"target_fault": 1, "binary": "fixture"},
                                rows, originals, 2, tmp_path, 1)
    assert result["status"] == "unavailable" and result["reason"] == "evaluation-timeout"
    assert result["evaluation_timed_out"] is True
    assert [case["id"] for case in result["observations"]] == [0, 1, 2]
    assert [case["reason"] for case in result["observations"]] == [
        "original-timeout", "evaluation-timeout", "evaluation-timeout"]
    assert all(case["status"] == "unavailable" and case["candidate"] is None
               for case in result["observations"])


@pytest.mark.parametrize("partial_repair", [False, True])
@pytest.mark.parametrize("recover", [False, True])
def test_evaluation_budget_preserves_gaps_and_allows_later_trials(
        tmp_path, monkeypatch, single_subject, partial_repair, recover):
    subject_dir, source, run = single_subject
    _append_case(run, 2, "2_normal", b"another-normal", exit_info="ok")
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    clock = [100.0]
    monkeypatch.setattr(selector, "monotonic", lambda: clock[0])
    attempts = []

    def observe(workdir, settings, input_path, **kwargs):
        if kwargs["artifact"].endswith(".brpatched"):
            destination = (workdir / "patch-destination").read_text().strip()
            attempts.append((destination, input_path.name, kwargs["deadline"]))
            if not (recover and destination == "401b59"):
                if not (partial_repair and input_path.name == "0_first"):
                    clock[0] = kwargs["deadline"]
                    raise selector.ExecutionUnavailable("observation-deadline-exceeded")
        return backend.observe(workdir, settings, input_path, **kwargs)

    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    args.workers, args.evaluation_timeout = 1, 0.25
    selector.select(args)
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == ("single" if recover else "erm")
    assert [trial["status"] for trial in saved["trials"]] == [
        "unavailable", "accepted" if recover else "unavailable"]
    proof = json.loads((output / saved["trials"][0]["evaluation"]["path"]).read_text())
    assert proof["reason"] == "evaluation-timeout"
    assert proof["evaluation_timeout"] == 0.25 and proof["evaluation_timed_out"] is True
    assert proof["summary"]["repaired"] == int(partial_repair)
    assert proof["summary"]["required_unavailable"] == 3 - int(partial_repair)
    assert [case["id"] for case in proof["observations"]] == [0, 1, 2]
    for case in proof["observations"][int(partial_repair):]:
        assert case["status"] == "unavailable" and case["candidate"] is None
        assert case["reason"] == "evaluation-timeout" and case["original"] is not None
    first = [(name, deadline) for destination, name, deadline in attempts if destination == "401a1f"]
    assert first == ([("0_first", 100.25), ("1_second", 100.25)] if partial_repair
                     else [("0_first", 100.25)])
    assert {deadline for destination, _, deadline in attempts if destination == "401b59"} == {100.5}
    if recover:
        assert saved["patch_destination"] == "0x401b59"
    else:
        assert backend.stages[-1][1] == "ERM generic"
        assert not (output / "fixture.brpatched").exists()


def test_known_rejection_wins_over_evaluation_budget_expiry(tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path, mode="reject")
    _install(monkeypatch, backend)
    clock = [100.0]
    monkeypatch.setattr(selector, "monotonic", lambda: clock[0])

    def observe(*args, **kwargs):
        result = backend.observe(*args, **kwargs)
        if kwargs["artifact"].endswith(".brpatched"):
            clock[0] = kwargs["deadline"]
        return result

    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    args.workers, args.evaluation_timeout = 1, 0.25
    selector.select(args)
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm"
    for trial in saved["trials"]:
        proof = json.loads((output / trial["evaluation"]["path"]).read_text())
        assert trial["status"] == "rejected" and trial["reason"] == "target_crash"
        assert proof["evaluation_timed_out"] is True
        assert [case["status"] for case in proof["observations"]] == ["rejected", "unavailable"]


def test_default_evaluation_budget_scales_with_original_reobservation(
        tmp_path, monkeypatch, single_subject, capsys):
    assert selector._evaluation_budget(0.0, 180.0) == 900.0
    assert selector._evaluation_budget(40.0, 180.0) == 900.0
    assert selector._evaluation_budget(40.0, 1800.0) == 1800.0
    assert selector._evaluation_budget(707.9, 180.0) == 2160.0
    assert selector._evaluation_budget(3000.0, 180.0) == 7200.0

    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    clock = [100.0]
    monkeypatch.setattr(selector, "monotonic", lambda: clock[0])
    seen_deadlines = []

    def observe(*args, **kwargs):
        if kwargs["artifact"].endswith(".orig"):
            clock[0] += 350.0  # 2 original cases => 700 s total => 3x = 2100 s
        else:
            seen_deadlines.append(kwargs["deadline"])
        return backend.observe(*args, **kwargs)

    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    args.workers = 1
    assert args.evaluation_timeout is None
    selector.select(args)
    report = json.loads(capsys.readouterr().out)
    assert report["evaluation_timeout"] == "2100"
    assert set(seen_deadlines) == {800.0 + 2100.0}
    proof = json.loads((output / "evaluation.json").read_text())
    assert proof["evaluation_timeout"] == 2100.0 and proof["evaluation_timed_out"] is False


def test_other_crash_runs_after_required_cases_and_never_vetoes_on_evaluation_timeout(
        tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    # Put an other-crash diagnostic case at index 0, ahead of target (1) and normal (2).
    _write(run / "minimizer.sbsv", "\n".join([
        "[minimizer] [baseline] [version 1] [baseline original]",
        _case(0, "0_other", b"unrelated", location="401c30", fault="402222"),
        _case(1, "1_target", b"malicious", location="401c30"),
        _case(2, "2_normal", b"normal", exit_info="ok", location="401c30", fault="0"),
        "[minimizer] [done]",
        "",
    ]))
    _write(run / "minimized/0_other", b"unrelated")
    _write(run / "minimized/1_target", b"malicious")
    _write(run / "minimized/2_normal", b"normal")
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    clock = [100.0]
    monkeypatch.setattr(selector, "monotonic", lambda: clock[0])
    candidate_order = []

    def observe(workdir, settings, input_path, **kwargs):
        if kwargs["artifact"].endswith(".brpatched"):
            candidate_order.append(input_path.name)
            if input_path.name == "0_other":
                clock[0] = kwargs["deadline"]
                raise selector.ExecutionUnavailable("observation-deadline-exceeded")
        return backend.observe(workdir, settings, input_path, **kwargs)

    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    args.workers, args.evaluation_timeout = 1, 0.25
    selector.select(args)
    assert candidate_order == ["1_target", "2_normal", "0_other"]
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "single"
    proof = json.loads((output / "evaluation.json").read_text())
    assert proof["status"] == "accepted" and proof["evaluation_timed_out"] is True
    assert proof["summary"]["repaired"] == 1 and proof["summary"]["preserved"] == 1
    assert proof["summary"]["unavailable"] == 1 and proof["summary"]["required_unavailable"] == 0
    assert [case["id"] for case in proof["observations"]] == [0, 1, 2]
    assert proof["observations"][0]["scope"] == "other-crash"
    assert proof["observations"][0]["status"] == "unavailable"
    assert proof["observations"][0]["reason"] == "evaluation-timeout"

    # Strict verification still rejects an evaluation-timeout on a required case or a forged flag.
    forged = json.loads((output / "evaluation.json").read_text())
    forged["evaluation_timed_out"] = False
    _write(output / "evaluation.json", json.dumps(forged))
    saved["artifacts"]["evaluation.json"] = saved["evaluation"] = selector._reference(output, output / "evaluation.json")
    _write(output / "patch-selection.json", json.dumps(saved))
    with pytest.raises(SelectionError, match="timeout flag disagrees"):
        selector.load_patch_selection(output, strict_verify=True)

    forged["evaluation_timed_out"] = True
    forged["observations"][2].update(candidate=None, status="unavailable", reason="evaluation-timeout")
    forged["summary"]["preserved"] = 0
    forged["summary"]["unavailable"] = 2
    forged["summary"]["required_unavailable"] = 1
    _write(output / "evaluation.json", json.dumps(forged))
    saved["artifacts"]["evaluation.json"] = saved["evaluation"] = selector._reference(output, output / "evaluation.json")
    _write(output / "patch-selection.json", json.dumps(saved))
    with pytest.raises(SelectionError, match="exhausted its evaluation budget on required cases"):
        selector.load_patch_selection(output, strict_verify=True)


def test_default_selection_reuse_ignores_unrelated_source_configuration_edits(tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    _install(monkeypatch, FakeBackend(tmp_path))
    output = tmp_path / 'patch'
    selector.select(_select_args(subject_dir, source, run, output))
    before = selector.load_patch_selection(output)
    config = subject_dir / 'config.env'
    config.write_text(config.read_text() + 'BINRADAR_QEMU_EXEC_TIMEOUT=120\n')
    assert selector.load_patch_selection(output) == before
    with pytest.raises(SelectionError):
        selector.load_patch_selection(output, strict_verify=True)
    (output / 'fixture.brpatched').unlink()
    with pytest.raises(SelectionError, match='missing'):
        selector.load_patch_selection(output)


@pytest.mark.parametrize('phase', ['stage', 'setup'])
def test_single_preparation_failure_keeps_erm_fallback(tmp_path, monkeypatch, single_subject, phase):
    subject_dir, source, run = single_subject
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    if phase == 'stage':
        def stage(*args):
            if args[1].startswith('Single'):
                raise SelectionError('temporary stage unavailable')
            return backend.stage(*args)
        monkeypatch.setattr(selector, '_stage', stage)
    else:
        monkeypatch.setattr(selector, '_setup', lambda *args: (_ for _ in ()).throw(SelectionError('setup unavailable')))
    output = tmp_path / 'patch'
    selector.select(_select_args(subject_dir, source, run, output))
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved['selection'] == 'erm' and len(saved['trials']) == 2
    assert all(row['status'] == 'unavailable' for row in saved['trials'])


@pytest.mark.parametrize("erm_timeout", [False, True])
def test_single805_zero_destination_guard_timeout_falls_back_to_erm(
        tmp_path, monkeypatch, single_subject, erm_timeout):
    from binradar import taosc_adapter

    subject_dir, source, run = single_subject
    _write(source / "weakness", "CWE-805\n")
    _write(source / "patch-format", "Single CWE-805\n")
    _write(source / "destinations", "0\n")
    backend = FakeBackend(tmp_path)

    def stage(workdir, format_text, *args):
        # Even complete-looking files left by the timed-out guard are not evidence.
        marker = backend.stage(workdir, format_text, *args)
        if format_text == "Single CWE-805" or erm_timeout:
            raise taosc_adapter.TaoscError("upstream Taosc stage exceeded its timeout")
        return marker

    monkeypatch.setattr(taosc_adapter, "stage", stage)
    monkeypatch.setattr(selector, "_setup", backend.setup)
    monkeypatch.setattr(selector, "observe", backend.observe)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    if erm_timeout:
        with pytest.raises(SelectionError, match="exceeded its timeout"):
            selector.select(args)
        assert not output.exists()
    else:
        assert selector.select(args) == 0
        saved = selector.load_patch_selection(output, strict_verify=True)
        assert saved["selection"] == "erm" and saved["patch_format"] == "ERM CWE-805"
        assert saved["patch_destination"] == "0x0"
        assert saved["verified"] is False and saved["binradar_verification"] == "not_run"
        assert "publication" not in saved and not (output / "fixture.brpatched").exists()
        trial, = saved["trials"]
        assert (trial["status"], trial["reason"]) == ("unavailable", "trial-preparation-unavailable")
        proof = json.loads((output / trial["evaluation"]["path"]).read_text())
        assert "timeout" in proof["detail"]
    assert [stage[1:] for stage in backend.stages] == [
        ("Single CWE-805", "0x401c30", "0x0"), ("ERM CWE-805", "0x401c30", "0x0")]
    assert not backend.setups
    assert all(artifact == "fixture.orig" for artifact, _, _ in backend.observations)


def test_selector_overwrite_replaces_only_completed_output(tmp_path, monkeypatch, single_subject):
    subject_dir, source, run = single_subject
    _install(monkeypatch, FakeBackend(tmp_path))
    output = tmp_path / 'patch'
    args = _select_args(subject_dir, source, run, output)
    selector.select(args)
    (output / 'obsolete-result').write_text('old')
    args.overwrite = True
    selector.select(args)
    assert selector.load_patch_selection(output)['selection'] == 'single'
    assert not (output / 'obsolete-result').exists()
    assert (source / 'fixture.orig').read_bytes() == b'original'


def test_fresh_publication_does_not_require_libc_renameat2(tmp_path, monkeypatch):
    import ctypes
    staging, output = tmp_path / 'staging', tmp_path / 'output'
    staging.mkdir()
    (staging / 'selected').write_bytes(b'completed artifact')

    def unavailable(*args, **kwargs):
        raise AttributeError('libc does not expose renameat2')

    monkeypatch.setattr(ctypes, 'CDLL', unavailable)
    selector._publish_directory(staging, output)
    assert (output / 'selected').read_bytes() == b'completed artifact'
    assert not staging.exists()


def test_atomic_publication_never_replaces_concurrent_empty_directory(tmp_path):
    staging, output = tmp_path / "staging", tmp_path / "output"
    staging.mkdir()
    _write(staging / "owned", b"selected")
    output.mkdir()
    with pytest.raises(SelectionError, match="cannot publish fresh output"):
        selector._publish_directory(staging, output)
    assert list(output.iterdir()) == [] and (staging / "owned").read_bytes() == b"selected"


def test_single_guard_never_fired_on_target_crash_stops_after_one_trial(
        tmp_path, monkeypatch, single_subject):
    """When a Single guard never fires (br=0) on a target crash, changing
    destination cannot fix it; stop the loop after the first trial."""
    subject_dir, source, run = single_subject
    _write(source / "destinations", "".join(f"{0x401a1f + i:x}\n" for i in range(10)))
    backend = FakeBackend(tmp_path, mode="reject")

    def observe_no_fire(workdir, settings, input_path, **kwargs):
        res = backend.observe(workdir, settings, input_path, **kwargs)
        if not kwargs["artifact"].endswith(".orig"):
            res["branches"] = [0] * res["patch_hits"]
        return res

    _install(monkeypatch, backend)
    monkeypatch.setattr(selector, "observe", observe_no_fire)
    output = tmp_path / "patch"
    assert selector.select(_select_args(subject_dir, source, run, output)) == 0
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm"
    assert len(saved["trials"]) == 1
    assert len(backend.setups) == 1
    trial, = saved["trials"]
    assert (trial["status"], trial["reason"]) == ("rejected", "target_crash")
    proof = json.loads((output / trial["evaluation"]["path"]).read_text())
    assert proof["setup"] == {"TOTAL_PATCHES": "1", "site": "repair-not-fired",
                              "rejection_scope": "site", "skipped_destinations": 9}


def test_erm_fallback_prefers_destination_that_repaired_target_over_other_crash(
        tmp_path, monkeypatch, single_subject):
    """If destinations[0] caused other_crash on fired target while destinations[1]
    repaired target and only failed normal_repair_fired, ERM uses destinations[1]."""
    subject_dir, source, run = single_subject
    _write(source / "destinations", "401a1f\n401b59\n401c00\n")
    backend = FakeBackend(tmp_path)
    candidate_started = Barrier(2)

    def observe_dests(workdir, settings, input_path, **kwargs):
        res = backend.observe(workdir, settings, input_path, **kwargs)
        if kwargs["artifact"].endswith(".orig"):
            return res
        candidate_started.wait(timeout=2)
        dest = (Path(workdir) / "patch-destination").read_text().strip()
        content = Path(input_path).read_bytes()
        if dest == "401a1f" and content == b"malicious":
            res["outcome"] = {"outcome": "crash", "fault_addr": 0x409999, "fault_valid": True}
            res["branches"] = [1]
        elif dest == "401b59" and content == b"normal":
            res["branches"] = [1]
        return res

    _install(monkeypatch, backend)
    monkeypatch.setattr(selector, "observe", observe_dests)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    args.workers = 2
    assert selector.select(args) == 0
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm"
    assert saved["patch_destination"] == "0x401b59"
    assert [(t["destination"], t["reason"]) for t in saved["trials"]] == [
        ("0x401a1f", "other_crash"),
        ("0x401b59", "normal_repair_fired"),
    ]


@pytest.mark.parametrize("stop", ["normal-fire", "target_crash", "repair_not_observed"])
@pytest.mark.parametrize("normal_first", [False, True])
def test_site_stop_inspects_each_rejection_and_preserves_first_reason(
        tmp_path, monkeypatch, single_subject, stop, normal_first):
    subject_dir, source, run = single_subject
    if normal_first:
        lines = (run / "minimizer.sbsv").read_text().splitlines()
        lines[1:3] = reversed(lines[1:3])
        _write(run / "minimizer.sbsv", "\n".join(lines) + "\n")
    backend = FakeBackend(tmp_path)
    _install(monkeypatch, backend)
    candidate_started = Barrier(2)

    def observe(workdir, settings, input_path, **kwargs):
        result = backend.observe(workdir, settings, input_path, **kwargs)
        if kwargs["artifact"].endswith(".orig"):
            return result
        candidate_started.wait(timeout=2)
        if Path(input_path).read_bytes() == b"malicious":
            if stop != "repair_not_observed":
                result["outcome"] = {"outcome": "crash", "fault_valid": True,
                                     "fault_addr": 0x409999 if stop == "normal-fire" else 0x401c30}
            result["branches"] = [1] if stop == "normal-fire" else [0]
        elif stop == "normal-fire":
            result["branches"] = [1]
        else:
            result["outcome"] = {"outcome": "crash", "fault_addr": 0x409999,
                                 "fault_valid": True}
        return result

    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    args.workers = 2
    selector.select(args)
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm" and len(backend.setups) == 1
    assert saved["patch_destination"] == "0x401b59"
    trial, = saved["trials"]
    proof = json.loads((output / trial["evaluation"]["path"]).read_text())
    target_reason = "other_crash" if stop == "normal-fire" else stop
    normal_reason = "normal_repair_fired" if stop == "normal-fire" else "other_crash"
    assert trial["reason"] == proof["reason"] == (normal_reason if normal_first else target_reason)
    assert [case["status"] for case in proof["observations"]] == ["rejected", "rejected"]
    assert proof["setup"]["rejection_scope"] == "site"
    assert proof["setup"]["skipped_destinations"] == 1
    if stop != "normal-fire":
        assert proof["setup"]["site"] == "repair-not-fired"


@pytest.mark.parametrize("branches,hits", [
    (None, 1), ([], 0), ([], 1), ([0, 0], 1), ([0], 2),
    ([True], 1), ([False], 1), ([2], 1), (["0"], 1), ("0", 1),
    ([0], True), ([0], -1), ([0, 1], 2),
])
@pytest.mark.parametrize("reason", ["target_crash", "repair_not_observed"])
def test_guard_never_fired_requires_observed_complete_zero_branches(branches, hits, reason):
    result = selector._evaluation_result([
        {"id": 0, "scope": "normal", "status": "rejected", "reason": "other_crash"},
        {"id": 1, "scope": "target", "status": "rejected", "reason": reason,
         "candidate": {"branches": branches, "patch_hits": hits}},
    ])
    assert not selector._single_guard_never_fired(result)


@pytest.mark.parametrize("target_gap", [False, True])
def test_erm_fallback_does_not_count_normal_only_partial_trial_as_repair(
        tmp_path, monkeypatch, single_subject, target_gap):
    subject_dir, source, run = single_subject
    lines = (run / "minimizer.sbsv").read_text().splitlines()
    lines[1:3] = reversed(lines[1:3])
    _write(run / "minimizer.sbsv", "\n".join(lines) + "\n")
    backend = FakeBackend(tmp_path, mode="reject")
    _install(monkeypatch, backend)

    def observe(workdir, settings, input_path, **kwargs):
        if (target_gap and kwargs["artifact"].endswith(".brpatched")
                and Path(input_path).read_bytes() == b"malicious"):
            raise selector.ExecutionUnavailable("timeout")
        result = backend.observe(workdir, settings, input_path, **kwargs)
        if (kwargs["artifact"].endswith(".brpatched")
                and workdir.name.endswith("0x401b59")
                and Path(input_path).read_bytes() == b"normal"):
            result["branches"] = [1]
        return result

    monkeypatch.setattr(selector, "observe", observe)
    output = tmp_path / "patch"
    args = _select_args(subject_dir, source, run, output)
    args.workers = 1
    selector.select(args)
    saved = selector.load_patch_selection(output, strict_verify=True)
    assert saved["selection"] == "erm" and saved["patch_destination"] == "0x401a1f"
    assert [trial["reason"] for trial in saved["trials"]] == [
        "no-target-repair" if target_gap else "target_crash", "normal_repair_fired"]
    proof = json.loads((output / saved["trials"][1]["evaluation"]["path"]).read_text())
    assert proof["summary"]["repaired"] == 0
    assert [case["scope"] for case in proof["observations"]] == ["normal"]


@pytest.mark.parametrize("failure", ["target_crash", "repair_not_observed", "other_crash",
                                     "invalid-observation", "unavailable", None])
@pytest.mark.parametrize("reverse", [False, True])
def test_erm_destination_requires_repair_without_observed_target_failure(failure, reverse):
    cases = [
        {"id": 0, "scope": "normal", "status": "rejected", "reason": "normal_repair_fired"},
        {"id": 1, "scope": "target", "status": "repaired"},
    ]
    if failure is not None:
        cases.append({"id": 2, "scope": "target", "reason": failure,
                      "status": "unavailable" if failure == "unavailable" else "rejected"})
    if reverse:
        cases.reverse()
    metadata = {"destinations": [0x401a1f, 0x401b59, 0], "destination": 0x401a1f}
    trials = [
        {"destination": "401a1f", "status": "unavailable", "reason": "trial-preparation-unavailable"},
        {"destination": "401b59", **selector._evaluation_result(cases)},
        {"destination": "0", **selector._evaluation_result([
            {"id": 0, "scope": "target", "status": "repaired"},
            {"id": 1, "scope": "normal", "status": "unavailable", "reason": "timeout"},
        ])},
    ]
    expected = 0x401b59 if failure in (None, "unavailable") else 0
    assert selector._erm_destination(metadata, trials) == expected


@pytest.mark.parametrize("scope", ["target", "normal", "other-crash"])
@pytest.mark.parametrize("reverse", [False, True])
def test_erm_destination_considers_hidden_new_crashes_but_not_diagnostics(scope, reverse):
    cases = [
        {"id": 0, "scope": "normal", "status": "rejected", "reason": "normal_repair_fired"},
        {"id": 1, "scope": "target", "status": "repaired"},
        {"id": 2, "scope": scope, "status": "diagnostic" if scope == "other-crash" else "rejected",
         "reason": "non-target-crash" if scope == "other-crash" else "other_crash"},
    ]
    if reverse:
        cases.reverse()
    metadata = {"destinations": [0x401a1f, 0x401b59], "destination": 0x401a1f}
    trials = [{"destination": "401a1f", **selector._evaluation_result(cases)}]
    assert selector._erm_destination(metadata, trials) == (
        0x401a1f if scope == "other-crash" else 0x401b59)


@pytest.mark.parametrize("gap", ["no-target", "unavailable", "reason-only"])
def test_erm_destination_never_infers_repairs_from_normal_fire_reason(gap):
    cases = [{"id": 0, "scope": "normal", "status": "rejected", "reason": "normal_repair_fired"}]
    if gap == "unavailable":
        cases.append({"id": 1, "scope": "target", "status": "unavailable", "reason": "timeout"})
    record = {"destination": "401b59", **selector._evaluation_result(cases)}
    if gap == "reason-only":
        record.pop("observations")
    metadata = {"destinations": [0x401a1f, 0x401b59], "destination": 0x401a1f}
    assert selector._erm_destination(metadata, [record]) == 0x401a1f


def test_erm_destination_keeps_upstream_order_and_never_invents_destination():
    metadata = {"destinations": [0x401b59, 0x401a1f, 0], "destination": 0x409999}
    repaired = {"id": 0, "scope": "target", "status": "repaired"}
    trials = [{"destination": destination, **selector._evaluation_result([repaired])}
              for destination in ("409999", "0", "401a1f", "401b59")]
    assert selector._erm_destination(metadata, trials) == 0x401b59
    assert selector._erm_destination(metadata, trials[:1]) == 0x401b59
    unsafe = [{"destination": f"{destination:x}", **selector._evaluation_result([
        {"id": 0, "scope": "target", "status": "rejected", "reason": "other_crash"},
    ])} for destination in metadata["destinations"]]
    assert selector._erm_destination(metadata, unsafe) == 0x401b59
