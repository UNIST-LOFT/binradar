import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest



from binradar import cli as binradar

from binradar import binradar_evidence as evidence
from binradar import binradar_taosc_predicates as predicates
from test_binradar_evidence import _frame, _group as _wire_group


def _group(*args, source=None, version=6, **kwargs):
    return _wire_group(*args, source=source, version=version,
                       finding_stopped=source in ("provenance-access", "syscall-request"),
                       **kwargs)


def _feedback_executor(tmp_path, *, stack_size=0):
    workdir = tmp_path / "workdir"
    run_dir = workdir / "out" / "run-00000"
    (run_dir / "minimized").mkdir(parents=True)
    (workdir / "poc").mkdir()
    (workdir / "poc" / "input").write_bytes(b"poc")
    (workdir / "binradar.env").write_text(
        f"BINARY=target\nBRCACHE_STACK_SIZE={stack_size}\n")
    predicates.write_runtime_predicates(
        workdir / "brpatches.sbsv", predicates.PredicateFamily.GENERIC_ERM,
        [predicates.PredicateRecord(1, 2, "p0", "p0"),
         predicates.PredicateRecord(2, 4, "p1", "p1")])
    (workdir / "target.orig").write_bytes(b"original")
    executor = binradar.BinRadarExecutor.__new__(binradar.BinRadarExecutor)
    executor.workdir = str(workdir)
    executor.run_dir = str(run_dir)
    executor.binary = "target"
    executor.filter_result = [1, 2]
    executor.artifacts = SimpleNamespace(original=str(workdir / "target.orig"))
    executor.poc_input = "poc/input"
    executor.probe_result = SimpleNamespace(
        fault_addr=0x1234, concrete_fault_addr=0x1234,
        memcheck_policy=binradar.binradar_verifier.MEMCHECK_POLICY,
        tracer_fault_reference=binradar.binradar_verifier.TracerFaultReference(
            0x1234, "guest-signal"))
    executor.run_prefix = "run"
    executor.run_id = 0
    progress = []
    executor.save_progress = progress.append
    from binradar.binradar_feedback_capture import CaptureJournal
    for channel in ("baseline", "verifier"):
        CaptureJournal(str(run_dir), channel, workdir=str(workdir), candidates=[1, 2])
    return executor, run_dir, progress


def _full_row(testcase_id, filename, exit_info, fault_addr, patch_hit=1, version=4):
    return (
        f"[testcase] [result] [id {testcase_id}] [file {filename}] "
        f"[version {version}] [exit {exit_info}] [patch-loc 1000] [func-entry 2000] "
        f"[patch-hit {patch_hit}] [func-hit 1] [fault-addr {fault_addr:x}] "
        "[tracer-fault-valid false] [tracer-fault-source unavailable] [tracer-fault-addr 0] "
        + ("[tracer-fault-image none] [tracer-fault-image-offset 0] "
           "[memcheck-policy unavailable] " if version in (3, 4) else "")
        + "[patch-func-candidates []] [stacktrace []] "
        + (f"[concrete-oracle {'qasan-main-v2' if version == 4 else 'qasan-main-v1'}] [concrete-fault-valid {'true' if exit_info == 'crash' else 'false'}] "
           if version in (3, 4) else "")
        + (f"[raw-fault-addr {fault_addr:x}] [concrete-fault-source {'native' if exit_info == 'crash' else 'unavailable'}] "
           if version == 4 else "")
        + "[pid 0] [br [0]] [time 1]\n")


def _pair(run_dir, iteration=2, patch=1, branches=(1,), *, outcome="normal", fault=0,
          writes=True, source=None, poc_source="guest-signal", poc_fault=0x1234,
          version=5, signal=11, callee=None, poc_callee=None):
    if outcome == "crash" and source is None:
        raise ValueError("crash feedback fixture requires an explicit source")
    directory = run_dir / "binradar-feedback"
    directory.mkdir(exist_ok=True)
    stem = f"iteration-{iteration:08d}-patch-{patch:08d}"
    capture = b"".join(
        predicates.CACHED_SNAPSHOT_HEADER.pack(
            predicates.CACHED_SNAPSHOT_MAGIC, predicates.CACHED_SNAPSHOT_VERSION,
            patch, branch, 0, 0, 0, 0) + predicates.CACHED_SNAPSHOT_REGS.pack(*range(16))
        for branch in branches or ())
    (directory / (stem + ".brch")).write_bytes(capture)
    same = outcome == "crash" and poc_fault is not None and fault == poc_fault
    extra = ""
    if version == 5:
        signal = signal if source == "guest-signal" else 0
        poc_signal = 11 if poc_source == "guest-signal" and poc_fault is not None else 0
        same = same and source == poc_source and signal == poc_signal and callee == poc_callee
        extra = (f" [fault-signal {signal}] [poc-fault-signal {poc_signal}]"
                 f" [fault-callee-image {callee[0].hex() if callee else 'none'}]"
                 f" [fault-callee-offset {callee[1] if callee else 0:x}]"
                 f" [poc-fault-callee-image {poc_callee[0].hex() if poc_callee else 'none'}]"
                 f" [poc-fault-callee-offset {poc_callee[1] if poc_callee else 0:x}]")
    valid = outcome == "crash"
    result = "benign" if outcome == "normal" else "malicious" if same else "ignored"
    header = (
        f"[binradar-feedback] [version {version}] [iteration {iteration}] [patch {patch}] "
        f"[snapshot-file {stem}.brch] [snapshot-count {len(branches or ())}] "
        f"[branches {'none' if branches is None else ','.join(map(str, branches)) if branches else 'none'}] "
        f"[outcome {outcome}] [fault-addr {fault:x}] "
        f"[fault-valid {'true' if valid else 'false'}] "
        f"[fault-source {source if valid else 'unavailable'}] "
        f"[poc-fault-addr {poc_fault if poc_fault is not None else 0:x}] "
        f"[poc-fault-valid {'true' if poc_fault is not None else 'false'}] "
        f"[poc-fault-source {poc_source if poc_fault is not None else 'unavailable'}] "
        f"[same-fault {'true' if same else 'false'}] [result {result}] "
        f"[mutation-writes {int(writes)}] "
        "[fault-image none] [fault-image-offset 0] "
        "[poc-fault-image none] [poc-fault-image-offset 0] "
        f"[finding-stopped {str(valid and source in ('provenance-access', 'syscall-request')).lower()}] "
        f"[poc-finding-stopped {str(poc_fault is not None and poc_source in ('provenance-access', 'syscall-request')).lower()}]{extra}\n")
    body = ("[binradar-mutation] [index 0] [kind bytes] [addr 404080] [size 4] "
            "[value 00100000] [target-extent 0]\n") if writes else ""
    (directory / (stem + ".sbsv")).write_text(header + body)
    return directory / (stem + ".brch"), directory / (stem + ".sbsv")


def _commits(run_dir, frames, *, truncated_tail=False, baseline=None, version=6):
    from binradar.binradar_feedback_capture import write_mutation_context
    workdir = run_dir.parents[1]
    write_mutation_context(str(run_dir), workdir=str(workdir),
                           artifact=str(workdir / "target.orig"), candidates=[1, 2],
                           input_file=str(workdir / "poc/input"))
    if baseline is None:
        baseline = _group(0, 2, 0x1234, [0], [0], source="guest-signal", version=version)
    first = struct.pack("<II", 1, 1) + baseline
    data = struct.pack("<8sHHI", b"BRDATAB1", version, 3, 0) + _frame(4, first)
    for iteration, groups in frames:
        data += _frame(4, struct.pack("<II", iteration, len(groups)) + b"".join(groups))
    if truncated_tail:
        data += struct.pack("<IHH", 50, 4, 0) + b"partial"
    (run_dir / "binradar.br").write_bytes(data)


def test_feedback_rejects_legacy_mutation_classification_without_overwrite(tmp_path):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    mutation = run_dir / "binradar-feedback"
    mutation.mkdir()
    sidecar = mutation / "iteration-00000002-patch-00000001.sbsv"
    legacy = "[binradar-feedback] [version 1] [result malicious]\n"
    sidecar.write_text(legacy)
    existing = run_dir / "feedback"
    existing.mkdir()
    (existing / "keep").write_bytes(b"historical")
    with pytest.raises(ValueError, match="fresh run"):
        executor.run_feedback()
    assert sidecar.read_text() == legacy
    assert (existing / "keep").read_bytes() == b"historical"


@pytest.mark.parametrize("scheduled", [False, True])
def test_concrete_feedback_classifies_actual_oracle_not_tracer_and_deduplicates(tmp_path, scheduled):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    executor.probe_result.tracer_fault_reference = None
    cases = [
        ("benign", "ok", 0, 1, 4), ("malicious", "crash", 0x1234, 1, 4),
        ("other", "crash", 0x5678, 1, 4), ("duplicate", "ok", 0, 1, 4),
        ("no-hit", "ok", 0, 0, 4), ("timeout", "timeout", 0, 1, 4),
        ("old-crash", "crash", 0x1234, 1, 2)]
    rows = []
    for index, (name, outcome, fault, hit, version) in enumerate(cases):
        filename = f"{index}_{name}"
        (run_dir / "minimized" / filename).write_bytes(b"benign" if name == "duplicate" else name.encode())
        row = _full_row(index, filename, outcome, fault, hit, version)
        if scheduled:
            from binradar.binradar_input_schedule import InputScore
            row = row.replace("[time 1]", InputScore(index, 0, 0, 1, "unsupported").serialize() + " [time 1]")
        rows.append(row)
    (run_dir / "minimizer.sbsv").write_text("".join(rows))
    executor.run_feedback()
    concrete = run_dir / "feedback" / "concrete"
    assert {p.name for p in (concrete / "benign").iterdir()} == {"0_benign"}
    assert {p.name for p in (concrete / "malicious").iterdir()} == {"1_malicious"}
    assert (concrete / "malicious" / "1_malicious").read_bytes() == b"malicious"


@pytest.mark.parametrize("oracle,valid,poc", [
    ("unavailable", "true", 0x1234), ("older-qasan", "true", 0x1234),
    ("qasan-main-v1", "false", 0x1234), (None, None, 0x1234),
    ("qasan-main-v1", "true", None)])
def test_concrete_feedback_requires_both_oracle_observations(tmp_path, oracle, valid, poc):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    executor.probe_result.concrete_fault_addr = poc
    (run_dir / "minimized" / "input").write_bytes(b"fault")
    row = _full_row(0, "input", "crash", 0x1234)
    extension = "[concrete-oracle qasan-main-v2] [concrete-fault-valid true] "
    row = row.replace(extension, "" if oracle is None else
                      f"[concrete-oracle {oracle}] [concrete-fault-valid {valid}] ")
    # A matching valid tracer reference cannot authorize this concrete row.
    (run_dir / "minimizer.sbsv").write_text(row)
    executor.run_feedback()
    assert list((run_dir / "feedback/concrete/malicious").iterdir()) == []


def test_feedback_only_exports_current_proved_identity_and_retains_raw(tmp_path):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    rows = []
    cases = [("mapped", 4, "relocated", 0x9000),
             ("helper", 4, "unavailable", 0x9010),
             ("invalid-native", 4, "native", 0x9000),
             ("historical-crash", 3, None, 0x1234),
             ("historical-normal", 3, None, 0)]
    for index, (name, version, source, raw) in enumerate(cases):
        (run_dir / "minimized" / name).write_bytes(name.encode())
        outcome = "ok" if name == "historical-normal" else "crash"
        row = _full_row(index, name, outcome, 0x1234, version=version)
        if source is not None:
            row = row.replace("[raw-fault-addr 1234]", f"[raw-fault-addr {raw:x}]").replace(
                "[concrete-fault-source native]", f"[concrete-fault-source {source}]")
        rows.append(row)
    (run_dir / "minimizer.sbsv").write_text("".join(rows))
    executor.run_feedback()
    concrete = run_dir / "feedback/concrete"
    assert {p.name for p in (concrete / "malicious").iterdir()} == {"mapped"}
    assert list((concrete / "benign").iterdir()) == []
    assert "[raw-fault-addr 9000] [concrete-fault-source relocated]" in (concrete / "results.sbsv").read_text()


def test_explicit_qasan_pc_zero_exports_but_absent_address_does_not(tmp_path):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    verifier = binradar.binradar_verifier
    common = ("[patch-info] [set true] [location 1000]\n"
              "[patch-cov] [location 1000] [covered true] [hits 1]\n"
              "[qemu-exit] [kind crash] [detail target crash]\n[exit] [result crash]\n")
    probe = verifier.BinRadarProbeResult.from_log(common + "[fault-addr] [idx 0] [addr 0] [symbol target]\n")
    executor.probe_result.concrete_fault_addr = probe.concrete_fault_addr
    rows = []
    for index, log in enumerate((common + "[fault-addr] [idx 0] [addr 0] [symbol target]\n", common)):
        result = verifier.BinRadarProbeResult.from_log(log)
        name = f"{index}_zero"
        (run_dir / "minimized" / name).write_bytes(bytes([index]))
        rows.append(f"[testcase] [result] [id {index}] [file {name}] {result.serialize()} [pid 0] [br [0]]\n")
    (run_dir / "minimizer.sbsv").write_text("".join(rows))
    executor.run_feedback()
    assert {p.name for p in (run_dir / "feedback/concrete/malicious").iterdir()} == {"0_zero"}


def test_mutation_export_excludes_staging_splits_uncommitted_and_inferred_members(tmp_path):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    good = _pair(run_dir)
    _pair(run_dir, patch=2)  # committed member, but not an executed representative
    _pair(run_dir, iteration=3)  # only an incomplete final evidence frame
    _pair(run_dir, iteration=4)  # no commit
    brch_only = _pair(run_dir, iteration=5)
    brch_only[1].unlink()
    sbsv_only = _pair(run_dir, iteration=6)
    sbsv_only[0].unlink()
    staging = run_dir / "binradar-feedback/.staging-123"
    staging.mkdir()
    (staging / good[0].name).write_bytes(good[0].read_bytes())
    (staging / good[1].name).write_text("[binradar-feedback] [version 1]\n")
    _commits(run_dir, [(2, [_group(1, 1, 0, [1], [1, 2])])], truncated_tail=True)
    sources = {p: p.read_bytes() for p in (run_dir / "binradar-feedback").rglob("*") if p.is_file()}
    executor.run_feedback()
    exported = run_dir / "feedback/binradar"
    assert {p.name for p in exported.iterdir()} == {p.name for p in good}
    assert all(p.read_bytes() == data for p, data in sources.items())
    assert (exported / good[1].name).read_bytes() == good[1].read_bytes()


def test_compressed_committed_pair_exports_with_logical_hash(tmp_path):
    import hashlib
    import zlib
    from binradar.binradar_feedback_bundle import load_bundle

    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    capture, sidecar = _pair(run_dir)
    raw = capture.read_bytes()
    compressed = capture.with_name(capture.name + ".zlib")
    compressed.write_bytes(zlib.compress(raw, 1))
    sidecar.write_text(sidecar.read_text().replace(capture.name, compressed.name))
    capture.unlink()
    _commits(run_dir, [(2, [_group(1, 1, 0, [1], [1, 2])])])
    executor.run_feedback()
    bundle = load_bundle(run_dir / "feedback")
    trace = bundle.traces["m2-r1"]
    assert trace["state"].endswith(".brch.zlib")
    assert trace["state-sha256"] == hashlib.sha256(raw).hexdigest()
    assert bundle.states("m2-r1") == predicates.parse_cached_snapshots(raw)[0]
    assert (bundle.root / trace["state"]).read_bytes() == compressed.read_bytes()
    # Two encodings for one sidecar are ambiguous, not an arbitrary choice.
    capture.write_bytes(raw)
    with pytest.raises(ValueError, match="Ambiguous"):
        executor.run_feedback()


@pytest.mark.parametrize("strict", [False, True])
def test_external_state_flag_only_excludes_pairs_under_strict_audit(tmp_path, monkeypatch, strict):
    monkeypatch.setenv("BINRADAR_REPLAY_STRICT_AUDIT", str(int(strict)))
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    pair = _pair(run_dir, patch=0, branches=(0,))
    _commits(run_dir, [])
    payload = struct.pack("<II", 2, 1) + _group(0, 1, 0, [0], [0])
    with (run_dir / "binradar.br").open("ab") as stream:
        stream.write(_frame(4, payload, flags=evidence.BINRADAR_ITERATION_TIMEOUT_EXCLUDED
                            | evidence.BINRADAR_ITERATION_EXTERNAL_UNSUPPORTED))
    executor.run_feedback()
    assert (run_dir / "feedback/binradar" / pair[0].name).exists() is not strict


def test_committed_empty_capture_is_a_complete_pair(tmp_path):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    pair = _pair(run_dir, branches=(), outcome="crash", source="provenance-access", writes=False)
    _commits(run_dir, [(2, [_group(1, 2, 0, [], [1], source="provenance-access")])])
    executor.run_feedback()
    assert (run_dir / "feedback/binradar" / pair[0].name).read_bytes() == b""
    assert (run_dir / "feedback/binradar" / pair[1].name).exists()


def test_pair_copy_failure_never_publishes_split_export(tmp_path, monkeypatch):
    executor, run_dir, progress = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    _, sidecar = _pair(run_dir)
    _commits(run_dir, [(2, [_group(1, 1, 0, [1], [1])])])
    previous = run_dir / "feedback"
    previous.mkdir()
    (previous / "keep").write_bytes(b"previous complete export")
    original_copy = binradar.binradar_feedback.shutil.copyfile

    def fail_second_file(source, destination, **kwargs):
        if Path(source) == sidecar:
            raise OSError("interrupted pair copy")
        return original_copy(source, destination, **kwargs)

    monkeypatch.setattr(binradar.binradar_feedback.shutil, "copyfile", fail_second_file)
    with pytest.raises(OSError):
        executor.run_feedback()
    assert {p.name for p in previous.iterdir()} == {"keep"}
    assert (previous / "keep").read_bytes() == b"previous complete export"
    assert not any("[done]" in line for line in progress)
    assert list(run_dir.glob(".feedback-*")) == []


@pytest.mark.parametrize('corrupt', ['capture', 'sidecar'])
def test_export_validates_staged_pair_before_replacing_previous_bundle(tmp_path, monkeypatch, corrupt):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / 'minimizer.sbsv').write_text('')
    brch, sidecar = _pair(run_dir)
    _commits(run_dir, [(2, [_group(1, 1, 0, [1], [1])])])
    previous = run_dir / 'feedback'
    previous.mkdir()
    (previous / 'keep').write_bytes(b'complete')
    copy = binradar.binradar_feedback.shutil.copyfile

    def copy_damaged(source, destination, **kwargs):
        copied = copy(source, destination, **kwargs)
        if Path(source) == brch and corrupt == 'capture':
            Path(copied).write_bytes(brch.read_bytes()[:-1])
        if Path(source) == sidecar and corrupt == 'sidecar':
            Path(copied).write_text(sidecar.read_text().replace('[version 5]', '[version 3]'))
        return copied

    monkeypatch.setattr(binradar.binradar_feedback.shutil, 'copyfile', copy_damaged)
    with pytest.raises(ValueError):
        executor.run_feedback()
    assert (previous / 'keep').read_bytes() == b'complete'
    assert not (previous / 'feedback.sbsv').exists()


@pytest.mark.parametrize("branches,group_branches,accepted", [
    (None, None, True), (None, [0], False), ([], [0], False), ([], [], True)])
def test_committed_null_branch_vector_must_match(tmp_path, branches, group_branches, accepted):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    pair = _pair(run_dir, branches=branches, outcome="crash", source="provenance-access", writes=False)
    _commits(run_dir, [(2, [_group(1, 2, 0, group_branches, [1], source="provenance-access")])])
    if accepted:
        executor.run_feedback()
        assert (run_dir / "feedback/binradar" / pair[1].name).exists()
    else:
        with pytest.raises(ValueError):
            executor.run_feedback()
        assert not (run_dir / "feedback").exists()


@pytest.mark.parametrize("committed_offset", [0x123, 0x124])
def test_mutation_dso_identity_uses_image_offset_not_raw_poc_pc(tmp_path, committed_offset):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    image = "12" * 32
    executor.probe_result.tracer_fault_reference = binradar.binradar_verifier.TracerFaultReference(
        0x7000123, "provenance-access", image, 0x123)
    brch, sidecar = _pair(run_dir, outcome="crash", source="provenance-access", fault=0x9000123, poc_source="provenance-access")
    sidecar.write_text(sidecar.read_text().replace(
        "[fault-image none] [fault-image-offset 0]",
        f"[fault-image {image}] [fault-image-offset 123]").replace(
        "[poc-fault-addr 1234]", "[poc-fault-addr 7000123]").replace(
        "[poc-fault-source guest-signal]", "[poc-fault-source provenance-access]").replace(
        "[poc-finding-stopped false]", "[poc-finding-stopped true]").replace(
        "[poc-fault-image none] [poc-fault-image-offset 0]",
        f"[poc-fault-image {image}] [poc-fault-image-offset 123]").replace(
        "[same-fault false] [result ignored]", "[same-fault true] [result malicious]"))
    group = bytearray(_group(1, 2, 0x9000123, [1], [1], source="provenance-access"))
    group[5] |= 2
    header_size = evidence.BINRADAR_GROUP_STRUCT.size
    group[header_size:header_size] = bytes.fromhex(image) + struct.pack("<Q", committed_offset)
    baseline = bytearray(_group(0, 2, 0x7000123, [], [0], source="provenance-access"))
    baseline[5] |= 2
    baseline[header_size:header_size] = bytes.fromhex(image) + struct.pack("<Q", 0x123)
    # Archived re-export must ignore a different original-PROBE reference.
    executor.probe_result.tracer_fault_reference = binradar.binradar_verifier.TracerFaultReference(
        0xdead, "guest-signal")
    _commits(run_dir, [(2, [bytes(group)])], baseline=bytes(baseline))
    if committed_offset == 0x123:
        executor.run_feedback()
        assert (run_dir / "feedback/binradar" / sidecar.name).read_bytes() == sidecar.read_bytes()
        metadata = json.loads((run_dir / "feedback/metadata.json").read_text())
        assert metadata["oracles"]["mutation_reference"] == {
            "address": 0x7000123, "source": "provenance-access", "image": image, "offset": 0x123,
            "signal": 0, "callee_image": None, "callee_offset": None}
    else:
        with pytest.raises(ValueError):
            executor.run_feedback()
        assert not (run_dir / "feedback").exists()


@pytest.mark.parametrize("defect", [
    "partial-brch", "count", "branches", "filename", "writes", "classification",
    "committed-outcome", "poc-reference", "checksum", "old-policy", "coverage-v3-policy",
    "torn-header", "torn-write", "duplicate-stop"])
def test_malformed_committed_pair_preserves_source_and_previous_export(tmp_path, defect):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    brch, sidecar = _pair(run_dir)
    _commits(run_dir, [(2, [_group(1, 1, 0, [1], [1])])])
    if defect == "partial-brch":
        brch.write_bytes(brch.read_bytes()[:-1])
    elif defect in ("count", "branches", "filename", "writes", "classification", "poc-reference"):
        old, new = {
            "count": ("[snapshot-count 1]", "[snapshot-count 2]"),
            "branches": ("[branches 1]", "[branches 0]"),
            "filename": (f"[snapshot-file {brch.name}]", "[snapshot-file other.brch]"),
            "writes": ("[mutation-writes 1]", "[mutation-writes 2]"),
            "classification": ("[result benign]", "[result malicious]"),
            "poc-reference": ("[poc-fault-addr 1234]", "[poc-fault-addr 5678]"),
        }[defect]
        sidecar.write_text(sidecar.read_text().replace(old, new))
    elif defect == "committed-outcome":
        _commits(run_dir, [(2, [_group(1, 2, 0x4321, [1], [1], source="provenance-access")])])
    elif defect == "checksum":
        data = bytearray((run_dir / "binradar.br").read_bytes())
        data[-1] ^= 1
        (run_dir / "binradar.br").write_bytes(data)
    elif defect == "torn-header":
        sidecar.write_text(sidecar.read_text().splitlines()[0])
    elif defect == "torn-write":
        sidecar.write_text(sidecar.read_text().rstrip("\n"))
    elif defect == "duplicate-stop":
        sidecar.write_text(sidecar.read_text().replace(
            "[finding-stopped false]", "[finding-stopped false] [finding-stopped false]"))
    else:
        executor.probe_result.memcheck_policy = (
            "coverage-v3" if defect == "coverage-v3-policy" else "coverage-v2")
    existing = run_dir / "feedback"
    existing.mkdir()
    (existing / "keep").write_bytes(b"historical")
    sources = (brch.read_bytes(), sidecar.read_bytes())
    with pytest.raises(ValueError):
        executor.run_feedback()
    assert (existing / "keep").read_bytes() == b"historical"
    assert (brch.read_bytes(), sidecar.read_bytes()) == sources


@pytest.mark.parametrize("directory", [False, True])
def test_live_feedback_rejects_old_compact_evidence_even_without_pairs(tmp_path, directory):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    _commits(run_dir, [], version=4)
    if directory:
        (run_dir / "binradar-feedback").mkdir()
    with pytest.raises(ValueError, match="canonical BINRADAR v6"):
        executor.run_feedback()
    assert not (run_dir / "feedback").exists()


def test_historical_v7_mutation_pairs_reexport_without_finding_stop_relabelling(tmp_path):
    from binradar.binradar_feedback_bundle import load_bundle
    executor, run_dir, _ = _feedback_executor(tmp_path)
    executor.probe_result.memcheck_policy = "coverage-v7"
    (run_dir / "minimizer.sbsv").write_text("")
    _, sidecar = _pair(run_dir, outcome="crash", fault=0x1234,
                       source="provenance-access", poc_source="provenance-access", version=4)
    sidecar.write_text(sidecar.read_text().replace("[version 4]", "[version 3]").replace(
        " [finding-stopped true] [poc-finding-stopped true]", ""))
    _commits(run_dir, [(2, [_wire_group(1, 2, 0x1234, [1], [1], source="provenance-access")])],
             baseline=_wire_group(0, 2, 0x1234, [], [0], source="provenance-access"), version=4)
    context_path = run_dir / "feedback-capture/mutation.json"
    context = json.loads(context_path.read_text())
    context.pop("memcheck_policy")
    context_path.write_text(json.dumps(context))
    sources = {path: path.read_bytes() for path in (sidecar, context_path, run_dir / "binradar.br")}
    executor.run_feedback()
    assert all(path.read_bytes() == data for path, data in sources.items())
    trace = load_bundle(run_dir / "feedback").traces["m2-r1"]
    assert trace["outcome"] == "crash"
    assert trace["finding-stopped"] is False
    assert trace["process-outcome"] == "unknown"


@pytest.mark.parametrize("signal,offset,same", [(11, 16, True), (6, 16, False), (11, 32, False)])
def test_v9_sidecar_authenticates_signal_and_callee(tmp_path, signal, offset, same):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    poc, callee = (b"a" * 32, 16), (b"a" * 32, offset)
    _, sidecar = _pair(run_dir, outcome="crash", fault=0x1234, source="guest-signal",
                       signal=signal, callee=callee, poc_callee=poc)
    _commits(run_dir, [(2, [_group(1, 2, 0x1234, [1], [1], source="guest-signal",
                                   signal=signal, callee=callee)])],
             baseline=_group(0, 2, 0x1234, [], [0], source="guest-signal", callee=poc))
    executor.run_feedback()
    published = (run_dir / "feedback/binradar" / sidecar.name).read_text()
    assert f"[same-fault {str(same).lower()}]" in published
    sidecar.write_text(published.replace(f"[fault-callee-offset {offset:x}]", "[fault-callee-offset 42]"))
    with pytest.raises(ValueError, match="same-fault|committed outcome"):
        executor.run_feedback()


@pytest.mark.parametrize("policy,version", [("coverage-v8", 5), ("coverage-v9", 6)])
def test_feedback_same_fault_separates_sources_only_under_v9(tmp_path, policy, version):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    _, sidecar = _pair(run_dir, outcome="crash", fault=0x1234,
                       source="syscall-request", poc_source="guest-signal", version=version - 1)
    executor.probe_result.memcheck_policy = policy
    _commits(run_dir, [(2, [_group(1, 2, 0x1234, [1], [1], source="syscall-request", version=version)])],
             version=version)
    context_path = run_dir / "feedback-capture/mutation.json"
    context_path.write_text(json.dumps({**json.loads(context_path.read_text()), "memcheck_policy": policy}))
    executor.run_feedback()
    published = (run_dir / "feedback/binradar" / sidecar.name).read_text()
    assert "[fault-source syscall-request]" in published
    assert "[poc-fault-source guest-signal]" in published
    expected = "[same-fault true] [result malicious]" if version == 5 else "[same-fault false] [result ignored]"
    assert expected in published


@pytest.mark.parametrize("source", ["guest-signal", "provenance-access", "syscall-request"])
@pytest.mark.parametrize("tamper", [None, "child", "poc", "normal", "history", "finding-stop", "poc-finding-stop", "missing-stop", "missing-poc-stop", "old-sidecar", "coverage-v4", "coverage-v5", "coverage-v6", "coverage-v7"])
def test_current_feedback_authenticates_source_separately_from_site(tmp_path, source, tamper):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    executor.probe_result.tracer_fault_reference = binradar.binradar_verifier.TracerFaultReference(0x1234, source)
    (run_dir / "minimizer.sbsv").write_text("")
    brch, sidecar = _pair(run_dir, outcome="crash", fault=0x1234,
                          source=source, poc_source=source)
    _commits(run_dir, [(2, [_group(1, 2, 0x1234, [1], [1], source=source)])],
             baseline=_group(0, 2, 0x1234, [], [0], source=source))
    other = "provenance-access" if source != "provenance-access" else "syscall-request"
    if tamper in ("child", "poc"):
        prefix = "poc-" if tamper == "poc" else ""
        sidecar.write_text(sidecar.read_text().replace(
            f"[{prefix}fault-source {source}]", f"[{prefix}fault-source {other}]"))
    elif tamper == "normal":
        sidecar.write_text(sidecar.read_text().replace("[outcome crash]", "[outcome normal]"))
    elif tamper == "history":
        baseline = struct.pack("<II", 1, 1) + _group(0, 1, 0, [0], [0])
        mutation = struct.pack("<II", 2, 1) + _group(1, 2, 0x1234, [1], [1], version=3)
        (run_dir / "binradar.br").write_bytes(evidence.HEADER_STRUCT.pack(
            evidence.MAGIC, 3, 3, 0) + _frame(4, baseline) + _frame(4, mutation))
    elif tamper in ("finding-stop", "poc-finding-stop", "missing-stop", "missing-poc-stop"):
        field = "poc-finding-stopped" if tamper in ("poc-finding-stop", "missing-poc-stop") else "finding-stopped"
        value = str(source in ("provenance-access", "syscall-request")).lower()
        replacement = "" if tamper.startswith("missing") else f" [{field} {'false' if value == 'true' else 'true'}]"
        sidecar.write_text(sidecar.read_text().replace(f" [{field} {value}]", replacement))
    elif tamper == "old-sidecar":
        sidecar.write_text(sidecar.read_text().replace("[version 5]", "[version 3]"))
    elif tamper in ("coverage-v4", "coverage-v5", "coverage-v6", "coverage-v7"):
        executor.probe_result.memcheck_policy = tamper
    if tamper is None:
        executor.run_feedback()
        assert (run_dir / "feedback/binradar" / sidecar.name).read_bytes() == sidecar.read_bytes()
    else:
        previous = run_dir / "feedback"
        previous.mkdir()
        (previous / "keep").write_bytes(b"previous")
        sources = brch.read_bytes(), sidecar.read_bytes()
        with pytest.raises(ValueError):
            executor.run_feedback()
        assert (previous / "keep").read_bytes() == b"previous"
        assert (brch.read_bytes(), sidecar.read_bytes()) == sources


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("poc_fault", [None, 0x1234])
def test_unavailable_artifact_reference_never_falls_back_to_probe(tmp_path, legacy, poc_fault):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    _, sidecar = _pair(run_dir, poc_fault=poc_fault)
    _commits(run_dir, [(2, [_group(1, 1, 0, [1], [1])])],
             baseline=_group(0, 2, 0x1234, [], [0], version=3) if legacy else _group(0, 1, 0, [], [0]),
             version=3 if legacy else 6)
    previous = run_dir / "feedback"
    previous.mkdir()
    (previous / "keep").write_bytes(b"prior export")
    if legacy or poc_fault is not None:
        with pytest.raises(ValueError, match="canonical BINRADAR v6" if legacy else "POC reference mismatch"):
            executor.run_feedback()
        assert (previous / "keep").read_bytes() == b"prior export"
    else:
        executor.run_feedback()
        assert (previous / "binradar" / sidecar.name).read_bytes() == sidecar.read_bytes()
        metadata = json.loads((previous / "metadata.json").read_text())
        assert metadata["oracles"]["mutation_reference"] is None


def test_probe_based_sidecar_disagreeing_with_saved_artifact_is_never_relabelled(tmp_path):
    executor, run_dir, _ = _feedback_executor(tmp_path)
    (run_dir / "minimizer.sbsv").write_text("")
    brch, sidecar = _pair(run_dir)  # Old producer used original-PROBE 0x1234.
    _commits(run_dir, [(2, [_group(1, 1, 0, [1], [1])])],
             baseline=_group(0, 2, 0x5678, [], [0], source="provenance-access"))
    previous = run_dir / "feedback"
    previous.mkdir()
    (previous / "keep").write_bytes(b"published")
    saved = brch.read_bytes(), sidecar.read_bytes()
    with pytest.raises(ValueError, match="POC reference mismatch"):
        executor.run_feedback()
    assert (previous / "keep").read_bytes() == b"published"
    assert (brch.read_bytes(), sidecar.read_bytes()) == saved
