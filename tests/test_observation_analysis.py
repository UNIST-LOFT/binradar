"""Standalone synthetic traces; no tracer, target ELF, or guest memory access."""
from copy import deepcopy
import json

import pytest

from binradar.observation_analysis import plan_observations


PATCH = 0x401000
FAULT = 0x402000
SHA = "12" * 32
BASE = 0x100000


def _region(base=BASE, *, size=64, fields=(), initialized=True, kind="heap",
            site=0x403000, object_id=1, generation=1, pointer_offsets=(), state="live"):
    data = bytearray(size)
    for off, width, value in fields:
        data[off:off + width] = value.to_bytes(width, "little", signed=value < 0)
    init = bytearray([255 if initialized else 0] * ((size + 7) // 8))
    return {"kind": kind, "base": base, "size": size,
            "data": data.hex() if state == "live" else "",
            "init": init.hex() if state == "live" else "", "alloc_pc": site,
            "object_id": object_id, "generation": generation,
            "pointer_offsets": list(pointer_offsets), "state": state}


def _patch(regions, *, hit=0, regs=None, bias=0):
    if regs is None:
        regs = [0] * 16
        regs[7] = BASE
        regs[4] = 0x800000
    return {"kind": "patch", "hit_id": hit, "pc": PATCH, "load_bias": bias,
            "regs": regs, "regions": regions}


def _load(addr=BASE + 8, *, dst=16, size=4, addr_regs=(7,), signed=False):
    return {"kind": "load", "pc": PATCH + 8, "addr": addr, "size": size,
            "dst": dst, "addr_regs": list(addr_regs), "signed": signed}


def _fault(*, regs=(16,), mem=(), **extra):
    return {"kind": "fault", "pc": FAULT, "fault_kind": "div-by-zero",
            "regs": list(regs), "mem": list(mem), **extra}


def _run(case, outcome, perturb, patch, events):
    return {"case_id": case, "outcome": outcome, "perturb": perturb,
            "records": [{"kind": "header", "schema_version": 2}, patch,
                        *events, {"kind": "end", "status": "ok"}]}


def _corpus(builder=None):
    if builder is None:
        def builder(crash, perturb):
            return _patch([_region(fields=[(8, 4, 0 if crash else 9)])]), [_load()]
    result = []
    for crash in (True, False):
        for perturb in (85, 170):
            patch, events = builder(crash, perturb)
            if crash:
                events = [*events, _fault()]
            result.append(_run("crash" if crash else "normal",
                               "target_crash" if crash else "normal", perturb,
                               patch, events))
    return result


def _plan(runs=None, **kwargs):
    return plan_observations(_corpus() if runs is None else runs,
                             artifact_orig_sha256=SHA, patch_location=PATCH,
                             fault_reference=FAULT, **kwargs)


@pytest.mark.parametrize('partner_failure', ['absent', 'timeout', 'snapshot-capacity', 'patch-not-reached'])
def test_primary_discovery_survives_unavailable_stability(partner_failure):
    runs = _corpus()
    if partner_failure == 'absent':
        runs = [run for run in runs if run['perturb'] == 85]
    else:
        for run in runs:
            if run['perturb'] == 170:
                run['stability_only'] = True
                run['records'][-1]['status'] = partner_failure
    plan = _plan(runs)
    assert plan['analysis_status'] == 'ok' and plan['slots']
    assert plan['analysis_completeness'] == 'partial' and not plan['discovery_complete']
    strict = _plan(runs, require_stability=True)
    assert not strict['slots']
    assert strict['analysis_status'] not in ('ok', 'no_additional_separating_slot')


@pytest.mark.parametrize("unsupported", ["all", "target", "normal"])
def test_unhooked_dso_metadata_is_rejected_without_losing_payload(unsupported):
    def builder(crash, perturb):
        invisible = unsupported == "all" or (unsupported == "target") == crash
        region = _region(fields=[(8, 4, 0 if crash else 9)],
                         site=0x900000 if invisible else 0x403000)
        return _patch([region]), [_load()]
    plan = _plan(_corpus(builder), allocator_returns={0x403000})
    payloads = [slot for slot in _scalars(plan)
                if slot.get("root") == {"kind": "reg", "reg": "rdi"} and slot["offsets"] == [8]]
    assert payloads and any(slot["population_score"] > 0 for slot in payloads)
    metadata = [slot for slot in plan["slots"] if slot["kind"] == "heap_meta"]
    if unsupported == "normal":
        # The supported target allocation has no same-site normal counterpart.
        # Its explicit alloc_site root is genuinely absent on normal runs;
        # this never requests metadata for the normal's unhooked DSO object.
        assert metadata
        assert all(slot["root"] == {"kind": "alloc_site", "site_pc": "0x403000", "selection": "last"}
                   and slot["allocator_ret_pcs"] == ["0x403000"]
                   and slot["availability_discriminating"] for slot in metadata)
    else:
        assert metadata == []
    assert any(row["reason"] == "unsupported_runtime_allocator"
               and row["candidate"]["kind"] == "heap_meta"
               and row["candidate"]["root"] == {"kind": "reg", "reg": "rdi"}
               for row in plan["rejected_candidates"])
    assert any(row["code"] == "unsupported_runtime_allocator" for row in plan["diagnostics"])
    assert not any(slot["availability_discriminating"] for slot in payloads)


@pytest.mark.parametrize("dso_state", ["freed", "live"])
def test_main_heap_metadata_with_oob_pointer_into_dso_chunk(dso_state):
    from binradar.observation_analysis import _evaluate, _parse_run

    def builder(crash, perturb):
        main = _region(site=0x403000)
        adjacent = _region(BASE + 64, site=0x4000A982B7, object_id=2, state=dso_state)
        patch = _patch([main, adjacent])
        patch["regs"][7] = BASE + (72 if crash else 8)
        return patch, []

    runs = _fault_inputs(_corpus(builder), regs=[7], object_id=1, generation=1)
    plan = _plan(runs, allocator_returns={0x403000})
    metadata = [slot for slot in plan["slots"] if slot["kind"] == "heap_meta"
                and slot["root"] == {"kind": "reg", "reg": "rdi"}]
    if dso_state == "live":
        assert not metadata
        assert any(row["reason"] == "unsupported_runtime_allocator"
                   and row["candidate"]["kind"] == "heap_meta"
                   and row["candidate"]["root"] == {"kind": "reg", "reg": "rdi"}
                   for row in plan["rejected_candidates"])
    else:
        assert {slot["meta_op"] for slot in metadata} == {"is_live", "obj_size", "obj_remaining"}
        for slot in metadata:
            assert slot["allocator_ret_pcs"] == ["0x403000"]
            assert slot["availability_discriminating"] and slot["population_score"] > 0
            for run in runs:
                visit, = _parse_run(run, PATCH, FAULT)
                status, value, _ = _evaluate(visit, slot)
                if run["outcome"] == "target_crash":
                    assert (status, value) == ("FREED", None)
                else:
                    assert (status, value) == ("OK", {"is_live": 1, "obj_size": 64,
                                                      "obj_remaining": 56}[slot["meta_op"]])


def test_varying_direct_fault_scalar_survives_without_population_separation():
    def builder(crash, perturb):
        return _patch([_region(0x2000, kind="global", fields=[(8, 4, 7)])], regs=[0] * 16), [
            _load(0x2008, addr_regs=[])]
    runs = _corpus(builder)
    for run in runs:
        first = deepcopy(run["records"][1])
        first["regions"][0] = _region(0x2000, kind="global", fields=[(8, 4, 5)])
        run["records"][1]["hit_id"] = 1
        run["records"].insert(1, first)
    scalar, = _scalars(_plan(runs, allocator_returns=set()))
    assert scalar["slice_role"] == "direct_fault"
    assert scalar["ranking_tier"] == 3
    assert scalar["population_score"] == scalar["separated_pair_count"] == 0


def test_supported_metadata_preserves_exact_return_pc_visibility_evidence():
    plan = _plan(allocator_returns={0x403000})
    metadata = [slot for slot in plan["slots"] if slot["kind"] == "heap_meta"]
    assert metadata and all(slot["allocator_ret_pcs"] == ["0x403000"] for slot in metadata)


@pytest.mark.parametrize("normals", [False, True])
def test_constant_tier_three_globals_need_contrast_or_contrast_free_fault_proof(normals):
    def builder(crash, perturb):
        region = _region(0x2000, kind="global", fields=[(8, 4, 5)])
        return _patch([region], regs=[0] * 16), [_load(0x2008, addr_regs=[])]
    runs = _corpus(builder)
    if not normals:
        runs = [run for run in runs if run["outcome"] == "target_crash"]
    plan = _plan(runs, allocator_returns=set())
    if normals:
        assert plan["analysis_status"] == "no_additional_separating_slot"
        assert plan["slots"] == []
        assert "non_separating_populations" in _reasons(plan)
        # K=0 remains a valid diagnostic handoff; no synthetic repair evidence.
        assert plan["analysis_completeness"] == "complete"
        assert plan["discovery_complete"] is True
    else:
        scalar, = _scalars(plan)
        assert scalar["kind"] == "global" and scalar["slice_role"] == "direct_fault"
        assert scalar["ranking_tier"] == 3


def _intern_records(records):
    records = deepcopy(records)
    records[0]["snapshot_payloads"] = 1
    definitions, payloads = [], {}
    for patch in records:
        if patch["kind"] != "patch":
            continue
        for region in patch["regions"]:
            if region.get("state", "live") != "live" or "segments" in region:
                continue
            key = region["size"], region.pop("data"), region.pop("init")
            if key not in payloads:
                payloads[key] = len(payloads) + 1
                definitions.append({"kind": "snapshot_payload", "id": payloads[key],
                                    "size": key[0], "data": key[1], "init": key[2]})
            region["payload_id"] = payloads[key]
    return [records[0], *definitions, *records[1:]]


def _payload_records(size=8):
    return _intern_records(_run("normal", "normal", 85,
                                _patch([_region(size=size)]), [])["records"])


def test_snapshot_payload_normalization_shares_strings_and_events_without_mutation():
    from binradar.observation_analysis import resolve_snapshot_payloads

    records = _intern_records(_corpus()[0]["records"])
    before = deepcopy(records)
    normalized = resolve_snapshot_payloads(records)
    assert records == before
    assert normalized[0] == {"kind": "header", "schema_version": 2}
    assert normalized[0] is not records[0]
    definition, raw_patch = records[1:3]
    region = normalized[1]["regions"][0]
    assert region["data"] is definition["data"]
    assert region["init"] is definition["init"]
    assert "payload_id" not in region
    assert normalized[1] is not raw_patch
    assert normalized[1]["regs"] is raw_patch["regs"]
    assert all(row is source for row, source in zip(normalized[2:], records[3:]))
    assert resolve_snapshot_payloads(normalized) is normalized


@pytest.mark.parametrize("change", ["bytes", "init", "generation", "free"])
def test_snapshot_payload_paired_plans_preserve_values_slots_and_lifetime(change):
    from binradar.observation_analysis import _parse_run

    def builder(crash, perturb):
        return _patch([_region(size=4096, fields=[(8, 4, 0 if crash else 9)])]), [_load()]

    inline = _corpus(builder)
    for run in inline:
        current = run["records"][1]
        current["hit_id"] = 1
        previous = deepcopy(current)
        previous["hit_id"] = 0
        region = previous["regions"][0]
        if change == "bytes":
            region["data"] = region["data"][:16] + "01" + region["data"][18:]
        elif change == "init":
            region["init"] = region["init"][:2] + "fe" + region["init"][4:]
        elif change == "generation":
            current["regions"][0].update(object_id=2, generation=2)
        else:
            previous["regions"].append(_region(size=4096, state="freed", generation=0))
        run["records"].insert(1, previous)
    extended = [{**run, "records": _intern_records(run["records"])} for run in inline]
    expected = _plan(inline)
    assert _scalars(expected)
    assert _plan(extended) == expected
    for plain, interned in zip(inline, extended):
        left = _parse_run(plain, PATCH, FAULT)
        right = _parse_run(interned, PATCH, FAULT)
        assert [visit.read(BASE + 8, 4) for visit in right] == [visit.read(BASE + 8, 4) for visit in left]
        assert [visit.regions[0].read(8, 4) for visit in right] == [
            visit.regions[0].read(8, 4) for visit in left]
        assert [[(r.object_id, r.generation, r.state) for r in visit.regions] for visit in right] == [
            [(r.object_id, r.generation, r.state) for r in visit.regions] for visit in left]
        definitions = [row for row in interned["records"] if row["kind"] == "snapshot_payload"]
        assert len(definitions) == (2 if change in ("bytes", "init") else 1)


def test_snapshot_payload_content_does_not_merge_region_identity_or_availability():
    from binradar.observation_analysis import _parse_run

    live = [_region(BASE + offset, size=8, object_id=index + 1, generation=index + 4)
            for index, offset in enumerate((0, 16))]
    retired = _region(BASE + 32, size=8, object_id=3, generation=1, state="freed")
    run = _run("normal", "normal", 85, _patch([*live, retired]), [])
    run["records"] = _intern_records(run["records"])
    visit, = _parse_run(run, PATCH, FAULT)
    assert [(r.object_id, r.generation, r.state) for r in visit.regions] == [
        (1, 4, "live"), (2, 5, "live"), (3, 1, "freed")]
    assert len([row for row in run["records"] if row["kind"] == "snapshot_payload"]) == 1
    assert visit.read(BASE + 16, 8)[0] == "OK"
    assert visit.read(BASE + 32, 8)[0] == "FREED"


@pytest.mark.parametrize("marker", [True, False, 0, 2, 1.0, "1", None])
def test_snapshot_payload_header_marker_requires_exact_integer_one(marker):
    from binradar.observation_analysis import _Reject, resolve_snapshot_payloads

    records = _payload_records()
    records[0]["snapshot_payloads"] = marker
    with pytest.raises(_Reject) as error:
        resolve_snapshot_payloads(records)
    assert error.value.code == "malformed_trace"


@pytest.mark.parametrize("field,value", [
    ("id", 0), ("id", -1), ("id", True), ("id", 1 << 64), ("id", "1"),
    ("size", 0), ("size", -1), ("size", True), ("size", "8"),
    ("size", 16 * 1024 * 1024 + 1),
    ("data", None), ("data", "00"), ("data", "00" * 9), ("data", "0" * 15),
    ("data", "gg" * 8), ("data", " 0" * 8),
    ("init", None), ("init", ""), ("init", "ffff"), ("init", "gg"), ("init", " f"),
])
def test_snapshot_payload_definitions_validate_ids_sizes_hex_and_initialization(field, value):
    from binradar.observation_analysis import _Reject, resolve_snapshot_payloads

    records = _payload_records()
    records[1][field] = value
    with pytest.raises(_Reject):
        resolve_snapshot_payloads(records)


@pytest.mark.parametrize("defect", [
    "missing_marker", "unmarked_reference", "missing_definition", "forward_reference",
    "duplicate", "redefined", "late_definition", "missing_field", "extra_field", "cyclic",
    "mixed_data", "mixed_init", "mixed_segments", "freed", "size_mismatch",
    "zero_reference", "negative_reference", "bool_reference", "large_reference", "string_reference",
    "unknown_header", "wrong_schema", "wrong_header_kind",
])
def test_snapshot_payload_malformed_references_and_shapes_fail_closed(defect):
    from binradar.observation_analysis import _Reject, resolve_snapshot_payloads

    records = _payload_records()
    definition, patch = records[1:3]
    region = patch["regions"][0]
    if defect == "missing_marker":
        del records[0]["snapshot_payloads"]
    elif defect == "unmarked_reference":
        del records[0]["snapshot_payloads"]
        records.remove(definition)
    elif defect == "missing_definition":
        region["payload_id"] = 2
    elif defect == "forward_reference":
        records[1:3] = [patch, definition]
    elif defect in ("duplicate", "redefined", "late_definition"):
        duplicate = dict(definition)
        if defect == "redefined":
            duplicate["data"] = "01" * 8
        records.insert(3 if defect == "late_definition" else 2, duplicate)
    elif defect == "missing_field":
        del definition["init"]
    elif defect == "extra_field":
        definition["segments"] = []
    elif defect == "cyclic":
        definition["payload_id"] = 1
    elif defect.startswith("mixed_"):
        region[defect.removeprefix("mixed_")] = [] if defect == "mixed_segments" else ""
    elif defect == "freed":
        region["state"] = "freed"
    elif defect == "size_mismatch":
        region["size"] = 7
    elif defect.endswith("_reference"):
        region["payload_id"] = {"zero_reference": 0, "negative_reference": -1,
                                "bool_reference": True, "large_reference": 1 << 64,
                                "string_reference": "1"}[defect]
    elif defect == "unknown_header":
        records[0]["payload_version"] = 1
    elif defect == "wrong_schema":
        records[0]["schema_version"] = 1
    else:
        records[0]["kind"] = "snapshot_payload"
    with pytest.raises(_Reject):
        resolve_snapshot_payloads(records)


def test_snapshot_payload_definitions_allow_exact_count_cap_and_reject_one_more():
    from binradar.observation_analysis import _Reject, _parse_run, resolve_snapshot_payloads

    records = _payload_records(size=1)
    template = records[1]
    definitions = [dict(template, id=index) for index in range(1, 4097)]
    records[1:2] = definitions
    normalized = resolve_snapshot_payloads(records)
    assert len(normalized) == 3
    run = {"case_id": "normal", "outcome": "normal", "perturb": 85, "records": records}
    assert _parse_run(run, PATCH, FAULT)[0].read(BASE, 1)[0] == "OK"
    records.insert(4097, dict(template, id=4097))
    with pytest.raises(_Reject) as error:
        resolve_snapshot_payloads(records)
    assert error.value.code == "snapshot_capacity"


@pytest.mark.parametrize("storage", ["definitions", "references", "inline", "sparse"])
def test_snapshot_payload_byte_caps_include_definitions_and_logical_volume(monkeypatch, storage):
    from binradar import observation_analysis as analysis

    monkeypatch.setattr(analysis, "_MAX_BYTES", 128)
    records = _payload_records(size=64)
    if storage == "definitions":
        records.insert(2, dict(records[1], id=2))
        extra = dict(records[1], id=3)
        insertion = 3
    else:
        if storage == "references":
            second = deepcopy(records[2])
        elif storage == "inline":
            second = _patch([_region(size=64)])
        else:
            second = _sparse_patch([_sparse_region(segments=[_segment(0, bytes(64))])])
        second["hit_id"] = 1
        records.insert(3, second)
        extra = deepcopy(second)
        extra["hit_id"] = 2
        insertion = 4
    analysis.resolve_snapshot_payloads(records)
    records.insert(insertion, extra)
    with pytest.raises(analysis._Reject) as error:
        analysis.resolve_snapshot_payloads(records)
    assert error.value.code == "snapshot_capacity"


def test_snapshot_payload_event_limit_accounts_for_patches_and_definitions(monkeypatch):
    from binradar import observation_analysis as analysis

    # Fill the framing allowance so normalization itself sees the event boundary.
    monkeypatch.setattr(analysis, "_MAX_EVENTS", 10)
    monkeypatch.setattr(analysis, "_MAX_SNAPSHOT_PAYLOADS", 1)
    records = _payload_records()
    records[2:-1] = [dict(records[2], hit_id=hit) for hit in range(1024)] + [_load() for _ in range(15)]
    for limit in (None, 5):
        with pytest.raises(analysis._Reject, match="window_overflow"):
            analysis.resolve_snapshot_payloads(records, max_events=limit)
    for limit in (15, 20, 2_000_001):
        normalized = analysis.resolve_snapshot_payloads(records, max_events=limit)
        assert normalized[1]["regions"][0]["data"] == "00" * 8
        assert normalized[-16:] == records[-16:]


@pytest.mark.parametrize("lazy", [False, True])
def test_event_limit_on_extended_runs(monkeypatch, lazy):
    from binradar import observation_analysis as analysis

    runs = _corpus()
    for run in runs:
        # Count the terminal fault as the fifteenth event on target runs.
        events = [_load() for _ in range(13 if run["outcome"] == "target_crash" else 14)]
        run["records"][2:2] = events
        run["records"] = _intern_records(run["records"])
    assert _plan(runs, max_events=5)["analysis_status"] == "window_overflow"
    monkeypatch.setattr(analysis, "_MAX_EVENTS", 10)
    target = runs[0]
    for limit in (None, 5, 14):
        with pytest.raises(analysis._Reject, match="window_overflow"):
            analysis._parse_run(target, PATCH, FAULT, max_events=limit)
    assert len(analysis._parse_run(target, PATCH, FAULT, max_events=15)[0].events) == 15
    if lazy:
        for run in runs:
            run["records_loader"] = lambda records=run.pop("records"): records
    for limit in (None, 5, 14):
        plan = _plan(runs, max_events=limit)
        assert plan["analysis_status"] == "window_overflow" and not plan["slots"]
    for limit in (15, 20, 2_000_001):
        plan = _plan(runs, max_events=limit)
        assert plan["analysis_status"] == "ok" and plan["discovery_complete"]
        scalar, = _scalars(plan)
        assert scalar["offsets"] == [8] and scalar["width"] == 4


@pytest.mark.parametrize("outcome,perturb,stability", [
    ("normal", 85, False), ("normal", 170, True), ("target_crash", 170, True)])
@pytest.mark.parametrize("extended", [False, True])
@pytest.mark.parametrize("limit", [1, 4096])
def test_snapshot_branch_cap_is_independent_of_full_event_limit(
        outcome, perturb, stability, extended, limit):
    from binradar import observation_analysis as analysis

    branches = [{"kind": "branch", "pc": PATCH + 8, "src": [7], "taken": True}
                for _ in range(1024)]
    events = [*branches, *([_fault()] if outcome == "target_crash" else [])]
    run = _run("case", outcome, perturb, _patch([_region()]), events)
    run["stability_only"] = stability
    run["records"][0]["capture_mode"] = "snapshot"
    if extended:
        run["records"] = _intern_records(run["records"])
    visit, = analysis._parse_run(run, PATCH, FAULT, max_events=limit)
    assert visit.read(BASE, 1)[:2] == ("OK", 0)
    assert visit.events == ([] if stability else branches)
    run["records"].insert(-1 - (outcome == "target_crash"), dict(branches[0]))
    with pytest.raises(analysis._Reject, match="window_overflow"):
        analysis._parse_run(run, PATCH, FAULT, max_events=limit)


@pytest.mark.parametrize("stability", [False, True])
def test_snapshot_branch_budget_preserves_shared_payload_framing_and_sampling(monkeypatch, stability):
    from binradar import observation_analysis as analysis

    monkeypatch.setattr(analysis, "_MAX_SNAPSHOT_PAYLOADS", 1)
    run = _run("case", "target_crash" if stability else "normal", 170 if stability else 85,
               _patch([_region(size=1)]), [])
    run["stability_only"] = stability
    records = run["records"]
    records[0]["capture_mode"] = "snapshot"
    records[1:2] = [dict(deepcopy(records[1]), hit_id=hit) for hit in range(1024)]
    branches = [{"kind": "branch", "pc": PATCH + 8, "src": [7], "taken": True}
                for _ in range(1024)]
    records[-1:-1] = [*branches, *([_fault()] if stability else [])]
    records[-1]["sampling"] = {"total_visits": 2048, "retained_visits": 1024,
                               "policy": "geometric"}
    run["records"] = _intern_records(records)
    normalized = analysis.resolve_snapshot_payloads(run["records"], max_events=1)
    assert normalized[-1] == records[-1]
    visits = analysis._parse_run(run, PATCH, FAULT, max_events=1)
    assert [visit.hit for visit in visits] == list(range(1024))
    assert visits[-1].events == ([] if stability else branches)
    run["records"].insert(-1 - stability, dict(branches[0]))
    with pytest.raises(analysis._Reject, match="window_overflow"):
        analysis._parse_run(run, PATCH, FAULT, max_events=1)


@pytest.mark.parametrize("mode", [None, "full"])
@pytest.mark.parametrize("stability", [False, True])
@pytest.mark.parametrize("extended", [False, True])
def test_snapshot_branch_allowance_does_not_relax_full_or_unmarked_runs(mode, stability, extended):
    from binradar import observation_analysis as analysis

    branches = [{"kind": "branch", "pc": PATCH + 8, "src": [], "taken": True}] * 2
    run = _run("normal", "normal", 170 if stability else 85, _patch([]), branches)
    run["stability_only"] = stability
    if mode is not None:
        run["records"][0]["capture_mode"] = mode
    if extended:
        run["records"] = _intern_records(run["records"])
    assert len(analysis._parse_run(run, PATCH, FAULT, max_events=2)[0].events) == (
        0 if stability else 2)
    with pytest.raises(analysis._Reject, match="window_overflow"):
        analysis._parse_run(run, PATCH, FAULT, max_events=1)


@pytest.mark.parametrize("stability", [False, True])
@pytest.mark.parametrize("event", [
    _load(), {"kind": "branch", "pc": PATCH + 8, "src": [], "taken": 1},
    {"kind": "branch", "pc": PATCH + 8, "src": [True], "taken": True}])
def test_snapshot_branch_allowance_still_validates_event_schema(stability, event):
    from binradar import observation_analysis as analysis

    run = _run("normal", "normal", 170 if stability else 85, _patch([]), [event])
    run["stability_only"] = stability
    run["records"][0]["capture_mode"] = "snapshot"
    with pytest.raises(analysis._Reject, match="malformed_trace"):
        analysis._parse_run(run, PATCH, FAULT, max_events=1)


@pytest.mark.parametrize("storage", ["direct", "lazy_raw", "lazy_normalized"])
def test_small_event_limit_admits_snapshot_normals_and_stability_partners(storage):
    from binradar import observation_analysis as analysis

    runs = _corpus()
    for run in runs:
        if run["outcome"] == "normal" or run["perturb"] == 170:
            run["records"][0]["capture_mode"] = "snapshot"
            run["records"][2:-1] = [
                {"kind": "branch", "pc": PATCH + 8, "src": [7], "taken": True}
                for _ in range(1024)]
        if run["perturb"] == 170:
            run["stability_only"] = True
        records = _intern_records(run.pop("records"))
        if storage == "direct":
            run["records"] = records
        else:
            def load(records=records):
                return (analysis.resolve_snapshot_payloads(records, max_events=2)
                        if storage == "lazy_normalized" else records)
            run["records_loader"] = load
    plan = _plan(runs, max_events=2, require_stability=True)
    assert plan["analysis_status"] == "ok" and plan["discovery_complete"]
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8] and scalar["width"] == 4


@pytest.mark.parametrize("field", ["max_events", "max_objects"])
@pytest.mark.parametrize("value", [0, -1, 2_147_483_648, True, "10"])
def test_invalid_analysis_limits_rejected_before_admission(field, value):
    from binradar import observation_analysis as analysis

    runs = _corpus()
    options = {field: value}
    with pytest.raises(analysis._Reject, match="malformed_trace"):
        analysis.resolve_snapshot_payloads(_payload_records(), **options)
    with pytest.raises(analysis._Reject, match="malformed_trace"):
        analysis._parse_run(runs[0], PATCH, FAULT, **options)
    with pytest.raises(analysis._Reject, match="malformed_trace"):
        _plan(runs, **options)
    if field == "max_objects":
        with pytest.raises(analysis._Reject, match="malformed_trace"):
            analysis._parse_regions([], **options)


def test_zero_size_alloc_event_accepted_while_other_intervals_require_positive_size():
    from binradar import observation_analysis as analysis

    runs = _corpus()
    zero_alloc = {"kind": "alloc", "pc": PATCH + 2, "addr": BASE + 0x2000, "size": 0,
                  "object_id": 99, "generation": 1, "src": [7], "dst": 0}
    zero_realloc = {**zero_alloc, "object_id": 100, "old_addr": BASE + 0x2000, "preserved_size": 0}
    runs[0]["records"][2:2] = [zero_alloc, zero_realloc]
    plan = _plan(runs)
    assert plan["analysis_status"] == "ok" and plan["slots"] == _plan()["slots"]
    with pytest.raises(analysis._Reject, match="malformed_trace"):
        analysis._event({"kind": "store", "pc": PATCH + 2, "addr": BASE, "size": 0,
                         "src": [0], "addr_regs": []})
    with pytest.raises(analysis._Reject, match="malformed_trace"):
        analysis._event({**zero_realloc, "preserved_size": 1})


def test_snapshot_payload_reference_accepts_maximum_unsigned_identifier():
    from binradar.observation_analysis import resolve_snapshot_payloads

    records = _payload_records()
    records[1]["id"] = (1 << 64) - 1
    records[2]["regions"][0]["payload_id"] = (1 << 64) - 1
    assert resolve_snapshot_payloads(records)[1]["regions"][0]["data"] == "00" * 8


def test_snapshot_payload_malformed_direct_runs_are_excluded_not_admitted():
    runs = _corpus()
    for run in runs:
        run["records"] = _intern_records(run["records"])
        if run["case_id"] == "crash":
            run["records"][2]["regions"][0]["payload_id"] = 2
    plan = _plan(runs)
    assert plan["analysis_status"] == "malformed_trace"
    assert plan["slots"] == []


def test_snapshot_payload_unused_definitions_are_still_strictly_validated():
    from binradar.observation_analysis import _Reject, resolve_snapshot_payloads

    records = _payload_records()
    records.insert(2, dict(records[1], id=(1 << 64) - 1))
    resolve_snapshot_payloads(records)
    records[2]["init"] = "xx"
    with pytest.raises(_Reject):
        resolve_snapshot_payloads(records)


@pytest.mark.parametrize("extension", [False, True])
def test_snapshot_payload_sparse_inline_and_legacy_records_remain_compatible(extension):
    from binradar.observation_analysis import resolve_snapshot_payloads

    def builder(crash, perturb):
        data = (0 if crash else 9).to_bytes(4, "little")
        return _sparse_patch([_sparse_region(segments=[_segment(8, data)])]), [_load()]

    legacy = _corpus(builder)
    runs = deepcopy(legacy)
    for run in runs:
        records = run["records"]
        if extension:
            records[0]["snapshot_payloads"] = 1
        normalized = resolve_snapshot_payloads(records)
        assert (normalized is records) is not extension
        assert normalized[1] is records[1]
    assert _plan(runs) == _plan(legacy)


@pytest.mark.parametrize("reader_normalized", [False, True])
def test_snapshot_payload_lazy_raw_and_reader_normalized_loaders_match_direct_callers(reader_normalized):
    from binradar.observation_analysis import resolve_snapshot_payloads

    inline = _sample_runs(_corpus())
    expected = _plan(inline)
    raw = [{**run, "records": _intern_records(run["records"])} for run in inline]
    assert _plan(raw) == expected
    lazy, calls = [], {}
    for run in raw:
        encoded = json.dumps(run["records"])
        key = run["case_id"], run["perturb"]

        def load(encoded=encoded, key=key):
            calls[key] = calls.get(key, 0) + 1
            records = json.loads(encoded)
            return resolve_snapshot_payloads(records) if reader_normalized else records

        lazy.append({**{key: value for key, value in run.items() if key != "records"},
                     "records_loader": load})
    assert _plan(lazy) == expected
    assert calls == {("crash", 85): 2, ("crash", 170): 1,
                     ("normal", 85): 1, ("normal", 170): 1}


def test_snapshot_payload_raw_lazy_decode_errors_do_not_hide_filesystem_failures():
    runs = _corpus()
    encoded = json.dumps(_intern_records(runs[0].pop("records")))
    calls = 0

    def load():
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("retained payload read failed")
        return json.loads(encoded)

    runs[0]["records_loader"] = load
    with pytest.raises(OSError, match="retained payload read failed"):
        _plan(runs)


def test_snapshot_payload_decode_honors_cancellation_without_mutating_input():
    from binradar.observation_analysis import resolve_snapshot_payloads

    class Cancelled(Exception):
        pass

    records = _payload_records()
    before = deepcopy(records)

    def cancel():
        raise Cancelled

    with pytest.raises(Cancelled):
        resolve_snapshot_payloads(records, cancel)
    assert records == before


def _scalars(plan):
    return [slot for slot in plan["slots"] if slot["kind"] != "heap_meta"]


def _reasons(plan):
    return {candidate["reason"] for candidate in plan["rejected_candidates"]}


def _segment(offset, data, *, init=None):
    if init is None:
        init = b"\xff" * ((len(data) + 7) // 8)
    return {"offset": offset, "data": data.hex(), "init": init.hex()}


def _sparse_region(base=BASE, *, size=64, segments=(), lifetime_known=True, **metadata):
    # Construct full object metadata without ever allocating its extent.
    region = _region(base, size=0, **metadata)
    region.pop("data")
    region.pop("init")
    region.update(size=size, segments=list(segments), lifetime_known=lifetime_known)
    return region


def _sparse_patch(regions, **kwargs):
    return dict(_patch(regions, **kwargs), capture_complete=False)


def test_small_useful_field_survives_giant_metadata_only_object():
    runs = _corpus()
    for run in runs:
        patch = run["records"][1]
        patch["capture_complete"] = False
        patch["regions"].append(_sparse_region(1 << 40, size=1 << 60,
                                                site=None, object_id=2))
    plan = _plan(runs)
    assert plan["slots"] == _plan()["slots"]
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    assert {tuple(sorted(row.items())) for row in plan["diagnostics"]
            if row["code"] == "snapshot_byte_sampling"} == {
        tuple(sorted({"code": "snapshot_byte_sampling", "case_id": case,
                      "perturb": perturb, "hit_id": 0}.items()))
        for case in ("crash", "normal") for perturb in (85, 170)}
    assert plan == _plan(list(reversed(runs)))


def test_sparse_interior_field_and_giant_fault_span_only_visit_captured_bytes():
    extent, interior = 1 << 60, 1 << 48

    def builder(crash, perturb):
        regs = [0] * 16
        regs[7] = BASE + interior
        region = _sparse_region(size=extent, segments=[
            _segment(interior + 8, (0 if crash else 9).to_bytes(8, "little"))])
        return _sparse_patch([region], regs=regs), []

    runs = _fault_inputs(_corpus(builder), regs=[], mem=[{"addr": BASE, "size": extent}])
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["root"] == {"kind": "reg", "reg": "rdi"}
    assert scalar["offsets"] == [8]
    assert scalar["width"] == 8
    assert scalar["evidence_complete"] is True
    assert scalar["population_score"] > 0
    assert plan["discovery_complete"] is False


@pytest.mark.parametrize("tagged", [False, True])
def test_sparse_interior_global_pointer_stitches_adjacent_segments(tagged):
    global_base, interior, leaf_base = 0x500000, 1 << 40, 1 << 55

    def builder(crash, perturb):
        pointer = leaf_base.to_bytes(8, "little")
        root = _sparse_region(global_base, kind="global", site=None, size=1 << 48,
                              pointer_offsets=[interior] if tagged else [], segments=[
                                  _segment(interior, pointer[:3]),
                                  _segment(interior + 3, pointer[3:])])
        leaf = _region(leaf_base, site=None, object_id=2, fields=[(8, 4, 0 if crash else 9)])
        return _sparse_patch([root, leaf]), [_load(leaf_base + 8)]

    scalar, = _scalars(_plan(_corpus(builder), allocator_returns=set()))
    assert scalar["root"] == {"kind": "global", "rva": hex(global_base + interior)}
    assert scalar["offsets"] == [8]


@pytest.mark.parametrize("change,reason", [
    ({"segments": None}, "malformed_trace"),
    ({"segments": {}}, "malformed_trace"),
    ({"data": ""}, "malformed_trace"),
    ({"init": ""}, "malformed_trace"),
    ({"state": "freed"}, "malformed_trace"),
    ({"base": (1 << 64) - 32}, "malformed_trace"),
    ({"size": 1 << 64}, "malformed_trace"),
    ({"base": 0, "size": (1 << 64) - 1,
      "segments": [_segment((1 << 64) - 2, b"\0" * 4)]}, "malformed_trace"),
    ({"segments": [{"offset": 8, "data": "00000000"}]}, "malformed_trace"),
    ({"segments": [{"offset": 8, "data": "00000000", "init": ""}]}, "incomplete_snapshot"),
    ({"segments": [{"offset": 8, "data": "00000000", "init": "ffff"}]}, "incomplete_snapshot"),
    ({"segments": [{"offset": 8, "data": "", "init": ""}]}, "malformed_trace"),
    ({"segments": [{"offset": 8, "data": "000", "init": "ff"}]}, "incomplete_snapshot"),
    ({"segments": [{"offset": 8, "data": "zz000000", "init": "ff"}]}, "malformed_trace"),
    ({"segments": [{"offset": 8, "data": "00  0000", "init": "ff"}]}, "malformed_trace"),
    ({"segments": [{"offset": -1, "data": "00", "init": "ff"}]}, "malformed_trace"),
    ({"segments": [{"offset": True, "data": "00", "init": "ff"}]}, "malformed_trace"),
    ({"segments": [{"offset": 1 << 64, "data": "00", "init": "ff"}]}, "malformed_trace"),
    ({"segments": [{"offset": 63, "data": "0000", "init": "ff"}]}, "malformed_trace"),
    ({"segments": [_segment(8, b"\0" * 4), _segment(10, b"\0" * 4)]}, "malformed_trace"),
    ({"segments": [_segment(16, b"\0" * 4), _segment(8, b"\0" * 4)]}, "malformed_trace"),
])
def test_malformed_sparse_payloads_fail_closed(change, reason):
    def builder(crash, perturb):
        region = _sparse_region(segments=[_segment(8, b"\0" * 4)])
        region.update(deepcopy(change))
        return _sparse_patch([region]), [_load()]

    plan = _plan(_corpus(builder))
    assert plan["slots"] == []
    assert plan["analysis_status"] == reason


@pytest.mark.parametrize("annotation,reason", [
    ("missing", "incomplete_snapshot"), (True, "incomplete_snapshot"),
    (0, "malformed_trace"), (1, "malformed_trace"),
    ("false", "malformed_trace"), (None, "malformed_trace"),
])
def test_partial_sparse_snapshot_requires_explicit_false_annotation(annotation, reason):
    def builder(crash, perturb):
        patch = _patch([_sparse_region(segments=[_segment(8, b"\0" * 4)])])
        if annotation != "missing":
            patch["capture_complete"] = annotation
        return patch, [_load()]

    plan = _plan(_corpus(builder))
    assert plan["analysis_status"] == reason
    assert plan["slots"] == []


@pytest.mark.parametrize("annotation", ["missing", True, False])
def test_complete_sparse_coverage_matches_dense_evidence(annotation):
    runs = _corpus()
    for run in runs:
        patch = run["records"][1]
        dense = patch["regions"][0]
        data = bytes.fromhex(dense["data"])
        patch["regions"] = [_sparse_region(segments=[_segment(0, data[:9]), _segment(9, data[9:])])]
        if annotation != "missing":
            patch["capture_complete"] = annotation
    plan = _plan(runs)
    assert plan["slots"] == _plan()["slots"]
    assert plan["discovery_complete"] is (annotation is not False)
    assert plan["analysis_completeness"] == ("partial" if annotation is False else "complete")


@pytest.mark.parametrize("initialized", [False, True])
def test_sparse_adjacent_segments_keep_local_initialization_bits(initialized):
    def builder(crash, perturb):
        value = (0 if crash else 9).to_bytes(4, "little")
        region = _sparse_region(segments=[_segment(8, value[:1], init=b"\x01"),
                                        _segment(9, value[1:], init=b"\x07" if initialized else b"\x06")])
        return _sparse_patch([region]), [_load()]

    plan = _plan(_corpus(builder))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert any(row["code"] == "initialization_shadow_incomplete"
               for row in plan["diagnostics"]) == (not initialized)


@pytest.mark.parametrize("kind", ["heap", "global"])
@pytest.mark.parametrize("gap", [0, 1, 3])
def test_sparse_cross_gap_consumer_never_becomes_zero_or_availability(kind, gap):
    def builder(crash, perturb):
        value = (0 if crash else 9).to_bytes(4, "little")
        segments = []
        if gap:
            segments.append(_segment(8, value[:gap]))
        if gap < 3:
            segments.append(_segment(9 + gap, value[gap + 1:]))
        segments.append(_segment(16, (1 if crash else 7).to_bytes(4, "little")))
        region = _sparse_region(kind=kind, segments=segments)
        return _sparse_patch([region]), [_load(), _load(BASE + 16, dst=18)]

    plan = _plan(_fault_inputs(_corpus(builder), regs=[16, 18]))
    scalar, = _scalars(plan)
    if kind == "heap":
        assert scalar["offsets"] == [16]
    else:
        assert scalar["rva"] == hex(BASE + 16)
    assert "uncaptured_snapshot_bytes" in _reasons(plan)
    assert not any(slot["availability_discriminating"] for slot in plan["slots"])


@pytest.mark.parametrize("gap", ["leaf", "pointer", "global_root", "stack_root"])
@pytest.mark.parametrize("missing_replays", ["partner", "normal_pair"])
def test_paired_sparse_gaps_reject_leaf_and_pointer_paths(gap, missing_replays):
    root_base, leaf_base = 0x500000, BASE + 0x100

    def builder(crash, perturb):
        missing = (perturb == 170) if missing_replays == "partner" else not crash
        value = (0 if crash else 9).to_bytes(4, "little")
        leaf = _sparse_region(leaf_base, site=None, object_id=2, segments=(
            [] if missing and gap == "leaf" else [_segment(8, value)]))
        if gap == "leaf":
            regs = [0] * 16
            regs[7] = leaf_base
            return _sparse_patch([leaf], regs=regs), [_load(leaf_base + 8)]
        if gap == "pointer":
            root_base_local, root_kind = BASE, "heap"
        elif gap == "global_root":
            root_base_local, root_kind = root_base, "global"
        else:
            root_base_local, root_kind = 0x800000, "stack"
        pointer = leaf_base.to_bytes(8, "little")
        root = _sparse_region(root_base_local, kind=root_kind, site=None,
                              pointer_offsets=[0], segments=[
                                  _segment(0, pointer[:3] if missing else pointer)])
        return _sparse_patch([root, leaf]), [_load(leaf_base + 8)]

    runs = _corpus(builder)
    for run in runs:
        if run["perturb"] == 170:
            run["stability_only"] = True
    plan = _plan(runs, allocator_returns=set())
    assert _scalars(plan) == []
    assert "uncaptured_snapshot_bytes" in _reasons(plan)
    assert not any(slot["availability_discriminating"] for slot in plan["slots"])


def test_sparse_reads_distinguish_capture_gaps_from_bounds_and_lifetime():
    from binradar.observation_analysis import _parse_run

    patch = _sparse_patch([_sparse_region(segments=[_segment(8, b"\0\0"), _segment(11, b"\0")]),
                           _region(BASE + 0x100, state="freed", object_id=2),
                           _sparse_region(BASE + 0x200, object_id=3, lifetime_known=False)])
    visit, = _parse_run(_run("case", "normal", 85, patch, []), PATCH, FAULT)
    assert visit.read(BASE + 8, 2)[:2] == ("OK", 0)
    assert visit.read(BASE + 10, 1) == ("UNCAPTURED", None, None)
    assert visit.read(BASE + 8, 4) == ("UNCAPTURED", None, None)
    assert visit.read(BASE + 63, 2)[0] == "OOB"
    assert visit.read(BASE + 64, 1)[0] == "UNMAPPED"
    assert visit.read(BASE + 0x100, 1)[0] == "FREED"
    assert visit.read(BASE + 0x200, 1)[0] == "UNKNOWN_LIFETIME"


@pytest.mark.parametrize("lifetime_known", [False, True])
def test_giant_metadata_only_extent_does_not_require_payload(lifetime_known):
    from binradar.observation_analysis import _evaluate, _parse_run

    extent, interior = 1 << 60, 17

    def builder(crash, perturb):
        regs = [0] * 16
        regs[7] = BASE + interior
        region = _sparse_region(size=extent + (0 if crash else 32),
                                lifetime_known=lifetime_known)
        return _sparse_patch([region], regs=regs), []

    runs = _fault_inputs(_corpus(builder), regs=[], mem=[{"addr": BASE, "size": extent}])
    plan = _plan(runs)
    assert _scalars(plan) == []
    assert plan["discovery_complete"] is False
    if not lifetime_known:
        assert plan["slots"] == []
        assert {row["reason"] for row in plan["unresolved_origins"]} == {"unknown_object_lifetime"}
    else:
        sizes = [slot for slot in plan["slots"] if slot.get("meta_op") == "obj_size"]
        remaining = [slot for slot in plan["slots"] if slot.get("meta_op") == "obj_remaining"]
        visit, = _parse_run(runs[0], PATCH, FAULT)
        assert any(_evaluate(visit, slot)[:2] == ("OK", extent) for slot in sizes)
        assert any(_evaluate(visit, slot)[:2] == ("OK", extent - interior) for slot in remaining)
        assert all(slot["population_score"] > 0 for slot in sizes)


@pytest.mark.parametrize("resource", ["segments", "snapshot_segments", "metadata", "retained_segments", "captured_bytes", "retained_bytes"])
def test_sparse_resource_bounds_charge_payload_and_descriptors(monkeypatch, resource):
    from binradar import observation_analysis as analysis

    monkeypatch.setattr(analysis, "_MAX_SEGMENTS", 2)
    monkeypatch.setattr(analysis, "_MAX_SPARSE_REGIONS", 2)
    if resource == "snapshot_segments":
        monkeypatch.setattr(analysis, "_MAX_SEGMENTS", 10)
        monkeypatch.setattr(analysis, "_MAX_SNAPSHOT_SEGMENTS", 2)
    if resource in ("captured_bytes", "retained_bytes"):
        monkeypatch.setattr(analysis, "_MAX_BYTES", 3 if resource == "captured_bytes" else 7)

    def builder(crash, perturb):
        segments = [_segment(8, b"\0" * 4)]
        if resource in ("segments", "snapshot_segments", "retained_segments"):
            segments = [_segment(8, b"\0"), _segment(9, b"\0"), _segment(10, b"\0\0")]
            if resource == "retained_segments":
                segments.pop()
        regions = [_sparse_region(size=1 << 40, segments=segments)]
        if resource == "metadata":
            regions = [_sparse_region(BASE + index * 0x100, object_id=index + 1)
                       for index in range(3)]
        return _sparse_patch(regions), [_load()]

    runs = _corpus(builder)
    if resource in ("retained_segments", "retained_bytes"):
        for run in runs:
            first = deepcopy(run["records"][1])
            run["records"][1]["hit_id"] = 1
            run["records"].insert(1, first)
    plan = _plan(runs)
    assert plan["slots"] == []
    assert plan["analysis_status"] == "snapshot_capacity"


def test_object_limit_expands_snapshot_payload_region_envelope(monkeypatch):
    from binradar import observation_analysis as analysis

    monkeypatch.setattr(analysis, "_MAX_REGIONS", 4)
    regions, sparse, retained = analysis._object_region_limits(100_000)
    assert regions >= 102_050 and sparse == 100_002 and retained == 16 * sparse
    records = _payload_records()
    records[2]["regions"].extend(_sparse_region(BASE + i * 64, object_id=i + 1) for i in range(1, 5))
    with pytest.raises(analysis._Reject, match="snapshot_capacity"):
        analysis.resolve_snapshot_payloads(records)
    normalized = analysis.resolve_snapshot_payloads(records, max_objects=10)
    assert normalized[1]["regions"][0]["data"] == "00" * 8


@pytest.mark.parametrize("limit,count,accepted", [
    (None, 4, True), (None, 5, False), (1, 4, False), (10, 12, True), (10, 13, False),
])
def test_sparse_object_limit_includes_two_extra_regions(monkeypatch, limit, count, accepted):
    from binradar import observation_analysis as analysis

    # Five sparse descriptors plus the dense field fit the default payload
    # envelope; larger overrides must reach both normalization and parsing.
    monkeypatch.setattr(analysis, "_MAX_REGIONS", 6)
    monkeypatch.setattr(analysis, "_MAX_SPARSE_REGIONS", 4)
    monkeypatch.setattr(analysis, "_MAX_RETAINED_SPARSE_REGIONS", 64)
    sparse = [_sparse_region(BASE + i * 64, object_id=i + 1) for i in range(1, count + 1)]
    runs = _corpus()
    for run in runs:
        patch = run["records"][1]
        patch["regions"].extend(sparse)
        patch["capture_complete"] = False
        run["records"] = _intern_records(run["records"])
    plan = _plan(runs, max_objects=limit)
    if accepted:
        assert len(analysis._parse_regions(sparse, max_objects=limit)) == count
        visit, = analysis._parse_run(runs[0], PATCH, FAULT, max_objects=limit)
        assert len(visit.regions) == count + 1  # The dense field is not a sparse descriptor.
        assert plan["analysis_status"] == "ok" and plan["slots"] == _plan()["slots"]
        for run in runs:
            run["records_loader"] = lambda records=run.pop("records"): records
        assert _plan(runs, max_objects=limit) == plan
    else:
        with pytest.raises(analysis._Reject, match="snapshot_capacity"):
            analysis._parse_regions(sparse, max_objects=limit)
        with pytest.raises(analysis._Reject, match="snapshot_capacity"):
            analysis._parse_run(runs[0], PATCH, FAULT, max_objects=limit)
        assert plan["analysis_status"] == "snapshot_capacity" and not plan["slots"]


@pytest.mark.parametrize("retained_visits", [2, 3])
def test_sparse_metadata_budget_is_per_visit_and_retained_dense_records_are_exempt(monkeypatch, retained_visits):
    from binradar import observation_analysis as analysis

    monkeypatch.setattr(analysis, "_MAX_SNAPSHOT_SEGMENTS", 1)
    monkeypatch.setattr(analysis, "_MAX_SPARSE_REGIONS", 1)
    monkeypatch.setattr(analysis, "_MAX_RETAINED_SPARSE_REGIONS", 2)
    runs = _corpus()
    for run in runs:
        patch = run["records"][1]
        patch["capture_complete"] = False
        patch["regions"].extend([
            _region(BASE + 0x1000, size=1, site=None, object_id=2),
            _sparse_region(1 << 40, size=1 << 40, site=None, object_id=3)])
        prior = [dict(deepcopy(patch), hit_id=hit) for hit in range(retained_visits - 1)]
        patch["hit_id"] = retained_visits - 1
        run["records"][1:1] = prior
    plan = _plan(runs)
    if retained_visits == 2:
        assert plan["slots"] == _plan()["slots"]
        assert plan["discovery_complete"] is False
    else:
        assert plan["analysis_status"] == "snapshot_capacity"
        assert plan["slots"] == []


@pytest.mark.parametrize("memory_available", [False, True])
def test_sparse_partial_annotations_remain_runtime_admissible(tmp_path, memory_available):
    from binradar.observation_plan import load_observation_plan

    def builder(crash, perturb):
        segments = [_segment(8, (0 if crash else 9).to_bytes(4, "little"))] if memory_available else []
        return _sparse_patch([_sparse_region(kind="global", segments=segments)]), [_load()]

    plan = _plan(_corpus(builder))
    assert bool(plan["slots"]) is memory_available
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    assert all(slot["evidence_complete"] for slot in plan["slots"])
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    admitted, _ = load_observation_plan(path)
    assert admitted["slots"] == plan["slots"]
    plan["discovery_complete"] = True
    path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="completeness"):
        load_observation_plan(path)


def test_lazy_sparse_trace_loaders_preserve_certification_and_gap_rejection():
    def builder(crash, perturb):
        segments = [_segment(8, (0 if crash else 9).to_bytes(4, "little"))]
        if perturb == 85:
            segments.append(_segment(16, (1 if crash else 7).to_bytes(4, "little")))
        return _sparse_patch([_sparse_region(segments=segments)]), [_load(), _load(BASE + 16, dst=18)]

    runs = _fault_inputs(_corpus(builder), regs=[16, 18])
    expected = _plan(runs)
    scalar, = _scalars(expected)
    assert scalar["offsets"] == [8]
    assert "uncaptured_snapshot_bytes" in _reasons(expected)
    lazy = []
    for run in runs:
        entry = dict(run)
        records = entry.pop("records")
        entry["records_loader"] = lambda records=records: deepcopy(records)
        lazy.append(entry)
    assert _plan(lazy) == expected


def test_schema_and_scalar_consumer_path_are_deterministic():
    runs = _corpus()
    before = deepcopy(runs)
    plan = _plan(runs)
    assert plan["analysis_status"] == "ok"
    assert plan["schema_version"] == 1
    assert plan["artifact_orig_sha256"] == SHA
    assert plan["patch_location"] == hex(PATCH)
    scalar, = _scalars(plan)
    assert scalar["kind"] == "deref_chain"
    assert scalar["root"] == {"kind": "reg", "reg": "rdi"}
    assert scalar["offsets"] == [8]
    assert scalar["width"] == 4
    assert scalar["slice_role"] == "direct_fault"
    assert scalar["separated_pair_count"] > 0
    assert "canonical_duplicate" in _reasons(plan)
    assert plan["alloc_hooks"] == []
    assert _plan(list(reversed(runs))) == plan
    assert runs == before
    assert str(BASE) not in json.dumps(plan["slots"])


def test_partial_store_retains_exact_unwritten_consumer_bytes():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 8, 0 if crash else 0x1122334455667788)])])
        store = {"kind": "store", "pc": PATCH + 4, "addr": BASE + 10,
                 "size": 2, "src": [2], "addr_regs": [7]}
        return patch, [store, _load(size=8)]
    slots = _scalars(_plan(_corpus(builder)))
    assert {(tuple(slot["offsets"]), slot["width"]) for slot in slots} == {((8,), 2), ((12,), 4)}


def test_copy_and_overlapping_memmove_follow_pre_event_source_bytes():
    def builder(crash, perturb):
        value = 0 if crash else 0x1122334455667788
        patch = _patch([_region(fields=[(8, 8, value)])])
        copy = {"kind": "copy", "pc": PATCH + 4, "src_addr": BASE + 8,
                "dst_addr": BASE + 10, "size": 8}
        return patch, [copy, _load(BASE + 10, size=8)]
    plan = _plan(_corpus(builder))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert scalar["width"] == 8


def test_copy_of_partially_overwritten_consumer_preserves_source_fragments():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 8, 0 if crash else 0x1122334455667788)])])
        copy = {"kind": "copy", "pc": PATCH + 2, "src_addr": BASE + 8,
                "dst_addr": BASE + 32, "size": 8}
        overwrite = {"kind": "overwrite", "pc": PATCH + 4, "addr": BASE + 34,
                     "size": 2, "src": []}
        return patch, [copy, overwrite, _load(BASE + 32, size=8)]
    slots = _scalars(_plan(_corpus(builder)))
    assert {(tuple(slot["offsets"]), slot["width"]) for slot in slots} == {((8,), 2), ((12,), 4)}


def test_two_hop_pointer_chain_wins_over_allocator_fallback():
    def builder(crash, perturb):
        first = _region(fields=[(0, 8, BASE + 0x100)], pointer_offsets=[0])
        second = _region(BASE + 0x100, fields=[(8, 8, BASE + 0x200)],
                         site=0x403100, object_id=2, pointer_offsets=[8])
        third = _region(BASE + 0x200, fields=[(12, 4, 0 if crash else 23)],
                        site=0x403200, object_id=3)
        return _patch([first, second, third]), [
            _load(BASE, size=8, dst=18),
            _load(BASE + 0x108, size=8, dst=19, addr_regs=[18]),
            _load(BASE + 0x20c, dst=16, addr_regs=[19])]
    plan = _plan(_corpus(builder))
    scalar, = _scalars(plan)
    assert scalar["root"] == {"kind": "reg", "reg": "rdi"}
    assert scalar["offsets"] == [0, 8, 12]


def test_global_pointer_root_is_rva_based_across_aslr_perturbations():
    def builder(crash, perturb):
        bias = 0x4000000 if perturb == 85 else 0x5000000
        heap = BASE if perturb == 85 else BASE + 0x20000
        global_ = _region(bias + 0x2000, fields=[(0, 8, heap)], kind="global",
                          pointer_offsets=[0])
        leaf = _region(heap, fields=[(8, 4, 0 if crash else 7)])
        regs = [0] * 16
        return _patch([global_, leaf], regs=regs, bias=bias), [
            _load(bias + 0x2000, size=8, dst=18, addr_regs=[]),
            _load(heap + 8, addr_regs=[18])]
    scalar, = _scalars(_plan(_corpus(builder)))
    assert scalar["root"] == {"kind": "global", "rva": "0x2000"}
    assert scalar["offsets"] == [8]
    assert "base" not in scalar


def test_zero_hop_global_preferred_and_signedness_preserved():
    def builder(crash, perturb):
        region = _region(0x2000, fields=[(4, 4, -2 if crash else 3)], kind="global")
        return _patch([region], regs=[0] * 16), [_load(0x2004, addr_regs=[], signed=True)]
    scalar, = _scalars(_plan(_corpus(builder)))
    assert scalar["kind"] == "global"
    assert scalar["rva"] == "0x2004"
    assert scalar["signed"] is True


@pytest.mark.parametrize('offset,width', [(0, 1), (131, 2), (320, 4), (4088, 8)])
def test_stack_dependency_uses_pre_hit_rsp_without_duplicate_aliases(offset, width):
    def builder(crash, perturb):
        regs = [0] * 16
        regs[4] = regs[5] = regs[7] = 0x800000 + perturb * 4096
        stack = _region(regs[4], size=4096, kind='stack', fields=[(offset, width, -1 if crash else 0)])
        return _patch([stack], regs=regs), [_load(regs[4] + offset, size=width, signed=True)]

    runs = _corpus(builder)
    plan = _plan(runs)
    slot, = plan['slots']
    assert slot['root'] == {'kind': 'reg', 'reg': 'rsp'} and slot['offsets'] == [offset]
    assert slot['signed'] and slot['width'] == width and slot['separated_pair_count'] == 1
    assert plan['alloc_hooks'] == []
    assert _plan(runs, max_slots=0)['slots'] == []
    assert _plan(runs[:2])['slots'][0]['offsets'] == [offset]


@pytest.mark.parametrize('missing', ['hole', 'short', 'absent'])
def test_missing_stack_sample_is_not_an_availability_contrast(missing):
    def builder(crash, perturb):
        regs = [0] * 16
        regs[4] = 0x800000
        regions = [_region(regs[4], kind='stack', fields=[(40, 4, 7)])]
        if not crash:
            if missing == 'hole':
                regions = [_sparse_region(regs[4], kind='stack', segments=[_segment(40, b'\x07\x00')])]
            elif missing == 'short':
                regions = [_region(regs[4], kind='stack', size=42)]
            else:
                regions = []
        return _sparse_patch(regions, regs=regs), [_load(regs[4] + 40, addr_regs=[4])]

    plan = _plan(_corpus(builder))
    assert plan['slots'] == []
    assert 'uncaptured_snapshot_bytes' in _reasons(plan)


def test_moving_stack_frame_retains_separating_rbp_path():
    def builder(crash, perturb):
        regs = [0] * 16
        regs[4] = 0x800000
        regs[5] = regs[4] + (8 if crash else 16)
        stack = _region(regs[4], kind='stack', fields=[(24, 4, 0 if crash else 1), (32, 4, 8)])
        return _patch([stack], regs=regs), [_load(regs[5] + 16, addr_regs=[5])]

    slots = _plan(_corpus(builder))['slots']
    assert {(slot['root']['reg'], tuple(slot['offsets'])) for slot in slots} == {
        ('rsp', (24,)), ('rbp', (16,))}


@pytest.mark.parametrize('via', ['heap', 'stack'])
@pytest.mark.parametrize('contrast', ['target-only', 'population', 'collision'])
def test_direct_stack_leaf_does_not_hide_moving_indirect_reference(via, contrast):
    # Identical register pointers do not imply identical pointees. At the
    # colliding visits the indirect path can be the only separating source.
    runs = []
    cases = [('target-a', 0, 24, 10), ('target-b', 1, 24 if contrast != 'target-only' else 32, 20)]
    if contrast != 'target-only':
        cases.append(('normal', 0, 32, 10 if contrast == 'population' else 11))
    for case, group, off, direct in cases:
        target = case != 'normal'
        for perturb in (85, 170):
            regs = [0] * 16
            sp = regs[4] = 0x800000
            regs[0] = group
            fields = [(24, 4, direct), (32, 4, 30)]
            regions = []
            if via == 'heap':
                regs[7] = BASE
                regions.append(_region(fields=[(0, 8, sp + off)], pointer_offsets=[0], site=None))
            else:
                fields.append((8, 8, sp + off))
            regions.append(_region(sp, kind='stack', fields=fields,
                                   pointer_offsets=[8] if via == 'stack' else []))
            events = [_load(sp + off, addr_regs=[]), _fault()] if target else []
            runs.append(_run(case, 'target_crash' if target else 'normal', perturb,
                             _patch(regions, regs=regs), events))
    slots = _plan(runs)['slots']
    assert any(s['root'].get('reg') == 'rsp' and s['offsets'] == [24] for s in slots)
    root = {'kind': 'reg', 'reg': 'rdi'} if via == 'heap' else {'kind': 'stack', 'offset': 8}
    offsets = [0, 0] if via == 'heap' else [0]
    indirect = next(s for s in slots if s['root'] == root and s['offsets'] == offsets)
    assert indirect['ranking_tier'] == (3 if contrast == 'target-only' else 1)
    if contrast == 'population':
        assert _plan(runs, max_slots=1)['slots'][0]['root'] == root


def test_stack_pointer_root_and_allocator_last_resort():
    def stack_builder(crash, perturb):
        stack = _region(0x800000, fields=[(24, 8, BASE)], kind="stack", pointer_offsets=[24])
        leaf = _region(fields=[(8, 4, 0 if crash else 7)])
        regs = [0] * 16
        regs[4] = 0x800000
        return _patch([stack, leaf], regs=regs), [_load(addr_regs=[])]
    scalar, = _scalars(_plan(_corpus(stack_builder)))
    assert scalar["root"] == {"kind": "stack", "offset": 24}

    def alloc_builder(crash, perturb):
        return _patch([_region(fields=[(8, 4, 0 if crash else 7)])], regs=[0] * 16), [_load(addr_regs=[])]
    plan = _plan(_corpus(alloc_builder))
    scalar, = _scalars(plan)
    assert scalar["root"] == {"kind": "alloc_site", "site_pc": "0x403000", "selection": "last"}
    assert plan["alloc_hooks"] == [{"site_id": 0, "kind": "tracked_allocator", "ret_pc": "0x403000"}]


def test_missing_scalar_initialization_shadow_warns_without_veto():
    runs = _corpus()
    region = runs[0]["records"][1]["regions"][0]
    bitmap = bytearray.fromhex(region["init"])
    bitmap[1] &= ~(1 << 2)
    region["init"] = bitmap.hex()
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert any(row["code"] == "initialization_shadow_incomplete" for row in plan["diagnostics"])


def test_stable_intermediate_pointer_with_shadow_gap_remains_candidate():
    def builder(crash, perturb):
        first = _region(fields=[(0, 8, BASE + 0x100)], pointer_offsets=[0])
        if not crash:
            bitmap = bytearray.fromhex(first["init"])
            bitmap[0] &= ~1
            first["init"] = bitmap.hex()
        # No allocation site fallback for the leaf: no invented roots.
        leaf = _region(BASE + 0x100, fields=[(8, 4, 0 if crash else 7)], site=None, object_id=2)
        return _patch([first, leaf]), [_load(BASE, size=8, dst=18),
                                        _load(BASE + 0x108, addr_regs=[18])]
    plan = _plan(_corpus(builder))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [0, 8]
    assert any(row["code"] == "initialization_shadow_incomplete" for row in plan["diagnostics"])


def test_pointer_addresses_are_not_scalar_discriminators():
    def builder(crash, perturb):
        pointed = BASE + (0x100 if crash else 0x200)
        first = _region(fields=[(8, 8, pointed)], pointer_offsets=[8])
        second = _region(pointed, size=64, object_id=2, site=0x403100)
        return _patch([first, second]), [_load(size=8)]
    plan = _plan(_corpus(builder))
    assert _scalars(plan) == []
    assert "pointer_value_not_scalar" in _reasons(plan)
    assert all(slot["ranking_tier"] == 3 for slot in plan["slots"])


@pytest.mark.parametrize("pointer_offsets", [[8], []])
def test_crash_only_null_pointer_availability_is_kept(pointer_offsets):
    def builder(crash, perturb):
        pointer = 0 if crash else BASE + 0x100
        first = _region(fields=[(8, 8, pointer)], pointer_offsets=pointer_offsets)
        leaf = _region(BASE + 0x100, object_id=2, site=0x403100)
        return _patch([first, leaf]), [_load(size=8)]
    plan = _plan(_corpus(builder))
    assert plan["analysis_status"] == "ok"
    assert any(slot["availability_discriminating"] and slot["nullable_observed"]
               and slot["kind"] == "heap_meta" and slot["offsets"] == [8]
               for slot in plan["slots"])
    assert _scalars(plan) == []


def test_crash_only_freed_object_availability_is_kept():
    def builder(crash, perturb):
        first = _region(fields=[(8, 8, BASE + 0x100)], pointer_offsets=[8])
        leaf = _region(BASE + 0x100, state="freed" if crash else "live",
                       object_id=2, site=0x403100)
        return _patch([first, leaf]), [_load(size=8)]
    plan = _plan(_corpus(builder))
    live = [slot for slot in plan["slots"] if slot.get("meta_op") == "is_live"]
    assert any(slot["availability_discriminating"] for slot in live)


def test_post_patch_input_only_is_explicitly_unobservable():
    runs = _corpus()
    for run in runs:
        run["records"].insert(2, {"kind": "sys_read", "pc": PATCH + 2,
                                  "addr": BASE + 8, "size": 4, "src": []})
    plan = _plan(runs)
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert {"code": "post_patch_input_read"} in plan["diagnostics"]
    assert plan["unobservable_reason"] == "post-patch-input-read"
    assert plan["slots"] == []
    assert {"code": "ORIGIN_POST_PATCH_SYSCALL"} in plan["diagnostics"]


def test_mixed_post_read_and_patch_live_in_retains_only_preexisting_scalar():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7), (16, 4, 0)])])
        read = {"kind": "sys_read", "pc": PATCH + 2, "addr": BASE + 16,
                "size": 4, "src": []}
        events = [read, _load(), _load(BASE + 16, dst=18)]
        return patch, events
    runs = _corpus(builder)
    for run in runs:
        if run["outcome"] == "target_crash":
            run["records"][-2]["regs"] = [16, 18]
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert plan["analysis_status"] == "ok"
    assert {"code": "ORIGIN_POST_PATCH_SYSCALL"} in plan["diagnostics"]


def test_post_patch_allocation_bounds_link_to_size_operand_live_in():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 8 if crash else 64)])])
        alloc = {"kind": "alloc", "pc": 0x403200, "addr": BASE + 0x100,
                 "size": 8 if crash else 64, "object_id": 3, "generation": 1,
                 "src": [16], "dst": 18}
        return patch, [_load(), alloc]
    runs = _corpus(builder)
    for run in runs:
        if run["outcome"] == "target_crash":
            run["records"][-2] = _fault(regs=[18], object_id=3, generation=1,
                                          fault_kind="heap-oob")
    scalar, = _scalars(_plan(runs))
    assert scalar["offsets"] == [8]
    assert scalar["slice_role"] == "direct_fault"


def test_first_normal_divergence_precedes_bounded_recent_control_fallback():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7)])])
        branch = {"kind": "branch", "pc": PATCH + 12, "src": [16], "taken": crash}
        recent = [{"kind": "branch", "pc": PATCH + 32 + i, "src": [], "taken": True}
                  for i in range(24)]
        return patch, [_load(), branch, *recent]
    runs = _corpus(builder)
    for run in runs:
        if run["outcome"] == "target_crash":
            run["records"][-2]["regs"] = []
    scalar, = _scalars(_plan(runs))
    assert scalar["slice_role"] == "control_dep"
    assert scalar["offsets"] == [8]


def test_address_dependency_is_sliced_at_the_correct_event_time():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 4 if crash else 8)])])
        definition = {"kind": "def", "pc": PATCH + 9, "dst": 18,
                      "src": [16], "width": 4}
        return patch, [_load(), definition,
                       _load(BASE + 32, dst=19, addr_regs=[7, 18])]
    runs = _corpus(builder)
    for run in runs:
        if run["outcome"] == "target_crash":
            run["records"][-2]["regs"] = [19]
    scalar = next(slot for slot in _scalars(_plan(runs)) if slot["offsets"] == [8])
    assert scalar["slice_role"] == "addr_dep"


@pytest.mark.parametrize("scratch,hit", [(1, 0), (0, 27), (1, 27)])
def test_scratch_register_and_hit_differences_do_not_gate_discovery(scratch, hit):
    runs = _corpus()
    for run in runs:
        if run["outcome"] == "normal":
            run["records"][1]["regs"][15] = scratch
            run["records"][1]["hit_id"] = hit
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert bool(scalar["separated_pair_count"]) is (not scratch)
    assert plan["analysis_status"] == "ok"


def test_all_visits_are_checked_even_if_only_last_window_reaches_fault():
    runs = _corpus()
    for run in runs:
        last = run["records"][1]
        first = deepcopy(last)
        first["regions"][0]["init"] = "00" * 8
        # Prior visits still contribute shadow warnings and perturbation checks.
        first["regs"][0] = 1 if run["outcome"] == "normal" else 2
        last["hit_id"] = 1
        run["records"].insert(1, first)
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert any(row["code"] == "initialization_shadow_incomplete" for row in plan["diagnostics"])


def test_last_retained_hit_need_not_start_at_zero():
    runs = _corpus()
    for run in runs:
        run["records"][1]["hit_id"] = 27
    plan = _plan(runs)
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "complete"
    assert plan["discovery_complete"] is True
    assert not any(row["code"] == "snapshot_sampling" for row in plan["diagnostics"])


def test_perturbation_rejects_initialized_but_inconsistent_values():
    runs = _corpus()
    region = runs[1]["records"][1]["regions"][0]
    data = bytearray.fromhex(region["data"])
    data[8:12] = (33).to_bytes(4, "little")
    region["data"] = data.hex()
    plan = _plan(runs)
    assert _scalars(plan) == []
    assert "malloc_perturbation_inconsistent" in _reasons(plan)
    assert all(slot["kind"] == "heap_meta" and slot["ranking_tier"] == 3
               for slot in plan["slots"])


@pytest.mark.parametrize("mutation,reason", [
    (lambda runs: runs.pop(1), "missing_perturbation_run"),
    (lambda runs: runs[0]["records"].pop(), "incomplete_capture"),
    (lambda runs: runs[0]["records"][-1].update(status="window_overflow"), "window_overflow"),
    (lambda runs: runs[0]["records"].insert(2, {"kind": "unknown", "pc": PATCH}), "malformed_trace"),
    (lambda runs: runs[0]["records"][1]["regions"][0].update(data=""), "incomplete_snapshot"),
    (lambda runs: runs[0]["records"][-2].update(pc=FAULT + 1), "fault_reference_mismatch"),
    (lambda runs: runs[0]["records"][1].update(pc=PATCH + 1), "patch_location_mismatch"),
])
def test_incomplete_or_unsupported_evidence_never_emits_partial_plan(mutation, reason):
    runs = _corpus()
    mutation(runs)
    plan = _plan(runs, require_stability=True)
    assert plan["analysis_status"] == reason
    assert plan["slots"] == []
    assert {"code": reason} in plan["diagnostics"]


@pytest.mark.parametrize("mismatch", ["missing", "outcome", "visits"])
def test_perturbation_mismatch_excludes_only_affected_case(mismatch):
    runs = _corpus()
    extra = deepcopy(runs[:2])
    for run in extra:
        run["case_id"] = "unstable"
        # An excluded visit must not poison independent valid slots.
        run["records"][1]["regions"][0]["init"] = "00" * 8
    if mismatch == "missing":
        extra.pop()
        reason = "missing_perturbation_run"
    elif mismatch == "outcome":
        extra[1]["outcome"] = "normal"
        extra[1]["records"].pop(-2)
        reason = "perturbation_outcome_mismatch"
    else:
        extra[1]["records"][1]["hit_id"] = 1
        reason = "perturbation_visit_mismatch"
    plan = _plan(runs + extra, require_stability=True)
    assert plan["analysis_status"] == "ok"
    assert plan["slots"] == _plan(runs)["slots"]
    assert {"code": reason, "case_id": "unstable"} in plan["diagnostics"]
    assert plan == _plan(list(reversed(runs + extra)), require_stability=True)


@pytest.mark.parametrize("defect,reason", [
    ("incomplete", "incomplete_capture"),
    ("capacity", "window_overflow"),
    ("malformed", "malformed_trace"),
])
def test_bad_capture_does_not_discard_other_complete_cases(defect, reason):
    runs = _corpus()
    extra = deepcopy(runs[:2])
    for run in extra:
        run["case_id"] = "unavailable"
    if defect == "incomplete":
        extra[0]["records"].pop()
    elif defect == "capacity":
        extra[0]["records"][-1]["status"] = "window_overflow"
    else:
        extra[0]["records"][2].pop("addr")
    plan = _plan(runs + extra)
    assert plan["analysis_status"] == "ok"
    assert plan["slots"] == _plan(runs)["slots"]
    assert {"code": reason, "case_id": "unavailable"} in plan["diagnostics"]


def test_dynamic_live_objects_and_freed_quarantine_reach_analysis():
    runs = _corpus()
    for run in runs:
        regions = run["records"][1]["regions"]
        regions.extend(_region(base=BASE + 0x1000 + index * 16, size=1,
                               object_id=index + 2, site=0x404000)
                       for index in range(2050))
        regions.extend(_region(base=BASE + 0x100000 + index * 16, size=1,
                               object_id=index + 3000, site=0x405000, state="freed")
                       for index in range(2048))
    plan = _plan(runs)
    assert plan["analysis_status"] == "ok"
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]


def test_large_retired_object_does_not_consume_snapshot_payload_budget():
    runs = _corpus()
    for run in runs:
        run["records"][1]["regions"].append({
            "kind": "heap", "base": BASE + 0x100000, "size": 64 * 1024 * 1024,
            "state": "freed", "object_id": 2, "generation": 1,
            "alloc_pc": 0x404000, "data": "", "init": ""})
    assert _plan(runs)["slots"] == _plan()["slots"]


def test_slots_cap_and_expression_cooccurrence_are_deterministic():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7), (16, 4, 1 if crash else 9)])])
        return patch, [_load(), _load(BASE + 16, dst=18)]
    runs = _corpus(builder)
    for run in runs:
        if run["outcome"] == "target_crash":
            run["records"][-2]["regs"] = [16, 18]
    plan = _plan(runs)
    scalar_ids = {slot["id"] for slot in _scalars(plan)}
    assert len(scalar_ids) == 2
    assert any(scalar_ids <= set(group) for group in plan["cooccurrence_groups"])
    capped = _plan(runs, max_slots=1)
    assert len(capped["slots"]) == 1
    assert capped["cooccurrence_groups"] == []
    assert "slot_cap" in _reasons(capped)
    assert capped == _plan(list(reversed(runs)), max_slots=1)


def test_direct_fault_bounds_survive_but_constant_scalar_has_no_contrast_value():
    runs = _corpus(lambda crash, perturb: (_patch([_region(fields=[(8, 4, 5)])]), [_load()]))
    plan = _plan(runs)
    assert _scalars(plan) == []
    assert plan["analysis_status"] == "ok"
    assert plan["slots"] and all(slot["kind"] == "heap_meta" for slot in plan["slots"])
    assert all(slot["ranking_tier"] == 3 and slot["population_score"] == 0
               and slot["separated_pair_count"] == 0 for slot in plan["slots"])
    assert all(slot["slice_role"] == "direct_fault" for slot in plan["slots"])
    assert "non_separating_populations" in _reasons(plan)


def test_no_pointer_root_or_allocator_site_reports_unreachable():
    def builder(crash, perturb):
        return _patch([_region(fields=[(8, 4, 0 if crash else 7)], site=None)], regs=[0] * 16), [_load(addr_regs=[])]
    plan = _plan(_corpus(builder))
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []
    assert any(row["code"] == "unreachable_from_patch_roots" for row in plan["diagnostics"])


def test_allocator_reuse_generation_is_not_a_scalar_identity():
    runs = _corpus()
    for run in runs:
        if run["perturb"] == 170:
            run["records"][1]["regions"][0]["generation"] = 12
            run["records"][1]["regions"][0]["object_id"] = 45
    assert _plan(runs)["analysis_status"] == "ok"


def test_corpus_capacity_and_outcome_identity_are_fail_closed():
    runs = _corpus()
    runs[0]["outcome"] = "normal"
    assert _plan(runs)["slots"] == []
    runs = _corpus() * 33
    assert _plan(runs)["analysis_status"] == "corpus_capacity"


def test_heap_remaining_accepts_variable_interior_pointer_without_address_slots():
    def builder(crash, perturb):
        first = _region(fields=[(8, 8, BASE + 0x100 + (60 if crash else 8))],
                        pointer_offsets=[8])
        target = _region(BASE + 0x100, site=0x403100, object_id=2)
        return _patch([first, target]), [_load(size=8)]
    plan = _plan(_corpus(builder))
    assert plan["analysis_status"] == "ok"
    assert any(slot["kind"] == "heap_meta" and slot["meta_op"] == "obj_remaining"
               and slot["offsets"] == [8] for slot in plan["slots"])
    assert _scalars(plan) == []


def test_fault_is_terminal_even_before_a_later_patch_visit():
    runs = _corpus()
    patch = deepcopy(runs[0]["records"][1])
    patch["hit_id"] = 1
    runs[0]["records"].insert(-1, patch)
    plan = _plan(runs)
    assert plan["analysis_status"] == "malformed_event_order"
    assert plan["slots"] == []


def test_invalid_trace_scalar_types_and_ranges_are_rejected():
    runs = _corpus()
    runs[0]["records"][2]["addr"] = True
    assert _plan(runs)["analysis_status"] == "malformed_trace"
    runs = _corpus()
    runs[0]["records"][2]["addr"] = (1 << 64) - 1
    assert _plan(runs)["analysis_status"] == "malformed_trace"


@pytest.mark.parametrize('group', [[0, 1], [0, False], [0, 0], 'o0'])
def test_plan_groups_cannot_introduce_unbound_synthesis_operands(tmp_path, group):
    from binradar.observation_plan import load_observation_plan
    plan = _plan()
    plan['slots'] = plan['slots'][:1]
    plan['cooccurrence_groups'] = [group]
    path = tmp_path / 'observation-plan.json'
    path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match='slot ID group'):
        load_observation_plan(path)


@pytest.mark.parametrize('field,value', [('slice_role', []), ('semantic_kind', {}), ('label', 7), ('nullable_observed', 'no')])
def test_plan_refuses_ill_typed_synthesis_metadata(tmp_path, field, value):
    from binradar.observation_plan import load_observation_plan
    plan = _plan()
    plan['slots'][0][field] = value
    path = tmp_path / 'observation-plan.json'
    path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match='slot annotation|nullable flag'):
        load_observation_plan(path)


def test_analyzer_stack_root_is_accepted_by_runtime_plan():
    import json, tempfile
    from pathlib import Path
    from binradar.observation_plan import load_observation_binding

    def stack_builder(crash, perturb):
        stack = _region(0x800000, fields=[(24, 8, BASE)], kind="stack", pointer_offsets=[24])
        leaf = _region(fields=[(8, 4, 0 if crash else 7)])
        regs = [0] * 16
        regs[4] = 0x800000
        return _patch([stack, leaf], regs=regs), [_load(addr_regs=[])]

    plan = _plan(_corpus(stack_builder))
    stack = [slot for slot in plan["slots"] if slot.get("root", {}).get("kind") == "stack"]
    assert stack, plan["analysis_status"]
    directory = Path(tempfile.mkdtemp())
    (directory / "prog.orig").write_bytes(b"")
    plan["artifact_orig_sha256"] = __import__("hashlib").sha256(b"").hexdigest()
    (directory / "observation-plan.json").write_text(json.dumps(plan))
    assert load_observation_binding(directory)["count"] == len(plan["slots"])


def _unknown(*, regs=(), mem=(), all_regs=False, all_mem=False, lifetime=False):
    return {"kind": "unknown", "pc": PATCH + 4, "reason": "unsupported-helper",
            "regs": list(regs), "mem": list(mem), "all_regs": all_regs,
            "all_mem": all_mem, "lifetime": lifetime}


def _slice_events(*events, regions=()):
    from binradar.observation_analysis import _parse_run, _slice

    run = _run("crash", "target_crash", 85, _patch(list(regions)), events)
    visit, = _parse_run(run, PATCH, FAULT)
    return _slice(visit, [])


def test_cross_page_slice_splits_store_and_moves_only_realloc_prefix():
    old, moved, dst = BASE, BASE + 4096, BASE + 8192
    alloc = {"kind": "alloc", "pc": PATCH, "addr": moved - 4, "size": 8,
             "old_addr": old - 4, "preserved_size": 7, "object_id": 2, "generation": 1, "src": [1]}
    copy = {"kind": "copy", "pc": PATCH, "src_addr": moved - 4, "dst_addr": dst - 4,
            "size": 8, "addr_regs": [2]}
    store = {"kind": "store", "pc": PATCH, "addr": dst - 1, "size": 2, "src": [3], "addr_regs": []}
    fault = _fault(regs=(), mem=[{"addr": dst - 6, "size": 12}])
    registers, memory, _, _, unresolved, _ = _slice_events(alloc, copy, store, fault)
    assert sorted((lo, hi) for lo, hi, _ in memory) == [
        (old - 4, old - 1), (old + 1, old + 3), (dst - 6, dst - 4), (dst + 4, dst + 6)]
    assert {reg: {dep[0] for dep in deps} for reg, deps in registers.items()} == {
        1: {"direct_fault"}, 2: {"addr_dep"}, 3: {"direct_fault"}}
    assert not unresolved


def test_cross_page_memmove_does_not_consume_its_own_source():
    copy = {"kind": "copy", "pc": PATCH, "src_addr": BASE - 2, "dst_addr": BASE - 4, "size": 8}
    fault = _fault(regs=(), mem=[{"addr": BASE - 3, "size": 2}, {"addr": BASE, "size": 2},
                                 {"addr": BASE - 2, "size": 4}])
    _, memory, *_ = _slice_events(copy, fault)
    assert sorted((dep[4], lo, hi) for lo, hi, dep in memory) == [
        ("fault:mem:0", BASE - 1, BASE + 1), ("fault:mem:1", BASE + 2, BASE + 4),
        ("fault:mem:2", BASE, BASE + 4)]


@pytest.mark.parametrize("all_mem", [False, True])
def test_unknown_invalidates_whole_intersecting_spans_across_pages(all_mem):
    spans = [{"addr": BASE - 1, "size": 1}, {"addr": BASE + 4096, "size": 1 << 48}]
    fault = _fault(regs=(), mem=[{"addr": BASE - 2, "size": 4}, {"addr": BASE + 4095, "size": 2},
                                 {"addr": BASE + 8192, "size": 4}, {"addr": BASE, "size": 4}])
    _, memory, _, _, unresolved, _ = _slice_events(_unknown(mem=spans, all_mem=all_mem), fault)
    assert [(lo, hi) for lo, hi, _ in memory] == ([] if all_mem else [(BASE, BASE + 4)])
    assert unresolved == {(f"fault:mem:{i}", "unsupported-helper", PATCH + 4)
                          for i in range(4 if all_mem else 3)}


@pytest.mark.parametrize("bounded", [False, True])
def test_unrecovered_pointer_target_only_matches_unbounded_lifetime(bounded):
    region = _region(kind="global", pointer_offsets=[8])
    hazard = _unknown(mem=[{"addr": 0, "size": 1}] if bounded else [], lifetime=True)
    fault = _fault(regs=(), mem=[{"addr": BASE + 8, "size": 8}])
    _, _, _, _, unresolved, barrier = _slice_events(hazard, fault, regions=[region])
    assert barrier == (not bounded)
    assert unresolved == (set() if bounded else {("fault:mem:0", "unsupported-helper", PATCH + 4)})


@pytest.mark.parametrize("offset,tainted", [(0, True), (3, True), (4, False)])
def test_zero_size_alloc_lifetime_uses_real_address_without_live_memory(offset, tainted):
    alloc = {"kind": "alloc", "pc": PATCH, "addr": BASE + offset, "size": 0, "dst": 16,
             "object_id": 2, "generation": 1, "src": [1]}
    hazard = _unknown(mem=[{"addr": BASE, "size": 4}], lifetime=True)
    registers, _, _, _, unresolved, _ = _slice_events(alloc, hazard, _fault(object_id=2, generation=1))
    origins = {"fault:object", "fault:reg:16"}
    assert {dep[4] for dep in registers[1]} == origins
    assert unresolved == ({(origin, "unsupported-helper", PATCH + 4) for origin in origins} if tainted else set())


def test_slice_capacity_counts_split_spans_and_distinct_register_labels(monkeypatch):
    from binradar import observation_analysis as analysis

    summary = {"kind": "summary", "pc": PATCH, "dst": 16, "src": [1, 2],
               "mem": [{"addr": BASE - 4, "size": 8}]}
    store = {"kind": "store", "pc": PATCH, "addr": BASE - 1, "size": 2, "src": [1, 1], "addr_regs": [2]}
    parallel = {"kind": "parallel_def", "pc": PATCH, "dst": [1, 2], "src": [2, 3]}
    # The split leaves two spans. Each parallel input carries both roles,
    # even though the original direct dependency reached both outputs.
    events = (parallel, store, summary, _fault())
    monkeypatch.setattr(analysis, "_MAX_WORK", 6)
    registers, memory, *_ = _slice_events(*events)
    assert {reg: {dep[0] for dep in deps} for reg, deps in registers.items()} == {
        2: {"direct_fault", "addr_dep"}, 3: {"direct_fault", "addr_dep"}}
    assert sorted((lo, hi) for lo, hi, _ in memory) == [(BASE - 4, BASE - 1), (BASE + 1, BASE + 4)]
    monkeypatch.setattr(analysis, "_MAX_WORK", 5)
    with pytest.raises(analysis._Reject, match="slice_capacity"):
        _slice_events(*events)


def _fault_inputs(runs, **inputs):
    for run in runs:
        if run["outcome"] == "target_crash":
            run["records"][-2].update(inputs)
    return runs


@pytest.mark.parametrize("unknown", [
    _unknown(regs=[65000]),
    _unknown(mem=[{"addr": BASE + 32, "size": 4}]),
])
def test_unrelated_unknown_still_accepts_proved_scalar(unknown):
    runs = _corpus()
    for run in runs:
        run["records"].insert(2, deepcopy(unknown))
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert scalar["evidence_complete"] is True
    assert plan["analysis_completeness"] == "complete"
    assert plan["unresolved_origins"] == []


@pytest.mark.parametrize("scope", ["data", "address", "control", "memory", "all_regs", "all_mem"])
def test_consumed_unknown_rejects_only_affected_origin(scope):
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 9)])])
        if scope == "data":
            return patch, [_load(), _unknown(regs=[16])]
        if scope == "address":
            return patch, [_unknown(regs=[18]), _load(addr_regs=[7, 18])]
        if scope == "control":
            return patch, [_load(), _unknown(regs=[16]),
                           {"kind": "branch", "pc": PATCH + 12, "src": [16], "taken": crash}]
        return patch, [_unknown(mem=[{"addr": BASE + 10, "size": 1}]) if scope == "memory"
                       else _unknown(**{scope: True}), _load()]
    runs = _corpus(builder)
    if scope == "control":
        _fault_inputs(runs, regs=[])
    plan = _plan(runs)
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []
    assert plan["analysis_completeness"] == "partial"
    assert {entry["reason"] for entry in plan["unresolved_origins"]} == {"unsupported-helper"}
    assert _plan(list(reversed(runs))) == plan


@pytest.mark.parametrize("size,expected", [(2, "no_additional_separating_slot"), (4, "ok")])
def test_unknown_partial_overlap_requires_complete_later_overwrite(size, expected):
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(16, 4, 0 if crash else 9)])])
        overwrite = {"kind": "overwrite", "pc": PATCH + 6,
                     "addr": BASE + 8, "size": size, "src": [18]}
        return patch, [_load(BASE + 16, dst=18),
                       _unknown(mem=[{"addr": BASE + 8, "size": 4}]), overwrite, _load()]
    plan = _plan(_corpus(builder))
    assert plan["analysis_status"] == expected
    if size == 4:
        scalar, = _scalars(plan)
        assert scalar["offsets"] == [16]
        assert plan["unresolved_origins"] == []
    else:
        assert plan["slots"] == []


def test_independent_fault_origin_survives_unknown_without_splitting_cooccurrence():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7), (16, 4, 1 if crash else 9)])])
        return patch, [_load(), _load(BASE + 16, dst=18), _unknown(regs=[18])]
    runs = _fault_inputs(_corpus(builder), regs=[16, 18])
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert scalar["evidence_complete"] is True
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert {entry["origin"] for entry in plan["unresolved_origins"]} == {"fault:reg:18"}
    assert _plan(list(reversed(runs))) == plan


def test_partial_plan_retains_semantic_cooccurrence_between_known_fault_inputs():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7), (16, 4, 1 if crash else 9)])])
        return patch, [_load(), _load(BASE + 16, dst=18), _unknown(regs=[20])]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[16, 18, 20]))
    assert {tuple(slot["offsets"]) for slot in _scalars(plan)} == {(8,), (16,)}
    scalar_ids = {slot["id"] for slot in _scalars(plan)}
    assert any(scalar_ids <= set(group) for group in plan["cooccurrence_groups"])
    assert plan["analysis_completeness"] == "partial"


def test_unknown_intermediate_pointer_write_cannot_keep_known_leaf_data():
    def builder(crash, perturb):
        first = _region(fields=[(0, 8, BASE + 0x100)], pointer_offsets=[0])
        leaf = _region(BASE + 0x100, fields=[(8, 4, 0 if crash else 7)],
                       object_id=2, site=0x403100)
        return _patch([first, leaf]), [
            _unknown(mem=[{"addr": BASE + 3, "size": 1}]),
            _load(BASE, size=8, dst=18), _load(BASE + 0x108, addr_regs=[18])]
    plan = _plan(_corpus(builder))
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []


def test_full_scalar_definition_restores_proof_after_unknown_output():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7)])])
        definition = {"kind": "def", "pc": PATCH + 12, "dst": 16, "src": [18], "width": 4}
        return patch, [_load(dst=18), _unknown(regs=[16]), definition]
    plan = _plan(_corpus(builder))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert plan["analysis_completeness"] == "complete"


def test_one_uncertain_seed_cannot_borrow_other_seed_origin_evidence():
    runs = _corpus()
    runs[0]["records"].insert(-2, _unknown(regs=[16]))
    plan = _plan(runs)
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []
    assert plan["unresolved_origins"] == [{"case_id": "crash", "perturb": 85,
                                           "hit_id": 0, "origin": "fault:reg:16",
                                           "reason": "unsupported-helper", "pc": PATCH + 4}]


def test_undefined_scratch_is_unresolved_not_a_register_index_or_global_abort():
    runs = _fault_inputs(_corpus(), regs=[16, 527])
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert {entry["reason"] for entry in plan["unresolved_origins"]} == {"undefined_scratch_dependency"}
    only_undefined = _plan(_fault_inputs(_corpus(), regs=[527]))
    assert only_undefined["analysis_status"] == "no_additional_separating_slot"
    assert only_undefined["slots"] == []


def test_unknown_branch_origin_does_not_veto_independent_fault_origin():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7)])])
        return patch, [_load(), _unknown(regs=[18]),
                       {"kind": "branch", "pc": PATCH + 12, "src": [18], "taken": crash}]
    plan = _plan(_corpus(builder))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert scalar["slice_role"] == "direct_fault"
    assert plan["analysis_completeness"] == "partial"
    assert {entry["origin"] for entry in plan["unresolved_origins"]} == {"branch:40100c:0"}


@pytest.mark.parametrize("scope", ["all_mem", "lifetime"])
def test_broad_memory_and_lifetime_barriers_do_not_invent_object_evidence(scope):
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7)])])
        return patch, [_unknown(**{scope: True}), _load()]
    plan = _plan(_corpus(builder))
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []


def test_lifetime_barrier_cannot_keep_allocation_bound_operand_as_complete():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 8 if crash else 64)])])
        alloc = {"kind": "alloc", "pc": PATCH + 12, "addr": BASE + 0x100,
                 "size": 8 if crash else 64, "object_id": 3, "generation": 1,
                 "src": [16], "dst": 18}
        return patch, [_load(), alloc, _unknown(lifetime=True)]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[18], object_id=3, generation=1))
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []


@pytest.mark.parametrize("overlap", [False, True])
def test_scoped_lifetime_hazard_follows_post_patch_allocation(overlap):
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 8 if crash else 64)])])
        alloc = {"kind": "alloc", "pc": PATCH + 12, "addr": BASE + 0x100,
                 "size": 8 if crash else 64, "object_id": 3, "generation": 1,
                 "src": [16], "dst": 18}
        scope = {"addr": BASE + (0x100 if overlap else 0x1000), "size": 64}
        return patch, [_load(), alloc, _unknown(mem=[scope], lifetime=True)]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[18], object_id=3, generation=1))
    assert bool(plan["unresolved_origins"]) == overlap
    if not overlap:
        assert plan["analysis_status"] == "ok"
        assert _scalars(plan)


@pytest.mark.parametrize("overlap", [False, True])
def test_scoped_lifetime_hazard_checks_pointer_target_not_pointer_cell(overlap):
    def builder(crash, perturb):
        first = _region(fields=[(8, 8, BASE + 0x100)], pointer_offsets=[8])
        leaf = _region(BASE + 0x100, size=8 if crash else 64, object_id=2, site=0x403100)
        scope = {"addr": BASE + (0x100 if overlap else 0x1000), "size": 64}
        return _patch([first, leaf]), [_unknown(mem=[scope], lifetime=True), _load(size=8)]
    plan = _plan(_corpus(builder))
    assert bool(plan["unresolved_origins"]) == overlap
    if overlap:
        assert {row["reason"] for row in plan["unresolved_origins"]} == {"unsupported-helper"}


def test_summary_tracks_saved_args_and_observed_memory_spans():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7), (16, 4, 1 if crash else 9)])])
        summary = {"kind": "summary", "pc": PATCH + 12, "dst": 20, "src": [18],
                   "mem": [{"addr": BASE + 8, "size": 4}]}
        return patch, [_load(BASE + 16, dst=18), summary]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[20]))
    assert {(tuple(slot["offsets"]), slot["width"]) for slot in _scalars(plan)} == {((8,), 4), ((16,), 4)}
    scalar_ids = {slot["id"] for slot in _scalars(plan)}
    assert any(scalar_ids <= set(group) for group in plan["cooccurrence_groups"])
    assert plan["analysis_completeness"] == "complete"


def test_parallel_def_aliases_read_all_pre_operation_inputs():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7)])])
        parallel = {"kind": "parallel_def", "pc": PATCH + 12, "dst": [16, 18], "src": [18]}
        return patch, [_load(dst=18), parallel]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[16, 18]))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert plan["analysis_completeness"] == "complete"
    assert plan["unresolved_origins"] == []


@pytest.mark.parametrize("kind,operand,role", [
    ("copy", "size_regs", "direct_fault"), ("copy", "addr_regs", "addr_dep"),
    ("overwrite", "size_regs", "direct_fault"), ("overwrite", "addr_regs", "addr_dep"),
])
def test_copy_and_fill_include_length_and_address_operands(kind, operand, role):
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7)])])
        effect = {"kind": kind, "pc": PATCH + 12, "size": 4, operand: [18]}
        if kind == "copy":
            effect.update(src_addr=BASE + 24, dst_addr=BASE + 32)
        else:
            effect.update(addr=BASE + 32, src=[])
        return patch, [_load(dst=18), effect, _load(BASE + 32)]
    scalar = next(slot for slot in _scalars(_plan(_corpus(builder))) if slot["offsets"] == [8])
    assert scalar["slice_role"] == role


@pytest.mark.parametrize("destination", [BASE, BASE + 0x100])
def test_realloc_prefix_maps_preallocation_bytes_including_in_place(destination):
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7)])])
        alloc = {"kind": "alloc", "pc": PATCH + 12, "addr": destination,
                 "size": 64, "object_id": 3, "generation": 2, "src": [], "dst": 18,
                 "old_addr": BASE, "preserved_size": 32}
        return patch, [alloc, _load(destination + 8, addr_regs=[18])]
    plan = _plan(_corpus(builder))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert plan["analysis_completeness"] == "complete"


def test_realloc_partial_prefix_and_tail_keep_distinct_dependencies():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 2, 0 if crash else 7), (16, 4, 8 if crash else 64)])])
        alloc = {"kind": "alloc", "pc": PATCH + 12, "addr": BASE + 0x100,
                 "size": 64, "object_id": 3, "generation": 2, "src": [18],
                 "old_addr": BASE, "preserved_size": 10}
        return patch, [_load(BASE + 16, dst=18), alloc, _load(BASE + 0x108, addr_regs=[])]
    plan = _plan(_corpus(builder))
    assert {(tuple(slot["offsets"]), slot["width"]) for slot in _scalars(plan)} == {((8,), 2), ((16,), 4)}


@pytest.mark.parametrize("event", [
    _unknown(regs=[True]), _unknown(mem=[{"addr": BASE, "size": 0}]),
    _unknown(mem=[{"addr": (1 << 64) - 1, "size": 2}]),
    _unknown(all_regs=1), _unknown(all_mem=None), _unknown(lifetime="false"),
    dict(_unknown(), reason=""), dict(_unknown(), reason="x" * 257),
    dict(_unknown(), regs="16"), dict(_unknown(), regs=[65536]),
    {"kind": "summary", "pc": PATCH, "dst": 16, "src": [], "mem": [False]},
    {"kind": "parallel_def", "pc": PATCH, "dst": [16, 16], "src": []},
    {"kind": "parallel_def", "pc": PATCH, "dst": [], "src": []},
    {"kind": "copy", "pc": PATCH, "src_addr": BASE, "dst_addr": BASE + 8,
     "size": 4, "size_regs": [False]},
    {"kind": "alloc", "pc": PATCH, "addr": BASE, "size": 8, "src": [],
     "object_id": 2, "generation": 1, "old_addr": BASE},
    {"kind": "alloc", "pc": PATCH, "addr": BASE, "size": 8, "src": [],
     "object_id": 2, "generation": 1, "old_addr": BASE, "preserved_size": 9},
])
def test_malformed_schema_two_effects_fail_closed(event):
    runs = _corpus()
    runs[0]["records"].insert(2, deepcopy(event))
    plan = _plan(runs)
    assert plan["analysis_status"] == "malformed_trace"
    assert plan["slots"] == []


def test_legacy_schema_and_unrecognized_event_kinds_are_never_ignored():
    for version in (1, 2.0, True, "2"):
        runs = _corpus()
        runs[0]["records"][0]["schema_version"] = version
        assert _plan(runs)["analysis_status"] == "unsupported_trace_schema"
    runs = _corpus()
    runs[0]["records"].insert(2, {"kind": "future_effect", "pc": PATCH})
    plan = _plan(runs)
    assert plan["analysis_status"] == "unsupported_event"
    assert plan["slots"] == []


def test_prepatch_unknown_object_lifetime_is_unresolved_not_availability():
    runs = _fault_inputs(_corpus(), regs=[], object_id=1, generation=1)
    for run in runs:
        run["records"][1]["regions"][0]["lifetime_known"] = False
    plan = _plan(runs)
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []
    assert plan["analysis_completeness"] == "partial"
    assert {entry["origin"] for entry in plan["unresolved_origins"]} == {"fault:object"}
    assert {entry["reason"] for entry in plan["unresolved_origins"]} == {"unknown_object_lifetime"}


@pytest.mark.parametrize("state", ["live", "freed"])
def test_uncertain_pointer_target_never_becomes_availability_separator(state):
    def builder(crash, perturb):
        first = _region(fields=[(8, 8, BASE + 0x100)], pointer_offsets=[8])
        leaf = _region(BASE + 0x100, object_id=2, site=0x403100,
                       state=state if crash else "live")
        if crash:
            leaf["lifetime_known"] = False
        return _patch([first, leaf]), [_load(size=8)]
    plan = _plan(_corpus(builder))
    assert not any(slot["availability_discriminating"] for slot in plan["slots"])
    assert not any(slot.get("offsets") == [8] for slot in plan["slots"])
    assert "unknown_object_lifetime" in _reasons(plan)


def test_prior_visit_uncertain_object_veto_preserves_independent_global_origin():
    def builder(crash, perturb):
        heap = _region(fields=[(8, 4, 0 if crash else 7)])
        global_ = _region(0x2000, kind="global", fields=[(4, 4, 0 if crash else 9)])
        return _patch([heap, global_]), [_load(0x2004, addr_regs=[]), _load(dst=18)]
    runs = _fault_inputs(_corpus(builder), regs=[16, 18])
    for run in runs:
        first = deepcopy(run["records"][1])
        run["records"][1]["hit_id"] = 1
        if run["outcome"] == "normal":
            first["regions"][0]["lifetime_known"] = False
        run["records"].insert(1, first)
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["kind"] == "global"
    assert scalar["rva"] == "0x2004"
    assert scalar["evidence_complete"] is True
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert "unknown_object_lifetime" in _reasons(plan)
    assert {entry["case_id"] for entry in plan["unresolved_origins"]} == {"normal"}
    assert {entry["hit_id"] for entry in plan["unresolved_origins"]} == {0}
    assert _plan(list(reversed(runs))) == plan


@pytest.mark.parametrize("size", [4096, 64 * 1024 * 1024])
def test_unrelated_mapping_lifetime_preserves_scalar_origin(size):
    runs = _corpus()
    for run in runs:
        run["records"].insert(2, _unknown(mem=[{"addr": 0x4000000, "size": size}], lifetime=True))
    plan = _plan(runs)
    assert plan["analysis_status"] == "ok"
    assert _scalars(plan)
    assert plan["unresolved_origins"] == []


def test_mapping_lifetime_only_rejects_intersecting_object_origin():
    other = BASE + 0x1000

    def builder(crash, perturb):
        fields = [(8, 4, 0 if crash else 7)]
        return _patch([_region(fields=fields), _region(other, fields=fields, object_id=2)]), [
            _load(addr_regs=()), _load(other + 8, dst=18, addr_regs=())]

    runs = _fault_inputs(_corpus(builder), regs=[16, 18])
    for run in runs:
        run["records"].insert(2, _unknown(mem=[{"addr": BASE, "size": 64}], lifetime=True))
    plan = _plan(runs)
    assert plan["analysis_status"] == "ok"
    assert _scalars(plan)
    assert {row["origin"] for row in plan["unresolved_origins"]} == {"fault:reg:16"}
    assert all(slot["evidence_complete"] for slot in plan["slots"])


@pytest.mark.parametrize("value", [0, 1, "false", None])
def test_lifetime_knowledge_requires_boolean(value):
    runs = _corpus()
    runs[0]["records"][1]["regions"][0]["lifetime_known"] = value
    plan = _plan(runs)
    assert plan["analysis_status"] == "malformed_trace"
    assert plan["slots"] == []


def test_unresolved_capacity_is_local_but_incomplete_snapshots_stay_excluded(monkeypatch):
    from binradar import observation_analysis as analysis
    runs = _fault_inputs(_corpus(), regs=[65000])
    monkeypatch.setattr(analysis, "_MAX_UNRESOLVED", 1)
    plan = _plan(runs)
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []
    assert plan["analysis_completeness"] == "partial"
    assert {"code": "unresolved_origin_capacity"} in plan["diagnostics"]
    monkeypatch.setattr(analysis, "_MAX_BYTES", 64)
    runs = _corpus()
    for run in runs:
        first = deepcopy(run["records"][1])
        run["records"][1]["hit_id"] = 1
        run["records"].insert(1, first)
    plan = _plan(runs)
    assert plan["analysis_status"] == "snapshot_capacity"
    assert plan["slots"] == []


def test_pointer_layout_differences_still_form_scalar_gpr_collisions():
    def builder(crash, perturb):
        base = BASE + (0x1000 if crash else 0x2000) + perturb * 0x100
        regs = [0] * 16
        regs[7] = base
        region = _region(base, fields=[(8, 4, 0 if crash else 7)], site=0xDEAD)
        return _patch([region], regs=regs), [_load(base + 8)]
    plan = _plan(_corpus(builder), allocator_returns=set())
    scalar, = _scalars(plan)
    assert scalar["root"] == {"kind": "reg", "reg": "rdi"}
    assert scalar["offsets"] == [8]
    assert scalar["separated_pair_count"] > 0
    assert plan["alloc_hooks"] == []


def test_root_relative_fields_need_not_name_one_canonical_object_across_cases():
    def builder(crash, perturb):
        regions = [_region(fields=[(8, 4, 0)]),
                   _region(BASE + 0x100, fields=[(8, 4, 9)], object_id=2)]
        pointer = BASE if crash else BASE + 0x100
        regs = [0] * 16
        regs[7] = pointer
        return _patch(regions, regs=regs), [_load(pointer + 8)]
    plan = _plan(_corpus(builder))
    scalar, = _scalars(plan)
    assert scalar["root"] == {"kind": "reg", "reg": "rdi"}
    assert scalar["offsets"] == [8]
    assert plan["alloc_hooks"] == []


def test_target_only_fault_memory_and_metadata_remain_candidates():
    runs = [run for run in _corpus() if run["outcome"] == "target_crash"]
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert scalar["slice_role"] == "direct_fault"
    assert scalar["separated_pair_count"] == 0
    assert any(slot["kind"] == "heap_meta" for slot in plan["slots"])
    assert plan["analysis_status"] == "ok"
    partial = _plan(_fault_inputs(deepcopy(runs), regs=[16, 65000]))
    assert partial["analysis_status"] == "ok"
    assert partial["analysis_completeness"] == "partial"
    assert _scalars(partial)

    # An immediate pointer fault has metadata ingredients even without loads.
    for run in runs:
        run["records"] = [*run["records"][:2], _fault(regs=[7]), run["records"][-1]]
    metadata = _plan(runs)
    assert metadata["slots"]
    assert all(slot["kind"] == "heap_meta" and slot["offsets"] == []
               for slot in metadata["slots"])


def test_scalar_gpr_only_fault_needs_no_duplicate_observation_slots():
    def builder(crash, perturb):
        regs = [0] * 16
        regs[0] = 0 if crash else 9
        return _patch([], regs=regs), []
    plan = _plan(_fault_inputs(_corpus(builder), regs=[0]))
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["analysis_completeness"] == "complete"
    assert plan["slots"] == []
    assert plan["alloc_hooks"] == []


def test_partial_empty_plan_retains_unresolved_origin_diagnostics():
    plan = _plan(_fault_inputs(_corpus(), regs=[65000]))
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["analysis_completeness"] == "partial"
    assert plan["slots"] == []
    assert {row["origin"] for row in plan["unresolved_origins"]} == {"fault:reg:65000"}
    assert {"code": "incomplete_dependencies"} in plan["diagnostics"]


@pytest.mark.parametrize("normal_values,expected", [([0, 1], False), ([2, 3], True)])
def test_population_separation_uses_case_values_not_differing_cross_pairs(normal_values, expected):
    runs = []
    for crash in (True, False):
        # Repeating a target state's hit cannot outweigh the normal case.
        values = [0, 0, 1] if crash else normal_values
        for perturb in (85, 170):
            records = [{"kind": "header", "schema_version": 2}]
            for hit, value in enumerate(values):
                regs = [0] * 16
                regs[7] = BASE
                regs[15] = 10 if crash else 20
                records.append(_patch([_region(fields=[(8, 4, value)])], regs=regs, hit=hit))
            if crash:
                records.extend([_load(), _fault()])
            records.append({"kind": "end", "status": "ok"})
            runs.append({"case_id": "crash" if crash else "normal",
                         "outcome": "target_crash" if crash else "normal",
                         "perturb": perturb, "records": records})
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert plan["analysis_status"] == "ok"
    assert scalar["offsets"] == [8]
    assert scalar["separated_pair_count"] == 0
    assert scalar["ranking_tier"] == (2 if expected else 3)
    assert bool(scalar["population_score"]) is expected


@pytest.mark.parametrize("root_kind", ["global", "heap"])
@pytest.mark.parametrize("tagged", [False, True])
def test_pointer_edges_beyond_two_kib_are_discovered(root_kind, tagged):
    def builder(crash, perturb):
        base = 0x2000 if root_kind == "global" else BASE
        leaf_base = BASE + 0x10000
        first = _region(base, size=4096, kind=root_kind, site=None,
                        fields=[(3072, 8, leaf_base)], pointer_offsets=[3072] if tagged else [])
        leaf = _region(leaf_base, fields=[(8, 4, 0 if crash else 7)], site=None, object_id=2)
        regs = [0] * 16
        if root_kind == "heap":
            regs[7] = base
        return _patch([first, leaf], regs=regs), [
            _load(base + 3072, size=8, dst=18, addr_regs=[]),
            _load(leaf_base + 8, addr_regs=[18])]
    plan = _plan(_corpus(builder), allocator_returns=set())
    scalar, = _scalars(plan)
    if root_kind == "global":
        assert scalar["root"] == {"kind": "global", "rva": "0x2c00"}
        assert scalar["offsets"] == [8]
    else:
        assert scalar["root"] == {"kind": "reg", "reg": "rdi"}
        assert scalar["offsets"] == [3072, 8]
    assert plan["alloc_hooks"] == []


def test_perturbation_instability_excludes_only_affected_slot():
    def builder(crash, perturb):
        unstable = 33 if crash and perturb == 170 else 0 if crash else 7
        patch = _patch([_region(fields=[(8, 4, unstable), (16, 4, 1 if crash else 9)],
                               initialized=False)])
        return patch, [_load(), _load(BASE + 16, dst=18)]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[16, 18]))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [16]
    assert plan["analysis_status"] == "ok"
    assert "malloc_perturbation_inconsistent" in _reasons(plan)
    assert any(row["code"] == "initialization_shadow_incomplete" for row in plan["diagnostics"])


@pytest.mark.parametrize("root_kind", ["reg", "global", "stack"])
def test_non_allocator_roots_require_no_allocator_site_hooks(root_kind):
    def builder(crash, perturb):
        leaf = _region(fields=[(8, 4, 0 if crash else 9)], site=0xDEAD)
        if root_kind == "reg":
            return _patch([leaf]), [_load()]
        regs = [0] * 16
        regs[4] = 0x800000
        base = 0x2000 if root_kind == "global" else regs[4]
        region = _region(base, kind=root_kind, fields=[(24, 8, BASE)], pointer_offsets=[24])
        return _patch([region, leaf], regs=regs), [_load(addr_regs=[])]
    plan = _plan(_corpus(builder), allocator_returns=set())
    scalar, = _scalars(plan)
    assert scalar["root"]["kind"] == root_kind
    assert plan["alloc_hooks"] == []


def test_allocator_roots_are_filtered_by_proved_return_pc_only():
    def builder(crash, perturb):
        return _patch([_region(fields=[(8, 4, 0 if crash else 7)])], regs=[0] * 16), [_load(addr_regs=[])]
    runs = _corpus(builder)
    unavailable = _plan(runs, allocator_returns={0x403000 - 5})
    assert unavailable["analysis_status"] == "no_additional_separating_slot"
    assert unavailable["slots"] == []
    assert unavailable["alloc_hooks"] == []
    available = _plan(runs, allocator_returns={0x403000})
    scalar, = _scalars(available)
    assert scalar["root"]["site_pc"] == "0x403000"
    assert available["alloc_hooks"] == [{"site_id": 0, "kind": "tracked_allocator", "ret_pc": "0x403000"}]


@pytest.mark.parametrize("limit", ["_MAX_CANDIDATES", "_MAX_SEARCH", "_MAX_UNRESOLVED"])
def test_bounded_discovery_keeps_useful_partial_candidates(monkeypatch, limit):
    from binradar import observation_analysis as analysis
    monkeypatch.setattr(analysis, limit, 1)
    regs = [16, 65000, 65001] if limit == "_MAX_UNRESOLVED" else [16]
    runs = _fault_inputs(_corpus(), regs=regs)
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    if limit != "_MAX_UNRESOLVED":
        assert plan["unresolved_origins"] == []
    code = {"_MAX_CANDIDATES": "candidate_capacity", "_MAX_SEARCH": "search_capacity",
            "_MAX_UNRESOLVED": "unresolved_origin_capacity"}[limit]
    assert any(row["code"] == code for row in plan["diagnostics"])


@pytest.mark.parametrize("offset,reachable", [(4088, True), (4089, False)])
def test_stack_pointer_root_requires_full_eight_bytes_inside_capture(offset, reachable):
    def builder(crash, perturb):
        regs = [0] * 16
        regs[4] = 0x800000
        stack = _region(regs[4] + offset, size=8, kind="stack",
                        fields=[(0, 8, BASE)], pointer_offsets=[0])
        leaf = _region(fields=[(8, 4, 0 if crash else 7)], site=None)
        return _patch([stack, leaf], regs=regs), [_load(addr_regs=[])]
    plan = _plan(_corpus(builder), allocator_returns=set())
    if reachable:
        scalar, = _scalars(plan)
        assert scalar["root"] == {"kind": "stack", "offset": offset}
    else:
        assert plan["analysis_status"] == "no_additional_separating_slot"
        assert plan["slots"] == []


def test_completed_normal_only_corpus_cannot_admit_empty_analysis():
    runs = [run for run in _corpus() if run["outcome"] == "normal"]
    plan = _plan(runs)
    assert plan["analysis_status"] == "missing_target_crash"
    assert plan["slots"] == []
    assert {"code": "missing_target_crash"} in plan["diagnostics"]


def test_perturbation_sensitive_direct_fault_global_has_empty_plan():
    def builder(crash, perturb):
        value = perturb if crash else 9
        global_ = _region(0x2000, kind="global", fields=[(8, 4, value)])
        return _patch([global_], regs=[0] * 16), [_load(0x2008, addr_regs=[])]
    plan = _plan(_corpus(builder))
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []
    assert "malloc_perturbation_inconsistent" in _reasons(plan)


def test_nonseparating_control_only_fields_do_not_fill_fallback_slots():
    def builder(crash, perturb):
        branch = {"kind": "branch", "pc": PATCH + 12, "src": [16], "taken": crash}
        return _patch([_region(fields=[(8, 4, 5)])]), [_load(), branch]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[]))
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []
    assert "non_separating_populations" in _reasons(plan)


def test_separating_payload_precedes_same_size_direct_fault_metadata():
    plan = _plan()
    scalar, = _scalars(plan)
    metadata = [slot for slot in plan["slots"] if slot.get("meta_op") == "obj_size"]
    assert metadata
    assert scalar["ranking_tier"] == 1
    assert all(slot["ranking_tier"] == 3 and slot["population_score"] == 0
               and scalar["id"] < slot["id"] for slot in metadata)


def test_dense_early_root_cannot_starve_later_direct_root(monkeypatch):
    from binradar import observation_analysis as analysis
    monkeypatch.setattr(analysis, "_MAX_SEARCH", 16)

    def builder(crash, perturb):
        leaf_base = BASE + 0x1000
        hub = _region(size=512, fields=[(i * 8, 8, BASE + i * 8) for i in range(32)], site=None)
        leaf = _region(leaf_base, fields=[(8, 4, 0 if crash else 9)], site=None, object_id=2)
        regs = [0] * 16
        regs[0], regs[15] = BASE, leaf_base
        return _patch([hub, leaf], regs=regs), [_load(leaf_base + 8, addr_regs=[15])]

    plan = _plan(_corpus(builder), allocator_returns=set())
    assert any(slot["root"] == {"kind": "reg", "reg": "r15"} and slot["offsets"] == [8]
               for slot in _scalars(plan))
    assert plan["analysis_status"] == "ok"
    assert plan["discovery_complete"] is False
    assert any(row["code"] == "search_capacity" for row in plan["diagnostics"])


def test_dense_duplicate_edges_share_short_paths_across_leaf_consumers(monkeypatch):
    from binradar import observation_analysis as analysis
    monkeypatch.setattr(analysis, "_MAX_SEARCH", 32)

    def builder(crash, perturb):
        leaf_base = BASE + 0x1000
        hub = _region(size=256, fields=[(i * 8, 8, leaf_base) for i in range(16)],
                      site=None, initialized=False)
        leaf = _region(leaf_base, fields=[(8, 4, 0 if crash else 9),
                                        (16, 4, 1 if crash else 7), (32, 8, BASE)],
                       site=None, object_id=2)
        return _patch([hub, leaf]), [_load(BASE, dst=18, size=8),
                                    _load(leaf_base + 8, addr_regs=[18]),
                                    _load(leaf_base + 16, dst=17, addr_regs=[18])]

    runs = _fault_inputs(_corpus(builder), regs=[16, 17])
    plan = _plan(runs, allocator_returns=set())
    assert {tuple(slot["offsets"]) for slot in _scalars(plan)} == {(0, 8), (0, 16)}
    assert plan["discovery_complete"] is True
    assert not any(row["code"] == "search_capacity" for row in plan["diagnostics"])
    warned = {tuple(row["candidate"]["offsets"]) for row in plan["diagnostics"]
              if row["code"] == "initialization_shadow_incomplete" and
              row["candidate"]["kind"] == "deref_chain"}
    assert {(0, 8), (0, 16)} <= warned
    assert plan == _plan(list(reversed(runs)), allocator_returns=set())
    assert plan == _plan(deepcopy(runs), allocator_returns=set())


def test_budget_expiry_keeps_certified_slots_and_runtime_admission(monkeypatch, tmp_path):
    from binradar import observation_analysis as analysis
    from binradar.observation_plan import load_observation_plan
    clock = [0.0]
    snapshots = []
    monkeypatch.setattr(analysis, "monotonic", lambda: clock[0])

    def checkpoint(plan):
        snapshots.append(deepcopy(plan))
        if plan["slots"]:
            clock[0] = 2.0

    plan = _plan(deadline=1.0, checkpoint=checkpoint)
    assert _scalars(plan)
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    assert {"code": "analysis_budget_exhausted"} in plan["diagnostics"]
    assert all(slot["evidence_complete"] for slot in plan["slots"])
    assert all(snapshot["analysis_completeness"] == "partial" and
               snapshot["discovery_complete"] is False for snapshot in snapshots)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    admitted, _ = load_observation_plan(path)
    assert admitted["slots"] == plan["slots"]


def test_expired_mid_vector_cannot_publish_that_candidate(monkeypatch):
    from binradar import observation_analysis as analysis
    clock = [0.0]
    expire_next = [False]
    evaluate = analysis._evaluate
    monkeypatch.setattr(analysis, "monotonic", lambda: clock[0])

    def checkpoint(plan):
        if plan["slots"]:
            expire_next[0] = True

    def expire_during_evaluation(visit, slot):
        result = evaluate(visit, slot)
        if expire_next[0]:
            clock[0] = 2.0
        return result

    monkeypatch.setattr(analysis, "_evaluate", expire_during_evaluation)
    plan = _plan(deadline=1.0, checkpoint=checkpoint)
    scalar, = _scalars(plan)
    assert scalar["root"] == {"kind": "reg", "reg": "rdi"}
    assert scalar["offsets"] == [8]
    assert all(slot["kind"] != "heap_meta" for slot in plan["slots"])
    assert plan["discovery_complete"] is False
    assert {"code": "analysis_budget_exhausted"} in plan["diagnostics"]


def test_zero_slot_budget_expiry_never_claims_complete_discovery(monkeypatch):
    from binradar import observation_analysis as analysis
    monkeypatch.setattr(analysis, "monotonic", lambda: 2.0)
    snapshots = []
    plan = _plan(deadline=1.0, checkpoint=lambda p: snapshots.append(deepcopy(p)))
    assert plan["slots"] == []
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    assert {"code": "analysis_budget_exhausted"} in plan["diagnostics"]
    assert snapshots[-1] == plan


@pytest.mark.parametrize("terminal", ["normal", "other_fault"])
def test_stability_only_replay_is_not_a_second_outcome_oracle(terminal):
    runs = [run for run in _corpus() if run["outcome"] == "target_crash"]
    replay = runs[1]
    replay.update(stability_only=True, outcome="normal")
    replay["records"].pop(-2)
    if terminal == "other_fault":
        replay["records"].insert(-1, dict(_fault(), pc=FAULT + 64, fault_kind="signal-6"))
    plan = _plan(runs)
    assert _scalars(plan)
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "complete"
    assert all(slot["ranking_tier"] == 3 and slot["population_score"] == 0 for slot in plan["slots"])
    assert not any(row["code"] in ("fault_reference_mismatch", "perturbation_outcome_mismatch")
                   for row in plan["diagnostics"])


@pytest.mark.parametrize("terminal", ["normal", "other_fault"])
def test_stability_only_replay_still_excludes_unstable_fields(terminal):
    def builder(crash, perturb):
        return _patch([_region(fields=[(8, 4, perturb if crash else 7),
                                       (16, 4, 1 if crash else 9)])]), [
            _load(), _load(BASE + 16, dst=18)]

    runs = _fault_inputs(_corpus(builder), regs=[16, 18])
    for run in runs:
        if run["perturb"] == 170:
            run["stability_only"] = True
            if run["outcome"] == "target_crash":
                run["outcome"] = "normal"
                run["records"].pop(-2)
                if terminal == "other_fault":
                    run["records"].insert(-1, dict(_fault(), pc=FAULT + 64, fault_kind="signal-11"))
    plan = _plan(runs)
    assert {tuple(slot["offsets"]) for slot in _scalars(plan)} == {(16,)}
    assert "malloc_perturbation_inconsistent" in _reasons(plan)
    assert plan["analysis_status"] == "ok"


def test_missing_stability_visits_retain_only_common_hit_evidence():
    runs = _corpus()
    for run in runs:
        run["records"][1]["hit_id"] = 1
        if run["perturb"] == 170:
            run["stability_only"] = True
            if run["outcome"] == "target_crash":
                run["outcome"] = "normal"
                run["records"].pop(-2)
        else:
            unmatched = deepcopy(run["records"][1])
            unmatched["hit_id"] = 0
            unmatched["regions"][0]["data"] = "ff" * 64
            run["records"].insert(1, unmatched)
    plan = _plan(runs)
    assert _scalars(plan)
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    assert {"code": "perturbation_visit_mismatch", "case_id": "crash"} in plan["diagnostics"]
    assert "malloc_perturbation_inconsistent" not in _reasons(plan)
    assert plan == _plan(list(reversed(runs)))


def test_stability_only_cannot_replace_primary_outcome_evidence():
    runs = _corpus()
    runs[0]["stability_only"] = True
    plan = _plan(runs)
    assert plan["slots"] == []
    assert plan["analysis_status"] == "malformed_run"


@pytest.mark.parametrize("unstable", [False, True])
def test_same_msb_stability_partner_preserves_actual_seed_and_value_checks(unstable):
    runs = _corpus()
    partner = runs[1]
    partner.update(perturb=51, stability_only=True)
    partner["records"].pop(-2)  # A completed noncrashing partner is not the oracle.
    if unstable:
        partner["records"][1]["regions"][0] = _region(fields=[(8, 4, 51)])
    plan = _plan(runs)
    assert plan["analysis_completeness"] == "partial" and plan["discovery_complete"] is False
    assert {"code": "perturb_dependent_reachability", "case_id": "crash", "perturb": 51} in plan["diagnostics"]
    if unstable:
        assert not _scalars(plan)
        assert "malloc_perturbation_inconsistent" in _reasons(plan)
    else:
        assert _scalars(plan) and all(slot["population_score"] > 0 for slot in _scalars(plan))
    assert plan == _plan(list(reversed(runs)))


@pytest.mark.parametrize("label", ["normal", "target_crash"])
@pytest.mark.parametrize("unstable", [False, True])
def test_normal_same_msb_partner_uses_primary_outcome_and_no_extra_population_vote(label, unstable):
    baseline = _plan()
    runs = _corpus()
    partner = runs[3]
    partner.update(perturb=51, stability_only=True, outcome=label)
    if label == "target_crash":
        partner["records"].insert(-1, _fault())
    if unstable:
        partner["records"][1]["regions"][0] = _region(fields=[(8, 4, 51)])
    plan = _plan(runs)
    assert plan["analysis_completeness"] == "partial" and not plan["discovery_complete"]
    assert {"code": "perturb_dependent_reachability", "case_id": "normal", "perturb": 51} in plan["diagnostics"]
    if unstable:
        assert not _scalars(plan) and "malloc_perturbation_inconsistent" in _reasons(plan)
    else:
        assert _scalars(plan) and plan["slots"] == baseline["slots"]
    assert plan == _plan(list(reversed(runs)))


def test_same_msb_partner_without_a_common_hit_cannot_certify_slots():
    runs = [run for run in _corpus() if run["outcome"] == "target_crash"]
    runs[1].update(perturb=51, stability_only=True)
    runs[1]["records"][1]["hit_id"] = 7
    runs[1]["records"].pop(-2)
    plan = _plan(runs)
    assert plan["analysis_status"] == "perturbation_visit_mismatch" and not plan["slots"]
    assert plan["analysis_completeness"] == "partial" and not plan["discovery_complete"]


@pytest.mark.parametrize("defect", ["primary", "not_stability", "third_seed", "missing_primary"])
def test_same_msb_partner_never_substitutes_for_primary_or_adds_an_extra_vote(defect):
    runs = [run for run in _corpus() if run["outcome"] == "target_crash"]
    partner = runs[1]
    partner.update(perturb=51, stability_only=True)
    partner["records"].pop(-2)
    if defect == "primary":
        runs[0].update(perturb=51, stability_only=True)
        runs.pop()
    elif defect == "not_stability":
        partner.pop("stability_only")
    elif defect == "third_seed":
        third = deepcopy(partner)
        third["perturb"] = 170
        runs.append(third)
    else:
        runs.pop(0)
    plan = _plan(runs)
    assert not plan["slots"]
    assert plan["analysis_status"] not in ("ok", "no_additional_separating_slot")


def _sample_runs(runs, *, hits=(0, 1, 2049), total=2050):
    for run in runs:
        records = run["records"]
        snapshots = []
        for hit in hits:
            patch = deepcopy(records[1])
            patch["hit_id"] = hit
            snapshots.append(patch)
        events = records[2:-1] if run["perturb"] == 85 else []
        run["records"] = [records[0], *snapshots, *events,
                          {"kind": "end", "status": "ok", "sampling": {
                              "total_visits": total, "retained_visits": len(hits)}}]
        if run["perturb"] == 170:
            run["stability_only"] = True
    return runs


def test_sampled_many_visits_keep_latest_fault_fields_and_actual_hit_ids(tmp_path):
    from binradar.observation_plan import load_observation_plan

    def builder(crash, perturb):
        return _patch([_region(fields=[(8, 4, 0 if crash else 9),
                                       (16, 4, 0 if crash else 9)])]), [_load(BASE + 16)]

    hits = (*range(8), *range(2042, 2050))
    runs = _sample_runs(_fault_inputs(_corpus(builder), regs=[16, 65000]), hits=hits)
    for run in runs:
        for patch in run["records"][1:len(hits)]:
            data = bytearray.fromhex(patch["regions"][0]["data"])
            data[16:20] = (7).to_bytes(4, "little")
            patch["regions"][0]["data"] = data.hex()
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [16]
    assert scalar["population_score"] > 0
    assert scalar["evidence_complete"] is True
    assert {row["hit_id"] for row in plan["unresolved_origins"]} == {2049}
    assert {row["perturb"] for row in plan["unresolved_origins"]} == {85}
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    sampling = [row for row in plan["diagnostics"] if row["code"] == "snapshot_sampling"]
    assert sampling == [{"code": "snapshot_sampling", "case_id": case, "perturb": perturb,
                         "total_visits": 2050, "retained_visits": 16}
                        for case in ("crash", "normal") for perturb in (85, 170)]
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    admitted, _ = load_observation_plan(path)
    assert admitted["slots"] == plan["slots"]
    assert plan == _plan(list(reversed(runs)))


@pytest.mark.parametrize("total", [2050, (1 << 64) - 1])
@pytest.mark.parametrize("prefix", [(), (3, 97)])
def test_sampled_byte_capacity_may_keep_only_sparse_tail_snapshots(total, prefix):
    plan = _plan(_sample_runs(_corpus(), hits=(*prefix, total - 1), total=total))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    assert all(row["total_visits"] == total and row["retained_visits"] == len(prefix) + 1
               for row in plan["diagnostics"] if row["code"] == "snapshot_sampling")


def _sampled_differing_tails():
    runs = _corpus()
    for run in runs:
        total = 2050 if run["perturb"] == 85 else 2051
        _sample_runs([run], hits=(0, 1, total - 1), total=total)
        for patch in run["records"][1:3]:
            data = bytearray.fromhex(patch["regions"][0]["data"])
            data[8:12] = (7).to_bytes(4, "little")
            patch["regions"][0]["data"] = data.hex()
    return runs


@pytest.mark.parametrize("sampled_stability", [False, True])
def test_sampled_unmatched_fault_tail_discovers_paths_without_value_votes(sampled_stability):
    runs = _sampled_differing_tails()
    if not sampled_stability:
        for run in runs:
            if run["perturb"] == 170:
                del run["records"][-1]["sampling"]
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    # Only the unmatched tails separate; they must not become population votes
    # or be compared against a different iteration in the stability replay.
    assert scalar["ranking_tier"] == 3
    assert scalar["population_score"] == scalar["separated_pair_count"] == 0
    assert scalar["availability_discriminating"] is False
    assert scalar["evidence_complete"] is True
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    assert {"code": "unpaired_fault_discovery", "case_id": "crash", "perturb": 85,
            "hit_id": 2049} in plan["diagnostics"]
    assert plan == _plan(list(reversed(runs)))


@pytest.mark.parametrize("defect,reason", [
    ("unstable", "malloc_perturbation_inconsistent"),
    ("unavailable", "unavailable_all_visits"),
])
def test_sampled_unmatched_fault_still_requires_actual_common_hit_values(defect, reason):
    runs = _sampled_differing_tails()
    for run in runs:
        for patch in run["records"][1:3]:
            region = patch["regions"][0]
            if defect == "unavailable":
                region.update(size=8, data=region["data"][:16], init="ff")
            elif run["perturb"] == 170:
                data = bytearray.fromhex(region["data"])
                data[8:12] = (33).to_bytes(4, "little")
                region["data"] = data.hex()
    plan = _plan(runs)
    assert _scalars(plan) == []
    assert reason in _reasons(plan)
    assert {"code": "unpaired_fault_discovery", "case_id": "crash", "perturb": 85,
            "hit_id": 2049} in plan["diagnostics"]


def test_sampled_runs_without_common_hits_cannot_invent_stability_evidence():
    runs = _corpus()
    for run in runs:
        total = 2050 if run["perturb"] == 85 else 2051
        _sample_runs([run], hits=(total - 1,), total=total)
    plan = _plan(runs)
    assert plan["slots"] == []
    assert plan["analysis_status"] == "perturbation_visit_mismatch"
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False


def test_sampled_perturbation_checks_values_at_retained_final_hit():
    runs = _sample_runs(_corpus())
    replay = runs[1]
    region = replay["records"][3]["regions"][0]
    data = bytearray.fromhex(region["data"])
    data[8:12] = (33).to_bytes(4, "little")
    region["data"] = data.hex()
    plan = _plan(runs)
    assert _scalars(plan) == []
    assert "malloc_perturbation_inconsistent" in _reasons(plan)
    assert plan["analysis_completeness"] == "partial"


@pytest.mark.parametrize("field,value", [
    ("sampling", None), ("sampling", []), ("sampling", {}),
    ("sampling", {"total_visits": 2050}),
    ("sampling", {"retained_visits": 3}),
    ("total_visits", True), ("total_visits", 2050.0),
    ("total_visits", "2050"), ("total_visits", 0),
    ("total_visits", -1), ("total_visits", 1 << 64),
    ("total_visits", 2), ("total_visits", 3),
    ("retained_visits", True), ("retained_visits", 3.0),
    ("retained_visits", "3"), ("retained_visits", 0),
    ("retained_visits", -1), ("retained_visits", 1 << 64),
    ("retained_visits", 2), ("retained_visits", 4),
    ("retained_visits", 2050), ("retained_visits", 2051),
    ("hit_id", 2050), ("hit_id", 2048),
])
def test_malformed_sampling_excludes_affected_case_only(field, value):
    runs = _corpus()
    malformed = _sample_runs(deepcopy(runs[:2]))
    for run in malformed:
        run["case_id"] = "malformed"
    replay = malformed[1]
    if field == "sampling":
        replay["records"][-1]["sampling"] = value
    elif field == "hit_id":
        replay["records"][3]["hit_id"] = value
    else:
        replay["records"][-1]["sampling"][field] = value
    plan = _plan(runs + malformed, require_stability=True)
    assert plan["analysis_status"] == "ok"
    assert plan["slots"] == _plan(runs)["slots"]
    assert {"code": "malformed_trace", "case_id": "malformed"} in plan["diagnostics"]
    assert plan["discovery_complete"] is False
    # A preceding successful sampled seed must not replace the actual failure
    # reason with snapshot_sampling when this is the only target case.
    rejected = _plan(malformed, require_stability=True)
    assert rejected["analysis_status"] == "malformed_trace"
    assert rejected["slots"] == []


def test_direct_globals_do_not_spend_pointer_search_capacity(monkeypatch):
    from binradar import observation_analysis as analysis
    monkeypatch.setattr(analysis, "_MAX_SEARCH", 0)

    def builder(crash, perturb):
        region = _region(0x2000, kind="global", fields=[(8, 4, 0 if crash else 9)])
        return _patch([region], regs=[0] * 16), [_load(0x2008, addr_regs=[])]

    plan = _plan(_corpus(builder))
    scalar, = plan["slots"]
    assert scalar["kind"] == "global"
    assert scalar["rva"] == "0x2008"
    assert plan["discovery_complete"] is True
    assert not any(row["code"] == "search_capacity" for row in plan["diagnostics"])


@pytest.mark.parametrize("source", ["target", "root", "edge"])
def test_got_ranges_exclude_values_roots_and_intermediate_edges(source):
    def builder(crash, perturb):
        bias = 0x4000000 if perturb == 85 else 0x5000000
        global_base = bias + 0x2000
        leaf = _region(BASE + 0x1000, fields=[(8, 4, 0 if crash else 9)], site=None, object_id=2)
        regs = [0] * 16
        if source == "target":
            global_ = _region(global_base, kind="global", fields=[(8, 4, 0 if crash else 9),
                                                                 (24, 4, 1 if crash else 7)])
            events = [_load(global_base + 8, addr_regs=[]),
                      _load(global_base + 24, dst=18, addr_regs=[])]
            regions = [global_]
        else:
            global_ = _region(global_base, kind="global", fields=[(8, 8, leaf["base"])],
                              pointer_offsets=[8])
            regions = [global_, leaf]
            events = [_load(leaf["base"] + 8, addr_regs=[])]
            if source == "edge":
                regions.append(_region(fields=[(0, 8, global_base)], site=None, object_id=3))
                regs[7] = BASE
        return _patch(regions, regs=regs, bias=bias), events

    runs = _corpus(builder)
    for run in runs:
        run["records"][0]["excluded_global_ranges"] = [[0x2008, 0x2010]]
    if source == "target":
        _fault_inputs(runs, regs=[16, 18])
    plan = _plan(runs, allocator_returns=set())
    if source == "target":
        scalar, = plan["slots"]
        assert scalar["kind"] == "global"
        assert scalar["rva"] == "0x2018"
    else:
        assert plan["slots"] == []
        assert any(row["code"] == "unreachable_from_patch_roots" for row in plan["diagnostics"])


@pytest.mark.parametrize("kind,offset,allowed", [
    ("heap", -65, False), ("heap", -64, True), ("heap", 4096, True), ("heap", 4097, False),
    ("stack", -1, False), ("stack", 0, True), ("stack", 4088, True),
])
def test_scalar_target_offsets_respect_heap_and_stack_bounds(kind, offset, allowed):
    def builder(crash, perturb):
        target = BASE + max(offset, 0)
        region = _region(size=8192 if kind == "heap" else 4096, kind=kind, site=None,
                         fields=[(target - BASE, 4, 0 if crash else 9)])
        regs = [0] * 16
        regs[7] = target - offset
        return _patch([region], regs=regs), [_load(target, addr_regs=[])]

    plan = _plan(_corpus(builder), allocator_returns=set())
    assert bool(_scalars(plan)) is allowed
    if allowed:
        scalar, = _scalars(plan)
        assert scalar["root"] == {"kind": "reg", "reg": "rdi"}
        assert scalar["offsets"] == [offset]


@pytest.mark.parametrize("kind,offset,allowed", [
    ("heap", -65, False), ("heap", -64, True), ("heap", 4096, True), ("heap", 4097, False),
    ("global", -1, False), ("global", 0, True), ("global", 4096, True),
    ("global", 4097, False), ("stack", -1, False), ("stack", 0, True),
])
def test_intermediate_pointer_offsets_use_source_region_bounds(kind, offset, allowed):
    def builder(crash, perturb):
        cell = BASE + max(offset, 0)
        leaf_base = BASE + 0x10000
        first = _region(size=8192 if kind != "stack" else 4096, kind=kind, site=None,
                        fields=[(cell - BASE, 8, leaf_base)], pointer_offsets=[cell - BASE])
        leaf = _region(leaf_base, fields=[(8, 4, 0 if crash else 9)], site=None, object_id=2)
        regs = [0] * 16
        regs[7] = cell - offset
        return _patch([first, leaf], regs=regs), [_load(leaf_base + 8, addr_regs=[])]

    plan = _plan(_corpus(builder), allocator_returns=set())
    scalars = _scalars(plan)
    if kind == "global":
        # Its shorter global root wins even when the register route is valid.
        scalar, = scalars
        assert scalar["root"]["kind"] == "global"
        assert scalar["offsets"] == [8]
        candidates = scalars + [entry["candidate"] for entry in plan["rejected_candidates"]]
        assert any(slot["kind"] == "deref_chain" and
                   slot["root"] == {"kind": "reg", "reg": "rdi"} and
                   slot["offsets"] == [offset, 8] for slot in candidates) is allowed
    elif allowed:
        scalar, = scalars
        assert scalar["root"] == {"kind": "reg", "reg": "rdi"}
        assert scalar["offsets"] == [offset, 8]
    else:
        assert scalars == []


def test_direct_fault_admission_precedes_earlier_case_control_noise(monkeypatch):
    from binradar import observation_analysis as analysis
    monkeypatch.setattr(analysis, "_MAX_CANDIDATES", 1)
    runs = []
    for case in ("a_control", "z_direct", "normal"):
        crash = case != "normal"
        for perturb in (85, 170):
            patch = _patch([_region(0x2000, kind="global", fields=[(8, 4, 0 if crash else 9),
                                                                   (24, 4, 1 if crash else 7)])],
                           regs=[0] * 16)
            if case == "z_direct":
                events = [_load(0x2018, addr_regs=[])]
            else:
                events = [_load(0x2008, addr_regs=[]),
                          {"kind": "branch", "pc": PATCH + 12, "src": [16], "taken": crash}]
            if crash:
                events.append(_fault(regs=[16] if case == "z_direct" else []))
            runs.append(_run(case, "target_crash" if crash else "normal", perturb, patch, events))
    plan = _plan(runs)
    scalar, = plan["slots"]
    assert scalar["rva"] == "0x2018"
    assert scalar["slice_role"] == "direct_fault"
    assert {"code": "candidate_capacity"} in plan["diagnostics"]
    assert plan == _plan(list(reversed(runs)))


@pytest.mark.parametrize("reg,reason", [
    (527, "undefined_scratch_dependency"), (528, "unobservable_non_gpr_live_in"),
    (1000, "unobservable_non_gpr_live_in"), (1404, "undefined_saved_argument_dependency"),
    (65000, "undefined_saved_argument_dependency"),
])
def test_architectural_and_saved_liveins_are_origin_scoped(reg, reason):
    plan = _plan(_fault_inputs(_corpus(), regs=[16, reg]))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert {row["reason"] for row in plan["unresolved_origins"]} == {reason}
    assert {row["origin"] for row in plan["unresolved_origins"]} == {"fault:reg:%d" % reg}
    assert plan["analysis_completeness"] == "partial"


@pytest.mark.parametrize("proof", ["fixed", "unproven", "missing", "different", "non_gpr", "stability_missing"])
def test_fixed_architectural_livein_requires_consistent_whole_slot_proof(proof):
    runs = _fault_inputs(_corpus(), regs=[16, 600])
    for run in runs:
        run["records"][0]["architecture"] = {
            "scratch_base": 16, "hidden_base": 528, "saved_base": 1404, "saved_limit": 65536}
        run["records"][1]["architectural_live_ins"] = [
            {"reg": 600, "kind": "fixed", "value": 0, "proof": "x86_64_flat_segment_base"}]
    if proof == "unproven":
        del runs[-1]["records"][1]["architectural_live_ins"][0]["proof"]
    elif proof == "missing":
        del runs[-1]["records"][1]["architectural_live_ins"]
    elif proof == "different":
        runs[-1]["records"][1]["architectural_live_ins"][0]["value"] = 1
    elif proof == "non_gpr":
        runs[-1]["records"][1]["architectural_live_ins"][0]["kind"] = "non_gpr"
    elif proof == "stability_missing":
        for run in runs:
            if run["perturb"] == 170:
                run["stability_only"] = True
                del run["records"][1]["architectural_live_ins"]
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert bool(plan["unresolved_origins"]) is (proof != "fixed")
    if proof != "fixed":
        assert {row["reason"] for row in plan["unresolved_origins"]} == {"unobservable_non_gpr_live_in"}


def test_hidden_livein_invalidates_shared_origin_not_independent_fault_input():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 9), (16, 4, 1 if crash else 7)])])
        return patch, [_load(), {"kind": "def", "pc": PATCH + 12, "dst": 18, "src": [16, 528]},
                       _load(BASE + 16, dst=20)]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[18, 20]))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [16]
    assert {row["origin"] for row in plan["unresolved_origins"]} == {"fault:reg:18"}
    assert {row["reason"] for row in plan["unresolved_origins"]} == {"unobservable_non_gpr_live_in"}


def test_saved_argument_definition_resolves_before_architectural_livein_classification():
    runs = _fault_inputs(_corpus(), regs=[1404])
    for run in runs:
        run["records"].insert(3, {"kind": "def", "pc": PATCH + 12, "dst": 1404, "src": [16]})
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert plan["unresolved_origins"] == []


@pytest.mark.parametrize("interior", [0, 8])
def test_heap_metadata_aliases_share_object_ops_but_preserve_remaining_offset(interior):
    def builder(crash, perturb):
        regs = [0] * 16
        regs[7], regs[6] = BASE, BASE + interior
        return _patch([_region(site=None)], regs=regs), []
    # Offline identity rules do not certify these site-less synthetic objects
    # for runtime; the separate visibility regressions supply that boundary.
    plan = _plan(_fault_inputs(_corpus(builder), regs=[6, 7]))
    metadata = plan["slots"]
    assert all(slot["kind"] == "heap_meta" for slot in metadata)
    assert sum(slot["meta_op"] == "obj_size" for slot in metadata) == 1
    assert sum(slot["meta_op"] == "is_live" for slot in metadata) == 1
    remaining = [slot for slot in metadata if slot["meta_op"] == "obj_remaining"]
    assert len(remaining) == (2 if interior else 1)
    assert {slot["root"]["reg"] for slot in remaining} == ({"rsi", "rdi"} if interior else {"rdi"})


def test_heap_metadata_alias_dedup_checks_object_identity_at_every_visit():
    def builder(crash, perturb):
        regs = [0] * 16
        regs[6] = regs[7] = BASE
        return _patch([_region(site=None), _region(BASE + 0x1000, site=None, object_id=2)], regs=regs), []
    runs = _fault_inputs(_corpus(builder), regs=[6, 7])
    for run in runs:
        first = deepcopy(run["records"][1])
        run["records"][1]["hit_id"] = 1
        first["regs"][6] = BASE + 0x1000
        run["records"].insert(1, first)
    plan = _plan(runs)
    sizes = [slot for slot in plan["slots"] if slot.get("meta_op") == "obj_size"]
    assert {slot["root"]["reg"] for slot in sizes} == {"rsi", "rdi"}
    assert plan == _plan(list(reversed(runs)))


def test_freed_metadata_aliases_preserve_distinct_object_evidence():
    def builder(crash, perturb):
        regs = [0] * 16
        regs[7], regs[6] = BASE, BASE + 0x1000 if crash else BASE
        regions = [_region(site=None, state="freed" if crash else "live"),
                   _region(BASE + 0x1000, site=None, object_id=2, state="freed")]
        return _patch(regions, regs=regs), []
    plan = _plan(_fault_inputs(_corpus(builder), regs=[6, 7]))
    sizes = [slot for slot in plan["slots"] if slot.get("meta_op") == "obj_size"]
    assert {slot["root"]["reg"] for slot in sizes} == {"rsi", "rdi"}
    assert all(slot["availability_discriminating"] for slot in sizes)


def test_heap_metadata_distinct_null_and_freed_status_vectors_are_not_aliases():
    def builder(crash, perturb):
        regs = [0] * 16
        regs[6] = regs[7] = BASE
        return _patch([_region(site=None), _region(BASE + 0x1000, site=None, object_id=2,
                                                state="freed")], regs=regs), []
    runs = _fault_inputs(_corpus(builder), regs=[6, 7])
    for run in runs:
        first = deepcopy(run["records"][1])
        run["records"][1]["hit_id"] = 1
        if run["outcome"] == "target_crash":
            first["regs"][7] = 0
            first["regs"][6] = BASE + 0x1000
        run["records"].insert(1, first)
    plan = _plan(runs)
    sizes = [slot for slot in plan["slots"] if slot.get("meta_op") == "obj_size"]
    assert {slot["root"]["reg"] for slot in sizes} == {"rsi", "rdi"}
    assert all(slot["availability_discriminating"] for slot in sizes)


def test_constant_tier_three_liveness_does_not_compete_with_stronger_payload():
    plan = _plan()
    assert any(slot["ranking_tier"] < 3 for slot in _scalars(plan))
    assert not any(slot.get("meta_op") == "is_live" for slot in plan["slots"])
    assert "constant_liveness_redundant" in _reasons(plan)


@pytest.mark.parametrize("mixed", [False, True])
def test_external_file_state_origin_is_not_mislabeled_as_syscall_bytes(mixed):
    runs = _fault_inputs(_corpus(), regs=[0, 16] if mixed else [0])
    for run in runs:
        run["records"].insert(2, {"kind": "external_input", "pc": PATCH + 4,
                                   "dst": 0, "source": "post_patch_io_state"})
    plan = _plan(runs)
    assert {"code": "ORIGIN_POST_PATCH_IO_STATE"} in plan["diagnostics"]
    assert {"code": "ORIGIN_POST_PATCH_SYSCALL"} not in plan["diagnostics"]
    assert bool(_scalars(plan)) is mixed
    if not mixed:
        assert plan["unobservable_reason"] == "post-patch-io-state"


@pytest.mark.parametrize("metadata", [
    {"excluded_global_ranges": [[0x2010, 0x2000]]},
    {"excluded_global_ranges": [[0x2000, True]]},
    {"excluded_global_ranges": ["0x2000"]},
    {"architecture": {"scratch_base": 16, "hidden_base": 527, "saved_base": 1404, "saved_limit": 65536}},
    {"architecture": {"scratch_base": 16, "hidden_base": 528, "saved_base": 528, "saved_limit": 65536}},
])
def test_malformed_architecture_and_global_exclusion_metadata_fail_closed(metadata):
    runs = _corpus()
    runs[0]["records"][0].update(metadata)
    plan = _plan(runs)
    assert plan["slots"] == []
    assert plan["analysis_status"] == "malformed_trace"


@pytest.mark.parametrize("live_ins", [
    [{"reg": 16, "kind": "fixed", "value": 0}],
    [{"reg": 600, "kind": "fixed", "value": True}],
    [{"reg": 600, "kind": "constant", "value": 0}],
    [{"reg": 600, "kind": "fixed", "value": 0}, {"reg": 600, "kind": "non_gpr"}],
])
def test_malformed_architectural_proofs_cannot_certify_origin(live_ins):
    runs = _corpus()
    runs[0]["records"][1]["architectural_live_ins"] = live_ins
    plan = _plan(runs)
    assert plan["slots"] == []
    assert plan["analysis_status"] == "malformed_trace"


@pytest.mark.parametrize("source,dst", [("syscall", 0), (False, 0), ("post_patch_io_state", True)])
def test_malformed_external_state_origin_is_not_admitted(source, dst):
    runs = _corpus()
    runs[0]["records"].insert(2, {"kind": "external_input", "pc": PATCH + 4,
                                  "dst": dst, "source": source})
    plan = _plan(runs)
    assert plan["slots"] == []
    assert plan["analysis_status"] == "malformed_trace"


def test_heap_negative_offset_cannot_be_borrowed_by_normal_stack_target():
    def builder(crash, perturb):
        regs = [0] * 16
        regs[7] = BASE + 8
        return _patch([_region(kind="heap" if crash else "stack", site=None,
                               fields=[(0, 4, 0 if crash else 9)])], regs=regs), [
                                   _load(BASE, addr_regs=[])]
    plan = _plan(_corpus(builder), allocator_returns=set())
    assert _scalars(plan) == []
    assert "offset_out_of_bounds" in _reasons(plan)


def test_later_slice_budget_expiry_preserves_prior_direct_checkpoint(monkeypatch):
    from binradar import observation_analysis as analysis
    original = analysis._slice

    def expire_later(visit, *args):
        if visit.case == "z_later":
            raise analysis._BudgetExpired
        return original(visit, *args)

    runs = _corpus()
    extra = deepcopy(runs[:2])
    for run in extra:
        run["case_id"] = "z_later"
    monkeypatch.setattr(analysis, "_slice", expire_later)
    checkpoints = []
    plan = _plan(runs + extra, checkpoint=lambda value: checkpoints.append(deepcopy(value)))
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert any(_scalars(checkpoint) for checkpoint in checkpoints)
    assert {"code": "analysis_budget_exhausted"} in plan["diagnostics"]
    assert plan["discovery_complete"] is False


@pytest.mark.parametrize("sampling", ["none", "matched", "unmatched"])
def test_lazy_trace_loaders_preserve_complete_and_sampled_analysis(sampling):
    if sampling == "unmatched":
        runs = _sampled_differing_tails()
    elif sampling == "matched":
        runs = _sample_runs(_corpus())
    else:
        runs = _corpus()
    expected = _plan(runs)
    lazy = []
    calls = {}
    for run in runs:
        metadata = {key: value for key, value in run.items() if key != "records"}
        encoded = json.dumps(run["records"])
        key = run["case_id"], run["perturb"]

        def load(encoded=encoded, key=key):
            calls[key] = calls.get(key, 0) + 1
            return json.loads(encoded)

        lazy.append(dict(metadata, records_loader=load))
    assert _plan(lazy) == expected
    for run in runs:
        key = run["case_id"], run["perturb"]
        assert 1 <= calls[key] <= 2
        if run["outcome"] == "normal" or run.get("stability_only", False):
            assert calls[key] == 1
        elif run["perturb"] == 85:
            assert calls[key] == 2


def test_lazy_normal_branch_summaries_preserve_early_divergence():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 9)])])
        branches = [{"kind": "branch", "pc": PATCH + 12 + index, "src": [16] if index == 0 else [],
                     "taken": crash if index == 0 else True} for index in range(20)]
        return patch, [_load(), *branches]
    runs = _fault_inputs(_corpus(builder), regs=[])
    expected = _plan(runs)
    lazy = []
    for run in runs:
        encoded = json.dumps(run["records"])
        lazy.append({**{key: value for key, value in run.items() if key != "records"},
                     "records_loader": lambda encoded=encoded: json.loads(encoded)})
    assert _scalars(expected)
    assert _plan(lazy) == expected


def test_lazy_raw_operations_are_released_before_loading_next_trace():
    import weakref

    class Record(dict):
        __slots__ = ("__weakref__",)

    operations = []
    lazy = []
    for run in _corpus():
        encoded = json.dumps(run["records"])

        def load(encoded=encoded):
            assert all(reference() is None for reference in operations)
            records = json.loads(encoded, object_hook=Record)
            operations.extend(weakref.ref(row) for row in records if row.get("kind") == "load")
            return records

        lazy.append({**{key: value for key, value in run.items() if key != "records"},
                     "records_loader": load})
    plan = _plan(lazy)
    assert _scalars(plan)
    assert all(reference() is None for reference in operations)


@pytest.mark.parametrize("failure_call", [1, 2])
def test_lazy_identity_failure_is_fatal_during_admission_and_slice_reload(failure_call):
    class IdentityFailure(ValueError):
        pass

    runs = _corpus()
    encoded = json.dumps(runs[0].pop("records"))
    calls = 0

    def load():
        nonlocal calls
        calls += 1
        if calls == failure_call:
            raise IdentityFailure("capture identity changed")
        return json.loads(encoded)

    runs[0]["records_loader"] = load
    with pytest.raises(IdentityFailure, match="capture identity changed"):
        _plan(runs)


def _global_span_corpus(count=12, *, initialized=True):
    def builder(crash, perturb):
        region = _region(0x2000, size=count * 8, kind="global", initialized=initialized,
                         fields=[(i * 8, 8, i if crash else i + 100) for i in range(count)])
        return _patch([region], regs=[0] * 16), []
    return _fault_inputs(_corpus(builder), regs=[], mem=[{"addr": 0x2000, "size": count * 8}])


def test_expensive_synchronous_checkpoint_does_not_trigger_publish_storm(monkeypatch):
    from binradar import observation_analysis as analysis
    clock = [0.0]
    evaluate = analysis._evaluate
    snapshots = []
    monkeypatch.setattr(analysis, "monotonic", lambda: clock[0])

    def timed_evaluate(visit, slot):
        clock[0] += 0.01
        return evaluate(visit, slot)

    def slow_checkpoint(plan):
        snapshots.append(deepcopy(plan))
        clock[0] += 5.0

    monkeypatch.setattr(analysis, "_evaluate", timed_evaluate)
    plan = _plan(_global_span_corpus(), checkpoint=slow_checkpoint, deadline=20.0)
    assert len(snapshots) == 2  # First useful evidence and final completion.
    assert snapshots[-1] == plan
    assert len(plan["slots"]) == 12
    assert plan["discovery_complete"] is True


def test_canonical_aliases_do_not_republish_unchanged_selected_evidence(monkeypatch):
    from binradar import observation_analysis as analysis
    clock = [0.0]
    evaluate = analysis._evaluate
    snapshots = []
    monkeypatch.setattr(analysis, "monotonic", lambda: clock[0])

    def timed_evaluate(visit, slot):
        clock[0] += 1.0
        return evaluate(visit, slot)

    monkeypatch.setattr(analysis, "_evaluate", timed_evaluate)
    plan = _plan(checkpoint=lambda value: snapshots.append(deepcopy(value)))
    intermediate = [json.dumps({key: snapshot[key] for key in
                                ("slots", "cooccurrence_groups", "diagnostics")}, sort_keys=True)
                    for snapshot in snapshots if not snapshot["discovery_complete"]]
    assert len(intermediate) > 1
    assert len(intermediate) == len(set(intermediate))
    assert _scalars(plan)
    assert "canonical_duplicate" in _reasons(plan)
    assert plan["discovery_complete"] is True


def test_checkpoints_wait_two_seconds_of_analysis_after_completed_callback(monkeypatch):
    from binradar import observation_analysis as analysis
    clock = [0.0]
    evaluate = analysis._evaluate
    publications = []
    monkeypatch.setattr(analysis, "monotonic", lambda: clock[0])

    def timed_evaluate(visit, slot):
        clock[0] += 0.3
        return evaluate(visit, slot)

    def checkpoint(plan):
        publications.append((clock[0], len(plan["slots"]), plan["discovery_complete"]))
        clock[0] += 4.0

    monkeypatch.setattr(analysis, "_evaluate", timed_evaluate)
    plan = _plan(_global_span_corpus(), checkpoint=checkpoint)
    intermediate = [time for time, _, complete in publications if not complete]
    assert len(intermediate) > 1
    assert all(later - earlier >= 6.0 for earlier, later in zip(intermediate, intermediate[1:]))
    assert plan["discovery_complete"] is True
    assert len(plan["slots"]) == 12


def test_initialization_diagnostics_bound_details_and_count_unique_candidates(monkeypatch):
    from binradar import observation_analysis as analysis
    monkeypatch.setattr(analysis, "_MAX_SHADOW_DIAGNOSTICS", 3)
    snapshots = []
    plan = _plan(_global_span_corpus(initialized=False),
                 checkpoint=lambda value: snapshots.append(deepcopy(value)))
    details = [row for row in plan["diagnostics"] if row["code"] == "initialization_shadow_incomplete"]
    summary, = [row for row in plan["diagnostics"]
                if row["code"] == "initialization_shadow_incomplete_summary"]
    assert len(details) == len({json.dumps(row["candidate"], sort_keys=True) for row in details}) == 3
    assert all(row["visit_count"] == 4 for row in details)
    assert summary == {"code": "initialization_shadow_incomplete_summary", "candidate_count": 12,
                       "visit_count": 48, "detail_count": 3, "omitted_candidate_count": 9}
    assert len(plan["slots"]) == 12
    assert plan["analysis_completeness"] == "complete"
    assert plan == _plan(list(reversed(_global_span_corpus(initialized=False))))


def test_candidate_capacity_stops_path_generation_with_useful_partial_slots(monkeypatch):
    from binradar import observation_analysis as analysis
    paths = analysis._paths
    generated = []
    monkeypatch.setattr(analysis, "_MAX_CANDIDATES", 3)

    def bounded_paths(*args, **kwargs):
        for slot in paths(*args, **kwargs):
            generated.append(slot)
            assert len(generated) <= 3, "candidate capacity must stop path generation"
            yield slot

    monkeypatch.setattr(analysis, "_paths", bounded_paths)
    plan = _plan(_global_span_corpus())
    assert {slot["rva"] for slot in plan["slots"]} == {"0x2000", "0x2008", "0x2010"}
    assert plan["analysis_status"] == "ok"
    assert plan["discovery_complete"] is False
    assert plan["diagnostics"].count({"code": "candidate_capacity"}) == 1


def test_repeated_metadata_targets_share_discovery_without_losing_consumers(monkeypatch):
    from binradar import observation_analysis as analysis
    paths = analysis._paths
    metadata_requests = set()

    def builder(crash, perturb):
        return _patch([_region(size=128, fields=[(i * 8, 8, i if crash else i + 100)
                                               for i in range(12)])]), []

    def deduplicated_paths(visit, target, *args, **kwargs):
        if kwargs.get("metadata"):
            key = visit.case, visit.perturb, visit.hit, id(visit.region(target))
            assert key not in metadata_requests, "repeated object metadata must share path discovery"
            metadata_requests.add(key)
        yield from paths(visit, target, *args, **kwargs)

    monkeypatch.setattr(analysis, "_paths", deduplicated_paths)
    runs = _fault_inputs(_corpus(builder), regs=[7],
                         mem=[{"addr": BASE + i * 8, "size": 8} for i in range(12)],
                         object_id=1, generation=1)
    plan = _plan(runs)
    assert {tuple(slot["offsets"]) for slot in _scalars(plan)} == {(i * 8,) for i in range(12)}
    assert sum(slot.get("meta_op") == "obj_size" for slot in plan["slots"]) == 1
    assert any(set(group) == {slot["id"] for slot in plan["slots"]}
               for group in plan["cooccurrence_groups"])
    assert plan["discovery_complete"] is True


def _interior_remaining_corpus(strength="equal"):
    def builder(crash, perturb):
        leaf_base = BASE + 0x1000
        hub = _region(size=64, site=None,
                      fields=[(i * 8, 8, leaf_base + i * 8) for i in range(3)],
                      pointer_offsets=[0, 8, 16])
        value = 9 if not crash and strength == "weaker_score" else 0
        leaf = _region(leaf_base, size=96 if crash else 128, site=None, object_id=2,
                       fields=[(32, 4, value)])
        return _patch([hub, leaf]), [_load(leaf_base + 32, addr_regs=[])]
    runs = _corpus(builder)
    if strength == "equal":
        return [run for run in runs if run["outcome"] == "target_crash"]
    if strength == "weaker_score":
        extra = deepcopy([run for run in runs if run["outcome"] == "normal"])
        for run in extra:
            run["case_id"] = "normal_overlap"
            region = run["records"][1]["regions"][1]
            data = bytearray.fromhex(region["data"])
            data[32:36] = bytes(4)
            region["data"] = data.hex()
        runs.extend(extra)
    return runs


def test_soft_metadata_diversity_keeps_equally_strong_scalar_at_slot_cap():
    runs = _interior_remaining_corpus()
    uncapped = _plan(runs)
    capped = _plan(runs, max_slots=4)
    scalar, = _scalars(capped)
    assert scalar["offsets"] == [0, 32]
    assert scalar["ranking_tier"] == 3
    assert sum(slot.get("meta_op") == "obj_remaining" for slot in capped["slots"]) == 1
    assert sum(slot.get("meta_op") == "obj_remaining" for slot in uncapped["slots"]) == 3
    assert "slot_cap" in _reasons(capped)
    assert capped == _plan(list(reversed(runs)), max_slots=4)


@pytest.mark.parametrize("strength", ["weaker_tier", "weaker_score"])
def test_soft_metadata_diversity_never_displaces_stronger_separators(strength):
    runs = _interior_remaining_corpus(strength)
    uncapped = _plan(runs)
    capped = _plan(runs, max_slots=4)
    assert _scalars(capped) == []
    assert all(slot["ranking_tier"] == 1 for slot in capped["slots"])
    assert sum(slot.get("meta_op") == "obj_remaining" for slot in capped["slots"]) == 3
    if strength == "weaker_tier":
        assert _scalars(uncapped) == []
        assert "non_separating_populations" in _reasons(uncapped)
    else:
        scalar, = _scalars(uncapped)
        assert scalar["ranking_tier"] == 1
        assert all(slot["separated_pair_count"] > scalar["separated_pair_count"]
                   for slot in capped["slots"])


def test_bulk_fault_without_payload_keeps_count_and_object_but_not_unread_bytes():
    def builder(crash, perturb):
        return _patch([_region(fields=[(8, 4, 4 if crash else 8)])]), [_load(dst=18)]
    runs = _fault_inputs(_corpus(builder), regs=[], mem=[], size_regs=[18], addr_regs=[7],
                         object_id=1, generation=1, access_addr=BASE + 128, access_width=1 << 40)
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert scalar["slice_role"] == "direct_fault"
    assert any(slot.get("meta_op") == "obj_size" for slot in plan["slots"])
    assert not any(row["code"] == "unreachable_from_patch_roots" for row in plan["diagnostics"])
    assert plan["analysis_status"] == "ok"


def _geometric_snapshot_runs():
    runs = _sample_runs(_corpus())
    for run in runs:
        records = run["records"]
        snapshot = run["outcome"] == "normal" or run.get("stability_only", False)
        records[0]["capture_mode"] = "snapshot" if snapshot else "full"
        if snapshot:
            records[-1]["sampling"]["policy"] = "geometric"
            records[3]["hit_id"] = 1024
            records[:] = [record for record in records if record["kind"] != "load"]
        for patch in records[1:3]:
            data = bytearray.fromhex(patch["regions"][0]["data"])
            data[8:12] = (7).to_bytes(4, "little")
            patch["regions"][0]["data"] = data.hex()
    return runs


def test_geometric_snapshot_tails_allow_omissions_without_inventing_final_values(tmp_path):
    from binradar.observation_plan import load_observation_plan
    runs = _geometric_snapshot_runs()
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert scalar["ranking_tier"] == 3
    assert scalar["separated_pair_count"] == scalar["population_score"] == 0
    assert scalar["availability_discriminating"] is False
    assert plan["analysis_status"] == "ok"
    assert plan["discovery_complete"] is False
    assert {"code": "unpaired_fault_discovery", "case_id": "crash", "perturb": 85,
            "hit_id": 2049} in plan["diagnostics"]
    assert sum(row.get("policy") == "geometric" for row in plan["diagnostics"]) == 3
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    assert load_observation_plan(path)[0]["slots"] == plan["slots"]
    assert plan == _plan(list(reversed(runs)))


def test_geometric_sampling_accepts_actual_requested_off_grid_fault_hit():
    runs = _geometric_snapshot_runs()
    for run in runs:
        if run["records"][0]["capture_mode"] == "snapshot":
            run["records"][3]["hit_id"] = 2049
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert scalar["population_score"] > 0
    assert scalar["ranking_tier"] < 3
    assert scalar["evidence_complete"] is True
    assert not any(row["code"] == "unpaired_fault_discovery" for row in plan["diagnostics"])
    assert plan["discovery_complete"] is False


@pytest.mark.parametrize("defect", ["missing_mode", "full_mode", "unknown_mode", "null_mode",
                                    "unknown_policy", "null_policy", "missing_policy",
                                    "primary_snapshot", "full_missing_final"])
def test_geometric_sampling_requires_explicit_snapshot_only_metadata(defect):
    runs = _geometric_snapshot_runs()
    replay = runs[1]
    header, sampling = replay["records"][0], replay["records"][-1]["sampling"]
    if defect == "missing_mode":
        del header["capture_mode"]
    elif defect == "full_mode":
        header["capture_mode"] = "full"
    elif defect == "unknown_mode":
        header["capture_mode"] = "oracle"
    elif defect == "null_mode":
        header["capture_mode"] = None
    elif defect == "unknown_policy":
        sampling["policy"] = "latest-ish"
    elif defect == "null_policy":
        sampling["policy"] = None
    elif defect == "missing_policy":
        del sampling["policy"]
    elif defect == "primary_snapshot":
        runs[0]["records"][0]["capture_mode"] = "snapshot"
        runs[0]["records"][-1]["sampling"]["policy"] = "geometric"
    else:
        runs[0]["records"][3]["hit_id"] = 2048
    plan = _plan(runs, require_stability=True)
    assert plan["slots"] == []
    assert plan["analysis_status"] == "malformed_trace"
    assert {"code": "malformed_trace", "case_id": "crash"} in plan["diagnostics"]


@pytest.mark.parametrize("memory_fault", [False, True])
def test_sampled_partial_empty_and_nonempty_plans_remain_runtime_admissible(tmp_path, memory_fault):
    from binradar.observation_plan import load_observation_plan
    runs = _corpus()
    if not memory_fault:
        _fault_inputs(runs, regs=[0])
    plan = _plan(_sample_runs(runs))
    assert bool(plan["slots"]) is memory_fault
    assert plan["analysis_status"] == ("ok" if memory_fault else "no_additional_separating_slot")
    assert plan["analysis_completeness"] == "partial"
    assert plan["discovery_complete"] is False
    assert all(slot["evidence_complete"] for slot in plan["slots"])
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    admitted, _ = load_observation_plan(path)
    assert admitted["slots"] == plan["slots"]


def _allocation_runs(*, targets=(("target", 400, ((16, 4, 50),)),), normal=None,
                     size=96, paired=True, object_size=40):
    runs = []
    populations = [(case, "target_crash", width, fields) for case, width, fields in targets]
    if normal is not None:
        populations.append(("normal", "normal", 0, normal))
    for case, outcome, width, fields in populations:
        for perturb in ((85, 170) if paired else (85,)):
            stack = _region(0x800000, size=size, fields=fields, kind="stack")
            patch = _patch([_region(size=object_size), stack])
            events = [] if outcome == "normal" else [_fault(
                regs=[7], fault_kind="heap-buffer-overflow", hit_id=0, access_width=width,
                access_addr=BASE, object_id=1, generation=1, object_base=BASE,
                requested_size=object_size, tracked_offset=0, quality="tagged")]
            runs.append(_run(case, outcome, perturb, patch, events))
    return runs


def _allocation_plan(runs=None, **kwargs):
    report = {}
    plan = _plan(_allocation_runs() if runs is None else runs, allocation_aware_stack=True,
                 allocator_returns={0x403000}, allocation_report=report, **kwargs)
    return plan, report


def _allocation_sources(plan):
    return [(slot["offsets"][0], slot["width"]) for slot in plan["slots"]
            if slot.get("label") == "inferred allocation size context"]


def test_allocation_exact_width_recovers_count_without_changing_baseline(tmp_path):
    from binradar.observation_plan import load_observation_plan
    runs = _allocation_runs(normal=((16, 4, 50),))
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs)
    assert plan["slots"][:len(baseline["slots"])] == baseline["slots"]
    assert _allocation_sources(plan) == [(16, 4)]
    assert plan["cooccurrence_groups"] == baseline["cooccurrence_groups"]
    assert plan["alloc_hooks"] == baseline["alloc_hooks"]
    slot = plan["slots"][-1]
    assert slot["signed"] is False and "slice_role" not in slot
    assert "population_score" not in slot and "scale" not in slot
    selected, = report["selected"]
    assert selected["scale"] == 8
    match = next(row for row in report["matches"] if row["selected"])
    assert match["support"] == match["eligible_cases"] == 1
    contrast = next(row for row in match["contrast"] if row["partner_slot"] == selected["partner_slot"])
    assert contrast["target_fires"] == contrast["normal_fires"] == 1
    assert contrast["target_known"] == contrast["normal_known"] == 1 and contrast["available"]
    assert report["cells_scanned"] == 36
    path = tmp_path / "allocation.json"
    path.write_text(json.dumps(plan))
    assert load_observation_plan(path)[0] == plan


@pytest.mark.parametrize("field,value", [
    ("fault_kind", "heap-use-after-free"), ("fault_kind", "syscall-request"),
    ("fault_kind", "signal-11"), ("hit_id", 1), ("hit_id", True),
    ("access_width", None), ("access_width", True), ("access_width", 0),
    ("access_width", -1), ("access_width", 1 << 64), ("access_width", 8),
    ("tracked_offset", -1), ("tracked_offset", 41), ("tracked_offset", True),
    ("access_addr", BASE + 1), ("object_base", BASE + 1),
    ("requested_size", None), ("quality", None), ("quality", "guessed"),
    ("generation", 2), ("object_id", 2)])
def test_allocation_invalid_local_fault_metadata_is_noop(field, value):
    runs = _allocation_runs()
    for run in runs:
        run["records"][-2][field] = value
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs)
    assert json.dumps(plan, sort_keys=True) == json.dumps(baseline, sort_keys=True)
    assert not report["selected"]


@pytest.mark.parametrize("missing", ["access_width", "hit_id", "tracked_offset", "quality",
                                      "requested_size", "object_base", "access_addr"])
def test_allocation_missing_optional_fields_preserve_ordinary_discovery(missing):
    runs = _allocation_runs()
    for run in runs:
        del run["records"][-2][missing]
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs)
    assert plan == baseline and plan["analysis_status"] == "ok"
    assert report["exclusions"]


def test_allocation_separates_fault_and_patch_remainders_without_requiring_violation():
    runs = _allocation_runs(targets=(("target", 2048, ((32, 4, 2048),)),), object_size=4096)
    for run in runs:
        run["records"][1]["regs"][7] = BASE + 8
        run["records"][-2].update(access_addr=BASE + 16, tracked_offset=16, quality="fallback")
    plan, report = _allocation_plan(runs)
    assert _allocation_sources(plan) == [(32, 4)]
    row, = report["eligibility"]
    assert row["quality"] == "fallback" and row["fault_time"]["remaining"] == 4080
    assert row["patch_time"][0]["remaining"] == 4088
    match = next(row for row in report["matches"] if row["selected"])
    assert all(row["target_fires"] == 0 and not row["available"] for row in match["contrast"])


def _allocation_unknown(*, lifetime=False):
    return {"kind": "unknown", "pc": PATCH + 2, "reason": "caller-saved-clobber",
            "regs": [] if lifetime else [0], "mem": [], "all_regs": False,
            "all_mem": lifetime, "lifetime": lifetime}


@pytest.mark.parametrize("width", [1, 2, 4, 8])
def test_allocation_narrow_unresolved_access_never_inverts_instruction_width(width):
    fields = ((16, 4, 1), (24, 4, 2), (32, 4, 4), (40, 4, 8))
    runs = _allocation_runs(targets=(("unresolved", width, fields), ("resolved", width, fields)),
                            object_size=476, normal=fields)
    for run in runs:
        if run["outcome"] == "target_crash":
            run["records"][-2].update(access_addr=BASE + 476, tracked_offset=476)
        if run["case_id"] == "unresolved":
            run["records"][-2]["regs"].append(0)
            run["records"].insert(-2, _allocation_unknown())
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs)
    assert plan == baseline and plan["unresolved_origins"]
    assert all(row["reason"] == "non_bulk_access" and row["trigger"] is None
               for row in report["eligibility"])
    assert report["cells_scanned"] == 0 and not report["selected"]


@pytest.mark.parametrize("defect", ["future_object", "lifetime", "unhooked", "no_evidence", "k0", "full"])
def test_allocation_needs_retained_bound_live_identity_and_capacity(defect):
    runs = _allocation_runs()
    kwargs = {}
    for run in runs:
        if defect == "future_object":
            run["records"][-2].update(object_id=2, generation=2)
            run["records"].insert(-2, {"kind": "alloc", "pc": PATCH + 3, "addr": BASE,
                                     "size": 40, "object_id": 2, "generation": 2, "src": []})
        elif defect == "lifetime":
            run["records"].insert(-2, _allocation_unknown(lifetime=True))
        elif defect == "unhooked":
            run["records"][1]["regions"][0]["alloc_pc"] = 0x999999
    if defect in ("k0", "full"):
        kwargs["max_slots"] = int(defect == "full")
    returns = None if defect == "no_evidence" else {0x403000}
    baseline = _plan(runs, allocator_returns=returns, **kwargs)
    report = {}
    plan = _plan(runs, allocation_aware_stack=True, allocation_report=report,
                 allocator_returns=returns, **kwargs)
    assert plan == baseline and not report["selected"]


@pytest.mark.parametrize("defect", ["uninitialized", "paired_value", "normal_gap", "target_gap", "pointer_tag",
                                    "pointer_fragment", "code_fragment", "short_prefix", "hole"])
def test_allocation_requires_whole_initialized_nonpointer_values_at_every_visit(defect):
    runs = _allocation_runs(normal=((16, 4, 50),))
    options = {}
    for run in runs:
        stack = run["records"][1]["regions"][1]
        if defect == "uninitialized" and run["outcome"] == "normal":
            stack["init"] = "00" * 12
        elif defect == "paired_value" and run["perturb"] == 170:
            stack["data"] = _region(size=96, fields=[(16, 4, 51)])["data"]
        elif ((defect == "normal_gap" and run["outcome"] == "normal") or
              (defect == "target_gap" and run["outcome"] == "target_crash" and run["perturb"] == 170)):
            run["records"][1]["regions"][1] = _region(0x800000, kind="stack", size=16)
        elif defect == "pointer_tag":
            stack["pointer_offsets"] = [16]
        elif defect in ("pointer_fragment", "code_fragment"):
            pointer = (1 << 32) + 50
            stack["data"] = _region(size=96, fields=[(16, 8, pointer)])["data"]
            if defect == "pointer_fragment":
                run["records"][1]["regions"].append(_region(pointer, object_id=2))
            else:
                options["executable_ranges"] = [(1 << 32, (1 << 32) + 100)]
        elif defect == "short_prefix":
            run["records"][1]["regions"][1] = _region(0x800000, kind="stack", size=19,
                                                                        fields=[(16, 3, 50)])
        elif defect == "hole":
            stack["segments"] = [{"offset": 0, "data": "00" * 8, "init": "ff"},
                                   {"offset": 16, "data": "3200000000000000", "init": "ff"}]
            del stack["data"], stack["init"]
            run["records"][1]["capture_complete"] = False
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs, _allocation_options=options)
    assert plan == baseline and not report["selected"]


def test_allocation_case_support_requires_one_scale_without_inequality_fallback():
    runs = _allocation_runs(targets=(("a", 400, ((16, 4, 50), (32, 4, 200))),
                                     ("b", 800, ((16, 4, 100), (32, 4, 200))),
                                     ("c", 402, ((16, 4, 50), (32, 4, 201)))))
    plan, report = _allocation_plan(runs)
    match = next(row for row in report["matches"] if (row["offset"], row["width"], row["scale"]) == (16, 4, 8))
    assert match["support_cases"] == ["a", "b"] and match["eligible_cases"] == 3
    assert match["contradictory_cases"] == ["c"]
    assert not any(row["offset"] == 16 and row["scale"] == 4 for row in report["matches"])
    assert _allocation_sources(plan)[0] == (16, 4)
    negative = _allocation_runs(targets=(("negative", 1172, ((16, 4, 50), (32, 8, (1 << 64) - 1))),))
    assert _allocation_plan(negative)[0] == _plan(negative, allocator_returns={0x403000})


def test_allocation_deterministic_caps_prefer_distinct_sources_and_keep_high_bits():
    fields = ((16, 4, 50), (24, 4, 50), (32, 4, 100), (48, 4, 200), (64, 4, 400))
    runs = _allocation_runs(targets=(("b", 400, fields), ("a", 400, fields)))
    plan, report = _allocation_plan(runs)
    assert _allocation_sources(plan) == [(16, 4), (32, 4)]
    reverse, reordered_report = _allocation_plan(list(reversed(runs)))
    assert reverse == plan and reordered_report == report
    four, _ = _allocation_plan(runs, _allocation_options={"max_additional_slots": 4, "contrast": False})
    assert _allocation_sources(four) == [(16, 4), (32, 4), (48, 4), (64, 4)]
    high = _allocation_runs(targets=(("high", (1 << 32) + 50, ((16, 8, (1 << 32) + 50),)),))
    assert _allocation_sources(_allocation_plan(high)[0]) == [(16, 8)]


def test_allocation_disabled_bytes_and_target_only_contrast():
    runs = _allocation_runs(paired=False)
    baseline = _plan(runs, allocator_returns={0x403000})
    disabled = _plan(runs, allocator_returns={0x403000}, allocation_aware_stack=False,
                     _allocation_options={"max_additional_slots": 4})
    assert json.dumps(disabled, sort_keys=True) == json.dumps(baseline, sort_keys=True)
    plan, report = _allocation_plan(runs)
    assert _allocation_sources(plan) == [(16, 4)]
    match = next(row for row in report["matches"] if row["selected"])
    assert all(row["normal_known"] == 0 and not row["available"] for row in match["contrast"])


@pytest.mark.parametrize("normal", [None, ((16, 4, 50),)])
def test_allocation_reuses_existing_source_and_only_appends_after_nonseparating_filter(normal):
    runs = _allocation_runs(normal=normal)
    for run in runs:
        if run["outcome"] == "target_crash":
            run["records"].insert(-2, _load(0x800010, addr_regs=[4]))
            run["records"][-2]["regs"].append(16)
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs)
    assert plan["rejected_candidates"] == baseline["rejected_candidates"]
    if normal is None:
        assert plan == baseline and not report["selected"]
        assert any(row["reason"] == "existing_typed_source" for row in report["matches"])
    else:
        assert _allocation_sources(plan) == [(16, 4)]
        assert any(row["reason"] == "non_separating_populations" for row in baseline["rejected_candidates"])


def test_allocation_directional_contrast_and_repeated_visits_are_case_weighted():
    runs = _allocation_runs(targets=(("target", 400, ((16, 4, 50), (32, 4, 100))),),
                            normal=((16, 4, 50), (32, 4, 0)))
    for run in runs:
        first = deepcopy(run["records"][1])
        second = deepcopy(first)
        second["hit_id"] = 1
        run["records"][1]["hit_id"] = 2
        run["records"][1:1] = [first, second]
        if run["outcome"] == "target_crash":
            run["records"][-2]["hit_id"] = 2
    plan, report = _allocation_plan(runs)
    assert _allocation_sources(plan) == [(32, 4), (16, 4)]
    plain, _ = _allocation_plan(runs, _allocation_options={"contrast": False})
    assert _allocation_sources(plain) == [(16, 4), (32, 4)]
    match = next(row for row in report["matches"] if row["selected"] and row["offset"] == 16)
    assert match["support"] == 1
    for contrast in match["contrast"]:
        assert contrast["target_fires"] == contrast["normal_fires"] == 1
        assert all(case["comparable_hits"] == 3 and case["gap_hits"] == 0 for case in contrast["cases"])


@pytest.mark.parametrize("defect", ["earlier_missing", "partner_init", "unmatched_fault"])
def test_allocation_missing_history_is_not_a_speculative_vote(defect):
    runs = _allocation_runs()
    for run in runs:
        if defect == "partner_init" and run["perturb"] == 170:
            run["records"][1]["regions"][1]["init"] = "00" * 12
        elif defect in ("earlier_missing", "unmatched_fault"):
            first = deepcopy(run["records"][1])
            run["records"][1]["hit_id"] = 1
            run["records"][-2]["hit_id"] = 1
            run["records"].insert(1, first)
            if defect == "earlier_missing":
                first["regions"][1] = _region(0x800000, kind="stack", size=16)
            elif run["perturb"] == 170:
                run["stability_only"] = True
                run["records"] = [run["records"][0], first, run["records"][-1]]
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs)
    assert plan == baseline and not report["selected"]


def test_allocation_unresolved_earlier_hit_does_not_trigger_narrow_terminal_finding():
    runs = _allocation_runs(targets=(("target", 8, ((16, 4, 1),)),))
    for run in runs:
        first = deepcopy(run["records"][1])
        run["records"][1]["hit_id"] = 1
        run["records"][-2]["hit_id"] = 1
        run["records"][1:1] = [first, _allocation_unknown()]
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs)
    assert plan == baseline
    assert report["eligibility"][0]["reason"] == "non_bulk_access"


def test_allocation_unknown_bound_does_not_supply_a_normal_nonfire_vote():
    runs = _allocation_runs(normal=((16, 4, 50),))
    for run in runs:
        if run["outcome"] == "normal":
            run["records"][1]["regs"][7] = 0
    plan, report = _allocation_plan(runs)
    assert _allocation_sources(plan) == [(16, 4)]
    slot_id = next(slot["id"] for slot in plan["slots"] if slot["kind"] == "heap_meta"
                   and slot["meta_op"] == "obj_remaining"
                   and slot["root"] == {"kind": "reg", "reg": "rdi"})
    match = next(row for row in report["matches"] if row["selected"])
    contrast = next(row for row in match["contrast"] if row["partner_slot"] == slot_id)
    assert contrast["normal_known"] == 0 and contrast["normal_unknown"] == 1
    assert contrast["normal_fires"] == 0 and not contrast["available"]
    normal = next(case for case in contrast["cases"] if case["outcome"] == "normal")
    assert normal == {"case_id": "normal", "outcome": "normal", "known": False,
                      "fires": False, "comparable_hits": 0, "gap_hits": 1}


def test_allocation_scan_stays_inside_full_window_and_final_whole_cell():
    runs = _allocation_runs(size=4096, targets=(("target", 400, ((4092, 4, 50),)),))
    plan, report = _allocation_plan(runs)
    assert _allocation_sources(plan) == [(4092, 4)]
    assert report["cells_scanned"] == 1536
    assert report["exact_matches"] == 1


def test_allocation_partial_checkpoint_never_exposes_half_checked_addition(monkeypatch):
    import binradar.observation_analysis as analysis
    real_evaluate = analysis._evaluate
    runs = _allocation_runs(normal=((16, 4, 50),))
    baseline = _plan(runs, allocator_returns={0x403000})
    checkpoints = []
    def interrupted(visit, slot):
        if slot.get("root") == {"kind": "reg", "reg": "rsp"} and visit.case == "target":
            raise analysis._BudgetExpired
        return real_evaluate(visit, slot)
    monkeypatch.setattr(analysis, "_evaluate", interrupted)
    plan, report = _allocation_plan(runs, checkpoint=lambda plan: checkpoints.append(deepcopy(plan)))
    assert plan["slots"] == baseline["slots"] and plan["analysis_completeness"] == "partial"
    assert report["interrupted"] == "analysis_budget_exhausted"
    assert checkpoints and all(not _allocation_sources(plan) for plan in checkpoints)


def test_allocation_bulk_keeps_unresolved_origins_without_using_them_as_counts():
    runs = _allocation_runs()
    for run in runs:
        run["records"][-2]["regs"].append(0)
        run["records"].insert(-2, _allocation_unknown())
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs)
    assert _allocation_sources(plan) == [(16, 4)]
    assert report["eligibility"][0]["trigger"] == "bulk"
    assert plan["unresolved_origins"] == baseline["unresolved_origins"]
    assert plan["analysis_completeness"] == baseline["analysis_completeness"]


def test_allocation_missing_alternative_bound_cannot_erase_useful_contrast():
    runs = _allocation_runs(targets=(("target", 400, ((16, 4, 50), (32, 4, 100))),),
                            normal=((16, 4, 50), (32, 4, 0)))
    expected, _ = _allocation_plan(runs)
    for run in runs:
        # The second route reaches the same target allocation, but is NULL
        # on the normal. The first route still has complete contrast evidence.
        run["records"][1]["regs"][6] = BASE if run["outcome"] == "target_crash" else 0
    plan, report = _allocation_plan(runs)
    assert _allocation_sources(plan) == _allocation_sources(expected) == [(32, 4), (16, 4)]
    complete = next(slot["id"] for slot in plan["slots"] if slot["kind"] == "heap_meta"
                    and slot["root"] == {"kind": "reg", "reg": "rdi"}
                    and slot["meta_op"] == "obj_remaining")
    incomplete = next(slot["id"] for slot in plan["slots"] if slot["kind"] == "heap_meta"
                      and slot["root"] == {"kind": "reg", "reg": "rsi"}
                      and slot["meta_op"] == "obj_remaining")
    best = next(row for row in report["matches"] if row["selected"] and row["offset"] == 32)
    assert best["contrast_rank"] == (-1, 0) and best["partner_slot"] == complete
    known = next(row for row in best["contrast"] if row["partner_slot"] == complete)
    gap = next(row for row in best["contrast"] if row["partner_slot"] == incomplete)
    assert known["available"] and known["normal_known"] == 1 and known["normal_fires"] == 0
    assert not gap["available"] and gap["normal_unknown"] == 1 and gap["normal_known"] == 0


@pytest.mark.parametrize("expire_after", [2, 3], ids=["between-additions", "before-publication"])
def test_allocation_deadline_discards_entire_pending_addition(monkeypatch, expire_after):
    import binradar.observation_analysis as analysis
    runs = _allocation_runs(targets=(("target", 400, ((16, 4, 50), (32, 4, 100))),),
                            normal=((16, 4, 0), (32, 4, 0)))
    baseline = _plan(runs, allocator_returns={0x403000})
    checkpoints, admission_checks = [], []
    original = analysis._allocation_stack

    def interrupted(*args, **kwargs):
        report, check = kwargs["report"], kwargs["check"]
        def at_admission():
            check()
            # Start the controlled deadline after all candidates are ranked,
            # allowing one or both slots to be prepared before expiry.
            if report.get("matches") and all("rank" in row for row in report["matches"]):
                admission_checks.append(True)
                if len(admission_checks) == expire_after:
                    raise analysis._BudgetExpired
        kwargs["check"] = at_admission
        return original(*args, **kwargs)

    monkeypatch.setattr(analysis, "_allocation_stack", interrupted)
    plan, report = _allocation_plan(runs, checkpoint=lambda value: checkpoints.append(deepcopy(value)))
    assert len(admission_checks) == expire_after
    assert plan["slots"] == baseline["slots"]
    assert plan["cooccurrence_groups"] == baseline["cooccurrence_groups"]
    assert plan["alloc_hooks"] == baseline["alloc_hooks"]
    assert plan["analysis_completeness"] == "partial"
    assert report["interrupted"] == "analysis_budget_exhausted" and report["selected"] == []
    assert not any(row["selected"] or "slot_id" in row for row in report["matches"])
    assert checkpoints and checkpoints[-1]["slots"] == baseline["slots"]
    assert not any(slot.get("signedness_source") == "inferred-unsigned"
                   for value in checkpoints for slot in value["slots"])


@pytest.mark.parametrize("defect", ["absent", "hole", "uninitialized", "pointer"])
def test_allocation_diagnostics_distinguish_missing_and_uninitialized_cells(defect):
    runs = _allocation_runs(normal=((16, 4, 50),))
    for run in runs:
        if run["outcome"] != "normal":
            continue
        patch = run["records"][1]
        stack = patch["regions"][1]
        if defect == "absent":
            patch["regions"].pop()
        elif defect == "hole":
            stack["segments"] = [{"offset": 0, "data": "00" * 8, "init": "ff"},
                                 {"offset": 32, "data": "00" * 8, "init": "ff"}]
            del stack["data"], stack["init"]
            patch["capture_complete"] = False
        elif defect == "uninitialized":
            stack["init"] = "00" * 12
        else:
            stack["pointer_offsets"] = [16]
    baseline = _plan(runs, allocator_returns={0x403000})
    plan, report = _allocation_plan(runs)
    assert plan == baseline and report["selected"] == []
    reason = "speculative_uninitialized" if defect == "uninitialized" else "speculative_unavailable_or_pointer"
    assert report["matches"] and all(row["reason"] == reason and row["missing_cases"] == ["normal"]
                                      for row in report["matches"])


def test_allocation_scale_duplicates_are_not_labelled_as_different_widths():
    runs = _allocation_runs(targets=(("a", 400, ((16, 4, 50),)), ("b", 200, ((16, 4, 50),))))
    plan, report = _allocation_plan(runs)
    assert _allocation_sources(plan) == [(16, 4)]
    rows = {(row["width"], row["scale"]): row for row in report["matches"]}
    assert rows[4, 4]["selected"]
    assert rows[4, 8]["reason"] == rows[8, 8]["reason"] == "duplicate_typed_source"
    assert rows[8, 4]["reason"] == "redundant_overlapping_width"
