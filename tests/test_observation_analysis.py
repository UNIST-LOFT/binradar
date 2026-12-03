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


def _scalars(plan):
    return [slot for slot in plan["slots"] if slot["kind"] != "heap_meta"]


def _reasons(plan):
    return {candidate["reason"] for candidate in plan["rejected_candidates"]}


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
    assert scalar["separated_pair_count"] == 2
    assert "pointer_value_not_scalar" in _reasons(plan)
    assert "canonical_duplicate" in _reasons(plan)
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
    assert plan["alloc_hooks"] == [{"site_id": 0, "kind": "tracked_allocator", "call_pc": "0x403000"}]


def test_initialized_bytes_required_for_every_scalar_byte():
    runs = _corpus()
    region = runs[0]["records"][1]["regions"][0]
    bitmap = bytearray.fromhex(region["init"])
    bitmap[1] &= ~(1 << 2)
    region["init"] = bitmap.hex()
    plan = _plan(runs)
    assert plan["slots"] == []
    assert "uninitialized_byte_or_pointer" in _reasons(plan)


def test_uninitialized_intermediate_pointer_rejected_without_dereference():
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
    assert _scalars(plan) == []
    assert "uninitialized_byte_or_pointer" in _reasons(plan)


def test_pointer_addresses_are_not_scalar_discriminators():
    def builder(crash, perturb):
        pointed = BASE + (0x100 if crash else 0x200)
        first = _region(fields=[(8, 8, pointed)], pointer_offsets=[8])
        second = _region(pointed, size=64, object_id=2, site=0x403100)
        return _patch([first, second]), [_load(size=8)]
    plan = _plan(_corpus(builder))
    assert plan["slots"] == []
    assert "pointer_value_not_scalar" in _reasons(plan)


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
    assert live and all(slot["availability_discriminating"] for slot in live)


def test_post_patch_input_only_is_explicitly_unobservable():
    runs = _corpus()
    for run in runs:
        run["records"].insert(2, {"kind": "sys_read", "pc": PATCH + 2,
                                  "addr": BASE + 8, "size": 4, "src": []})
    plan = _plan(runs)
    assert plan["analysis_status"] == "post_patch_input_read"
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
    scalar, = _scalars(_plan(runs))
    assert scalar["offsets"] == [8]
    assert scalar["slice_role"] == "addr_dep"


def test_exact_full_gpr_and_hit_id_pairs_required():
    runs = _corpus()
    for run in runs:
        if run["outcome"] == "normal":
            run["records"][1]["regs"][15] = 1
    assert _plan(runs)["analysis_status"] == "no_contrastive_pairs"
    runs = _corpus()
    for run in runs:
        if run["outcome"] == "normal":
            run["records"][1]["hit_id"] = 1
    assert _plan(runs)["analysis_status"] == "no_contrastive_pairs"


def test_all_visits_are_checked_even_if_only_last_window_reaches_fault():
    runs = _corpus()
    for run in runs:
        last = run["records"][1]
        first = deepcopy(last)
        first["regions"][0]["init"] = "00" * 8
        # Earlier visits do not form exact-GPR pairs, but are still checked.
        first["regs"][0] = 1 if run["outcome"] == "normal" else 2
        last["hit_id"] = 1
        run["records"].insert(1, first)
    plan = _plan(runs)
    assert plan["slots"] == []
    assert "uninitialized_byte_or_pointer" in _reasons(plan)


def test_last_retained_hit_need_not_start_at_zero():
    runs = _corpus()
    for run in runs:
        run["records"][1]["hit_id"] = 27
    assert _plan(runs)["analysis_status"] == "ok"


def test_perturbation_rejects_initialized_but_inconsistent_values():
    runs = _corpus()
    region = runs[1]["records"][1]["regions"][0]
    data = bytearray.fromhex(region["data"])
    data[8:12] = (33).to_bytes(4, "little")
    region["data"] = data.hex()
    plan = _plan(runs)
    assert plan["slots"] == []
    assert "malloc_perturbation_inconsistent" in _reasons(plan)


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
    plan = _plan(runs)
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
    plan = _plan(runs + extra)
    assert plan["analysis_status"] == "ok"
    assert plan["slots"] == _plan(runs)["slots"]
    assert {"code": reason, "case_id": "unstable"} in plan["diagnostics"]
    assert plan == _plan(list(reversed(runs + extra)))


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
    assert len(plan["slots"]) == 2
    assert plan["cooccurrence_groups"] == [[0, 1]]
    capped = _plan(runs, max_slots=1)
    assert len(capped["slots"]) == 1
    assert capped["cooccurrence_groups"] == []
    assert "slot_cap" in _reasons(capped)
    assert capped == _plan(list(reversed(runs)), max_slots=1)


def test_no_separating_slot_does_not_invent_observations():
    runs = _corpus(lambda crash, perturb: (_patch([_region(fields=[(8, 4, 5)])]), [_load()]))
    plan = _plan(runs)
    assert plan["analysis_status"] == "no_additional_separating_slot"
    assert plan["slots"] == []
    assert "non_separating_exact_gpr_pairs" in _reasons(plan)


def test_no_pointer_root_or_allocator_site_reports_unreachable():
    def builder(crash, perturb):
        return _patch([_region(fields=[(8, 4, 0 if crash else 7)], site=None)], regs=[0] * 16), [_load(addr_regs=[])]
    plan = _plan(_corpus(builder))
    assert plan["analysis_status"] == "unreachable_from_patch_roots"
    assert plan["slots"] == []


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
    assert plan["analysis_status"] == "incomplete_dependencies"
    assert plan["slots"] == []
    assert plan["analysis_completeness"] == "partial"
    assert {entry["reason"] for entry in plan["unresolved_origins"]} == {"unsupported-helper"}
    assert _plan(list(reversed(runs))) == plan


@pytest.mark.parametrize("size,expected", [(2, "incomplete_dependencies"), (4, "ok")])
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
    assert plan["cooccurrence_groups"] == []
    assert _plan(list(reversed(runs))) == plan


def test_partial_plan_retains_semantic_cooccurrence_between_known_fault_inputs():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 0 if crash else 7), (16, 4, 1 if crash else 9)])])
        return patch, [_load(), _load(BASE + 16, dst=18), _unknown(regs=[20])]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[16, 18, 20]))
    assert {tuple(slot["offsets"]) for slot in _scalars(plan)} == {(8,), (16,)}
    assert plan["cooccurrence_groups"] == [[0, 1]]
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
    assert plan["analysis_status"] == "incomplete_dependencies"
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
    assert plan["analysis_status"] == "incomplete_dependencies"
    assert plan["slots"] == []
    assert plan["unresolved_origins"] == [{"case_id": "crash", "perturb": 85,
                                           "hit_id": 0, "origin": "fault:reg:16",
                                           "reason": "unsupported-helper", "pc": PATCH + 4}]


def test_undefined_scratch_is_unresolved_not_a_register_index_or_global_abort():
    runs = _fault_inputs(_corpus(), regs=[16, 65000])
    plan = _plan(runs)
    scalar, = _scalars(plan)
    assert scalar["offsets"] == [8]
    assert plan["analysis_status"] == "ok"
    assert plan["analysis_completeness"] == "partial"
    assert {entry["reason"] for entry in plan["unresolved_origins"]} == {"undefined_scratch_dependency"}
    only_undefined = _plan(_fault_inputs(_corpus(), regs=[65000]))
    assert only_undefined["analysis_status"] == "incomplete_dependencies"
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
    assert plan["analysis_status"] == "incomplete_dependencies"
    assert plan["slots"] == []


def test_lifetime_barrier_cannot_keep_allocation_bound_operand_as_complete():
    def builder(crash, perturb):
        patch = _patch([_region(fields=[(8, 4, 8 if crash else 64)])])
        alloc = {"kind": "alloc", "pc": PATCH + 12, "addr": BASE + 0x100,
                 "size": 8 if crash else 64, "object_id": 3, "generation": 1,
                 "src": [16], "dst": 18}
        return patch, [_load(), alloc, _unknown(lifetime=True)]
    plan = _plan(_fault_inputs(_corpus(builder), regs=[18], object_id=3, generation=1))
    assert plan["analysis_status"] == "incomplete_dependencies"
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
    assert plan["cooccurrence_groups"] == [[0, 1]]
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
    scalar, = _scalars(_plan(_corpus(builder)))
    assert scalar["offsets"] == [8]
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
    assert plan["analysis_status"] == "incomplete_dependencies"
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
    assert plan["analysis_status"] == "incomplete_dependencies"
    assert plan["slots"] == []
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


def test_unresolved_and_cumulative_snapshot_capacity_fail_closed(monkeypatch):
    from binradar import observation_analysis as analysis
    runs = _fault_inputs(_corpus(), regs=[65000])
    monkeypatch.setattr(analysis, "_MAX_UNRESOLVED", 1)
    plan = _plan(runs)
    assert plan["analysis_status"] == "unresolved_origin_capacity"
    assert plan["slots"] == []
    assert plan["analysis_completeness"] == "partial"
    monkeypatch.setattr(analysis, "_MAX_BYTES", 64)
    runs = _corpus()
    for run in runs:
        first = deepcopy(run["records"][1])
        run["records"][1]["hit_id"] = 1
        run["records"].insert(1, first)
    plan = _plan(runs)
    assert plan["analysis_status"] == "snapshot_capacity"
    assert plan["slots"] == []
