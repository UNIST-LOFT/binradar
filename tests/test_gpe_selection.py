"""Fixed GPE policy edges without executing or building any artifact."""
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest

from binradar.general_patch import Operand, Plan, compile_patch
from binradar.gpe_generation import Generation
from binradar.gpe_selection import (
    Observation, decide, fixed_templates, preferred_destination, pre_action_key,
)


def _observed(scope, outcome, branches, *, trapped=False):
    return Observation(scope, outcome, None if branches is None else len(branches),
                       branches is not None and 1 in branches,
                       trapped or (branches is not None and 2 in branches))


TRUE = 'if (true) goto error_handling;'
REPAIR = _observed('target', 'normal', (0, 1))
CONTROL = _observed('normal', 'normal', (0, 0))


def generation(plan=Plan(), *, site=None, providers=None):
    manifest = {
        'schema_version': 1, 'gpe_version': 1, 'brgc_version': 1, 'selector_version': 1,
        'site': site or {'address': 0x1000, 'encoded': '90', 'mnemonic': 'nop',
                         'operands': [], 'memory_count': 0, 'ranges': [], 'callee': None,
                         'memory_widths': [], 'memory_access': []},
        'providers': providers or {'allocator': None, 'permissions': None},
        'run': {'run_id': 'producer', 'identity': {'original_sha256': 'a' * 64},
                'execution': {'engine': 'native', 'timeout': 60}},
        'observation': {'count': 0, 'plan_sha256': '0' * 64},
        'policy': 'native-linux-x86-64-single-thread-v1',
        'instrumentation': {'entries': [['0x1000', 'if dest(state)@br_general_patch goto']]},
        'e9': {'tools': {'e9compile': 'compiler', 'e9patch': 'rewriter'}},
    }
    return Generation('generation', Path('fixture.brgpatched'), plan, 0, manifest=manifest)


def memory_generation(**changes):
    plan = Plan(memory_count=2, heap_mask=3, denied_mask=3, freed_mask=3)
    site = {'address': 0x1000, 'mnemonic': 'mov', 'encoded': '00',
            'memory_count': 2, 'memory_widths': [8, 4], 'memory_access': [1, 2],
            'callee': None, 'ranges': []}
    providers = {'allocator': 'main-libc-plt', 'lifetime': 'requested-bytes',
                 'permissions': 'guest-mapping-query-v1', 'quarantine_bytes': 4096}
    return generation(plan, site=site, providers={**providers, **changes})


def test_weakness_is_a_hint_not_a_legacy_mode_or_missing_operand():
    g = generation()
    assert fixed_templates('CWE-617', g) == (TRUE,)
    assert fixed_templates('Single CWE-617', g) == ()
    assert fixed_templates(None, g) == ()
    g.manifest['weakness'] = 'CWE-617'
    assert fixed_templates(None, g) == (TRUE,)
    assert fixed_templates('CWE-369', g) == ()
    for weakness in ('CWE-369', 'CWE-416', 'CWE-805', 'CWE-823', 'CWE-999'):
        assert fixed_templates(weakness, g) == ()
    # A raw register is not a replacement for a decoded divisor.
    g.manifest['site']['mnemonic'] = 'idiv'
    assert fixed_templates('CWE-369', g) == ()


def test_zero_divisor_uses_actual_operand_recipe_not_full_register():
    plan = Plan(operands=(Operand('reg', width=1, index=2, shift=8),))
    g = generation(plan, site={'mnemonic': 'idiv'})
    statement, = fixed_templates('CWE-369', g)
    assert statement == 'if (op[0] == 0) goto error_handling;'
    assert compile_patch(statement, plan).hex() == '475045012005000200'
    g.manifest['site']['mnemonic'] = 'mov'
    assert fixed_templates('CWE-369', g) == ()


def test_memory_divisor_short_circuits_unavailable_scalar():
    from binradar.gpe_capture import Frame, decode_program, evaluate_program
    plan = Plan(memory_count=1, operands=(Operand('mem', 8),))
    g = generation(plan, site={'mnemonic': 'idiv'})
    statement, = fixed_templates('CWE-369', g)
    assert statement == 'if (valid(op[0]) && op[0] == 0) goto error_handling;'
    program = decode_program(compile_patch(statement, plan), plan)
    assert evaluate_program(program, Frame(plan, operands=(0,), status=(2,))) == 0
    assert evaluate_program(program, Frame(plan, operands=(0,), status=(0,))) == 1
    assert evaluate_program(program, Frame(plan, operands=(7,), status=(0,))) == 0


def test_wrapper_spatial_template_checks_both_requested_ranges():
    g = generation(Plan(memory_count=2, heap_mask=3), site={
        'mnemonic': 'call', 'callee': 'memcpy', 'memory_kind': 'wrapper',
        'memory_count': 2, 'memory_widths': [0, 0], 'memory_access': [1, 2]},
        providers={'allocator': 'trace-ring'})
    assert fixed_templates('CWE-805', g) == (
        'if (heap_oob(mem[0]) || heap_oob(mem[1])) goto error_handling;',)
    assert fixed_templates('CWE-805', replace(g, plan=replace(g.plan, heap_mask=1))) == ()


@pytest.mark.parametrize(('weakness', 'predicate'), [
    ('CWE-416', 'freed'), ('CWE-805', 'heap_oob'), ('CWE-823', 'access_denied'),
])
def test_direct_templates_follow_proved_memory_ordinals(weakness, predicate):
    g = memory_generation()
    assert fixed_templates(weakness, g) == tuple(
        f'if ({predicate}(mem[{ordinal}])) goto error_handling;' for ordinal in (0, 1))
    # A missing access definition is not an invented zero-width operand.
    g.manifest['site']['memory_widths'] = [8]
    assert fixed_templates(weakness, g) == (f'if ({predicate}(mem[0])) goto error_handling;',)
    g.manifest['site']['memory_count'] = 0
    assert fixed_templates(weakness, g) == ()


def test_masks_and_existing_zero_width_access_are_distinct_from_missing_memory():
    g = memory_generation()
    g.manifest['site']['memory_widths'][0] = 0
    g = replace(g, plan=replace(g.plan, freed_mask=1))
    assert fixed_templates('CWE-416', g) == ('if (freed(mem[0])) goto error_handling;',)
    g.manifest['site']['memory_access'][0] = 0
    assert fixed_templates('CWE-416', g) == ()


@pytest.mark.parametrize('allocator', [None, 'main-libc-plt', 'trace-ring'])
def test_qasan_direct_templates_do_not_depend_on_bounds_provider(allocator):
    g = memory_generation(allocator=allocator, lifetime='qasan-heap-freed-shadow-v1')
    assert fixed_templates('CWE-416', g) == (
        'if (freed(mem[0])) goto error_handling;',
        'if (freed(mem[1])) goto error_handling;')
    assert bool(fixed_templates('CWE-805', g)) is (allocator is not None)
    assert fixed_templates('CWE-416', replace(g, plan=replace(g.plan, freed_mask=0))) == ()


@pytest.mark.parametrize('allocator,lifetime', [
    (None, 'requested-bytes'), ('trace-ring', 'requested-bytes'),
    ('unknown', 'requested-bytes'), ('main-libc-plt', None),
    ('main-libc-plt', 'unknown'), ('trace-ring', 'qasan-heap-freed-shadow-v2'),
])
def test_unsupported_lifetime_metadata_does_not_authorize_direct_or_wrapper(allocator, lifetime):
    g = memory_generation(allocator=allocator, lifetime=lifetime)
    assert fixed_templates('CWE-416', g) == ()
    wrapper = replace(g, plan=Plan(ranges=(('rdi', 'rdx'),)), manifest={
        **g.manifest, 'site': {'callee': 'memset', 'ranges': [['rdi', 'rdx']]}})
    assert fixed_templates('CWE-416', wrapper) == ()
    assert fixed_templates('CWE-617', g) == (TRUE,)


def test_unsupported_provider_excludes_only_its_dependent_guards():
    g = memory_generation(allocator='trace-ring')
    assert fixed_templates('CWE-416', g) == ()
    assert fixed_templates('CWE-805', g)
    assert fixed_templates('CWE-823', g)
    g.manifest['providers']['allocator'] = 'unknown'
    g.manifest['providers']['permissions'] = 'host-maps-for-guest'
    assert fixed_templates('CWE-805', g) == ()
    assert fixed_templates('CWE-823', g) == ()
    assert fixed_templates('CWE-617', g) == (TRUE,)


@pytest.mark.parametrize('allocator,lifetime', [
    ('main-libc-plt', 'requested-bytes'),
    (None, 'qasan-heap-freed-shadow-v1'),
    ('main-libc-plt', 'qasan-heap-freed-shadow-v1'),
    ('trace-ring', 'qasan-heap-freed-shadow-v1'),
])
def test_wrapper_uses_complete_authorized_access_order_not_plan_query_order(allocator, lifetime):
    source, destination = ('rsi', 'rdx'), ('rdi', 'rdx')
    g = generation(Plan(ranges=(destination, source)), site={
        'mnemonic': 'call', 'callee': 'memcpy', 'memory_count': 0,
        'ranges': [list(source), list(destination)]}, providers={
            'allocator': allocator, 'lifetime': lifetime})
    assert fixed_templates('CWE-416', g) == (
        'if (freed_range(rsi, rdx) || freed_range(rdi, rdx)) goto error_handling;',)
    indirect = replace(g, plan=replace(g.plan, memory_count=1, freed_mask=1), manifest={
        **g.manifest, 'site': {**g.manifest['site'], 'memory_count': 1,
                              'memory_widths': [8], 'memory_access': [1]}})
    assert fixed_templates('CWE-416', indirect) == fixed_templates('CWE-416', g)
    # Partial wrapper coverage is not silently offered as the full copy test.
    assert fixed_templates('CWE-416', replace(g, plan=Plan(ranges=(source,)))) == ()
    g.manifest['site']['callee'] = None
    assert fixed_templates('CWE-416', g) == ()


def test_one_byte_proved_range_does_not_require_a_memory_operand():
    g = generation(Plan(ranges=(('rdi', '1'),)), site={
        'mnemonic': 'call', 'callee': 'proved-byte-wrapper', 'memory_count': 0,
        'ranges': [['rdi', '1']]}, providers={
            'allocator': 'main-libc-plt', 'lifetime': 'requested-bytes'})
    assert fixed_templates('CWE-416', g) == ('if (freed_range(rdi, 1)) goto error_handling;',)
    assert fixed_templates('CWE-805', g) == ()


def test_observed_acceptance_counts_gaps_without_promoting_them_to_passes():
    decision = decide(iter((REPAIR, CONTROL, _observed('target', None, None))))
    assert decision.accepted
    assert (decision.repairs, decision.normal_controls, decision.gaps) == (1, 1, 1)
    assert decision.required_gaps == 1
    assert not decision.stop_guard
    assert not decide((_observed('target', None, None), CONTROL)).accepted
    assert not decide(()).accepted
    assert decide((REPAIR,)).normal_controls == 0


@pytest.mark.parametrize('outcome', ['normal', 'target', 'other-crash', None])
def test_authenticated_normal_activation_stops_unchanged_guard_even_after_crash(outcome):
    decision = decide((REPAIR, _observed('normal', outcome, (0, 1))))
    assert not decision.accepted
    assert decision.stop_guard
    assert decision.normal_activations == 1


@pytest.mark.parametrize('outcome', ['normal', 'target', 'other-crash', None])
def test_positive_hit_complete_all_zero_target_stops_destinations(outcome):
    decision = decide((_observed('target', outcome, (0, 0)),))
    assert not decision.accepted
    assert decision.stop_guard


def test_complete_missed_target_with_lost_outcome_vetoes_another_repair():
    decision = decide((REPAIR, _observed('target', None, (0, 0)), CONTROL))
    assert decision.stop_guard and not decision.accepted
    assert decision.reason == 'repair_not_observed'
    assert decision.repairs == decision.required_gaps == decision.target_failures == 1
    for unknown in (_observed('target', None, ()), _observed('target', None, None)):
        partial = decide((REPAIR, unknown, CONTROL))
        assert partial.accepted and not partial.stop_guard and partial.required_gaps == 1


@pytest.mark.parametrize('observation', [
    _observed('target', 'normal', ()),
    _observed('target', 'target', ()),
    _observed('target', None, None),
    _observed('target', 'normal', None),
    _observed('target', 'target', (0, 1)),
    _observed('target', 'other-crash', (1,)),
    _observed('normal', 'other-crash', None),
])
def test_miss_gap_timeout_and_fired_crash_do_not_stop_guard(observation):
    decision = decide((observation,))
    assert not decision.accepted
    assert not decision.stop_guard


@pytest.mark.parametrize('scope', ['target', 'normal', 'other-crash'])
@pytest.mark.parametrize('complete', [False, True])
def test_actual_trap_veto_survives_outcome_gap_and_later_repair(scope, complete):
    observation = _observed(scope, None, (2,) if complete else None, trapped=not complete)
    decision = decide((observation, REPAIR, _observed(scope, None, None)))
    assert not decision.accepted
    assert decision.reason == 'predicate-trap'
    assert decision.traps == 1
    assert decision.repairs == 1


def test_diagnostic_crash_is_not_a_required_case_rejection():
    decision = decide((REPAIR, CONTROL, _observed('other-crash', 'other-crash', (1,))))
    assert decision.accepted
    assert not decision.stop_guard
    assert decision.other_crashes == 0


def test_rejection_is_not_erased_by_subsequent_gap_or_repair():
    decision = decide((_observed('normal', 'other-crash', (0,)),
                       _observed('normal', None, None), REPAIR))
    assert not decision.accepted
    assert decision.rejections == 1
    assert decision.other_crashes == 1
    assert decision.reason == 'other_crash'


def test_observation_is_frozen_and_rejects_invalid_activity():
    with pytest.raises(FrozenInstanceError):
        REPAIR.outcome = 'target'
    for hits in (-1, True, 1.5):
        with pytest.raises(ValueError):
            Observation('target', 'normal', hits)
    with pytest.raises(ValueError):
        Observation('target', 'normal', 0, fired=True)
    with pytest.raises(ValueError):
        Observation('timeout', None, None)
    assert decide((Observation('normal', None, None, fired=True),)).stop_guard


def test_destination_preference_uses_repairs_not_trial_order_or_gaps():
    repair = decide((REPAIR,))
    gap = decide((_observed('target', None, None),))
    assert preferred_destination((0, 20, 10), ((10, repair), (20, repair))) == 20
    assert preferred_destination((0, 20, 10), ((20, gap),)) == 0
    assert preferred_destination((0, 20), ((20, repair), (20, gap))) == 20


def test_destination_rejection_accumulates_and_fallback_avoids_observed_new_crashes():
    repair = decide((REPAIR,))
    failure = decide((_observed('target', 'target', (1,)),))
    crash = decide((_observed('normal', 'other-crash', (0,)),))
    assert preferred_destination((0, 20), ((20, failure), (20, repair))) == 0
    assert preferred_destination((0, 20), ((0, crash),)) == 20
    assert preferred_destination((0, 20), ((0, crash), (20, crash))) == 0
    normal_fire = decide((REPAIR, _observed('normal', 'normal', (1,))))
    assert preferred_destination((0, 20), ((20, normal_fire),)) == 0
    with pytest.raises(ValueError):
        preferred_destination((), ())


def test_fallback_prefers_actual_partial_repairs_without_relaxing_fixed_acceptance():
    failed = decide([_observed('target', 'target', (1,))] * 10)
    missed = _observed('target', 'target', (0, 0))
    partial = decide([REPAIR] * 8 + [missed] * 2)
    assert not partial.accepted and partial.stop_guard and partial.repairs == 8
    assert preferred_destination((0, 1), [(0, failed), (1, partial)]) == 1
    for bad in (_observed('normal', 'normal', (1,)), _observed('target', 'other-crash', (1,)),
                _observed('normal', None, (2,))):
        assert preferred_destination((0, 1), [(0, failed), (1, partial), (1, decide([bad]))]) == 0


def test_pre_action_key_ignores_only_destination_specific_build_changes():
    g = memory_generation()
    manifest = deepcopy(g.manifest)
    manifest.update(destination=20, generation_id='next', execution_sha256='next',
                    artifact='other.brgpatched', files={'other.brgpatched': 'new'},
                    brgc_binding='destination-specific')
    manifest['providers']['scalar_probe_pc'] = 0xabc
    manifest['e9'].update(num_traps=1, exclude_ranges='new', relocated_calls='new')
    other = replace(g, generation_id='next', artifact=Path('other.brgpatched'),
                    destination=20, manifest=manifest)
    assert pre_action_key(g) == pre_action_key(other)
    assert len({pre_action_key(g), pre_action_key(other)}) == 1


@pytest.mark.parametrize(('field', 'value'), [
    ('site', {'address': 0x2000}),
    ('observation', {'count': 1, 'plan_sha256': 'changed-definition'}),
    ('run', {'run_id': 'other-producer'}),
    ('policy', 'other-execution-policy'),
    ('instrumentation', {'entries': [['0x1000', 'other-hook']]}),
    ('brgc_version', 2),
    ('providers', {'allocator': 'main-libc-plt', 'quarantine_bytes': 8192}),
    ('e9', {'tools': {'e9compile': 'other-native-compiler'}}),
])
def test_pre_action_key_binds_every_pre_action_semantic_contract(field, value):
    g = memory_generation()
    manifest = {**g.manifest, field: value}
    assert pre_action_key(g) != pre_action_key(replace(g, manifest=manifest))


def test_frozen_pre_action_stops_follow_recipes_not_rebased_json():
    from binradar.observation_plan import _plan_binding
    slot = {'id': 0, 'kind': 'reg', 'root': {'kind': 'reg', 'reg': 'rax'}, 'width': 8, 'signed': False}
    def action(path, recipe=slot, view='same'):
        entry = generation(Plan(observation_count=1))
        analysis = {'slots': [recipe], 'frozen_view': {'path': path}}
        entry.manifest.update(frozen_inputs={'view_id': view}, observation=_plan_binding(analysis, 1))
        return replace(entry, observation_slots=(recipe,))
    first = action('../frozen-view.json')
    second = action('../../../frozen-view.json')
    assert first.manifest['observation'] != second.manifest['observation']
    assert pre_action_key(first) == pre_action_key(second)
    assert pre_action_key(first) != pre_action_key(action('../frozen-view.json', view='different'))
    assert pre_action_key(first) != pre_action_key(action('../frozen-view.json', {**slot, 'width': 4}))


def test_pre_action_key_binds_range_queries_despite_plan_dataclass_comparison():
    g = generation(Plan(ranges=(('rdi', '1'),)))
    other = replace(g, plan=Plan(ranges=(('rsi', '1'),)))
    assert pre_action_key(g) != pre_action_key(other)
    unbound = replace(g, manifest=None)
    assert pre_action_key(unbound) != pre_action_key(replace(unbound, generation_id='other'))
