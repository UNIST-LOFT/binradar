"""C15: authenticated ordered evidence and real benign private native fallback."""
from dataclasses import replace
import hashlib
from pathlib import Path
import signal
import subprocess

import pytest

from binradar import gpe_capture as codec
from binradar.general_patch import Plan, render_plan
from binradar.gpe_evaluation import (
    BranchChannelError, BranchLog, Evaluator, NATIVE_POLICY, Oracle, Outcome, read_branches,
)
from binradar.gpe_generation import Generation
from binradar.observation_plan import prepare_observation_plan

ROOT = Path(__file__).resolve().parents[1]


def statement(expression):
    return f'if ({expression}) goto error_handling;'


def generation(artifact, *, plan=Plan(), invocation=('@@',), destination=0,
               generation_id='a' * 64):
    binding = codec.Binding(plan, 0x1000, destination, codec.plan_digest(plan), '0' * 64, '0' * 64)
    manifest = {'brgc_version': 1, 'selector_version': 1, 'policy': NATIVE_POLICY,
                'run': {'identity': {'invocation': list(invocation)}},
                'files': {artifact.name: hashlib.sha256(artifact.read_bytes()).hexdigest()}}
    return Generation(generation_id, artifact, plan, destination, binding=binding, manifest=manifest)


@pytest.fixture
def evaluator(tmp_path):
    artifact = tmp_path / 'synthetic.brgpatched'
    artifact.write_bytes(b'benign offline-only artifact identity')
    return Evaluator(generation(artifact))


def system_case(evaluator, tmp_path, *, oracle=Oracle('normal', 17), data=b'3'):
    path = tmp_path / 'input'
    path.write_bytes(data)
    return evaluator.system_case(path, oracle=oracle)


def recording(evaluator, case, actual, values=(0, 1, 2), *, branches=None,
              complete=True, completed=True, outcome=Outcome('normal', 17),
              branch_complete=True, zero_hits=False):
    program = codec.decode_program(actual.descriptor, evaluator.generation.plan)
    frames = []
    for index, value in enumerate(values):
        frame = codec.Frame(evaluator.generation.plan, id=actual.id, iteration=actual.iteration,
                            regs=(value,) + (0,) * 15)
        branch = codec.evaluate_program(program, frame) if branches is None else branches[index]
        frames.append(replace(frame, branch=branch))
    vector = tuple(frame.branch for frame in frames)
    return evaluator.recording(case, actual,
        capture=codec.encode_capture(evaluator.binding, frames, complete=complete),
        branch_log=BranchLog(actual, vector, branch_complete, zero_hits),
        completed=completed, outcome=outcome)


@pytest.mark.parametrize('ending', ['marker', 'partial'])
def test_direct_complete_outcome_survives_scalar_cap_without_counterfactual_reuse(evaluator, tmp_path, ending):
    from binradar.branch_runs import BranchRuns
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=9)
    saved = recording(evaluator, case, actual, values=(0, 1), complete=False)
    raw = saved.capture if ending == 'marker' else saved.capture[:-5]
    saved = replace(saved, capture=raw,
                    branch_log=BranchLog(actual, BranchRuns(((0, 65537),)), True))
    direct = evaluator._direct_result(case, actual, saved)
    assert direct.verdict == 'pass' and direct.outcome == Outcome('normal', 17)
    assert len(direct.recording.branch_log.branches) == 65537
    assert evaluator.compare(case, actual, saved).reason == 'incomplete-capture'
    alternative = evaluator.selection(statement('rax == 99'))
    assert evaluator.compare(case, alternative, saved).reason == 'incomplete-capture'
    incomplete = replace(saved, branch_log=BranchLog(actual, (0,), False))
    assert evaluator._direct_result(case, actual, incomplete).verdict == 'unavailable'


def test_direct_scalar_cap_keeps_traps_and_rejects_malformed_prefix(evaluator, tmp_path):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=9)
    saved = recording(evaluator, case, actual, values=(0,), complete=False)
    trapped = replace(saved, branch_log=BranchLog(actual, (0, 2), False),
                      completed=False, outcome=None, gap='timeout')
    assert evaluator._direct_result(case, actual, trapped).verdict == 'rejected'
    malformed = replace(saved, capture=saved.capture + b'extra')
    assert evaluator._direct_result(case, actual, malformed).verdict == 'unavailable'
    mismatched = replace(saved, branch_log=BranchLog(actual, (1, 0), True))
    assert evaluator._direct_result(case, actual, mismatched).reason == 'capture-independent-vector-mismatch'


def test_system_input_suffix_uses_frozen_poc_not_queue_name(evaluator, tmp_path):
    evaluator.generation.manifest['run']['identity']['poc'] = {'path': 'input/representative.json'}
    queue = tmp_path / 'id-000001.queue'
    queue.write_bytes(b'normal input')
    case = evaluator.system_case(queue)
    assert case.suffix == '.json'
    renamed = tmp_path / 'another.bin'
    renamed.write_bytes(queue.read_bytes())
    assert evaluator.system_case(renamed).identity == case.identity


def test_only_complete_equal_ordered_vector_reuses_actual_representative(evaluator, tmp_path):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=0)
    record = recording(evaluator, case, actual, values=(0, 0, 1, 0))
    candidate = evaluator.selection(statement('rax == 9'), id=82)
    result = evaluator.compare(case, candidate, record)
    assert result.verdict == 'pass' and result.source == 'reuse'
    assert result.representative == actual
    assert result.representative.id == 0
    assert result.outcome == Outcome('normal', 17)
    # The candidate agrees at the first two repeated states, not the third.
    divergent = evaluator.compare(case, evaluator.selection(statement('rax == 1')), record)
    assert divergent.verdict == 'unavailable'
    assert divergent.first_divergence == 2
    assert divergent.reason == 'branch-divergence'


def test_actual_entire_vector_authenticated_before_candidate(evaluator, tmp_path):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=7)
    # A candidate would diverge immediately, but corruption later in the actual
    # vector must be found before this candidate visits even its first frame.
    record = recording(evaluator, case, actual, branches=(0, 0, 1))
    result = evaluator.compare(case, evaluator.selection(statement('true')), record)
    assert result.reason == 'actual-descriptor-vector-mismatch'
    assert result.first_divergence is None


def test_predicted_suffix_trap_is_never_evaluated(evaluator, tmp_path):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=4)
    record = recording(evaluator, case, actual, values=(0, 1))
    candidate = evaluator.selection(statement('rax == 0 || 1 / 0 == 0'))
    result = evaluator.compare(case, candidate, record)
    assert result.verdict == 'unavailable'
    assert result.reason == 'branch-divergence' and result.first_divergence == 0


def test_candidate_trap_before_or_at_divergence_rejects_without_outcome(evaluator, tmp_path):
    case = system_case(evaluator, tmp_path)
    record = recording(evaluator, case, evaluator.selection(statement('false'), id=0),
                       values=(0, 1), completed=False, outcome=None)
    result = evaluator.compare(case, evaluator.selection(statement('rax / 0 == 1')), record)
    assert result.verdict == 'rejected'
    assert result.reason == 'authenticated-semantic-trap' and result.first_divergence == 0


def test_observed_actual_trap_survives_missing_capture_and_incomplete_outcome(evaluator, tmp_path):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('1 / 0 == 1'), id=15)
    record = evaluator.recording(case, actual, capture=None,
        branch_log=BranchLog(actual, (2,), False), completed=False, outcome=None, gap='timeout')
    # Local candidate IDs are not semantic cache identities.
    result = evaluator.compare(case, replace(actual, id=93), record)
    assert result.verdict == 'rejected' and result.representative.id == 15


@pytest.mark.parametrize('damage', ['marker', 'truncated', 'missing', 'branch-prefix', 'wrong-branch'])
def test_capture_gaps_cannot_reuse_prefix(evaluator, tmp_path, damage):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'))
    record = recording(evaluator, case, actual)
    if damage == 'marker':
        record = replace(record, capture=record.capture + bytes(4))
    elif damage == 'truncated':
        record = replace(record, capture=record.capture[:-1])
    elif damage == 'missing':
        record = replace(record, capture=None)
    elif damage == 'branch-prefix':
        record = replace(record, branch_log=BranchLog(actual, (0, 0), True))
    else:
        record = replace(record, branch_log=BranchLog(actual, (0, 1, 0), True))
    result = evaluator.compare(case, actual, record)
    assert result.verdict == 'unavailable' and result.reason != 'branch-divergence'


def test_zero_hit_requires_both_complete_channels_and_explicit_independent_fact(evaluator, tmp_path):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=0)
    record = recording(evaluator, case, actual, values=(), zero_hits=True)
    result = evaluator.compare(case, evaluator.selection(statement('true')), record)
    assert result.verdict == 'pass' and result.representative.id == 0
    no_fact = replace(record, branch_log=BranchLog(actual, (), True))
    assert evaluator.compare(case, actual, no_fact).reason == 'missing-independent-zero-hit-evidence'
    for missing in (None, b''):
        result = evaluator.compare(case, actual, replace(record, capture=missing))
        assert result.verdict == 'unavailable'


def test_foreign_selection_and_iteration_are_not_evidence(evaluator, tmp_path):
    actual = evaluator.selection(statement('false'), id=7)
    case = system_case(evaluator, tmp_path)
    record = recording(evaluator, case, actual)
    foreign = BranchLog(replace(actual, id=8), (0, 0, 0), True)
    assert evaluator.compare(case, actual, replace(record, branch_log=foreign)).reason == 'independent-selection-mismatch'
    with pytest.raises(ValueError, match='foreign'):
        read_branches(b'[patch] [id 7] [br 0] [v 1]\n', actual, complete=True)


def test_changed_case_oracle_plan_action_generation_artifact_rejects(evaluator, tmp_path):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'))
    record = recording(evaluator, case, actual)
    other_case = system_case(evaluator, tmp_path, data=b'4')
    changed_oracle = system_case(evaluator, tmp_path, oracle=Oracle('normal', 0))
    for foreign in (other_case, changed_oracle):
        with pytest.raises(ValueError, match='generation/case/oracle'):
            evaluator.compare(foreign, actual, record)
    artifact = evaluator.artifact
    for changes in ({'generation_id': 'b' * 64}, {'destination': 0x2000},
                    {'plan': Plan(stack_size=8)}):
        foreign_generation = generation(artifact, **changes)
        foreign_evaluator = Evaluator(foreign_generation)
        foreign_case = system_case(foreign_evaluator, tmp_path)
        with pytest.raises(ValueError, match='generation/case/oracle'):
            foreign_evaluator.compare(foreign_case, actual, record)
    artifact.write_bytes(b'changed actual artifact')
    with pytest.raises(ValueError, match='artifact changed'):
        Evaluator(evaluator.generation)


def test_owned_recording_restore_avoids_hash_but_replace_reauthenticates(evaluator, tmp_path, monkeypatch):
    from dataclasses import fields
    from binradar.gpe_evaluation import Recording
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'))
    saved = recording(evaluator, case, actual)
    assert evaluator.compare(case, actual, saved).verdict == 'pass'
    values = {item.name: getattr(saved, item.name) for item in fields(saved) if item.init}
    with monkeypatch.context() as patch:
        def unexpected(*args, **kwargs):
            raise AssertionError('owned capture restore must not hash the payload')
        patch.setattr(hashlib, 'sha256', unexpected)
        restored = Recording(**values, _trusted_fingerprint=saved.fingerprint)
    assert restored == saved
    changed = replace(restored, capture=saved.capture + b'broken')
    assert changed.fingerprint != restored.fingerprint
    assert evaluator.compare(case, actual, changed).verdict == 'unavailable'


@pytest.mark.parametrize('digest', ['', 'x' * 64, 17])
def test_recording_restore_rejects_malformed_stored_digest(evaluator, tmp_path, digest):
    from binradar.gpe_evaluation import Recording
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'))
    with pytest.raises(ValueError, match='stored recording fingerprint'):
        Recording(evaluator.context, case.identity, case.oracle.identity, actual,
                  None, None, False, None, _trusted_fingerprint=digest)


def test_equivalent_native_limits_share_case_identity(evaluator, tmp_path):
    original = system_case(evaluator, tmp_path)
    same = evaluator.system_case(original.input_path, oracle=original.oracle, timeout=60.0)
    changed = evaluator.system_case(original.input_path, oracle=original.oracle, timeout=60.5)
    assert same.identity == original.identity != changed.identity


def test_input_readmission_does_not_alias_shared_stat_versions(evaluator, tmp_path, monkeypatch):
    from binradar import native_exec
    monkeypatch.setattr(native_exec, 'file_version', lambda state: (1, 2, 3))
    first = system_case(evaluator, tmp_path, data=b'a')
    actual = evaluator.selection(statement('false'))
    saved = recording(evaluator, first, actual)
    second = system_case(evaluator, tmp_path, data=b'b')
    assert first.identity != second.identity
    with pytest.raises(ValueError, match='generation/case/oracle'):
        evaluator.compare(second, actual, saved)


def test_candidate_and_capture_decode_once_with_actual_descriptor_cache_key(evaluator, tmp_path, monkeypatch):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=2)
    record = recording(evaluator, case, actual)
    counts = {'capture': 0, 'program': 0}
    original_read, original_decode = codec.read_capture, codec.decode_program

    def read(*args, **kwargs):
        counts['capture'] += 1
        return original_read(*args, **kwargs)

    def decode(*args, **kwargs):
        counts['program'] += 1
        return original_decode(*args, **kwargs)

    monkeypatch.setattr(codec, 'read_capture', read)
    monkeypatch.setattr(codec, 'decode_program', decode)
    candidate = evaluator.selection(statement('rax == 99'), id=1)
    assert evaluator.compare(case, candidate, record).verdict == 'pass'
    assert evaluator.compare(case, replace(candidate, id=42), record).verdict == 'pass'
    assert counts == {'capture': 1, 'program': 1}
    # Reusing the same local ID with different bytes must not reuse its result.
    changed = evaluator.selection(statement('true'), id=1)
    assert evaluator.compare(case, changed, record).reason == 'branch-divergence'


@pytest.mark.parametrize('cache_bytes', [-1, True, 1.5, None])
def test_evidence_cache_rejects_invalid_budget(evaluator, cache_bytes):
    with pytest.raises(ValueError, match='cache_bytes'):
        Evaluator(evaluator.generation, cache_bytes=cache_bytes)


def test_cache_pressure_keeps_hot_capture_decoded_once(evaluator, tmp_path, monkeypatch):
    evaluator = Evaluator(evaluator.generation, cache_bytes=64 * 1024)
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=0)
    record = recording(evaluator, case, actual)
    reads = 0
    original_read = codec.read_capture

    def read(*args, **kwargs):
        nonlocal reads
        reads += 1
        return original_read(*args, **kwargs)

    monkeypatch.setattr(codec, 'read_capture', read)
    # Program/comparison pressure exceeds the budget, but each different
    # comparison touches the shared authenticated capture before admitting its
    # result. Old comparisons can go without forcing another capture decode.
    for value in range(100, 140):
        candidate = evaluator.selection(statement(f'rax == {value}'))
        assert evaluator.compare(case, candidate, record).verdict == 'pass'
        assert evaluator._cache.bytes <= evaluator._cache.limit
    assert reads == 1


@pytest.mark.parametrize('completed', [True, False])
def test_cache_pressure_evicts_old_decoded_captures(evaluator, tmp_path, monkeypatch, completed):
    evaluator = Evaluator(evaluator.generation, cache_bytes=32 * 1024)
    actual = evaluator.selection(statement('false'), id=0)
    case = system_case(evaluator, tmp_path)
    records = [recording(evaluator, case, actual, values=(value,) * 4,
                         completed=completed, outcome=Outcome('normal', 17) if completed else None)
               for value in range(12)]
    verdict = 'pass' if completed else 'unavailable'
    reads = 0
    original_read = codec.read_capture

    def read(*args, **kwargs):
        nonlocal reads
        reads += 1
        return original_read(*args, **kwargs)

    monkeypatch.setattr(codec, 'read_capture', read)
    for record in records:
        assert evaluator.compare(case, actual, record).verdict == verdict
        assert evaluator._cache.bytes <= evaluator._cache.limit
    assert reads == len(records)
    assert evaluator.compare(case, actual, records[-1]).verdict == verdict
    assert reads == len(records)
    assert evaluator.compare(case, actual, records[0]).verdict == verdict
    assert reads == len(records) + 1


@pytest.mark.parametrize('cache_bytes, hits', [(0, 3), (32 * 1024, 256)])
def test_disabled_and_oversize_evidence_remains_correct(
        evaluator, tmp_path, monkeypatch, cache_bytes, hits):
    evaluator = Evaluator(evaluator.generation, cache_bytes=cache_bytes)
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=0)
    record = recording(evaluator, case, actual, values=(0,) * hits)
    reads = 0
    original_read = codec.read_capture

    def read(*args, **kwargs):
        nonlocal reads
        reads += 1
        return original_read(*args, **kwargs)

    monkeypatch.setattr(codec, 'read_capture', read)
    for _ in range(2):
        result = evaluator.compare(case, actual, record)
        assert result.verdict == 'pass' and result.representative == actual
        assert evaluator._cache.bytes <= cache_bytes
    assert reads == 2
    if not cache_bytes:
        assert evaluator._cache.bytes == 0


@pytest.mark.parametrize('limit', [0, 32768])
def test_neutral_comparison_is_revision_pinned_and_bounded(evaluator, tmp_path, limit):
    engine = Evaluator(evaluator.generation, cache_bytes=limit)
    case = system_case(engine, tmp_path)
    neutral = engine.selection(statement('false'), id=0)
    records = {'old': recording(engine, case, neutral, values=(1,)),
               'new': recording(engine, case, neutral, values=(0,)),
               'oversize': recording(engine, case, neutral, values=(0,) * 300)}
    reads = []
    def load(revision):
        reads.append(revision)
        return records[revision]
    guard = engine.selection(statement('rax == 0'))
    assert engine.compare_neutral(case, guard, 'old', load).verdict == 'pass'
    assert engine.compare_neutral(case, guard, 'new', load).reason == 'branch-divergence'
    assert engine.compare_neutral(case, neutral, 'oversize', load).verdict == 'pass'
    trapping = engine.selection(statement('1 / rax == 0'))
    assert engine.compare_neutral(case, trapping, 'new', load).verdict == 'rejected'
    assert engine.compare_neutral(case, neutral, 'oversize', load).verdict == 'pass'
    assert reads.count('new') == (1 if limit else 2)
    assert reads.count('oversize') == 2 and engine._cache.bytes <= limit


def test_oversize_admission_preserves_small_cached_evidence(evaluator, tmp_path, monkeypatch):
    evaluator = Evaluator(evaluator.generation, cache_bytes=32 * 1024)
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=0)
    small = recording(evaluator, case, actual, values=(0,))
    oversize = recording(evaluator, case, actual, values=(0,) * 256)
    reads = 0
    original_read = codec.read_capture

    def read(*args, **kwargs):
        nonlocal reads
        reads += 1
        return original_read(*args, **kwargs)

    monkeypatch.setattr(codec, 'read_capture', read)
    assert evaluator.compare(case, actual, small).verdict == 'pass'
    assert evaluator.compare(case, actual, oversize).verdict == 'pass'
    assert evaluator.compare(case, actual, small).verdict == 'pass'
    assert reads == 2


def test_sparse_projection_retains_hot_evidence_without_expanded_slot_charge(evaluator, tmp_path, monkeypatch):
    plan = Plan(projection=True)
    evaluator = Evaluator(generation(evaluator.artifact, plan=plan), cache_bytes=24 * 1024)
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=0)
    frame = codec.Frame(plan, regs=(0,) * 16, projection=((0, 0),) * 256)
    record = evaluator.recording(case, actual,
        capture=codec.encode_capture(evaluator.binding, [frame]),
        branch_log=BranchLog(actual, (0,), True), completed=True,
        outcome=Outcome('normal', 17))
    reads = 0
    original_read = codec.read_capture

    def read(*args, **kwargs):
        nonlocal reads
        reads += 1
        return original_read(*args, **kwargs)

    monkeypatch.setattr(codec, 'read_capture', read)
    for value in (100, 101):
        candidate = evaluator.selection(statement(f'rax == {value}'))
        assert evaluator.compare(case, candidate, record).verdict == 'pass'
    # Empty projection is packed, not 256 Python objects or a 40 KiB charge.
    assert reads == 1
    assert evaluator._cache.bytes <= evaluator._cache.limit


@pytest.mark.parametrize('cache_bytes, hits', [(0, 3), (32 * 1024, 256)])
def test_disabled_and_oversize_execution_results_are_not_retained(
        evaluator, tmp_path, monkeypatch, cache_bytes, hits):
    evaluator = Evaluator(evaluator.generation, cache_bytes=cache_bytes)
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=7)
    record = recording(evaluator, case, actual, values=(0,) * hits)
    executions = 0

    def execute(case, candidate):
        nonlocal executions
        executions += 1
        return replace(evaluator.compare(case, candidate, record), source='executed')

    monkeypatch.setattr(evaluator, '_execute_system', execute)
    for _ in range(2):
        result = evaluator.evaluate(case, actual)
        assert result.verdict == 'pass' and result.source == 'executed'
    assert executions == 2


def test_execution_cache_reuses_result_without_reevaluating_actual(
        evaluator, tmp_path, monkeypatch):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=7)
    record = recording(evaluator, case, actual)
    counts = {'execute': 0, 'evaluate': 0}
    original_evaluate = codec.evaluate_program

    def evaluate_program(*args, **kwargs):
        counts['evaluate'] += 1
        return original_evaluate(*args, **kwargs)

    def execute(case, candidate):
        counts['execute'] += 1
        return replace(evaluator.compare(case, candidate, record), source='executed')

    monkeypatch.setattr(codec, 'evaluate_program', evaluate_program)
    monkeypatch.setattr(evaluator, '_execute_system', execute)
    assert evaluator.evaluate(case, actual).source == 'executed'
    cached = evaluator.evaluate(case, replace(actual, id=99))
    assert cached.verdict == 'pass' and cached.source == 'reuse'
    assert cached.representative == actual and cached.recording is record
    assert counts == {'execute': 1, 'evaluate': 3}


def test_execution_cache_does_not_bypass_native_iteration_rejection(evaluator, tmp_path, monkeypatch):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=7)
    record = recording(evaluator, case, actual)
    original_execute = evaluator._execute_system

    def execute(case, candidate):
        if candidate.iteration:
            return original_execute(case, candidate)
        return replace(evaluator.compare(case, candidate, record), source='executed')

    monkeypatch.setattr(evaluator, '_execute_system', execute)
    assert evaluator.evaluate(case, actual).verdict == 'pass'
    invalid = evaluator.evaluate(case, replace(actual, iteration=1))
    assert invalid.verdict == 'unavailable'
    assert invalid.reason == 'native-static-selection-requires-iteration-zero'
    assert evaluator.evaluate(case, replace(actual, id=99)).source == 'reuse'


def test_execution_cache_pressure_evicts_recordings_and_results(evaluator, tmp_path, monkeypatch):
    evaluator = Evaluator(evaluator.generation, cache_bytes=32 * 1024)
    actual = evaluator.selection(statement('false'), id=7)
    cases = [system_case(evaluator, tmp_path, data=str(index).encode()) for index in range(12)]
    records = {case.identity: recording(evaluator, case, actual) for case in cases}
    executions = 0

    def execute(case, candidate):
        nonlocal executions
        executions += 1
        return replace(evaluator.compare(case, candidate, records[case.identity]), source='executed')

    monkeypatch.setattr(evaluator, '_execute_system', execute)
    for case in cases:
        assert evaluator.evaluate(case, actual).verdict == 'pass'
        assert evaluator._cache.bytes <= evaluator._cache.limit
    assert evaluator.evaluate(cases[-1], replace(actual, id=99)).source == 'reuse'
    assert executions == len(cases)
    assert evaluator.evaluate(cases[0], actual).source == 'executed'
    assert executions == len(cases) + 1


def test_offline_gaps_cached_but_execution_gaps_remain_retryable(evaluator, tmp_path, monkeypatch):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'))
    complete = recording(evaluator, case, actual)
    gap = replace(complete, capture=b'not a BRGC stream', completed=False,
                  outcome=None, gap='timeout')
    reads = 0
    executions = 0
    original_read = codec.read_capture

    def read(*args, **kwargs):
        nonlocal reads
        reads += 1
        return original_read(*args, **kwargs)

    def execute(case, candidate):
        nonlocal executions
        executions += 1
        record = gap if executions == 1 else complete
        return replace(evaluator.compare(case, candidate, record), source='executed')

    monkeypatch.setattr(codec, 'read_capture', read)
    monkeypatch.setattr(evaluator, '_execute_system', execute)
    first = evaluator.compare(case, actual, gap)
    assert first.verdict == 'unavailable'
    assert evaluator.compare(case, replace(actual, id=99), gap) == first
    assert reads == 1
    assert evaluator.evaluate(case, actual).verdict == 'unavailable'
    assert evaluator.evaluate(case, actual).verdict == 'pass'
    assert evaluator.evaluate(case, actual).source == 'reuse'
    assert executions == 2 and reads == 2


@pytest.mark.parametrize('cache_bytes', [0, 32 * 1024])
def test_observed_rejection_survives_cache_pressure(evaluator, tmp_path, cache_bytes):
    evaluator = Evaluator(evaluator.generation, cache_bytes=cache_bytes)
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('1 / 0 == 1'), id=15)
    trapped = evaluator.recording(case, actual, capture=None,
        branch_log=BranchLog(actual, (2,), False), completed=False, outcome=None, gap='timeout')
    for value in range(20):
        neutral = evaluator.selection(statement('false'), id=0)
        record = recording(evaluator, case, neutral, values=(value,) * 4)
        assert evaluator.compare(case, neutral, record).verdict == 'pass'
    rejected = evaluator.compare(case, replace(actual, id=93), trapped)
    assert rejected.verdict == 'rejected' and rejected.representative == actual
    foreign = replace(trapped, branch_log=BranchLog(replace(actual, iteration=1), (2,), False))
    assert evaluator.compare(case, actual, foreign).verdict == 'unavailable'


def test_gap_is_local_to_its_case(evaluator, tmp_path):
    first = system_case(evaluator, tmp_path, data=b'a')
    second = system_case(evaluator, tmp_path, data=b'b')
    actual = evaluator.selection(statement('false'))
    missing = recording(evaluator, first, actual, complete=False)
    complete = recording(evaluator, second, actual)
    assert evaluator.compare(first, actual, missing).verdict == 'unavailable'
    assert evaluator.compare(second, actual, complete).verdict == 'pass'


def test_neutral_capture_offers_sparse_projection_and_lifetime_facts(evaluator, tmp_path):
    plan = Plan(projection=True, ranges=(('rdi', '1'),))
    evaluator = Evaluator(generation(evaluator.artifact, plan=plan))
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=0)
    slots = [(0, 0)] * 256
    slots[255], slots[0] = (100, 200), (300, 400)
    frame = codec.Frame(plan, regs=(0,) * 5 + (100,) + (0,) * 10,
                        life=(1,), projection=tuple(slots))
    record = evaluator.recording(case, actual,
        capture=codec.encode_capture(evaluator.binding, [frame]),
        branch_log=BranchLog(actual, (0,), True), completed=True,
        outcome=Outcome('normal', 17))
    equal = evaluator.selection(statement('freed_range(rdi,1) && none(c,c.begin == 100)'))
    assert evaluator.compare(case, equal, record).verdict == 'pass'
    # Slot 255 is visited first. A sparse transport must not visit slot 0 or
    # an omitted slot before it and invent the division trap in this body.
    ordered = evaluator.selection(statement('any(c,c.begin == 100 || 1 / 0 == 0)'))
    result = evaluator.compare(case, ordered, record)
    assert result.reason == 'branch-divergence' and result.first_divergence == 0
    trapped_fact = replace(frame, life=(2,))
    record = replace(record, capture=codec.encode_capture(evaluator.binding, [trapped_fact]))
    assert evaluator.compare(case, actual, record).verdict == 'pass'
    visited = evaluator.selection(statement('freed_range(rdi,1)'))
    assert evaluator.compare(case, visited, record).verdict == 'rejected'


@pytest.fixture(scope='module', params=['static', 'selectable'])
def native_generation(request, tmp_path_factory):
    work = tmp_path_factory.mktemp('gpe-evaluation-' + request.param)
    plan = Plan()
    (work / 'br_general_plan.inc').write_text(render_plan(statement('false'), plan))
    prepare_observation_plan(work, work / 'guest.orig', 0x1000)
    artifact = work / 'guest.brgpatched'
    command = ['cc', '-std=gnu11', '-O2', '-DGPE_BRGC',
               '-I' + str(ROOT / 'utils/e9patch/examples'),
               '-I' + str(ROOT / 'resources/patches'), '-I' + str(work)]
    if request.param == 'selectable':
        command.append('-DGPE_SELECTABLE')
    result = subprocess.run([*command, str(ROOT / 'tests/fixtures/gpe_case.c'), '-o', str(artifact)],
                            capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr
    return generation(artifact)


def test_native_system_overrides_ascii_locale_without_rebuilding_generation(tmp_path, monkeypatch):
    import sys

    monkeypatch.setenv('LC_ALL', 'C')
    monkeypatch.setenv('LANG', 'C')
    artifact = tmp_path / 'locale-guest'
    binding = codec.Binding(Plan(), 0x1000, 0, codec.plan_digest(Plan()), '0' * 64, '0' * 64)
    capture = codec.encode_capture(binding, [], complete=True)
    artifact.write_text(f'#!{sys.executable}\n'
        'import locale,os,sys\n'
        'locale.setlocale(locale.LC_ALL, "")\n'
        'assert os.environ["LC_ALL"] == "C.UTF-8"\n'
        'with open(sys.argv[1], "rb") as source:\n'
        '    assert source.read().decode(locale.nl_langinfo(locale.CODESET)) == "\\u00e9"\n'
        f'os.write(int(os.environ["PATCH_CACHED_FD"]), {capture!r})\n'
        'sys.exit(17)\n')
    artifact.chmod(0o755)
    engine = Evaluator(generation(artifact), cache_bytes=0)
    try:
        case = system_case(engine, tmp_path, data=b'\xc3\xa9')
        result = engine.evaluate(case, engine.selection(statement('false'), id=0))
        assert result.verdict == 'pass' and result.outcome == Outcome('normal', 17)
        assert result.recording.branch_log.zero_hits
    finally:
        engine.close()


def test_ascii_evidence_context_is_not_reused_as_utf8(evaluator, tmp_path, monkeypatch):
    from binradar import gpe_evaluation as module

    with monkeypatch.context() as historical:
        historical.setattr(module, 'SEMANTICS', 'gpe-evidence-v1/gpe1/brgc1/ordered-vector1')
        previous = Evaluator(evaluator.generation)
    try:
        old_case = system_case(previous, tmp_path)
        actual = previous.selection(statement('false'), id=0)
        saved = recording(previous, old_case, actual)
        current_case = system_case(evaluator, tmp_path)
        assert current_case.context != old_case.context
        with pytest.raises(ValueError, match='recording belongs to another generation/case/oracle'):
            evaluator.compare(current_case, actual, saved)
    finally:
        previous.close()


def test_real_native_divergence_execution_and_offline_reuse(native_generation, tmp_path):
    evaluator = Evaluator(native_generation, directory=tmp_path / 'private')
    case = system_case(evaluator, tmp_path, oracle=Oracle('normal', 128))
    neutral = evaluator.selection(statement('false'), id=0)
    baseline = evaluator.evaluate(case, neutral)
    assert baseline.verdict == 'fail' and baseline.outcome == Outcome('normal', 17)
    candidate = evaluator.selection(statement('rax == 1'), id=24)
    offline = evaluator.evaluate(case, candidate, evidence=baseline.recording, execute=False)
    assert offline.reason == 'branch-divergence' and offline.first_divergence == 1
    actual = evaluator.evaluate(case, candidate, evidence=baseline.recording)
    assert actual.verdict == 'pass' and actual.source == 'executed'
    assert actual.outcome == Outcome('normal', 128)
    assert actual.recording.branch_log.branches == (0, 1)
    equal = evaluator.selection(statement('rax >= 1'), id=25)
    reused = evaluator.evaluate(case, equal, evidence=actual.recording, execute=False)
    assert reused.verdict == 'pass' and reused.source == 'reuse'
    assert reused.representative == candidate
    exact = evaluator.evaluate(case, replace(candidate, id=99))
    assert exact.source == 'reuse' and exact.representative == candidate
    assert exact.outcome == actual.outcome
    assert not (native_generation.artifact.parent / 'guest-created').exists()
    assert not (tmp_path / 'guest-created').exists()
    assert list((tmp_path / 'private').iterdir()) == []


def test_real_native_normal_memory_byte_cap_preserves_direct_outcome(native_generation, tmp_path):
    from binradar.gpe_policy import resolve_execution_policy
    policy = resolve_execution_policy(None, options={'capture_max_bytes': 1}, environ={})
    engine = Evaluator(native_generation, cache_bytes=0, execution_policy=policy)
    try:
        path = tmp_path / 'benign-input'
        path.write_bytes(b'3')
        case = engine.system_case(path, oracle=Oracle('normal', 17), timeout=2, memory_mb=128)
        candidate = engine.selection(statement('false'), id=1)
        result = engine.evaluate(case, candidate)
        assert result.verdict == 'pass' and result.source == 'executed'
        assert result.recording.branch_log.complete
        assert result.recording.branch_log.branches == (0, 0, 0)
        assert not codec.read_capture(result.recording.capture, engine.binding).complete
        different = engine.selection(statement('rax == 99'))
        assert engine.compare(case, different, result.recording).reason == 'incomplete-capture'
    finally:
        engine.close()


def test_native_system_stages_only_inputs(native_generation, tmp_path, monkeypatch):
    evaluator = Evaluator(native_generation, cache_bytes=0)
    candidate = evaluator.selection(statement('false'), id=0)
    paths = [tmp_path / f'input-{n}' for n in range(4)]
    for path in paths:
        path.write_bytes(b'3')
    import shutil
    copies = []
    original = Path.open
    def opened(path, mode='r', *args, **kwargs):
        if mode == 'wb':
            copies.append(path.name)
        return original(path, mode, *args, **kwargs)
    def no_artifact_copy(*args, **kwargs):
        raise AssertionError('SYSTEM execution must not copy the artifact')
    def no_payload_read(path):
        raise AssertionError('admission must stream hashes, not retain whole input bytes')
    monkeypatch.setattr(shutil, 'copyfile', no_artifact_copy)
    monkeypatch.setattr(Path, 'open', opened)
    monkeypatch.setattr(Path, 'read_bytes', no_payload_read)
    cases = [evaluator.system_case(path, oracle=Oracle('normal', 17)) for path in paths]
    assert not copies
    for case in cases:
        result = evaluator.evaluate(case, candidate)
        assert result.verdict == 'pass' and result.source == 'executed'
        assert result.recording.branch_log.branches == (0, 0, 0)
    assert copies == ['.gpe-input'] * len(paths)
    assert not (native_generation.artifact.parent / 'guest-created').exists()


@pytest.mark.parametrize('change', ['different', 'identical', 'missing', 'during-copy'])
def test_lazy_input_staging_preserves_admitted_bytes(native_generation, tmp_path, monkeypatch, change):
    evaluator = Evaluator(native_generation, cache_bytes=0)
    case = system_case(evaluator, tmp_path, data=b'3')
    path = tmp_path / 'input'
    if change == 'missing':
        path.unlink()
    elif change == 'during-copy':
        original = Path.open
        def changing_open(source, mode='r', *args, **kwargs):
            if source == path and mode == 'rb':
                path.write_bytes(b'0')
            return original(source, mode, *args, **kwargs)
        monkeypatch.setattr(Path, 'open', changing_open)
    else:
        path.write_bytes(b'0' if change == 'different' else b'3')
    result = evaluator.evaluate(case, evaluator.selection(statement('false'), id=0))
    if change == 'identical':
        assert result.verdict == 'pass'
        assert result.recording.branch_log.branches == (0, 0, 0)
    else:
        assert result.verdict == 'unavailable' and result.recording is None
        assert ('input-changed-after-admission' if change != 'missing' else 'native-execution-unavailable') in result.reason


def test_direct_artifact_change_remains_unavailable(native_generation, tmp_path):
    import shutil
    artifact = tmp_path / 'admitted.brgpatched'
    shutil.copy2(native_generation.artifact, artifact)
    evaluator = Evaluator(generation(artifact))
    case = system_case(evaluator, tmp_path)
    with artifact.open('ab') as changed:
        changed.write(b'changed artifact')
    result = evaluator.evaluate(case, evaluator.selection(statement('false')))
    assert result.verdict == 'unavailable' and result.reason == 'artifact-changed-after-admission'


@pytest.mark.parametrize('changed', [False, True])
def test_committed_input_digest_skips_readmission_hash_not_execution_check(native_generation, tmp_path,
                                                                          monkeypatch, changed):
    from binradar import gpe_evaluation as module
    evaluator = Evaluator(native_generation)
    path = tmp_path / 'committed-input'
    path.write_bytes(b'3')
    admitted = hashlib.sha256(b'3').hexdigest()
    def unexpected(*args):
        raise AssertionError('committed input admission must not repeat its payload hash')
    monkeypatch.setattr(module, 'sha256', unexpected)
    case = evaluator.system_case(path, oracle=Oracle('normal', 17), admitted_sha256=admitted)
    if changed:
        path.write_bytes(b'0')
    result = evaluator.evaluate(case, evaluator.selection(statement('false'), id=0))
    if changed:
        assert result.verdict == 'unavailable' and result.reason == 'input-changed-after-admission'
    else:
        assert result.verdict == 'pass' and result.recording.branch_log.branches == (0, 0, 0)


def test_real_native_zero_hit_and_signal_are_completed(native_generation, tmp_path):
    evaluator = Evaluator(native_generation)
    zero = system_case(evaluator, tmp_path, data=b'0')
    neutral = evaluator.selection(statement('false'), id=0)
    observation = evaluator.evaluate(zero, neutral)
    assert observation.verdict == 'pass'
    assert observation.recording.branch_log.zero_hits
    assert evaluator.compare(zero, evaluator.selection(statement('true')), observation.recording).verdict == 'pass'
    crashing = system_case(evaluator, tmp_path, data=b'!', oracle=Oracle('signal', signal.SIGILL))
    actual = evaluator.evaluate(crashing, neutral)
    assert actual.verdict == 'pass' and actual.outcome == Outcome('signal', signal.SIGILL)


@pytest.mark.parametrize('mutable', [False, True])
def test_absolute_execution_watchdog_preserves_case_identity_and_retryable_gaps(
        evaluator, tmp_path, monkeypatch, mutable):
    from contextlib import contextmanager
    import os
    from types import SimpleNamespace
    from binradar import gpe_evaluation as native

    case = system_case(evaluator, tmp_path)
    identity = case.identity
    actual = evaluator.selection(statement('false'), id=0)
    clock = SimpleNamespace(now=10., deadline=100. if mutable else 10.2, complete=False)
    evaluator.execution_deadline = (lambda: clock.deadline) if mutable else clock.deadline
    monkeypatch.setattr(native, 'time', SimpleNamespace(monotonic=lambda: clock.now))
    waits, reaped = [], []
    raw = codec.encode_capture(evaluator.binding,
        [codec.Frame(evaluator.generation.plan, id=0, iteration=0, branch=0, regs=(0,) * 16)])

    class Process:
        def wait(self, *, timeout):
            waits.append(timeout)
            if clock.complete:
                return 17
            clock.now += timeout
            if mutable and len(waits) == 1:
                # Producer cutoff tightens an already-running native wait.
                clock.deadline = clock.now + .01
            raise subprocess.TimeoutExpired('benign-watchdog-fixture', timeout)

    @contextmanager
    def spawn(*args, **kwargs):
        if clock.complete:
            branches, capture, rle = kwargs['pass_fds']
            os.write(branches, b'[patch] [id 0] [br 0] [v 0]\n')
            os.write(capture, raw)
        try:
            yield SimpleNamespace(process=Process(), failure=None)
        finally:
            reaped.append(True)

    monkeypatch.setattr(native.qasan_execution, 'spawn', spawn)
    result = evaluator.evaluate(case, actual)
    assert result.verdict == 'unavailable' and result.reason == 'execution-deadline'
    assert result.outcome is None
    assert len(reaped) == 1
    assert sum(waits) == pytest.approx(.06 if mutable else .2)
    assert case.timeout == 60 and case.identity == identity
    assert evaluator.system_case(case.input_path, oracle=case.oracle, timeout=60).identity == identity

    # A subject watchdog gap is not a reusable native outcome for this identity.
    clock.complete, clock.deadline = True, 20.
    if not mutable:
        evaluator.execution_deadline = clock.deadline
    retried = evaluator.evaluate(case, actual)
    assert retried.verdict == 'pass' and retried.source == 'executed'
    assert retried.outcome == Outcome('normal', 17)
    assert len(reaped) == 2


@pytest.mark.parametrize('crossing', ['wait-return', 'cleanup', 'capture-decode'])
def test_completed_native_result_survives_host_deadline_crossing(
        evaluator, tmp_path, monkeypatch, crossing):
    from contextlib import contextmanager
    import os
    from types import SimpleNamespace
    from binradar import gpe_evaluation as native

    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('false'), id=0)
    clock = SimpleNamespace(now=1.)
    evaluator.execution_deadline = 2.
    monkeypatch.setattr(native, 'time', SimpleNamespace(monotonic=lambda: clock.now))
    raw = codec.encode_capture(evaluator.binding, [
        codec.Frame(evaluator.generation.plan, id=0, iteration=0, branch=0, regs=(0,) * 16)])
    reaped = []

    class Process:
        def wait(self, *, timeout):
            assert timeout == 1.
            if crossing == 'wait-return':
                clock.now = 3.
            return 17

    @contextmanager
    def spawn(*args, **kwargs):
        branches, capture, rle = kwargs['pass_fds']
        os.write(branches, b'[patch] [id 0] [br 0] [v 0]\n')
        os.write(capture, raw)
        try:
            yield SimpleNamespace(process=Process(), failure=None)
        finally:
            reaped.append(True)
            if crossing == 'cleanup':
                clock.now = 3.

    temporary_file = native.tempfile.TemporaryFile
    files = []

    @contextmanager
    def outputs(*args, **kwargs):
        with temporary_file(*args, **kwargs) as output:
            files.append(output)
            if crossing == 'capture-decode' and len(files) == 2:
                read_output = output.read
                def read(*args):
                    raw = read_output(*args)
                    clock.now = 3.
                    return raw
                yield SimpleNamespace(fileno=output.fileno, seek=output.seek, read=read)
            else:
                yield output

    monkeypatch.setattr(native.qasan_execution, 'spawn', spawn)
    monkeypatch.setattr(native.tempfile, 'TemporaryFile', outputs)
    result = evaluator.evaluate(case, actual)
    assert reaped == [True] and clock.now == 3.
    assert result.verdict == 'pass' and result.outcome == Outcome('normal', 17)
    assert result.recording.completed and result.recording.gap is None
    assert result.recording.capture == raw
    assert result.recording.branch_log.branches == (0,)


def test_expired_absolute_watchdog_does_not_spawn(evaluator, tmp_path, monkeypatch):
    from types import SimpleNamespace
    from binradar import gpe_evaluation as native

    case = system_case(evaluator, tmp_path)
    evaluator.execution_deadline = 5.
    monkeypatch.setattr(native, 'time', SimpleNamespace(monotonic=lambda: 5.))
    monkeypatch.setattr(native.qasan_execution, 'spawn',
                        lambda *args, **kwargs: pytest.fail('expired native work was launched'))
    result = evaluator.evaluate(case, evaluator.selection(statement('false'), id=0))
    assert result.verdict == 'unavailable' and result.reason == 'execution-deadline'
    assert case.timeout == 60


def test_real_observed_trap_survives_timeout(native_generation, tmp_path):
    evaluator = Evaluator(native_generation)
    input_path = tmp_path / 'timeout-input'
    input_path.write_bytes(b't')
    case = evaluator.system_case(input_path, timeout=0.15)
    trap = evaluator.selection(statement('1 / 0 == 1'))
    result = evaluator.evaluate(case, trap)
    assert result.verdict == 'rejected' and result.reason == 'authenticated-semantic-trap'
    assert result.recording.completed is False
    assert result.recording.branch_log.branches == (2,)


def test_native_fault_diagnostic_is_not_zero_hit_success(native_generation, tmp_path):
    evaluator = Evaluator(native_generation)
    neutral = evaluator.selection(statement('false'), id=0)
    guest_exit = system_case(evaluator, tmp_path, data=b'x', oracle=Oracle('normal', 125))
    assert evaluator.evaluate(guest_exit, neutral).verdict == 'pass'
    failed = system_case(evaluator, tmp_path, data=b'e', oracle=Oracle('normal', 125))
    result = evaluator.evaluate(failed, neutral)
    assert result.verdict == 'unavailable'
    assert result.reason == 'gpe-runtime-capture-failure'
    assert not result.recording.branch_log.complete
    assert not result.recording.branch_log.zero_hits


def test_branch_failure_preserves_observed_trap_but_never_a_reusable_prefix(evaluator, tmp_path):
    case = system_case(evaluator, tmp_path)
    actual = evaluator.selection(statement('1 / 0 == 1'), id=15)
    channel = b'[patch] [id 15] [br 2] [v 0]\n[gpe-error] capture failed\n'
    with pytest.raises(BranchChannelError) as error:
        read_branches(channel, actual, complete=True)
    assert not error.value.log.complete
    record = evaluator.recording(case, actual, capture=None, branch_log=error.value.log,
                                 completed=False, outcome=None)
    assert evaluator.compare(case, actual, record).verdict == 'rejected'
    other = evaluator.selection(statement('false'))
    assert evaluator.compare(case, other, record).verdict == 'unavailable'


def test_scratch_creation_failure_is_case_local(native_generation, tmp_path):
    blocked = tmp_path / 'not-a-directory'
    blocked.write_bytes(b'owned fixture file')
    evaluator = Evaluator(native_generation, directory=blocked)
    case = system_case(evaluator, tmp_path)
    result = evaluator.evaluate(case, evaluator.selection(statement('false')))
    assert result.verdict == 'unavailable'
    assert result.reason.startswith('native-execution-unavailable:')


def test_qasan_neutral_and_divergence_keep_the_bound_oracle(evaluator, tmp_path, monkeypatch):
    from types import SimpleNamespace
    from binradar import gpe_evaluation as native

    evaluator.generation.manifest['qasan_system'] = {'source': str(tmp_path)}
    oracle = native.system_oracle(evaluator.generation, Oracle('normal', 17))
    case = system_case(evaluator, tmp_path, oracle=oracle)
    calls = []

    def probe(staged, work, timeout, memory_mb, *, selection, capture, deadline):
        assert staged.read_bytes() == b'3' and staged.parent == work
        calls.append(selection)
        branch = int(selection.id != 0)
        frame = codec.Frame(evaluator.generation.plan, id=selection.id,
                            iteration=0, branch=branch, regs=(1,) + (0,) * 15)
        capture.write(codec.encode_capture(evaluator.binding, [frame]))
        return (SimpleNamespace(exit_info='ok' if branch else 'crash',
                                concrete_fault_addr=None if branch else 0x1234, patch_hit_cnt=1),
                f'[patch] [id {selection.id}] [br {branch}] [v 0]\n'.encode(), None)

    evaluator._qasan = SimpleNamespace(probe=probe)
    monkeypatch.setattr(native.qasan_execution, 'spawn',
                        lambda *a, **kw: pytest.fail('QASAN cannot fall back to native execution'))
    neutral = evaluator.selection(statement('false'), id=0)
    baseline = evaluator.evaluate(case, neutral)
    assert baseline.verdict == 'fail' and baseline.outcome == Outcome('qasan-crash', 0x1234)
    equal = evaluator.selection(statement('rax == 9'))
    assert evaluator.evaluate(case, equal, evidence=baseline.recording, execute=False).verdict == 'fail'
    candidate = evaluator.selection(statement('rax == 1'))
    offline = evaluator.evaluate(case, candidate, evidence=baseline.recording, execute=False)
    assert offline.verdict == 'unavailable' and offline.reason == 'branch-divergence'
    actual = evaluator.evaluate(case, candidate, evidence=baseline.recording)
    assert actual.verdict == 'pass' and actual.outcome == Outcome('qasan-normal')
    assert actual.recording.branch_log.branches == (1,)
    assert actual.recording.oracle_identity == oracle.identity
    assert evaluator.evaluate(case, replace(candidate, id=9)).source == 'reuse'
    assert calls == [neutral, candidate]


@pytest.mark.parametrize('gap', ['timeout', 'qasan-crash-identity-unavailable',
                                 'qasan-outcome-unavailable', 'qasan-branch-count-mismatch',
                                 'incomplete-capture'])
def test_qasan_evidence_gaps_never_become_native_success(evaluator, tmp_path, monkeypatch, gap):
    from types import SimpleNamespace
    from binradar import gpe_evaluation as native

    evaluator.generation.manifest['qasan_system'] = {'source': str(tmp_path)}
    case = system_case(evaluator, tmp_path, oracle=native.system_oracle(evaluator.generation, Oracle()))
    candidate = evaluator.selection(statement('true'))

    def probe(staged, work, timeout, memory_mb, *, selection, capture, deadline):
        frame = codec.Frame(evaluator.generation.plan, id=selection.id, iteration=0,
                            branch=1, regs=(0,) * 16)
        capture.write(codec.encode_capture(evaluator.binding, [frame], complete=gap != 'incomplete-capture'))
        completed = gap in ('qasan-branch-count-mismatch', 'incomplete-capture')
        result = SimpleNamespace(exit_info='ok', concrete_fault_addr=None,
                                 patch_hit_cnt=2 if gap == 'qasan-branch-count-mismatch' else 1)
        return (result if completed else None,
                f'[patch] [id {selection.id}] [br 1] [v 0]\n'.encode(), None if completed else gap)

    evaluator._qasan = SimpleNamespace(probe=probe)
    monkeypatch.setattr(native.qasan_execution, 'spawn',
                        lambda *a, **kw: pytest.fail('missing QASAN evidence cannot use native outcomes'))
    result = evaluator.evaluate(case, candidate)
    if gap == 'incomplete-capture':
        assert result.verdict == 'pass' and result.reason == 'scalar-capture-truncated'
        assert result.outcome == Outcome('qasan-normal')
        assert evaluator.evaluate(case, candidate).source == 'reuse'
        different = evaluator.selection(statement('rax == 99'))
        assert evaluator.compare(case, different, result.recording).reason == 'incomplete-capture'
    else:
        assert result.verdict == 'unavailable' and result.reason == gap
        assert evaluator.evaluate(case, candidate).source == 'executed'


def test_qasan_observed_trap_survives_missing_completion(evaluator, tmp_path):
    from types import SimpleNamespace
    from binradar.gpe_evaluation import system_oracle

    evaluator.generation.manifest['qasan_system'] = {'source': str(tmp_path)}
    case = system_case(evaluator, tmp_path, oracle=system_oracle(evaluator.generation, Oracle()))
    candidate = evaluator.selection(statement('1 / 0 == 1'))
    evaluator._qasan = SimpleNamespace(probe=lambda *a, **kw:
        (None, b'[patch] [id 1] [br 2] [v 0]\n', 'timeout'))
    result = evaluator.evaluate(case, candidate)
    assert result.verdict == 'rejected' and result.reason == 'authenticated-semantic-trap'
    assert result.outcome is None and not result.recording.completed


@pytest.mark.parametrize('branch', [None, 1, 2])
@pytest.mark.parametrize('capture', [False, True])
def test_qasan_zero_count_checks_actual_witnesses(evaluator, tmp_path, branch, capture):
    from types import SimpleNamespace
    from binradar.gpe_evaluation import system_oracle

    evaluator.generation.manifest['qasan_system'] = {'source': str(tmp_path)}
    case = system_case(evaluator, tmp_path, oracle=system_oracle(evaluator.generation, Oracle()))
    candidate = evaluator.selection(statement('1 / 0 == 1' if branch == 2 else 'true'))

    def probe(*args, capture, **kwargs):
        if capture is not None:
            capture.write(codec.encode_capture(evaluator.binding, []))
        text = b'' if branch is None else f'[patch] [id 1] [br {branch}] [v 0]\n'.encode()
        return SimpleNamespace(exit_info='ok', concrete_fault_addr=None, patch_hit_cnt=0), text, None

    evaluator._qasan = SimpleNamespace(probe=probe)
    result = evaluator.evaluate(case, candidate, capture=capture)
    expected = {None: ('pass', None), 1: ('unavailable', 'qasan-branch-count-mismatch'),
                2: ('rejected', 'authenticated-semantic-trap')}
    assert (result.verdict, result.reason) == expected[branch]
    log = result.recording.branch_log
    assert log.branches == (() if branch is None else (branch,))
    assert log.complete is (branch is None)
    assert log.zero_hits is (branch is None)


def test_compact_decision_vector_stays_cached_by_storage_not_hits(evaluator, tmp_path, monkeypatch):
    from types import SimpleNamespace
    from binradar.branch_runs import BranchRuns
    from binradar.gpe_evaluation import system_oracle

    evaluator = Evaluator(evaluator.generation, cache_bytes=32 * 1024)
    evaluator.generation.manifest['qasan_system'] = {'source': str(tmp_path)}
    case = system_case(evaluator, tmp_path, oracle=system_oracle(evaluator.generation, Oracle()))
    candidate = evaluator.selection(statement('true'))
    calls = []

    def probe(*args, **kwargs):
        calls.append(True)
        return (SimpleNamespace(exit_info='ok', concrete_fault_addr=None, patch_hit_cnt=10**9),
                b'[patch-rle] [id 1] [br 1] [v 0] [n 1000000000]\n', None)

    evaluator._qasan = SimpleNamespace(probe=probe)
    monkeypatch.setattr(BranchRuns, '__iter__',
                        lambda self: pytest.fail('compressed cache admission expanded hits'))
    result = evaluator.evaluate(case, candidate, capture=False)
    cached = evaluator.evaluate(case, replace(candidate, id=9), capture=False)
    assert result.verdict == cached.verdict == 'pass'
    assert cached.source == 'reuse' and calls == [True]
    assert 0 < evaluator._cache.bytes <= evaluator._cache.limit


def test_qasan_oracle_requires_new_generation_binding(evaluator, tmp_path):
    from binradar.gpe_evaluation import system_oracle

    oracle = Oracle('normal', 17)
    assert system_oracle(evaluator.generation, oracle) is oracle
    with pytest.raises(ValueError, match='bound generation'):
        system_case(evaluator, tmp_path, oracle=Oracle('qasan-normal', None, 'qasan-main-v2'))
    for value in (0, 17):
        with pytest.raises(ValueError, match='oracle expectation'):
            Oracle('qasan-normal', value, 'qasan-main-v2')


@pytest.mark.parametrize('fault', [None, 0x1234, 0x5678])
def test_qasan_decision_only_keeps_exact_outcome_without_scalar_capture(
        evaluator, tmp_path, monkeypatch, fault):
    from types import SimpleNamespace
    from binradar import gpe_evaluation as native

    evaluator.generation.manifest['qasan_system'] = {'source': str(tmp_path)}
    case = system_case(evaluator, tmp_path, oracle=native.system_oracle(evaluator.generation, Oracle()))
    candidate = evaluator.selection(statement('rax == 1'))
    calls = []

    def probe(staged, work, timeout, memory_mb, *, selection, capture, deadline):
        calls.append(capture is not None)
        if capture is not None:
            frame = codec.Frame(evaluator.generation.plan, id=selection.id, branch=1,
                                regs=(1,) + (0,) * 15)
            capture.write(codec.encode_capture(evaluator.binding, [frame]))
        return (SimpleNamespace(exit_info='ok' if fault is None else 'crash',
                                concrete_fault_addr=fault, patch_hit_cnt=1),
                f'[patch] [id {selection.id}] [br 1] [v 0]\n'.encode(), None)

    evaluator._qasan = SimpleNamespace(probe=probe)
    monkeypatch.setattr(native.qasan_execution, 'spawn',
                        lambda *a, **kw: pytest.fail('control fixture cannot execute'))
    # No scalar file is even created for a decision-only run.
    with monkeypatch.context() as scoped:
        scoped.setattr(native.tempfile, 'TemporaryFile',
                       lambda **kw: pytest.fail('unneeded scalar capture channel'))
        result = evaluator.evaluate(case, candidate, capture=False)
    assert result.verdict == ('pass' if fault is None else 'fail')
    assert result.outcome == (Outcome('qasan-normal') if fault is None else Outcome('qasan-crash', fault))
    assert result.recording.capture is None and result.recording.branch_log.branches == (1,)
    assert evaluator.evaluate(case, replace(candidate, id=9), capture=False).source == 'reuse'
    assert calls == [False]
    # Exact execution outcomes are cached, but never fabricated as scalar/vector reuse.
    offline = evaluator.evaluate(case, candidate, evidence=result.recording, execute=False)
    assert offline.verdict == 'unavailable' and offline.reason == 'missing-capture'
    different = evaluator.selection(statement('rax != 0'))
    assert evaluator.compare(case, different, result.recording).reason == 'missing-capture'
    full = evaluator.evaluate(case, candidate)
    assert full.verdict == result.verdict and full.recording.capture is not None
    assert calls == [False, True]


@pytest.mark.parametrize('damage', ['timeout', 'runtime', 'foreign-id', 'foreign-iteration',
                                   'count', 'missing-branches', 'diagnostic'])
def test_qasan_decision_only_gaps_remain_retryable(evaluator, tmp_path, damage):
    from types import SimpleNamespace
    from binradar.gpe_evaluation import system_oracle

    evaluator.generation.manifest['qasan_system'] = {'source': str(tmp_path)}
    case = system_case(evaluator, tmp_path, oracle=system_oracle(evaluator.generation, Oracle()))
    candidate = evaluator.selection(statement('true'))
    calls = []

    def probe(*args, selection, capture, **kwargs):
        assert capture is None
        calls.append(selection)
        text = b'[patch] [id 1] [br 1] [v 0]\n'
        if damage == 'foreign-id':
            text = text.replace(b'id 1', b'id 9')
        elif damage == 'foreign-iteration':
            text = text.replace(b'v 0', b'v 1')
        elif damage == 'missing-branches':
            text = b''
        elif damage == 'diagnostic':
            text += b'[gpe-capture-error] failed\n'
        gap = {'timeout': 'timeout', 'runtime': 'gpe-runtime-error'}.get(damage)
        return (None if gap else SimpleNamespace(exit_info='ok', concrete_fault_addr=None,
                                                patch_hit_cnt=2 if damage == 'count' else 1), text, gap)

    evaluator._qasan = SimpleNamespace(probe=probe)
    for _ in range(2):
        result = evaluator.evaluate(case, candidate, capture=False)
        assert result.verdict == 'unavailable' and result.reason
        assert not result.recording.branch_log.complete
    assert len(calls) == 2


@pytest.mark.parametrize('gap', [None, 'timeout', 'gpe-runtime-error'])
def test_qasan_decision_only_trap_survives_outcome_and_channel_gaps(evaluator, tmp_path, gap):
    from types import SimpleNamespace
    from binradar.gpe_evaluation import system_oracle

    evaluator.generation.manifest['qasan_system'] = {'source': str(tmp_path)}
    case = system_case(evaluator, tmp_path, oracle=system_oracle(evaluator.generation, Oracle()))
    candidate = evaluator.selection(statement('1 / rax == 1'))
    evaluator._qasan = SimpleNamespace(probe=lambda *args, **kwargs:
        (None if gap else SimpleNamespace(exit_info='ok', concrete_fault_addr=None, patch_hit_cnt=1),
         b'[patch] [id 1] [br 2] [v 0]\n', gap))
    result = evaluator.evaluate(case, candidate, capture=False)
    assert result.verdict == 'rejected' and result.reason == 'authenticated-semantic-trap'
    assert result.recording.capture is None and result.recording.branch_log.branches == (2,)


@pytest.mark.parametrize('kind', ['neutral', 'native', 'function'])
def test_decision_only_cannot_weaken_other_capture_requirements(evaluator, tmp_path, kind):
    from binradar.gpe_evaluation import system_oracle

    evaluator.generation.manifest['qasan_system'] = {'source': str(tmp_path)}
    oracle = Oracle() if kind == 'native' else system_oracle(evaluator.generation, Oracle())
    case = system_case(evaluator, tmp_path, oracle=oracle)
    candidate = evaluator.selection(statement('false' if kind == 'neutral' else 'true'))
    if kind == 'function':
        case = replace(case, kind='FUNCTION')
    with pytest.raises(ValueError, match='nonneutral QASAN SYSTEM'):
        evaluator.evaluate(case, candidate, capture=False)


def test_wire_only_selection_stays_unavailable_to_resident(evaluator, tmp_path):
    case = replace(system_case(evaluator, tmp_path), kind='FUNCTION',
                   oracle=Oracle('resident-normal', None), mutation_id=1)
    wire_only = replace(evaluator.selection(statement('false')), statement=None)
    result = evaluator.evaluate_functions([case], wire_only)
    assert result[0].verdict == 'unavailable'
    assert result[0].reason == 'resident-statement-unavailable'


def test_function_without_matching_parent_is_explicitly_unavailable(evaluator, tmp_path):
    # A stored function identity never grants restoration from a BRGC capture.
    case = system_case(evaluator, tmp_path)
    function = replace(case, kind='FUNCTION', oracle=Oracle('resident-normal', None),
                       endpoint=tmp_path / 'missing.sock', resident_id='old-parent',
                       execution_sha256='c' * 64, mutation_id=1)
    result = evaluator.evaluate(function, evaluator.selection(statement('true')))
    assert result.verdict == 'unavailable'
    assert 'resident' in result.reason


@pytest.mark.parametrize('runs', [(), ((0, 1),), ((0, 10**9),),
                                ((0, 2), (1, 1), (0, 3), (2, 1)),
                                tuple((i % 2, 1) for i in range(32))])
def test_ordered_rle_does_not_expand_hit_vectors(runs):
    from binradar.branch_runs import BranchRuns
    from binradar.gpe_evaluation import Selection
    selected = Selection(b'GPE\x01\x00', id=0)
    raw = b''.join(f'[patch-rle] [id 0] [br {branch}] [v 0] [n {count}]\n'.encode()
                   for branch, count in runs)
    log = read_branches(raw, selected, complete=True, zero_hits=not runs)
    assert len(log.branches) == sum(count for _, count in runs)
    assert (1 in log.branches) == any(branch == 1 for branch, _ in runs)
    assert (2 in log.branches) == any(branch == 2 for branch, _ in runs)
    if runs:
        assert isinstance(log.branches, BranchRuns)
        assert len(log.branches.encode()) < 256


@pytest.mark.parametrize('bad', [b'[patch-rle] [id 9] [br 2] [v 0] [n 3]\n',
                                b'[patch-rle] [id 0] [br 2] [v 1] [n 3]\n',
                                b'[patch-rle] [id 0] [br 2] [v 0] [n 0]\n',
                                b'[patch-rle] [id 0] [br 2] [v 0] [n 9223372036854775807]\n',
                                b'[patch-rle] [id 0] [br 2] [v 0] [n 3]'])
def test_bad_rle_retains_only_ordered_witness_prefix(bad):
    from binradar.gpe_evaluation import Selection
    selected = Selection(b'GPE\x01\x00', id=0)
    with pytest.raises(BranchChannelError) as failure:
        read_branches(b'[patch] [id 0] [br 1] [v 0]\n' + bad, selected, complete=True)
    assert failure.value.log.branches == (1,)
    assert not failure.value.log.complete
    assert 2 not in failure.value.log.branches


def test_system_policy_limits_and_case_identity(evaluator, tmp_path):
    from binradar.gpe_policy import execution_identity, resolve_execution_policy
    policy = resolve_execution_policy(options={'case_timeout': 180, 'memory_mb': 12288,
                                              'capture_max_bytes': 67108864}, environ={})
    evaluator.generation.manifest['execution_policy'] = execution_identity(policy)
    bound = Evaluator(evaluator.generation)
    path = tmp_path / 'benign input.bin'
    path.write_bytes(b'normal')
    case = bound.system_case(path)
    assert (case.timeout, case.memory_mb) == (180, 12288)
    assert bound.execution_policy['effective']['capture_max_bytes'] == 67108864
    overridden = bound.system_case(path, timeout=3, memory_mb=32)
    assert (overridden.timeout, overridden.memory_mb) == (3, 32)
    assert case.identity != overridden.identity
    assert bound.context != evaluator.context


@pytest.mark.parametrize('branch', [1, 2])
def test_zero_hit_claim_retains_contradictory_authenticated_witness(branch):
    from binradar.gpe_evaluation import Selection, NEUTRAL

    selected = Selection(NEUTRAL)
    text = f'[patch] [id 1] [br {branch}] [v 0]\n'.encode()
    with pytest.raises(BranchChannelError) as failure:
        read_branches(text, selected, complete=True, zero_hits=True)
    assert failure.value.log.branches == (branch,)
    assert not failure.value.log.complete and not failure.value.log.zero_hits


@pytest.mark.parametrize('foreign', [b'id 9] [br 2] [v 0', b'id 1] [br 2] [v 9'])
def test_runtime_marker_does_not_allow_skipping_foreign_selection(foreign):
    from binradar.gpe_evaluation import Selection, NEUTRAL

    text = (b'[patch] [id 1] [br 1] [v 0]\n[gpe-error] capture failed\n'
            + b'[patch-rle] [' + foreign + b'] [n 3]\n'
            + b'[patch-rle] [id 1] [br 2] [v 0] [n 3]\n')
    with pytest.raises(BranchChannelError) as failure:
        read_branches(text, Selection(NEUTRAL), complete=True)
    assert failure.value.log.branches == (1,)
    assert not failure.value.log.complete and 2 not in failure.value.log.branches


def test_text_rle_and_flush_boundaries_have_identical_ordered_vectors():
    from binradar.gpe_evaluation import Selection
    selected = Selection(b'GPE\x01\x00', id=0)
    text = b''.join(f'[patch] [id 0] [br {branch}] [v 0]\n'.encode()
                    for branch in (0, 0, 0, 1, 1, 1, 0))
    flushed = (b'[patch-rle] [id 0] [br 0] [v 0] [n 2]\n'
               b'[patch] [id 0] [br 0] [v 0]\n'
               b'[patch-rle] [id 0] [br 1] [v 0] [n 2]\n'
               b'[patch] [id 0] [br 1] [v 0]\n'
               b'[patch-rle] [id 0] [br 0] [v 0] [n 1]\n')
    plain = read_branches(text, selected, complete=True)
    compact = read_branches(flushed, selected, complete=True)
    assert plain.branches == compact.branches == (0, 0, 0, 1, 1, 1, 0)


@pytest.mark.parametrize('deadline', [True, False])
def test_native_host_timeout_wins_over_guest_and_branch_errors(evaluator, tmp_path, monkeypatch, deadline):
    from contextlib import contextmanager
    import os
    from types import SimpleNamespace
    from binradar import gpe_evaluation as native
    clock = SimpleNamespace(now=1.)
    monkeypatch.setattr(native, 'time', SimpleNamespace(monotonic=lambda: clock.now))
    evaluator.execution_deadline = 1.1 if deadline else None
    path = tmp_path / 'benign'
    path.write_bytes(b'benign')
    case = evaluator.system_case(path, timeout=60 if deadline else .1)
    class Process:
        def wait(self, *, timeout):
            clock.now += timeout
            raise subprocess.TimeoutExpired('benign timeout', timeout)
    @contextmanager
    def spawn(*args, **kwargs):
        os.write(kwargs['pass_fds'][0], b'malformed branch\n')
        os.write(kwargs['stderr'].fileno(), b'[gpe-error] guest diagnostic\n')
        yield SimpleNamespace(process=Process(), failure=None)
    monkeypatch.setattr(native, 'system_spawn', spawn)
    result = evaluator.evaluate(case, evaluator.selection(statement('false'), id=0))
    assert result.verdict == 'unavailable'
    assert result.reason == ('execution-deadline' if deadline else 'timeout')
    assert not result.recording.completed


def test_native_unexpected_value_error_is_not_hidden(evaluator, tmp_path, monkeypatch):
    from contextlib import contextmanager
    from binradar import gpe_evaluation as native
    @contextmanager
    def broken(*args, **kwargs):
        raise ValueError('fixture programming error')
        yield
    monkeypatch.setattr(native, 'system_spawn', broken)
    case = system_case(evaluator, tmp_path)
    with pytest.raises(ValueError, match='fixture programming error'):
        evaluator.evaluate(case, evaluator.selection(statement('false'), id=0))


@pytest.mark.parametrize('failure,reason', [
    ('namespace', 'mount-namespace-unavailable'), ('deadline', 'execution-deadline')])
def test_native_namespace_setup_failure_has_stable_reason(evaluator, tmp_path, monkeypatch, failure, reason):
    from contextlib import contextmanager
    from binradar import gpe_evaluation as native
    from binradar._gpe_system_worker import NamespaceUnavailable
    @contextmanager
    def unavailable(*args, **kwargs):
        raise NamespaceUnavailable('fixture denial') if failure == 'namespace' else TimeoutError('fixture cutoff')
        yield
    monkeypatch.setattr(native, 'system_spawn', unavailable)
    case = system_case(evaluator, tmp_path)
    result = evaluator.evaluate(case, evaluator.selection(statement('false'), id=0))
    assert result.verdict == 'unavailable' and result.reason == reason
