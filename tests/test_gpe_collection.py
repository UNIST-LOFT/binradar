"""Saved metadata projections preserve gaps without importing execution consumers."""
import hashlib
import json

import pytest

from binradar.gpe_collection import project_gpe, project_saved, resolve_saved_path


def no_candidate():
    return {'format': 'gpe-subject-result-v1', 'status': 'no_candidate', 'candidate': None,
            'reconciled': True, 'generation_id': 'generation', 'final_epoch': 'epoch',
            'last_completed_epoch': 'epoch', 'closure': {}, 'budget': {}, 'archive': {},
            'cleanup_gaps': {}, 'elapsed_seconds': 1, 'coverage': 'partial',
            'verified': False, 'verification': 'not_run', 'binradar_verification': 'not_run'}


@pytest.mark.parametrize('selected', ['no-llm', 'llm'])
def test_selected_arm_does_not_consult_missing_sibling_metadata(tmp_path, selected):
    payload = json.dumps(no_candidate()).encode()
    digest = hashlib.sha256(payload).hexdigest()
    receipt = {'format': 'gpe-campaign-attempt-v1', 'attempt_id': 'attempt',
               'mode': 'independent', 'arms': {
                   name: {'status': 'no_candidate', 'result': {'path': f'{name}/result.json',
                                                              'sha256': digest}}
                   for name in ('no-llm', 'llm')}}
    reads = []
    def read(path):
        assert path == tmp_path / selected / 'result.json'
        reads.append(path)
        return payload
    row, = project_saved(receipt, tmp_path, read, arms=(selected,), details=False)
    assert row['arm'] == selected and row['synthesis_status'] == 'no_candidate'
    assert row.get('collection_error') is None
    assert reads == [tmp_path / selected / 'result.json']


@pytest.mark.parametrize('held_out', [None, {'counts': {'normal': 0}, 'cases': []}])
def test_verification_held_out_comes_from_concrete_without_invented_zero(held_out):
    concrete = {'engine': 'qasan', 'status': 'not_rejected', 'coverage': 'partial'}
    if held_out is not None:
        concrete['held_out'] = held_out
    record = {'format': 'gpe-verification-v1', 'schema_version': 1,
              'verdict': 'not_rejected', 'verified': True, 'final_observed': True,
              'coverage': 'partial', 'source_publication': {
                  'generation_id': 'generation', 'epoch_id': 'epoch', 'candidate_id': 'candidate',
                  'statement': 'saved guard', 'descriptor': '0100', 'origin': 'manual',
                  'artifact_path': '/not-opened', 'artifact_sha256': 'a' * 64},
              'concrete': concrete, 'mutation': {'status': 'unavailable'},
              'held_out': {'counts': {'normal': 99}}}
    row = project_gpe(record)
    assert row['held_out'] == held_out
    assert row['verification_domains']['held_out'] == held_out
    assert row['verification_contract'] == 'historical-domain-or'
    assert row['recorded_verdict'] == 'not_rejected'
    if held_out is None:
        assert row['gpe_case_rows'] is None
    else:
        assert row['gpe_case_rows'] == []


@pytest.mark.parametrize('reference_valid', [True, False])
@pytest.mark.parametrize('concrete_status,mutation_status,mutation_coverage,disabled,held,verdict', [
    ('not_rejected', 'unavailable', 'unavailable', [], None, 'unavailable'),
    ('unavailable', 'not_rejected', 'complete', [], None, 'unavailable'),
    ('not_rejected', 'not_rejected', 'partial', [], None, 'unavailable'),
    ('not_rejected', 'not_rejected', 'complete', [], None, 'not_rejected'),
    ('not_rejected', 'not_run', 'unavailable', ['mutation'], None, 'not_rejected'),
    ('rejected', 'unavailable', 'unavailable', [], None, 'rejected'),
    ('not_rejected', 'not_rejected', 'complete', [], {'total': 0, 'evaluated': 0, 'gaps': 0}, 'unavailable'),
    ('not_rejected', 'not_rejected', 'complete', [], {'total': 1, 'evaluated': 1, 'gaps': 0}, 'not_rejected'),
])
def test_required_final_domains_never_promote_one_domain_success(
        concrete_status, mutation_status, mutation_coverage, disabled, held, verdict, reference_valid):
    if not reference_valid and verdict == 'not_rejected':
        verdict = 'unavailable'
    concrete = {'engine': 'qasan', 'status': concrete_status, 'coverage': 'complete',
                'fault_reference': {'valid': reference_valid}}
    if held is not None:
        concrete['held_out'] = held
    record = {'format': 'gpe-verification-v1', 'schema_version': 1,
              'verdict': verdict, 'verified': verdict != 'unavailable', 'final_observed': True,
              'coverage': 'complete' if verdict == 'not_rejected' else 'partial',
              'required_domains': ['concrete', *([] if disabled else ['mutation']),
                                   *(['held-out'] if held is not None else [])],
              'disabled_domains': disabled, 'source_publication': {
                  'generation_id': 'generation', 'epoch_id': 'epoch', 'candidate_id': 'candidate',
                  'statement': 'saved guard', 'descriptor': '0100', 'origin': 'manual',
                  'artifact_path': '/not-opened', 'artifact_sha256': 'a' * 64},
              'concrete': concrete, 'mutation': {'status': mutation_status,
                  'coverage': mutation_coverage, 'fault_reference': {'valid': reference_valid}}}
    row = project_gpe(record)
    assert row['verification_status'] == verdict
    assert row['verified'] is (verdict != 'unavailable')
    assert row['verification_contract'] == 'required-domains-v1'
    assert row['required_domains'] == record['required_domains']
    if verdict == 'unavailable':
        record.update(verdict='not_rejected', verified=True)
        with pytest.raises(ValueError, match='disagrees'):
            project_gpe(record)


def test_overview_does_not_build_or_retain_final_case_payloads():
    class DeferredCases(list):
        def __iter__(self):
            pytest.fail('overview materialized detailed case dictionaries')
    def domain():
        return {'status': 'not_rejected', 'coverage': 'complete',
                'fault_reference': {'valid': True}, 'counts': {'evaluated': 1},
                'cases': DeferredCases([{'id': 'private-case-payload', 'status': 'evaluated'}])}
    record = {'format': 'gpe-verification-v1', 'schema_version': 1,
              'verdict': 'not_rejected', 'verified': True, 'final_observed': True,
              'coverage': 'complete', 'source_publication': {
                  'generation_id': 'generation', 'epoch_id': 'epoch', 'candidate_id': 'candidate',
                  'statement': 'saved guard', 'descriptor': '0100', 'origin': 'manual',
                  'artifact_path': '/not-opened', 'artifact_sha256': 'a' * 64},
              'concrete': {'engine': 'qasan', **domain(), 'held_out': domain()},
              'mutation': domain(), 'frozen_tail': domain()}
    overview = project_gpe(record, details=False)
    assert overview['gpe_case_rows'] is None and overview['gpe_case_details'] is None
    assert overview['gpe_case_details_available'] is True
    assert 'private-case-payload' not in json.dumps(overview)
    assert overview['verification_domains']['concrete']['counts'] == {'evaluated': 1}
    assert overview['frozen_tail']['verdict'] == 'not_rejected'
    for value in (record['concrete'], record['concrete']['held_out'],
                  record['mutation'], record['frozen_tail']):
        value['cases'] = [{'id': 'private-case-payload', 'status': 'evaluated'}]
    detailed = project_gpe(record, details=True)
    assert [row['evidence_population'] for row in detailed['gpe_case_rows']] == [
        'concrete', 'held-out', 'mutation', 'frozen-tail']
    assert detailed['saved_metadata'] is record
    assert 'private-case-payload' in json.dumps(detailed)


def test_destination_relative_locator_is_not_relocated_twice(tmp_path):
    source, destination = tmp_path / 'source', tmp_path / 'archive'
    calls = []
    def relocate(path):
        calls.append(path)
        return destination / path.relative_to(source)
    assert resolve_saved_path('receipt.json', destination, relocate=relocate) == destination / 'receipt.json'
    assert not calls
    assert resolve_saved_path(str(source / 'receipt.json'), destination, relocate=relocate) == destination / 'receipt.json'
    assert calls == [source / 'receipt.json']


def frozen_summary(cutoff=900):
    return {'input_mode': 'frozen', 'view_id': 'v' * 64, 'input_digest': 'd' * 64,
            'source_binding': 's' * 64, 'time_basis': 'minimizer-result-ms-v1',
            'cutoff_ms': cutoff, 'source': '/unopened/source', 'offered_count': 3,
            'excluded_count': 2, 'label_counts': {'target_crash': 1, 'normal': 2, 'other_crash': 0},
            'source_cost': {'elapsed_seconds': 7200}}


@pytest.mark.parametrize('status', ['no_candidate', 'partial', 'infrastructure_error'])
def test_frozen_projection_preserves_supply_scope_and_unknown_timing(status):
    record = no_candidate()
    record.update(status=status, reconciled=status == 'no_candidate',
                  input_mode='frozen', frozen_inputs=frozen_summary(), budget_scope='frozen-consumer',
                  frozen_view={'path': '../frozen-view.json', 'sha256': 'a' * 64},
                  input_supply={'closed': True, 'offered_count': 3},
                  input_scope={'system': {'states': {'usable': 1, 'unavailable': 2}},
                               'function': {'usable': 4}},
                  timing={'consumer_elapsed_seconds': 1})
    row = project_gpe(record, details=False)
    assert row['frozen_inputs'] == frozen_summary()
    assert row['input_scope']['system']['states']['unavailable'] == 2
    assert row['input_scope']['function']['usable'] == 4
    assert 'provider_slot_wait_seconds' not in row['timing']
    assert row['budget_scope'] == 'frozen-consumer'
    assert row['verified'] is False and row['verification_status'] == 'not_run'


@pytest.mark.parametrize('different_cut', [False, True])
def test_frozen_receipt_projects_single_arm_and_partial_sibling_without_opening_view(tmp_path, different_cut):
    saved = {**no_candidate(), 'input_mode': 'frozen', 'frozen_inputs': frozen_summary(901 if different_cut else 900)}
    raw = json.dumps(saved).encode()
    receipt = {'format': 'gpe-campaign-attempt-v1', 'attempt_id': 'retry-B',
               'mode': 'independent', 'input_mode': 'frozen', 'frozen_inputs': frozen_summary(),
               'frozen_view': {'path': 'never-opened/frozen-view.json', 'sha256': 'a' * 64},
               'budget_scope': 'frozen-consumer', 'arms': {
                   'no-llm': {'status': 'no_candidate', 'result': {'path': 'result.json',
                       'sha256': hashlib.sha256(raw).hexdigest()}},
                   'llm': {'status': 'error', 'error': 'provider unavailable'}}}
    calls = []
    def read(path):
        calls.append(path)
        assert path == tmp_path / 'result.json'
        return raw
    left, right = project_saved(receipt, tmp_path, read, details=False)
    assert calls == [tmp_path / 'result.json']
    assert left['attempt_id'] == right['attempt_id'] == 'retry-B'
    assert left['frozen_inputs'] == right['frozen_inputs'] == frozen_summary()
    assert bool(left.get('collection_error')) is different_cut
    assert right['synthesis_status'] == 'error' and not right['verified']
    assert not left.get('matched') and not right.get('pairing_key')


def test_collection_receipt_is_only_stage_status_not_candidate_or_final():
    from binradar.gpe_collection import project_collection
    record = {'format': 'gpe-frozen-corpus-v1', 'subject': 'cohort/pkg/case',
              'status': 'failed', 'parent_complete': False, 'retained_counts': {'normal': 2},
              'limits': {'collect_timeout_requested': 7200, 'collect_timeout_effective': 30},
              'candidate': {'not': 'a candidate'}, 'verified': True}
    row = project_collection(record)
    assert row['mode'] == 'collection' and row['evidence_stage'] == 'collection'
    assert row['collection_status'] == 'failed'
    assert row['candidate_role'] == 'none' and not row['verified'] and not row['final_observed']
    assert 'candidate' not in row and 'gpe_case_rows' not in row
    with pytest.raises(ValueError, match='unrecognized'):
        project_gpe(record)
    with pytest.raises(ValueError, match='unrecognized'):
        project_saved(record, None, lambda _: pytest.fail('collection must not consult candidate metadata'))


@pytest.mark.parametrize('tail_status,coverage,verdict', [
    ('not_applicable', 'complete', 'not_rejected'),
    ('not_rejected', 'complete', 'not_rejected'),
    ('not_rejected', 'partial', 'unavailable'),
    ('unavailable', 'unavailable', 'unavailable'),
    ('rejected', 'partial', 'rejected'),
])
def test_requested_temporal_tail_has_separate_population_and_required_verdict(tail_status, coverage, verdict):
    record = {'format': 'gpe-verification-v1', 'schema_version': 1,
              'verdict': verdict, 'verified': verdict != 'unavailable', 'final_observed': True,
              'coverage': 'complete' if verdict == 'not_rejected' else 'partial',
              'required_domains': ['concrete', 'frozen-tail'], 'disabled_domains': ['mutation'],
              'source_publication': {'generation_id': 'generation', 'epoch_id': 'epoch',
                  'candidate_id': 'candidate', 'statement': 'saved guard', 'descriptor': '0100',
                  'origin': 'manual', 'artifact_path': '/not-opened', 'artifact_sha256': 'a' * 64},
              'concrete': {'engine': 'qasan', 'status': 'not_rejected', 'coverage': 'complete',
                           'fault_reference': {'valid': True}, 'cases': [{'id': 'selected:0'}]},
              'mutation': {'status': 'not_run'},
              'input_mode': 'frozen', 'frozen_inputs': frozen_summary(),
              'frozen_tail': {'status': tail_status, 'coverage': coverage,
                              'cases': [{'id': 'original:9', 'scope': 'other-crash'}]}}
    row = project_gpe(record)
    assert row['verification_status'] == verdict
    assert [(case['id'], case['evidence_population']) for case in row['gpe_case_rows']] == [
        ('selected:0', 'concrete'), ('original:9', 'frozen-tail')]
    assert row['verification_domains']['frozen_tail'] == record['frozen_tail']
    if verdict != 'not_rejected':
        record.update(verdict='not_rejected', verified=True)
        with pytest.raises(ValueError, match='disagrees'):
            project_gpe(record)
