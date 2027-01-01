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
