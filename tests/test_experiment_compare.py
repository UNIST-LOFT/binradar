"""Read-only campaign declarations cannot substitute for measured acceptance."""
from copy import deepcopy
from importlib import import_module
import json
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def comparison(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'benchmarks/scripts'))
    return import_module('experiment_compare')


@pytest.fixture
def manifest():
    return {'subjects': ['p/one', 'p/two'], 'mode': 'independent',
            'budget_scope': 'subject-end-to-end', 'subject_timeout': 7200,
            'resource_caps': {'scope': 'campaign', 'cpu': 8, 'memory_bytes': 1024 ** 3,
                              'disk_bytes': 10 * 1024 ** 3},
            'jobs': 2, 'llm_jobs': 1, 'llm_slots': 1,
            'no_llm': False, 'fixed_only': False, 'prepare_only': False,
            'shared_original': False, 'from_stage': 'taosc-init', 'max_destinations': '16'}


def save(root, manifest):
    root.mkdir(parents=True)
    (root / 'manifest.json').write_text(json.dumps(manifest))
    return str(root)


def test_equal_declarations_do_not_claim_acceptance(tmp_path, comparison, manifest):
    baseline = save(tmp_path / 'baseline', manifest)
    candidate_record = deepcopy(manifest)
    candidate_record['subjects'].reverse()
    candidate_record['subject_timeout'] = 7200.0
    candidate = save(tmp_path / 'candidate', candidate_record)
    before = {p: p.read_bytes() for p in tmp_path.glob('*/manifest.json')}
    result = comparison.compare(baseline, candidate)
    assert result['configured_parity'] == 'equal'
    assert result['cutover'] == 'not_authorized'
    assert result['resource_usage'] == result['matched_evidence'] == result['verification'] == 'not_assessed'
    assert {p: p.read_bytes() for p in before} == before
    assert sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob('*')) == [
        'baseline', 'baseline/manifest.json', 'candidate', 'candidate/manifest.json']


@pytest.mark.parametrize('field,value', [
    ('subject_timeout', 3600), ('jobs', 3), ('llm_jobs', 2), ('llm_slots', 2),
    ('resource_caps.cpu', 4), ('resource_caps.memory_bytes', 256),
    ('resource_caps.disk_bytes', 512), ('subjects', ['p/one']), ('mode', 'paired'),
    ('no_llm', True), ('fixed_only', True), ('prepare_only', True), ('shared_original', True),
    ('from_stage', 'gpe-verify'), ('max_destinations', 'all'),
])
def test_differing_limits_or_subjects_are_not_parity(tmp_path, comparison, manifest, field, value):
    baseline = save(tmp_path / 'baseline', manifest)
    cursor = manifest
    parts = field.split('.')
    for part in parts[:-1]:
        cursor = cursor[part]
    cursor[parts[-1]] = value
    result = comparison.compare(baseline, save(tmp_path / 'candidate', manifest))
    assert result['configured_parity'] == 'different'
    assert next(check for check in result['checks'] if check['field'] == field)['status'] == 'different'


@pytest.mark.parametrize('field,value', [
    ('subject_timeout', None), ('subject_timeout', True), ('subject_timeout', 0),
    ('subject_timeout', float('nan')), ('subject_timeout', float('inf')),
    ('budget_scope', 'per-stage'), ('resource_caps', None),
    ('resource_caps.scope', 'subject'), ('resource_caps.cpu', False),
    ('resource_caps.memory_bytes', -1), ('jobs', 1.5),
    ('subjects', []), ('subjects', ['same', 'same']), ('subjects', [None]),
    ('no_llm', None), ('fixed_only', 0), ('prepare_only', 'false'), ('shared_original', []),
    ('from_stage', None), ('max_destinations', None), ('max_destinations', 0),
])
def test_missing_invalid_or_phase_local_values_stay_unknown(tmp_path, comparison, manifest, field, value):
    baseline = save(tmp_path / 'baseline', manifest)
    cursor = manifest
    parts = field.split('.')
    for part in parts[:-1]:
        cursor = cursor[part]
    cursor[parts[-1]] = value
    result = comparison.compare(baseline, save(tmp_path / 'candidate', manifest))
    assert result['configured_parity'] == 'unknown'
    assert any(check['status'] == 'unknown' and check['reason'] for check in result['checks'])


def test_legacy_phase_caps_are_not_a_subject_budget(tmp_path, comparison):
    old = {'subjects': ['p/one'], 'jobs': 50, 'llm_jobs': 10, 'llm_slots': 3,
           'mode': 'independent', 'concrete_timeout': 7200, 'synthesis_timeout': 10800}
    result = comparison.compare(save(tmp_path / 'baseline', old), save(tmp_path / 'candidate', old))
    assert result['configured_parity'] == 'unknown'
    checks = {check['field']: check['status'] for check in result['checks']}
    assert checks['subject_timeout'] == checks['resource_caps.cpu'] == 'unknown'
    assert checks['jobs'] == 'equal'


def test_alias_of_same_campaign_is_not_a_control(tmp_path, comparison, manifest):
    baseline = save(tmp_path / 'baseline', manifest)
    alias = tmp_path / 'alias'
    alias.symlink_to(baseline, target_is_directory=True)
    result = comparison.compare(baseline, str(alias))
    assert result['configured_parity'] == 'different'
    assert result['checks'][0]['reason'] == 'The same pinned campaign cannot be its own control'


def test_separate_unnamed_namespaces_do_not_merge_namesakes(tmp_path, comparison, manifest):
    baseline = save(tmp_path / 'loftix/base', manifest)
    candidate = save(tmp_path / 'arvo/new', manifest)
    result = comparison.compare(baseline, candidate)
    assert result['configured_parity'] == 'different'
    assert next(c for c in result['checks'] if c['field'] == 'subject_namespace')['status'] == 'different'


def test_explicit_combined_scope_can_move_without_relabelling(tmp_path, comparison, manifest):
    manifest.update(cohorts=['loftix', 'arvo'], subjects=['loftix/p/one', 'arvo/p/one'])
    baseline = save(tmp_path / 'original/base', manifest)
    manifest['cohorts'].reverse()
    candidate = save(tmp_path / 'archive/new', manifest)
    assert comparison.compare(baseline, candidate)['configured_parity'] == 'equal'


@pytest.mark.parametrize('budget,expected', [(7200, 0), (3600, 1), (None, 1)])
def test_cli_compares_without_dispatching_jobs(tmp_path, manifest, budget, expected):
    baseline = save(tmp_path / 'baseline', manifest)
    manifest['subject_timeout'] = budget
    candidate = save(tmp_path / 'candidate', manifest)
    result = subprocess.run([sys.executable, str(ROOT / 'benchmarks/scripts/experiment.py'),
                             'compare', baseline, candidate], capture_output=True, text=True, timeout=3)
    assert result.returncode == expected, result.stderr
    report = json.loads(result.stdout)
    assert report['format'] == 'binradar-campaign-comparison-v1'
    assert report['cutover'] == 'not_authorized'
    assert not (tmp_path / 'logs').exists()


def saved_no_candidate_campaign(root, manifest, *, planned_summary=False):
    import hashlib
    import os

    subject_root = root.parents[2] / 'p/one/work-gpe'
    result = {'format': 'gpe-subject-result-v1', 'status': 'no_candidate', 'candidate': None,
        'reconciled': True, 'generation_id': 'generation-1', 'final_epoch': 'epoch-1',
        'last_completed_epoch': 'epoch-1', 'closure': {'warm': {}, 'gaps': {}, 'exclusions': 0},
        'budget': {'elapsed': 1, 'evaluations': 0}, 'archive': {}, 'cleanup_gaps': {},
        'elapsed_seconds': 1, 'coverage': 'partial', 'verified': False,
        'verification': 'not_run', 'binradar_verification': 'not_run'}
    subject_root.mkdir(parents=True)
    result_path = subject_root / 'result.json'
    result_path.write_text(json.dumps(result))
    receipt = {'format': 'gpe-campaign-attempt-v1', 'attempt_id': 'attempt-A',
        'mode': 'independent', 'arms': {'no-llm': {'status': 'no_candidate', 'result': {
            'path': os.path.relpath(result_path, root),
            'sha256': hashlib.sha256(result_path.read_bytes()).hexdigest()}}}}
    root.mkdir(parents=True)
    (root / 'receipt.json').write_text(json.dumps(receipt))
    (root / 'manifest.json').write_text(json.dumps({**manifest, 'workflow': 'gpe'}))
    cells = {'gpe-no-llm': {'status': 'ok', 'attempt_id': 'attempt-A',
                            'attempt_receipt': 'receipt.json'}}
    cells['gpe-verify'] = {'status': 'skipped', 'attempt_id': 'attempt-A',
                         'verification_summary': 'never-started/summary.json'}
    if planned_summary:
        (root / 'never-started').mkdir()
        (root / 'never-started/summary.json').write_text('{')
    (root / 'state.json').write_text(json.dumps({'status': 'completed', 'subjects': {'p/one': cells}}))
    return root


@pytest.mark.parametrize('planned_summary', [False, True])
def test_saved_comparison_skips_unstarted_final(
        tmp_path, comparison, manifest, planned_summary):
    baseline = saved_no_candidate_campaign(tmp_path / 'logs/experiment-taosc-llm/baseline', manifest,
                                           planned_summary=planned_summary)
    candidate = saved_no_candidate_campaign(tmp_path / 'other/logs/experiment-taosc-llm/candidate', manifest)
    result = comparison.compare(str(baseline), str(candidate))
    for side in ('baseline', 'candidate'):
        row, = result['saved_evidence'][side]['rows']
        assert row['synthesis_status'] == 'no_candidate' and not row.get('collection_error')
        assert row['evidence_stage'] == 'synthesis' and row['verified'] is False


def test_saved_comparison_keeps_both_independent_stages_sharing_one_receipt(tmp_path, comparison, manifest):
    baseline = save(tmp_path / 'baseline', manifest)
    candidate = saved_no_candidate_campaign(
        tmp_path / 'logs/experiment-taosc-llm/candidate', manifest)
    receipt_path = candidate / 'receipt.json'
    receipt = json.loads(receipt_path.read_text())
    arm = deepcopy(receipt['arms']['no-llm'])
    source = candidate / arm['result']['path']
    (candidate / 'llm-result.json').write_bytes(source.read_bytes())
    arm['result']['path'] = 'llm-result.json'
    receipt['arms']['llm'] = arm
    receipt_path.write_text(json.dumps(receipt))
    state_path = candidate / 'state.json'
    state = json.loads(state_path.read_text())
    state['subjects']['p/one']['gpe-llm'] = {
        'status': 'ok', 'attempt_id': 'attempt-A', 'attempt_receipt': 'receipt.json'}
    state_path.write_text(json.dumps(state))
    rows = comparison.compare(baseline, str(candidate))['saved_evidence']['candidate']['rows']
    assert {row['arm'] for row in rows} == {'no-llm', 'llm'}
    assert all(row['synthesis_status'] == 'no_candidate' and not row.get('collection_error') for row in rows)


def test_saved_comparison_resolves_nested_metadata_after_logs_old_move(tmp_path, comparison, manifest):
    baseline = saved_no_candidate_campaign(tmp_path / 'logs/experiment-taosc-llm/baseline', manifest)
    old = tmp_path / 'logs/old/experiment-taosc-llm/baseline'
    old.parent.mkdir(parents=True)
    baseline.rename(old)
    candidate = saved_no_candidate_campaign(tmp_path / 'other/logs/experiment-taosc-llm/candidate', manifest)
    result = comparison.compare(str(old), str(candidate))
    row, = result['saved_evidence']['baseline']['rows']
    assert row['synthesis_status'] == 'no_candidate' and not row.get('collection_error')
    assert row['candidate_role'] == 'none'


@pytest.mark.parametrize('stage,evidence_stage', [
    ('taosc-init', 'preparation'), ('gpe-prepare', 'preparation'),
    ('gpe-no-llm', 'synthesis'), ('gpe-llm', 'synthesis'), ('gpe-verify', 'final'),
])
def test_failed_stage_before_receipt_remains_explicit_saved_gap(
        tmp_path, comparison, manifest, stage, evidence_stage):
    baseline = save(tmp_path / 'baseline', manifest)
    candidate = save(tmp_path / 'candidate', {**manifest, 'workflow': 'gpe'})
    state = {'subjects': {'p/one': {stage: {'status': 'failed', 'error': 'fixture stage failed'}}}}
    (Path(candidate) / 'state.json').write_text(json.dumps(state))
    report = comparison.compare(baseline, candidate)
    row, = report['saved_evidence']['candidate']['rows']
    assert row['subject'] == 'p/one' and row['stage'] == stage
    assert row['evidence_stage'] == evidence_stage
    assert row['collection_error'] == row['termination'] == 'fixture stage failed'
    assert row['coverage'] == 'unavailable' and row['candidate_role'] == 'none'
    assert row['verified'] is False and row['matched'] is False
    assert report['cutover'] == 'not_authorized'


def test_failed_final_without_summary_keeps_synthesis_and_a_separate_final_gap(
        tmp_path, comparison, manifest):
    baseline = save(tmp_path / 'baseline', manifest)
    candidate = saved_no_candidate_campaign(
        tmp_path / 'logs/experiment-taosc-llm/candidate', manifest)
    state_path = candidate / 'state.json'
    state = json.loads(state_path.read_text())
    state['subjects']['p/one']['gpe-verify'] = {'status': 'failed', 'attempt_id': 'attempt-A',
        'attempt_receipt': 'receipt.json', 'error': 'FINAL process failed before summary'}
    state_path.write_text(json.dumps(state))
    report = comparison.compare(baseline, str(candidate))
    rows = report['saved_evidence']['candidate']['rows']
    synthesis = next(row for row in rows if row.get('evidence_stage') == 'synthesis')
    final = next(row for row in rows if row.get('evidence_stage') == 'final')
    assert synthesis['synthesis_status'] == 'no_candidate' and not synthesis.get('collection_error')
    assert final['collection_error'] == 'FINAL process failed before summary'
    assert final['verified'] is False and final['final_observed'] is False


def test_cli_missing_manifest_is_an_error_not_equal(tmp_path):
    root = tmp_path / 'empty'
    root.mkdir()
    result = subprocess.run([sys.executable, str(ROOT / 'benchmarks/scripts/experiment.py'),
                             'compare', str(root), str(root)], capture_output=True, text=True, timeout=3)
    assert result.returncode == 1
    assert 'manifest.json' in result.stderr
    assert not result.stdout


def frozen_campaign(root, manifest, *, cutoff=900, omit=(), no_llm=False):
    summary = {'source_binding': 'a' * 64, 'time_basis': 'minimizer-result-ms-v1',
               'cutoff_ms': cutoff, 'input_digest': 'b' * 64, 'view_id': 'c' * 64,
               'offered_count': 3, 'excluded_count': 1, 'source': '/never/read/source'}
    for key in omit:
        summary.pop(key)
    save(root, {**manifest, 'subjects': ['p/one'], 'workflow': 'gpe', 'cohort': 'fixture',
                'input_mode': 'frozen', 'budget_scope': 'frozen-consumer',
                'verify_frozen_tail': False, 'no_llm': no_llm,
                'requested_arms': {'p/one': ['no-llm'] if no_llm else ['no-llm', 'llm']}})
    cell = {'status': 'failed', 'error': 'fixture failed before publication',
            'input_mode': 'frozen', 'frozen_inputs': summary, 'attempt_id': 'retry-A',
            'budget_scope': 'frozen-consumer', 'execution_policy': {'case_timeout': 10}}
    (root / 'state.json').write_text(json.dumps({'subjects': {'p/one': {'gpe-no-llm': cell}}}))
    return str(root)


@pytest.mark.parametrize('cutoff,omit,expected', [
    (900, (), 'equal'), (901, (), 'different'), (None, (), 'different'),
    (900, ('source_binding',), 'unknown'), (900, ('time_basis',), 'unknown'),
    (900, ('cutoff_ms',), 'unknown'), (900, ('input_digest',), 'unknown'),
])
def test_frozen_inputs_are_independent_of_configured_parity_and_membership(
        tmp_path, comparison, manifest, cutoff, omit, expected):
    baseline = frozen_campaign(tmp_path / 'baseline', manifest)
    candidate = frozen_campaign(tmp_path / 'candidate', manifest, cutoff=cutoff, omit=omit)
    result = comparison.compare(baseline, candidate)
    assert result['same_frozen_inputs'] == expected
    assert result['configured_parity'] == 'equal'
    subject, = result['frozen_subjects']
    assert subject['same_frozen_inputs'] == expected
    if cutoff != 900:
        checks = {entry['field']: entry for entry in subject['checks']}
        assert checks['input_digest']['status'] == 'equal'
        assert checks['cutoff_ms']['status'] == 'different'
    assert result['matched_evidence'] == 'not_assessed' and result['cutover'] == 'not_authorized'
    for side in ('baseline', 'candidate'):
        row, = result['saved_evidence'][side]['rows']
        assert row['synthesis_status'] == 'failed' and row['collection_error']
        assert row['candidate_role'] == 'none' and not row['matched'] and not row['verified']


@pytest.mark.parametrize('historical', [False, True])
def test_frozen_synthesis_budget_is_not_a_legacy_final_window(tmp_path, comparison, manifest, historical):
    roots = [frozen_campaign(tmp_path / side, manifest) for side in ('baseline', 'candidate')]
    for index, root in enumerate(roots):
        path = Path(root) / 'manifest.json'
        data = json.loads(path.read_bytes())
        if historical and index == 0:
            data['verification_reservation'] = {'enabled': True, 'fraction': 1 / 3, 'cap_seconds': 1800}
        else:
            data.pop('verify_frozen_tail')
            data['synthesis_only'] = True
        path.write_text(json.dumps(data))
    result = comparison.compare(*roots)
    assert result['configured_parity'] == ('different' if historical else 'equal')
    assert result['same_frozen_inputs'] == 'equal'
    assert result['verification'] == 'not_assessed'


@pytest.mark.parametrize('no_llm', [False, True])
def test_equal_frozen_inputs_do_not_match_different_arm_requests_or_policy(tmp_path, comparison, manifest, no_llm):
    baseline = frozen_campaign(tmp_path / 'baseline', manifest)
    candidate = frozen_campaign(tmp_path / 'candidate', manifest, no_llm=no_llm)
    state_path = Path(candidate) / 'state.json'
    state = json.loads(state_path.read_text())
    state['subjects']['p/one']['gpe-no-llm']['execution_policy']['case_timeout'] = 20
    state_path.write_text(json.dumps(state))
    result = comparison.compare(baseline, candidate)
    assert result['same_frozen_inputs'] == 'equal' and result['configured_parity'] == 'different'
    checks = {entry['field']: entry for entry in result['frozen_subjects'][0]['policy_checks']}
    assert checks['execution_policy']['status'] == 'different'
    assert checks['budget_scope']['status'] == 'equal'


def test_saved_subject_arm_inventory_changes_parity_without_changing_frozen_inputs(
        tmp_path, comparison, manifest):
    baseline = frozen_campaign(tmp_path / 'baseline', manifest)
    candidate = frozen_campaign(tmp_path / 'candidate', manifest)
    path = Path(candidate) / 'manifest.json'
    declaration = json.loads(path.read_text())
    # Identical global flags cannot conceal an actual verify-only/resumed arm request.
    declaration['requested_arms'] = {'p/one': ['llm']}
    path.write_text(json.dumps(declaration))
    result = comparison.compare(baseline, candidate)
    check = next(row for row in result['checks'] if row['field'] == 'requested_arms')
    assert check['status'] == result['configured_parity'] == 'different'
    assert check['baseline'] == {'fixture/p/one': ['llm', 'no-llm']}
    assert check['candidate'] == {'fixture/p/one': ['llm']}
    assert result['same_frozen_inputs'] == 'equal'
    assert result['matched_evidence'] == 'not_assessed'


@pytest.mark.parametrize('arms', [None, [], ['llm', 'llm'], [{'arm': 'llm'}]])
def test_invalid_saved_arm_inventory_is_unknown_not_equal_or_an_error(
        tmp_path, comparison, manifest, arms):
    baseline = frozen_campaign(tmp_path / 'baseline', manifest)
    candidate = frozen_campaign(tmp_path / 'candidate', manifest)
    path = Path(candidate) / 'manifest.json'
    declaration = json.loads(path.read_text())
    declaration['requested_arms'] = {'p/one': arms}
    path.write_text(json.dumps(declaration))
    result = comparison.compare(baseline, candidate)
    check = next(row for row in result['checks'] if row['field'] == 'requested_arms')
    assert check['status'] == result['configured_parity'] == 'unknown'
    assert result['same_frozen_inputs'] == 'equal'


@pytest.mark.parametrize('timeout,expected', [(3600, 'different'), (None, 'unknown')])
def test_collection_timeout_is_a_required_declared_budget(
        tmp_path, comparison, manifest, timeout, expected):
    roots = []
    for side, limit in (('baseline', 7200), ('candidate', timeout)):
        root = tmp_path / side
        save(root, {**manifest, 'workflow': 'gpe', 'subjects': ['p/one'],
                    'collect_only': True, 'collect_timeout': limit,
                    'input_mode': 'collection', 'verify_frozen_tail': False})
        (root / 'state.json').write_text(json.dumps({'subjects': {}}))
        roots.append(str(root))
    result = comparison.compare(*roots)
    check = next(row for row in result['checks'] if row['field'] == 'collect_timeout')
    assert check['status'] == result['configured_parity'] == expected
    assert result['same_frozen_inputs'] == 'unknown'


def test_frozen_comparison_keeps_missing_subject_and_ambiguous_retry(tmp_path, comparison, manifest):
    baseline = frozen_campaign(tmp_path / 'baseline', manifest)
    candidate = frozen_campaign(tmp_path / 'candidate', manifest)
    state_path = Path(candidate) / 'state.json'
    state = json.loads(state_path.read_text())
    retry = deepcopy(state['subjects']['p/one']['gpe-no-llm'])
    retry['attempt_id'] = 'retry-B'
    retry['frozen_inputs']['cutoff_ms'] = 901
    state['subjects']['p/one']['gpe-llm'] = retry
    state_path.write_text(json.dumps(state))
    path = Path(candidate) / 'manifest.json'
    declaration = json.loads(path.read_text())
    declaration['subjects'].append('p/missing')
    path.write_text(json.dumps(declaration))
    result = comparison.compare(baseline, candidate)
    assert {row['subject'] for row in result['frozen_subjects']} == {'fixture/p/one', 'fixture/p/missing'}
    assert all(row['same_frozen_inputs'] == 'unknown' for row in result['frozen_subjects'])
    rows = result['saved_evidence']['candidate']['rows']
    assert {row['attempt_id'] for row in rows if row.get('attempt_id')} == {'retry-A', 'retry-B'}
    assert next(row for row in rows if row['subject'] == 'p/missing')['collection_error']


def test_local_and_combined_subject_namespace_compare_the_same_frozen_supply(tmp_path, comparison, manifest):
    baseline = frozen_campaign(tmp_path / 'baseline', manifest)
    candidate = frozen_campaign(tmp_path / 'candidate', manifest)
    path = Path(candidate) / 'manifest.json'
    declaration = json.loads(path.read_text())
    declaration.pop('cohort')
    declaration.update(cohorts=['fixture'], subjects=['fixture/p/one'])
    path.write_text(json.dumps(declaration))
    path = Path(candidate) / 'state.json'
    state = json.loads(path.read_text())
    state['subjects']['fixture/p/one'] = state['subjects'].pop('p/one')
    path.write_text(json.dumps(state))
    result = comparison.compare(baseline, candidate)
    subject, = result['frozen_subjects']
    assert subject['subject'] == 'fixture/p/one'
    assert subject['same_frozen_inputs'] == result['same_frozen_inputs'] == 'equal'
    assert result['configured_parity'] == 'different'  # Saved campaign inventories still differ.
    assert result['matched_evidence'] == 'not_assessed'


def test_collection_comparison_is_source_status_without_candidate_or_final_parser(tmp_path, comparison, manifest, monkeypatch):
    import binradar.gpe_collection as projection
    monkeypatch.setattr(projection, 'project_saved', lambda *a, **kw: pytest.fail('candidate parser used'))
    roots = []
    for side, status in (('baseline', 'completed'), ('candidate', 'failed')):
        root = tmp_path / side
        save(root, {**manifest, 'subjects': ['p/one'], 'workflow': 'gpe',
                    'collect_only': True, 'input_mode': 'collection', 'verify_frozen_tail': False})
        (root / 'state.json').write_text(json.dumps({'subjects': {'p/one': {'br-gen-con': {
            'status': 'ok' if status == 'completed' else 'failed',
            'frozen_corpus': {'format': 'gpe-frozen-corpus-v1', 'status': status,
                              'retained_counts': {'normal': 2}}}}}}))
        roots.append(str(root))
    result = comparison.compare(*roots)
    assert result['same_frozen_inputs'] == 'unknown'
    for side, status in (('baseline', 'completed'), ('candidate', 'failed')):
        row, = result['saved_evidence'][side]['rows']
        assert row['evidence_stage'] == 'collection' and row['collection_status'] == status
        assert row['candidate_role'] == 'none' and not row['verified'] and not row['final_observed']
        assert row['synthesis_status'] is None and row['frozen_corpus']['retained_counts']['normal'] == 2


def test_live_vs_frozen_comparison_reports_different_not_unknown(tmp_path, comparison, manifest):
    live = tmp_path / 'live'
    save(live, {**manifest, 'subjects': ['p/one'], 'workflow': 'gpe', 'cohort': 'fixture',
                'input_mode': 'live', 'budget_scope': 'subject-end-to-end',
                'verify_frozen_tail': False, 'requested_arms': {'p/one': ['no-llm', 'llm']}})
    (live / 'state.json').write_text(json.dumps({'subjects': {'p/one': {'gpe-no-llm': {
        'status': 'failed', 'error': 'live fixture'}}}}))
    frozen = frozen_campaign(tmp_path / 'frozen', manifest)
    result = comparison.compare(str(live), frozen)
    checks = {entry['field']: entry['status'] for entry in result['checks']}
    assert checks['input_mode'] == 'different'
    assert checks['budget_scope'] == 'different'
    assert not any(field.startswith('subjects.') for field in checks)
    assert result['configured_parity'] == 'different'
    assert result['same_frozen_inputs'] == 'different'
    assert result['frozen_subjects'][0]['same_frozen_inputs'] == 'different'


def test_compact_frozen_state_reads_manifest_frozen_inputs_and_policy(tmp_path, comparison, manifest):
    summary = {'source_binding': 'a' * 64, 'time_basis': 'minimizer-result-ms-v1',
               'cutoff_ms': 900, 'input_digest': 'b' * 64, 'view_id': 'c' * 64,
               'offered_count': 3, 'excluded_count': 1, 'source': '/never/read/source'}
    policy = {'effective': {'case_timeout': 60.0}}
    roots = []
    for side in ('baseline', 'candidate'):
        root = tmp_path / side
        save(root, {**manifest, 'subjects': ['p/one'], 'workflow': 'gpe', 'cohort': 'fixture',
                    'input_mode': 'frozen', 'budget_scope': 'frozen-consumer',
                    'verify_frozen_tail': False, 'frozen_inputs': {'p/one': summary},
                    'execution_policies': {'p/one': policy},
                    'requested_arms': {'p/one': ['no-llm', 'llm']}})
        # Compact state.json omits frozen_inputs/execution_policy from individual stage cells.
        (root / 'state.json').write_text(json.dumps({'subjects': {'p/one': {
            'gpe-no-llm': {'status': 'failed', 'error': 'failed before receipt', 'input_mode': 'frozen'}}}}))
        roots.append(str(root))
    result = comparison.compare(*roots)
    assert result['same_frozen_inputs'] == 'equal'
    assert result['configured_parity'] == 'equal'
    subject, = result['frozen_subjects']
    assert subject['same_frozen_inputs'] == 'equal'
    assert {c['field']: c['status'] for c in subject['policy_checks']} == {
        'execution_policy': 'equal', 'budget_scope': 'equal'}
    for side in ('baseline', 'candidate'):
        row, = result['saved_evidence'][side]['rows']
        assert row['frozen_inputs'] == summary
        assert row['budget_scope'] == 'frozen-consumer'
