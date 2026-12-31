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
            'jobs': 2, 'llm_jobs': 1, 'llm_slots': 1}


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


def test_cli_missing_manifest_is_an_error_not_equal(tmp_path):
    root = tmp_path / 'empty'
    root.mkdir()
    result = subprocess.run([sys.executable, str(ROOT / 'benchmarks/scripts/experiment.py'),
                             'compare', str(root), str(root)], capture_output=True, text=True, timeout=3)
    assert result.returncode == 1
    assert 'manifest.json' in result.stderr
    assert not result.stdout
