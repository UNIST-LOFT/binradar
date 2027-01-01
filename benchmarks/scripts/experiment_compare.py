"""Compare declared budgets in saved campaigns; never execute or approve a cutover."""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from experiment_monitor import _MonitorError, _campaign, _read_json


def _positive(value: Any, *, integer: bool = False) -> bool:
    if type(value) not in ((int,) if integer else (int, float)):
        return False
    return value > 0 and (type(value) is int or math.isfinite(value))


def _scope(root: Path, manifest: dict) -> str | list[str]:
    # Local views created by a combined run explicitly carry their cohort.
    # Otherwise only the same campaign namespace establishes local identity.
    if isinstance(manifest.get('cohort'), str) and manifest['cohort']:
        return manifest['cohort']
    cohorts = manifest.get('cohorts')
    if isinstance(cohorts, list) and cohorts and all(isinstance(s, str) and s for s in cohorts):
        return sorted(cohorts)
    return str(root.parent)


def compare(baseline: str, candidate: str) -> dict:
    """Return field-by-field configured parity, including missing-evidence reasons.

    Equal declarations are not measurements of resource use, matched populations,
    functional preservation or independent verification. No saved file is changed.
    """
    roots = (_campaign(baseline), _campaign(candidate))
    manifests = tuple(_read_json(root / 'manifest.json') for root in roots)
    checks = []

    def check(name, values, valid, *, normalize=lambda value: value):
        missing = [side for side, value in zip(('baseline', 'candidate'), values) if not valid(value)]
        if missing:
            status, reason = 'unknown', 'Missing or invalid declaration: ' + ', '.join(missing)
        elif normalize(values[0]) != normalize(values[1]):
            status, reason = 'different', 'Declarations differ'
        else:
            status, reason = 'equal', None
        checks.append({'field': name, 'status': status, 'baseline': values[0],
                       'candidate': values[1], 'reason': reason})

    def field(name, valid, **kwargs):
        values = []
        for manifest in manifests:
            value = manifest
            for part in name.split('.'):
                value = value.get(part) if isinstance(value, dict) else None
            values.append(value)
        check(name, values, valid, **kwargs)

    check('campaign_identity', [str(root) for root in roots], lambda value: True)
    # Distinct campaigns are required; equality here means an accidental self-comparison.
    identity = checks[-1]
    identity['status'] = 'different' if roots[0] == roots[1] else 'equal'
    identity['reason'] = 'The same pinned campaign cannot be its own control' if roots[0] == roots[1] else None
    check('subject_namespace', [_scope(root, manifest) for root, manifest in zip(roots, manifests)],
          lambda value: True)
    field('subjects', lambda value: isinstance(value, list) and bool(value)
          and all(isinstance(item, str) and bool(item.strip()) for item in value)
          and len(set(value)) == len(value), normalize=sorted)
    field('mode', lambda value: value in ('paired', 'independent'))
    for name in ('no_llm', 'fixed_only', 'prepare_only', 'shared_original'):
        field(name, lambda value: type(value) is bool)
    field('from_stage', lambda value: isinstance(value, str) and bool(value.strip()))
    field('max_destinations', lambda value: value == 'all' or
          type(value) is int and value > 0 or
          isinstance(value, str) and value.isdecimal() and int(value) > 0,
          normalize=lambda value: 'all' if value == 'all' else int(value))
    field('budget_scope', lambda value: value == 'subject-end-to-end')
    field('subject_timeout', _positive)
    field('resource_caps.scope', lambda value: value == 'campaign')
    field('resource_caps.cpu', _positive)
    for name in ('resource_caps.memory_bytes', 'resource_caps.disk_bytes',
                 'jobs', 'llm_jobs', 'llm_slots'):
        field(name, lambda value: _positive(value, integer=True))
    statuses = {entry['status'] for entry in checks}
    parity = 'different' if 'different' in statuses else 'unknown' if 'unknown' in statuses else 'equal'
    measured = {}
    for side, root in zip(('baseline', 'candidate'), roots):
        res_path = root / 'resources.json'
        if res_path.is_file():
            try:
                data = _read_json(res_path)
                if data.get('format') == 'binradar-campaign-resources-v1':
                    measured[side] = data
            except Exception:
                pass
    resource_usage = 'measured' if len(measured) == 2 else 'not_assessed'
    verification_status = (
        'measured'
        if len(measured) == 2 and any(
            (m.get('verification') or {}).get(k, 0) > 0
            for m in measured.values()
            for k in ('not_rejected', 'rejected', 'unavailable')
        )
        else 'not_assessed'
    )
    report = {
        'format': 'binradar-campaign-comparison-v1',
        'baseline': str(roots[0]), 'candidate': str(roots[1]),
        'baseline_workflow': manifests[0].get('workflow', 'staged'),
        'candidate_workflow': manifests[1].get('workflow', 'staged'),
        'configured_parity': parity, 'checks': checks,
        'resource_usage': resource_usage, 'matched_evidence': 'not_assessed',
        'verification': verification_status, 'cutover': 'not_authorized',
    }
    if measured:
        report['measured'] = measured
    saved = {}
    for side, root, manifest in zip(('baseline', 'candidate'), roots, manifests):
        if manifest.get('workflow') != 'gpe':
            continue
        try:
            from experiment_patch_data import GPE_STAGES, _projection, read_stage
            projection = _projection()
            state = _read_json(root / 'state.json')
            evidence = []
            for subject, stages in state.get('subjects', {}).items():
                for stage, cell in stages.items():
                    summary = (cell.get('verification_summary')
                               if projection.verification_summary_expected(cell) else None)
                    pin = summary or cell.get('attempt_receipt')
                    failed = cell.get('status') in ('failed', 'cancelled', 'interrupted', 'error')
                    gap = None
                    if failed and (not pin or stage not in GPE_STAGES
                                   or stage == 'gpe-verify' and not summary):
                        reason = cell.get('error') or cell.get('reason') or f"{stage} {cell['status']}"
                        gap = {'subject': subject, 'stage': stage, 'campaign_id': root.name,
                            'attempt_id': cell.get('attempt_id'), 'mode': 'gpe',
                            'arm': {'gpe-no-llm': 'no-llm', 'gpe-llm': 'llm'}.get(stage),
                            'evidence_stage': ('final' if stage == 'gpe-verify' else
                                               'synthesis' if stage in GPE_STAGES else 'preparation'),
                            'synthesis_status': cell['status'], 'candidate_role': 'none',
                            'coverage': 'unavailable', 'matched': False, 'pairing_key': None,
                            'verified': False, 'final_observed': False, 'verification_status': 'not_run',
                            'collection_status': 'collection_error', 'collection_error': reason,
                            'termination': reason}
                    if stage not in GPE_STAGES or not pin:
                        if gap:
                            evidence.append(gap)
                        continue
                    data, _ = read_stage(root, subject, stage, '')
                    if 'error' in data:
                        evidence.append(gap or {'subject': subject, 'stage': stage,
                                                'collection_error': data['error']})
                    else:
                        rows = data.get('evidence_rows')
                        if rows is None:
                            rows = list(data.get('arms', {}).values())
                        if gap:
                            found = False
                            for row in rows:
                                if row.get('evidence_stage') == 'final':
                                    row.update(gap, arm=row.get('arm'),
                                               attempt_id=row.get('attempt_id') or gap['attempt_id'])
                                    found = True
                            if not found:
                                rows.append(gap)
                        evidence.extend({**row, 'subject': subject, 'campaign_id': root.name} for row in rows)
            saved[side] = {'rows': projection.merge_saved_rows(evidence), 'scope': 'saved-attempts-only'}
        except (OSError, ValueError, KeyError, TypeError, _MonitorError) as exc:
            saved[side] = {'rows': [], 'collection_error': str(exc)}
    if saved:
        report['saved_evidence'] = saved
    return report
