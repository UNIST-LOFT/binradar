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


def _frozen_subject(root, manifest, subject):
    cohort = manifest.get('cohort')
    if isinstance(cohort, str) and cohort:
        return (subject if subject.startswith(cohort + '/') else f'{cohort}/{subject}'), cohort
    cohorts = manifest.get('cohorts')
    if isinstance(cohorts, list) and subject.partition('/')[0] in cohorts:
        return subject, subject.partition('/')[0]
    return subject, _scope(root, manifest)


def _manifest_frozen_entry(manifest: dict, subject: str) -> dict | None:
    entries = manifest.get('frozen_inputs')
    if isinstance(entries, dict) and isinstance(entries.get(subject), dict):
        return entries[subject]
    return None


def _manifest_execution_policy(manifest: dict, subject: str) -> dict | None:
    policies = manifest.get('execution_policies')
    if isinstance(policies, dict) and isinstance(policies.get(subject), dict):
        return policies[subject]
    return None


def _frozen_comparison(roots, manifests, saved, states):
    """Compare offered inputs, not independently evolving arm evidence."""
    declarations = []
    names = set()
    for side, root, manifest in zip(('baseline', 'candidate'), roots, manifests):
        subjects = {_frozen_subject(root, manifest, name)[0]: []
                    for name in manifest.get('subjects', []) if isinstance(name, str)}
        names.update(subjects)
        state = states.get(side, {})
        state_subjects = state.get('subjects')
        if not isinstance(state_subjects, dict):
            state_subjects = {}
        for raw_subject, stages in state_subjects.items():
            subject = _frozen_subject(root, manifest, raw_subject)[0]
            names.add(subject)
            if not isinstance(stages, dict):
                continue
            manifest_summary = _manifest_frozen_entry(manifest, raw_subject)
            manifest_policy = _manifest_execution_policy(manifest, raw_subject)
            for cell in stages.values():
                if not isinstance(cell, dict):
                    continue
                if cell.get('input_mode') == 'frozen' or isinstance(cell.get('frozen_inputs'), dict):
                    entry = dict(cell)
                    if not isinstance(entry.get('frozen_inputs'), dict) and manifest_summary is not None:
                        entry['frozen_inputs'] = manifest_summary
                    if entry.get('execution_policy') is None and manifest_policy is not None:
                        entry['execution_policy'] = manifest_policy
                    subjects.setdefault(subject, []).append(entry)
        for row in saved.get(side, {}).get('rows', []):
            if row.get('input_mode') == 'frozen' or isinstance(row.get('frozen_inputs'), dict):
                raw_subject = row['subject']
                subject = _frozen_subject(root, manifest, raw_subject)[0]
                names.add(subject)
                entry = dict(row)
                if not isinstance(entry.get('frozen_inputs'), dict):
                    manifest_summary = _manifest_frozen_entry(manifest, raw_subject)
                    if manifest_summary is not None:
                        entry['frozen_inputs'] = manifest_summary
                if entry.get('execution_policy') is None:
                    manifest_policy = _manifest_execution_policy(manifest, raw_subject)
                    if manifest_policy is not None:
                        entry['execution_policy'] = manifest_policy
                subjects.setdefault(subject, []).append(entry)
        manifest_frozen = manifest.get('frozen_inputs')
        if isinstance(manifest_frozen, dict):
            for raw_subject, summary in manifest_frozen.items():
                if not isinstance(raw_subject, str) or not isinstance(summary, dict):
                    continue
                subject = _frozen_subject(root, manifest, raw_subject)[0]
                names.add(subject)
                if not subjects.get(subject):
                    entry = {'input_mode': 'frozen', 'frozen_inputs': summary,
                             'budget_scope': manifest.get('budget_scope')}
                    manifest_policy = _manifest_execution_policy(manifest, raw_subject)
                    if manifest_policy is not None:
                        entry['execution_policy'] = manifest_policy
                    subjects.setdefault(subject, []).append(entry)
        declarations.append(subjects)
    input_modes = [manifest.get('input_mode') for manifest in manifests]
    live_vs_frozen = (set(input_modes) == {'live', 'frozen'})
    fields = ('subject_namespace', 'source_binding', 'time_basis', 'cutoff_ms', 'input_digest')
    reports = []
    for subject in sorted(names):
        sides = []
        for root, manifest, subjects in zip(roots, manifests, declarations):
            values = []
            for row in subjects.get(subject, []):
                summary = row.get('frozen_inputs')
                if not isinstance(summary, dict):
                    continue
                value = {key: summary[key] for key in fields[1:] if key in summary}
                value['subject_namespace'] = {'namespace': _frozen_subject(root, manifest, subject)[1],
                                              'subject': subject}
                if value not in values:
                    values.append(value)
            sides.append(values)
        checks = []
        for field in fields:
            known = [len(side) == 1 and field in side[0] for side in sides]
            values = [side[0].get(field) if len(side) == 1 else None for side in sides]
            def valid_value(value):
                if field == 'cutoff_ms':
                    return value is None or type(value) is int and value >= 0
                if field == 'time_basis':
                    return value == 'minimizer-result-ms-v1'
                if field == 'subject_namespace':
                    return isinstance(value, dict) and bool(value)
                return (isinstance(value, str) and len(value) == 64
                        and all(character in '0123456789abcdef' for character in value))
            valid = [present and valid_value(value) for present, value in zip(known, values)]
            status = ('unknown' if not all(valid) else
                      'equal' if values[0] == values[1] else 'different')
            checks.append({'field': field, 'status': status, 'baseline': values[0], 'candidate': values[1],
                           'reason': 'Missing or ambiguous saved frozen declaration' if status == 'unknown' else
                                     'Frozen declarations differ' if status == 'different' else None})
        statuses = {check['status'] for check in checks}
        if live_vs_frozen:
            status = 'different'
        else:
            status = 'different' if 'different' in statuses else 'unknown' if 'unknown' in statuses else 'equal'
        policy = []
        for subjects, manifest in zip(declarations, manifests):
            entries = []
            for row in subjects.get(subject, []):
                entry = {'arm': row.get('arm'), 'attempt_id': row.get('attempt_id'),
                         'execution_policy': row.get('execution_policy'),
                         'budget_scope': row.get('budget_scope', manifest.get('budget_scope'))}
                if entry not in entries:
                    entries.append(entry)
            policy.append(entries)
        policy_checks = []
        for field in ('execution_policy', 'budget_scope'):
            values = []
            for entries in policy:
                unique = []
                for entry in entries:
                    value = entry[field]
                    if value is not None and value not in unique:
                        unique.append(value)
                values.append(unique)
            policy_status = ('unknown' if any(len(value) != 1 for value in values) else
                             'equal' if values[0] == values[1] else 'different')
            policy_checks.append({'field': field, 'status': policy_status,
                                  'baseline': values[0], 'candidate': values[1]})
        reports.append({'subject': subject, 'same_frozen_inputs': status, 'checks': checks,
                        'baseline_inputs': sides[0], 'candidate_inputs': sides[1],
                        'baseline_policy': policy[0], 'candidate_policy': policy[1],
                        'policy_checks': policy_checks})
    statuses = {report['same_frozen_inputs'] for report in reports}
    status = 'different' if 'different' in statuses else 'equal' if statuses == {'equal'} else 'unknown'
    return status, reports


def _requested_arms(root, manifest, evidence):
    """Use saved subject dispatches, never reconstruct requests from global flags."""
    subjects = manifest.get('subjects')
    if (not isinstance(subjects, list) or not subjects
            or not all(isinstance(subject, str) and subject.strip() for subject in subjects)):
        return None
    declared = manifest.get('requested_arms')
    inventory = {}
    for subject in subjects:
        choices = []
        if isinstance(declared, dict) and subject in declared:
            choices.append(declared[subject])
        for row in evidence.get('rows', []):
            if row.get('subject') != subject:
                continue
            metadata = row.get('attempt_metadata') or {}
            if isinstance(metadata.get('arms'), dict):
                choices.append(list(metadata['arms']))
        normalized = []
        for arms in choices:
            if (not isinstance(arms, list) or not arms
                    or any(arm not in ('no-llm', 'llm') for arm in arms)
                    or len(set(arms)) != len(arms)):
                return None
            arms = sorted(arms)
            if arms not in normalized:
                normalized.append(arms)
        if len(normalized) != 1:
            return None
        inventory[_frozen_subject(root, manifest, subject)[0]] = normalized[0]
    return inventory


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
    field('budget_scope', lambda value: value in ('subject-end-to-end', 'frozen-consumer'))
    if any('synthesis_only' in m for m in manifests):
        # Equal subject caps used to buy different synthesis windows.
        check('synthesis_only', [m.get('synthesis_only', False if 'verification_reservation' in m
                                       or 'gpe-verify' in (m.get('stages') or ()) else None)
                                 for m in manifests], lambda value: type(value) is bool)
    if any(manifest.get('input_mode') in ('frozen', 'collection') or manifest.get('collect_only')
           for manifest in manifests):
        field('input_mode', lambda value: value in ('live', 'frozen', 'collection'))
        if any('verify_frozen_tail' in manifest for manifest in manifests):
            field('verify_frozen_tail', lambda value: type(value) is bool)
    if any(manifest.get('collect_only') for manifest in manifests):
        field('collect_timeout', lambda value: _positive(value, integer=True))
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
    states = {}
    for side, root, manifest in zip(('baseline', 'candidate'), roots, manifests):
        if manifest.get('workflow') != 'gpe':
            continue
        try:
            from experiment_patch_data import GPE_STAGES, _projection, read_stage
            projection = _projection()
            state = _read_json(root / 'state.json')
            states[side] = state
            evidence = []
            if manifest.get('collect_only'):
                for subject in manifest.get('subjects', []):
                    data, _ = read_stage(root, subject, 'br-gen-con', '')
                    evidence.append({**data, 'subject': subject, 'campaign_id': root.name,
                                     'evidence_stage': 'collection', 'candidate_role': 'none',
                                     'verified': False, 'final_observed': False,
                                     'collection_error': data.get('error')})
                saved[side] = {'rows': evidence, 'scope': 'source-collection-status-only'}
                continue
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
                            'termination': reason,
                            **{key: cell[key] for key in ('input_mode', 'frozen_inputs', 'frozen_view', 'budget_scope')
                               if key in cell}}
                        if 'frozen_inputs' not in gap:
                            manifest_summary = _manifest_frozen_entry(manifest, subject)
                            if manifest_summary is not None:
                                gap['frozen_inputs'] = manifest_summary
                        if 'budget_scope' not in gap and manifest.get('budget_scope'):
                            gap['budget_scope'] = manifest['budget_scope']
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
            if manifest.get('input_mode') == 'frozen':
                present = {row['subject'] for row in evidence}
                for subject in manifest.get('subjects', []):
                    if subject in present:
                        continue
                    missing_row = {'subject': subject, 'campaign_id': root.name, 'mode': 'gpe',
                        'input_mode': 'frozen', 'attempt_id': None, 'evidence_stage': 'synthesis',
                        'collection_error': 'No pinned frozen attempt evidence for declared subject',
                        'candidate_role': 'none', 'coverage': 'unavailable', 'verified': False,
                        'final_observed': False, 'matched': False, 'pairing_key': None}
                    manifest_summary = _manifest_frozen_entry(manifest, subject)
                    if manifest_summary is not None:
                        missing_row['frozen_inputs'] = manifest_summary
                    if manifest.get('budget_scope'):
                        missing_row['budget_scope'] = manifest['budget_scope']
                    evidence.append(missing_row)
            saved[side] = {'rows': projection.merge_saved_rows(evidence), 'scope': 'saved-attempts-only'}
        except (OSError, ValueError, KeyError, TypeError, _MonitorError) as exc:
            saved[side] = {'rows': [], 'collection_error': str(exc)}
    if saved:
        report['saved_evidence'] = saved
    report['same_frozen_inputs'], report['frozen_subjects'] = _frozen_comparison(roots, manifests, saved, states)
    if all(manifest.get('input_mode') == 'frozen' for manifest in manifests):
        for subject in report['frozen_subjects']:
            checks.extend({**check, 'field': f"subjects.{subject['subject']}.{check['field']}"}
                          for check in subject['policy_checks'])
    if any(manifest.get('workflow') == 'gpe' and not manifest.get('collect_only') for manifest in manifests):
        inventories = [_requested_arms(root, manifest, saved.get(side, {}))
                       for side, root, manifest in zip(('baseline', 'candidate'), roots, manifests)]
        check('requested_arms', inventories, lambda value: isinstance(value, dict) and bool(value))
    statuses = {entry['status'] for entry in checks}
    report['configured_parity'] = ('different' if 'different' in statuses else
                                   'unknown' if 'unknown' in statuses else 'equal')
    return report
