"""Project saved GPE JSON only; never authenticate artifacts or load execution code."""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re


_SUBJECT = 'gpe-subject-result-v1'
_PUBLICATION = 'gpe-synthesis-publication-v1'
_VERIFICATION = 'gpe-verification-v1'
_PAIRED = 'gpe-paired-result-v1'
_ORIGINS = ('fixed', 'manual', 'no-llm', 'llm')


def decode_metadata(raw, source):
    """Decode a strict saved JSON object without importing execution consumers."""
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError(f'duplicate JSON key: {key}')
            value[key] = item
        return value
    def invalid(value):
        raise ValueError(f'invalid JSON constant: {value}')
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    if not isinstance(value, dict):
        raise ValueError(f'JSON object required: {source}')
    return value


def _object(value, label):
    if not isinstance(value, dict):
        raise ValueError(f'{label} must be an object')
    return value


def _text(value, label, *, nullable=False):
    if nullable and value is None:
        return value
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'{label} must be a nonempty string')
    return value


def _count(value, label):
    if type(value) is not int or value < 0:
        raise ValueError(f'{label} must be a nonnegative integer')
    return value


def _number(value, label):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f'{label} must be a finite nonnegative number')
    return value


def _unverified(value, label, *, verification=False):
    if value.get('verified') is not False:
        raise ValueError(f'{label} requires verified=false; GPE is never FINAL')
    for key in ('verification', 'binradar_verification', 'verification_status'):
        if ((verification and key != 'verification_status') or key in value) and value.get(key) != 'not_run':
            raise ValueError(f'{label}.{key} must be not_run')
    if value.get('final_observed', False) is not False:
        raise ValueError(f'{label} cannot claim FINAL observations')


def _coverage(value, label, *, publication=False):
    if value not in (('complete', 'partial') if publication else ('complete', 'partial', 'unavailable')):
        raise ValueError(f'{label} has missing or invalid coverage')
    return value


def _publication(record):
    _object(record, 'GPE publication')
    if (record.get('format') != _PUBLICATION or record.get('kind') != 'gpe-direct-candidate'
            or record.get('status') != 'published'):
        raise ValueError('invalid saved GPE publication format/kind/status')
    _unverified(record, 'GPE publication', verification=True)
    for key in ('generation_id', 'context', 'epoch_id', 'scope_digest', 'evaluation_id'):
        _text(record.get(key), f'GPE publication.{key}')
    candidate = _object(record.get('candidate'), 'GPE candidate')
    for key in ('id', 'statement', 'descriptor'):
        _text(candidate.get(key), f'GPE candidate.{key}')
    if candidate.get('origin') not in _ORIGINS:
        raise ValueError('invalid GPE candidate origin')
    descriptor = record.get('descriptor')
    if (descriptor != candidate['descriptor'] or not isinstance(descriptor, str)
            or not re.fullmatch(r'(?:[0-9a-f]{2})+', descriptor)):
        raise ValueError('GPE candidate descriptor mismatch or malformed descriptor')
    origins = record.get('origins')
    if (not isinstance(origins, list) or any(origin not in _ORIGINS for origin in origins)
            or origins != sorted(set(origins)) or candidate['origin'] not in origins):
        raise ValueError('invalid GPE publication origin provenance')
    artifact = _object(record.get('artifact'), 'GPE artifact')
    _text(artifact.get('path'), 'GPE artifact.path')
    if not isinstance(artifact.get('sha256'), str) or not re.fullmatch(r'[0-9a-f]{64}', artifact['sha256']):
        raise ValueError('invalid GPE artifact SHA-256 metadata')
    # A path/hash pair is saved identity, not permission to open an archived binary.
    report = _object(record.get('report'), 'GPE report')
    _unverified(report, 'GPE report')
    if report.get('format') != 'gpe-synthesis-v1' or report.get('mode') != 'host':
        raise ValueError('GPE publication requires a saved host synthesis report')
    for key in ('generation_id', 'context', 'epoch_id', 'scope_digest', 'evaluation_id', 'candidate'):
        if report.get(key) != record.get(key):
            raise ValueError(f'GPE report/publication {key} mismatch')
    if report.get('rejected') is not False or report.get('trap_witness') is not None:
        raise ValueError('published GPE report claims a rejected candidate')
    rows = report.get('rows')
    exclusions = report.get('exclusions')
    if not isinstance(rows, list) or not rows or not isinstance(exclusions, list):
        raise ValueError('GPE report requires nonempty rows and explicit exclusions')
    for exclusion in exclusions:
        _object(exclusion, 'GPE exclusion')
    qualification = _object(report.get('qualification'), 'GPE qualification')
    oracle = _object(report.get('oracle_basis'), 'GPE oracle basis')
    domains = {domain: dict.fromkeys(('total', 'known_outcomes', 'unknown_outcomes', 'target_crashes',
               'other_crashes', 'comparable', 'regressions', 'normal_fires', 'repairs', 'traps', 'gaps'), 0)
               for domain in ('system', 'function')}
    # Keep scope transitions separate from the publication's all-scope counters.
    # Count here, before the overview discards the individual case payloads.
    observations = {domain: dict.fromkeys(('targets', 'target_observed', 'target_removed', 'target_normal',
                                           'controls', 'branch_comparable', 'branch_match'), 0)
                    for domain in domains}
    seen = set()
    for item in rows:
        item = _object(item, 'GPE report row')
        identity = _text(item.get('id'), 'GPE row.id')
        if identity in seen:
            raise ValueError('duplicate GPE report row identity')
        seen.add(identity)
        domain = item.get('domain')
        if domain not in domains:
            raise ValueError('invalid GPE report row domain')
        _text(item.get('scope'), 'GPE row.scope')
        if item.get('outcome') not in (None, 'normal', 'target', 'other-crash'):
            raise ValueError('invalid GPE report row outcome')
        for key in ('fired', 'trapped'):
            if type(item.get(key)) is not bool:
                raise ValueError(f'GPE row.{key} must be boolean')
        if item['trapped']:
            raise ValueError('published GPE report contains a predicate trap')
        if item.get('regression') is not None and type(item['regression']) is not bool:
            raise ValueError('GPE row.regression must be boolean or null')
        if item.get('hits') is not None:
            _count(item['hits'], 'GPE row.hits')
        # Required nullable fields must not turn omitted evidence into a known outcome.
        if not {'outcome', 'hits', 'regression'} <= item.keys():
            raise ValueError('GPE report row is missing outcome/hits/regression metadata')
        observed = observations[domain]
        if item['scope'] == 'target':
            observed['targets'] += 1
            observed['target_observed'] += item['outcome'] is not None
            observed['target_removed'] += item['outcome'] in ('normal', 'other-crash')
            observed['target_normal'] += item['outcome'] == 'normal'
        elif item['scope'] == 'normal':
            observed['controls'] += 1
            # GPE compares against the neutral hit count and checks for fires/traps.
            # No saved comparison means unknown, not an unchanged branch vector.
            if item['regression'] is not None and item['hits'] is not None:
                observed['branch_comparable'] += 1
                observed['branch_match'] += not item['regression'] and not item['fired']
        counts = domains[domain]
        counts['total'] += 1
        counts['known_outcomes'] += item['outcome'] is not None
        counts['unknown_outcomes'] += item['outcome'] is None
        counts['target_crashes'] += item['outcome'] == 'target'
        counts['other_crashes'] += item['outcome'] == 'other-crash'
        counts['comparable'] += item['regression'] is not None
        counts['regressions'] += item['regression'] is True
        counts['normal_fires'] += item['scope'] == 'normal' and item['fired']
        counts['repairs'] += (item['scope'] == 'target' and item['outcome'] == 'normal'
                              and item['hits'] is not None and item['fired'] and not item['trapped'])
        counts['traps'] += item['trapped']
        counts['gaps'] += item['outcome'] is None or item['hits'] is None
    for domain, counts in domains.items():
        counts['excluded'] = sum(str(item.get('domain', '')).lower() == domain for item in exclusions)
    summary = _object(record.get('summary'), 'GPE summary')
    _unverified(summary, 'GPE summary')
    _count(summary.get('total'), 'GPE summary.total')
    _count(summary.get('excluded'), 'GPE summary.excluded')
    saved_domains = _object(summary.get('domains'), 'GPE summary.domains')
    for domain, counts in domains.items():
        saved_counts = _object(saved_domains.get(domain), f'GPE summary.{domain}')
        for key in counts:
            _count(saved_counts.get(key), f'GPE summary.{domain}.{key}')
    if type(summary.get('known_trap_rejected')) is not bool:
        raise ValueError('GPE summary.known_trap_rejected must be boolean')
    expected = {'total': len(rows), 'domains': domains, 'excluded': len(exclusions),
                'known_trap_rejected': False, 'fixed_qualification': qualification,
                'oracle_basis': oracle, 'verified': False}
    def agrees(saved, required):
        # Reporting diagnostics may grow independently of the publication
        # contract. Every required field, including nested domain counters,
        # must still agree with the independently derived report summary.
        if isinstance(required, dict):
            return isinstance(saved, dict) and all(
                key in saved and agrees(saved[key], value) for key, value in required.items())
        return type(saved) is type(required) and saved == required
    if not agrees(summary, expected):
        raise ValueError('GPE summary disagrees with its saved synthesis report')
    if not any(counts['known_outcomes'] for counts in domains.values()):
        raise ValueError('published GPE candidate has no known host observations')
    if candidate['origin'] == 'fixed' and (qualification.get('accepted') is not True
                                          or _count(qualification.get('repairs'), 'fixed repairs') <= 0):
        raise ValueError('fixed GPE candidate has no saved observed qualification')
    coverage = _coverage(record.get('coverage'), 'GPE publication', publication=True)
    if coverage == 'complete' and (exclusions or any(counts['gaps'] for counts in domains.values())):
        raise ValueError('complete GPE publication contradicts saved gaps/exclusions')
    if 'selector' in record:
        selector = _object(record['selector'], 'GPE selector')
        _unverified(selector, 'GPE selector')
        if selector.get('descriptor') != descriptor:
            raise ValueError('GPE selector descriptor mismatch')
    return candidate, summary, observations


def _project_verification(record):
    _object(record, 'GPE verification')
    if record.get('format') != _VERIFICATION or record.get('schema_version') != 1:
        raise ValueError('invalid GPE verification format/schema')
    verdict = record.get('verdict')
    if verdict not in ('not_rejected', 'rejected', 'unavailable'):
        raise ValueError('invalid GPE verification verdict')
    verified = record.get('verified')
    expected_verified = verdict in ('not_rejected', 'rejected')
    if verified is not expected_verified:
        raise ValueError('GPE verification verified flag disagrees with verdict')
    if record.get('final_observed') is not True:
        raise ValueError('GPE verification requires final_observed=true')
    coverage = _coverage(record.get('coverage'), 'GPE verification')
    src = _object(record.get('source_publication'), 'GPE verification.source_publication')
    for key in ('generation_id', 'epoch_id', 'candidate_id', 'statement', 'descriptor', 'artifact_path'):
        _text(src.get(key), f'GPE verification.source_publication.{key}')
    if src.get('origin') not in _ORIGINS:
        raise ValueError('invalid GPE verification candidate origin')
    if not isinstance(src.get('artifact_sha256'), str) or not re.fullmatch(r'[0-9a-f]{64}', src['artifact_sha256']):
        raise ValueError('invalid GPE verification artifact SHA-256')
    concrete = _object(record.get('concrete'), 'GPE verification.concrete')
    if concrete.get('engine') not in ('qasan', 'native'):
        raise ValueError('invalid GPE verification concrete engine')
    if concrete.get('status') not in ('not_rejected', 'rejected', 'unavailable', 'not_run'):
        raise ValueError('invalid GPE verification concrete status')
    mutation = _object(record.get('mutation'), 'GPE verification.mutation')
    if mutation.get('status') not in ('not_rejected', 'rejected', 'unavailable', 'not_run'):
        raise ValueError('invalid GPE verification mutation status')
    statuses = (concrete['status'], mutation['status'])
    required = record.get('required_domains')
    disabled = record.get('disabled_domains')
    if 'required_domains' not in record and 'disabled_domains' not in record:
        # Retain the historical saved verdict as such, never present its
        # cross-domain OR rule as current required-domain acceptance.
        contract = 'historical-domain-or'
        expected = ('rejected' if 'rejected' in statuses else
                    'not_rejected' if 'not_rejected' in statuses else 'unavailable')
    else:
        contract = 'required-domains-v1'
        if (not isinstance(required, list) or not all(isinstance(name, str) for name in required)
                or len(set(required)) != len(required) or 'concrete' not in required
                or not set(required) <= {'concrete', 'mutation', 'held-out', 'frozen-tail'}
                or disabled not in ([], ['mutation'])
                or ('mutation' in required) != ('mutation' not in disabled)):
            raise ValueError('invalid GPE verification required/disabled domains')
        if 'mutation' in disabled and mutation['status'] != 'not_run':
            raise ValueError('disabled GPE mutation verification must be not_run')
        def complete(domain):
            return (domain.get('status') == 'not_rejected' and domain.get('coverage') == 'complete'
                    and isinstance(domain.get('fault_reference'), dict)
                    and domain['fault_reference'].get('valid') is True)
        accepted = complete(concrete) and ('mutation' in disabled or complete(mutation))
        if 'held-out' in required:
            held = concrete.get('held_out')
            accepted = (accepted and isinstance(held, dict) and type(held.get('total')) is int
                        and held['total'] > 0 and type(held.get('evaluated')) is int
                        and held['evaluated'] == held['total'] and type(held.get('gaps')) is int
                        and held['gaps'] == 0)
        if 'frozen-tail' in required:
            tail = _object(record.get('frozen_tail'), 'GPE frozen tail')
            if tail.get('status') not in ('not_applicable', 'not_rejected', 'rejected', 'unavailable'):
                raise ValueError('invalid GPE frozen tail status')
            accepted = (accepted and tail.get('status') in ('not_applicable', 'not_rejected')
                        and tail.get('coverage') == 'complete')
            statuses = (*statuses, tail['status'])
        expected = 'rejected' if 'rejected' in statuses else 'not_rejected' if accepted else 'unavailable'
    if verdict != expected:
        raise ValueError('GPE verification verdict disagrees with concrete/mutation evidence')
    for key, expected in (('verification_status', verdict), ('binradar_verification', mutation['status'])):
        if key in record and record[key] != expected:
            raise ValueError(f'GPE verification {key} disagrees with saved evidence')
    return {
        'mode': 'gpe',
        'format': _VERIFICATION,
        'workflow': 'gpe-verification',
        'lifecycle': 'finished',
        'synthesis_status': verdict,
        'verified': verified,
        'verification_status': verdict,
        'verification_contract': contract,
        'required_domains': required,
        'disabled_domains': disabled,
        'recorded_verdict': verdict if contract == 'historical-domain-or' else None,
        'binradar_verification': mutation['status'],
        'final_observed': True,
        'final_admission': 'verified' if verified else 'unavailable',
        'candidate_role': 'verified',
        'coverage': coverage,
        'generation_id': src['generation_id'],
        'context': src.get('context'),
        'epoch_id': src['epoch_id'],
        'scope_digest': src.get('scope_digest'),
        'candidate_id': src['candidate_id'],
        'candidate_statement': src['statement'],
        'candidate_origin': src['origin'],
        'candidate_origins': src.get('origins'),
        'descriptor': src['descriptor'],
        'artifact_path': src['artifact_path'],
        'artifact_sha256': src['artifact_sha256'],
        'concrete_engine': concrete['engine'],
        'concrete_status': concrete['status'],
        'concrete_coverage': concrete.get('coverage'),
        'concrete_counts': concrete.get('counts'),
        'mutation_coverage': mutation.get('coverage'),
        'mutation_counts': mutation.get('counts'),
        'held_out': concrete.get('held_out'),
        'elapsed_seconds': (_number(record['elapsed_seconds'], 'GPE verification.elapsed_seconds')
                            if 'elapsed_seconds' in record else None),
    }


def _project_paired(record, *, details=True):
    _object(record, 'GPE paired result')
    if record.get('format') != _PAIRED or record.get('schema_version') != 1:
        raise ValueError('invalid GPE paired result format/schema')
    _unverified(record, 'GPE paired result', verification=True)
    status = record.get('status')
    if status not in ('evaluated', 'no_candidate', 'partial', 'infrastructure_error'):
        raise ValueError('invalid GPE paired result status')
    matched = record.get('matched')
    if type(matched) is not bool:
        raise ValueError('GPE paired result matched must be boolean')
    arms_raw = _object(record.get('arms'), 'GPE paired result.arms')
    arms = {}
    for name in ('no-llm', 'llm'):
        if name not in arms_raw:
            raise ValueError(f'GPE paired result missing {name} arm')
        arms[name] = project_gpe(arms_raw[name], details=details)
    covs = [a.get('coverage') for a in arms.values()]
    coverage = ('unavailable' if all(c == 'unavailable' for c in covs)
                else 'complete' if all(c == 'complete' for c in covs) else 'partial')
    return {
        'mode': 'gpe',
        'format': _PAIRED,
        'workflow': 'gpe-paired',
        'lifecycle': 'failed' if status == 'infrastructure_error' else 'finished' if matched else 'partial',
        'synthesis_status': status,
        'matched': matched,
        'reconciled': matched,
        'coverage': coverage,
        'generation_id': _text(record.get('generation_id'), 'GPE paired.generation_id', nullable=True),
        'final_epoch': _text(record.get('final_epoch'), 'GPE paired.final_epoch', nullable=True),
        'epoch_id': _text(record.get('final_epoch'), 'GPE paired.final_epoch', nullable=True),
        'scope_digest': _text(record.get('scope_digest'), 'GPE paired.scope_digest', nullable=True),
        'resident_id': _text(record.get('resident_id'), 'GPE paired.resident_id', nullable=True),
        'paired_arms': arms,
        'llm_slot_wait_seconds': (_number(record['llm_slot_wait_seconds'], 'GPE paired.llm_slot_wait_seconds')
                                  if 'llm_slot_wait_seconds' in record else None),
        'elapsed_seconds': (_number(record['elapsed_seconds'], 'GPE paired.elapsed_seconds')
                            if 'elapsed_seconds' in record else None),
        'resource_usage': record.get('resource_usage'),
        'verified': False,
        'verification_status': 'not_run',
        'binradar_verification': 'not_run',
        'final_observed': False,
        'final_admission': 'not_applicable',
        'candidate_role': (
            'selected' if any(a.get('candidate_role') == 'selected' for a in arms.values())
            else 'checkpoint' if any(a.get('candidate_role') == 'checkpoint' for a in arms.values())
            else 'none'
        ),
    }


def project_collection(record):
    """Project source-production status, never synthesis or FINAL evidence."""
    if record.get('format') != 'gpe-frozen-corpus-v1':
        raise ValueError('invalid frozen collection receipt format')
    return {'mode': 'collection', 'workflow': 'gpe-collection',
            'format': record['format'], 'input_mode': 'collection',
            'evidence_stage': 'collection', 'collection_status': record.get('status'),
            'synthesis_status': None, 'candidate_role': 'none', 'matched': False,
            'pairing_key': None, 'verified': False, 'final_observed': False,
            'verification_status': 'not_run', 'binradar_verification': 'not_run',
            'frozen_corpus': {key: record[key] for key in
                ('format', 'subject', 'status', 'process_status', 'corpus_status', 'usable',
                 'limits', 'elapsed_seconds', 'retained_counts', 'terminal_reason',
                 'parent_complete', 'cleanup', 'execution_policy') if key in record}}


def _tail_summary(value):
    summary = {key: value[key] for key in
               ('counts', 'coverage', 'elapsed_seconds', 'reference') if key in value}
    summary['verdict'] = value.get('verdict', value.get('status'))
    return summary


def _summary_metadata(value):
    """Detach small saved metadata without visiting or retaining case payloads."""
    if isinstance(value, dict):
        return {key: (_tail_summary(child) if key == 'frozen_tail' and isinstance(child, dict)
                      else _summary_metadata(child)) for key, child in value.items()
                if key not in ('rows', 'cases', 'case_details', 'held_out_inputs')
                and not (key in ('rejections', 'exclusions', 'gpe_exclusions') and isinstance(child, list))}
    if isinstance(value, list):
        return [_summary_metadata(child) for child in value]
    return value


def _input_fields(record):
    """Small saved declarations only: never follow a view, inventory or corpus."""
    for key in ('frozen_view', 'frozen_inputs', 'input_supply', 'input_scope', 'timing', 'frozen_tail'):
        if key in record and record[key] is not None:
            _object(record[key], f'GPE {key}')
    return {key: record[key] for key in
            ('input_mode', 'frozen_view', 'frozen_inputs', 'budget_scope', 'source_cost',
             'input_supply', 'input_scope', 'timing', 'verify_frozen_tail', 'frozen_tail')
            if key in record}


def project_gpe(record, *, details=True):
    """Return reporting fields from current saved formats, not execution admission."""
    result = _project_gpe(record, details=details)
    publication = record.get('candidate')
    if isinstance(publication, dict):
        result.update(_input_fields(publication))
    result.update(_input_fields(record))
    result['evidence_stage'] = 'final' if record.get('format') == _VERIFICATION else 'synthesis'
    result['saved_metadata'] = record
    for key in ('execution_policy', 'schedule', 'deadlines', 'observation_plan',
                'fallback', 'llm_slot_wait_seconds', 'resource_usage', 'lifetime_source',
                'model_usage', 'search_policy', 'session_feedback', 'verification_id',
                'corpus_identity', 'held_out_identity', 'held_out_inputs',
                'synthesis_execution_policy', 'deadline_monotonic', 'plan_admission', 'source'):
        if key in record:
            result[key] = record[key]
    result['provider_accounting'] = record.get('provider_accounting')
    usage = _object(record.get('resource_usage') or {}, 'GPE resource usage')
    provider = _object(record.get('provider_accounting') or {}, 'GPE provider accounting')
    wait = record.get('llm_slot_wait_seconds', usage.get('llm_slot_wait_seconds',
                      provider.get('queue_wait_seconds')))
    result['llm_slot_wait_seconds'] = (_number(wait, 'GPE llm_slot_wait_seconds')
                                        if wait is not None else None)
    plan = record.get('plan_admission') or record.get('observation_plan')
    if isinstance(plan, dict):
        for source, destination in (('k0_fallback', 'observation_fallback'),
                                    ('analysis_status', 'observation_analysis_status'),
                                    ('source', 'observation_plan_source'),
                                    ('reason', 'observation_plan_reason')):
            if source in plan:
                result[destination] = plan[source]
        slots = plan.get('slots')
        if isinstance(slots, list):
            slots = len(slots)
        if slots is None and isinstance(plan.get('binding'), dict):
            slots = plan['binding'].get('count')
        if slots is not None:
            result['observation_slots'] = _count(slots, 'GPE observation slots')
        if 'fallback' not in result and type(plan.get('k0_fallback')) is bool:
            result['fallback'] = plan['k0_fallback']
    publication = record if record.get('format') == _PUBLICATION else record.get('candidate')
    report = publication.get('report', {}) if isinstance(publication, dict) else {}
    result['gpe_case_rows'] = report.get('rows') if details else None
    if not details and isinstance(report.get('rows'), list):
        inventory = hashlib.sha256()
        for row in report['rows']:
            inventory.update(json.dumps(tuple(row.get(key) for key in
                ('id', 'domain', 'scope', 'case_identity', 'evidence_id')),
                separators=(',', ':'), ensure_ascii=True).encode())
            inventory.update(b'\n')
        result['case_inventory_digest'] = inventory.hexdigest()
    case_details = publication.get('case_details') if isinstance(publication, dict) else None
    result['gpe_case_details_available'] = (case_details is not None
        or report.get('rows') is not None
        or record.get('format') == _VERIFICATION and any(
            domain.get('cases') is not None for domain in
            (record.get('concrete') or {}, (record.get('concrete') or {}).get('held_out') or {},
             record.get('mutation') or {}, record.get('frozen_tail') or {})))
    result['gpe_case_details'] = case_details if details else None
    if details and case_details is not None:
        if not isinstance(case_details, dict) or case_details.get('format') != 'gpe-case-details-v1' or not isinstance(case_details.get('rows'), list):
            raise ValueError('invalid saved GPE case details')
        indexed = {}
        reports = {row['id']: row for row in report.get('rows', [])}
        for detail in case_details['rows']:
            identity = detail.get('id')
            if identity in indexed or identity not in reports or any(
                    detail.get(key) != reports[identity].get(key) for key in ('domain', 'scope', 'case_identity', 'evidence_id')):
                raise ValueError('saved GPE case details identity/scope mismatch')
            indexed[identity] = detail
        result['gpe_case_rows'] = [{**row, **{key: indexed.get(row['id'], {}).get(key) for key in ('original', 'neutral')}}
                                   for row in report.get('rows', [])]
    result['gpe_exclusions'] = report.get('exclusions')
    summary = result.get('gpe_summary') or result.get('gpe_checkpoint_summary') or {}
    domains = summary.get('domains') or {}
    result['system_scope'] = domains.get('system') or (result.get('input_scope') or {}).get('system')
    result['function_scope'] = domains.get('function') or (result.get('input_scope') or {}).get('function')
    if record.get('format') == _VERIFICATION:
        concrete = record.get('concrete', {})
        held_out = concrete.get('held_out') or {}
        populations = ((concrete.get('cases'), 'system', 'concrete'),
                       (held_out.get('cases'), 'system', 'held-out'),
                       (record.get('mutation', {}).get('cases'), 'function', 'mutation'),
                       ((record.get('frozen_tail') or {}).get('cases'), 'system', 'frozen-tail'))
        result['gpe_case_rows'] = ([{'domain': domain, 'evidence_population': population, **row}
                                   for rows, domain, population in populations for row in (rows or [])]
                                  if details and any(rows is not None for rows, _, _ in populations) else None)
        result['verification_domains'] = {'concrete': record.get('concrete'),
                                          'mutation': record.get('mutation'),
                                          'held_out': concrete.get('held_out'),
                                          'frozen_tail': record.get('frozen_tail')}
    if record.get('format') == _PAIRED:
        matched, basis = pairing_basis(result)
        result.update(matched=matched, reconciled=matched, pairing_basis=basis,
                      pairing_key=basis if matched else None)
    if not details:
        result = _summary_metadata(result)
        result['gpe_case_rows'] = None
        result['gpe_case_details'] = None
    return result


def _project_gpe(record, *, details=True):
    format_ = record.get('format')
    if format_ == _VERIFICATION:
        return _project_verification(record)
    if format_ == _PAIRED:
        return _project_paired(record, details=details)
    if format_ not in (_SUBJECT, _PUBLICATION):
        raise ValueError('unrecognized saved GPE format')
    result = {'mode': 'gpe', 'format': format_,
              'workflow': 'gpe-subject' if format_ == _SUBJECT else 'gpe-publication',
              'verified': False, 'verification_status': 'not_run',
              'binradar_verification': 'not_run', 'final_observed': False,
              'final_admission': 'not_applicable', 'candidate_role': 'none'}
    if format_ == _PUBLICATION:
        publication = record
        selected = True
        result.update(lifecycle='recorded', synthesis_status='published')
    else:
        _unverified(record, 'GPE subject result', verification=True)
        status = record.get('status')
        if status not in ('evaluated', 'no_candidate', 'partial', 'infrastructure_error'):
            raise ValueError('invalid GPE subject result status')
        reconciled = record.get('reconciled')
        if type(reconciled) is not bool:
            raise ValueError('GPE subject reconciled must be boolean')
        for key in ('generation_id', 'final_epoch', 'last_completed_epoch'):
            result[key] = _text(record.get(key), f'GPE subject.{key}', nullable=True)
        if 'epoch_id' in record:
            _text(record['epoch_id'], 'GPE subject.epoch_id', nullable=True)
        if 'candidate' not in record:
            raise ValueError('GPE subject result is missing candidate metadata')
        publication = record['candidate']
        if status == 'no_candidate' and publication is not None:
            raise ValueError('GPE no_candidate result contains a candidate')
        if status == 'evaluated' and publication is None:
            raise ValueError('GPE evaluated result has no candidate')
        if status in ('partial', 'infrastructure_error') and reconciled:
            raise ValueError('partial/error GPE result cannot claim reconciliation')
        closure = _object(record.get('closure'), 'GPE closure')
        for key in ('warm', 'gaps'):
            if key in closure:
                _object(closure[key], f'GPE closure.{key}')
        if 'exclusions' in closure:
            _count(closure['exclusions'], 'GPE closure.exclusions')
        budget = _object(record.get('budget'), 'GPE budget')
        for key in ('elapsed', 'search_seconds', 'reconcile_seconds'):
            if key in budget:
                _number(budget[key], f'GPE budget.{key}')
        for key in ('evaluations', 'max_evaluations'):
            if key in budget:
                _count(budget[key], f'GPE budget.{key}')
        cleanup = _object(record.get('cleanup_gaps'), 'GPE cleanup gaps')
        _object(record.get('archive'), 'GPE archive checkpoint')
        coverage = _coverage(record.get('coverage'), 'GPE subject')
        if coverage == 'complete' and (closure.get('gaps') or closure.get('exclusions')
                                       or status in ('partial', 'infrastructure_error')):
            raise ValueError('complete GPE subject coverage contradicts closure/status')
        result.update(synthesis_status=status, reconciled=reconciled, coverage=coverage,
                      lifecycle=('failed' if status == 'infrastructure_error' else
                                 'finished' if reconciled else 'partial'),
                      closure=closure, budget=budget, cleanup_gaps=cleanup,
                      elapsed_seconds=_number(record.get('elapsed_seconds'), 'GPE elapsed_seconds'),
                      termination=record.get('reason'),
                      run_error=record.get('reason') if status == 'infrastructure_error' else None,
                      epoch_id=record.get('epoch_id', record.get('final_epoch')))
        selected = status == 'evaluated' and reconciled
    if publication is None:
        if result['coverage'] == 'complete':
            raise ValueError('GPE subject without a candidate cannot claim complete coverage')
        return result
    candidate, summary, observations = _publication(publication)
    result['gpe_observations'] = observations
    site = publication.get('site')
    if isinstance(site, dict) and type(site.get('address')) is int:
        result['gpe_site'] = site['address']
    if type(publication.get('destination')) is int:
        result['gpe_destination'] = publication['destination']
    if format_ == _SUBJECT:
        if publication['generation_id'] != result['generation_id']:
            raise ValueError('GPE subject/publication generation mismatch')
        if selected and (not result['final_epoch'] or publication['epoch_id'] != result['final_epoch']
                         or result['last_completed_epoch'] != result['final_epoch']
                         or result['epoch_id'] != result['final_epoch']):
            raise ValueError('reconciled GPE candidate does not match the completed final epoch')
        if result['coverage'] == 'complete' and publication['coverage'] != 'complete':
            raise ValueError('complete GPE subject coverage contradicts its publication')
    if selected:
        result.update(candidate_role='selected', publication_status='published',
                      candidate_id=candidate['id'], candidate_statement=candidate['statement'],
                      candidate_origin=candidate['origin'], candidate_origins=publication['origins'],
                      descriptor=publication['descriptor'], generation_id=publication['generation_id'],
                      context=publication['context'], epoch_id=publication['epoch_id'],
                      scope_digest=publication['scope_digest'], gpe_summary=summary,
                      artifact_kind=publication['kind'], artifact_path=publication['artifact']['path'],
                      artifact_sha256=publication['artifact']['sha256'])
        if format_ == _PUBLICATION:
            result['coverage'] = publication['coverage']
    else:
        result.update(candidate_role='checkpoint', checkpoint_candidate_id=candidate['id'],
                      checkpoint_statement=candidate['statement'], checkpoint_status='unreconciled',
                      checkpoint_epoch_id=publication['epoch_id'],
                      checkpoint_candidate_origin=candidate['origin'], gpe_checkpoint_summary=summary)
    return result


def _gap(reason, *, status='unavailable', error=False):
    return {'mode': 'gpe', 'workflow': 'gpe-attempt', 'synthesis_status': status,
            'coverage': 'unavailable', 'candidate_role': 'none', 'verified': False,
            'matched': False, 'pairing_key': None,
            'verification_status': 'not_run', 'binradar_verification': 'not_run',
            'final_observed': False, 'termination': reason,
            'collection_error': reason if error or status in ('missing', 'error', 'infrastructure_error') else None,
            'gpe_case_rows': None}


def resolve_saved_path(value, base, *, relocate=None):
    """Resolve saved locators without changing archived JSON or its checksums."""
    relative = Path(_text(value, 'saved metadata path'))
    base = Path(base)
    if relative.is_absolute():
        return relocate(relative) if relocate else relative
    path = Path(os.path.normpath(base / relative))
    for campaign in (base, *base.parents):
        if (campaign.parent.name == 'experiment-taosc-llm'
                and campaign.parent.parent.name == 'old'
                and campaign.parent.parent.parent.name == 'logs'):
            if not path.is_relative_to(campaign):
                original = campaign.parent.parent.parent / campaign.parent.name / campaign.name
                path = Path(os.path.normpath(original / base.relative_to(campaign) / relative))
            break
    return path


def verification_summary_expected(cell):
    """Skipped FINAL stages may retain an older planned, never-written locator."""
    return bool(cell.get('verification_summary')) and cell.get('status') != 'skipped'


def _withdraw_selection(row, info):
    """Keep saved synthesis diagnostics, never revive a receipt's withdrawn arm."""
    row.update(candidate_role='checkpoint', checkpoint_candidate_id=row.get('candidate_id'),
               checkpoint_statement=row.get('candidate_statement'), checkpoint_epoch_id=row.get('epoch_id'),
               checkpoint_candidate_origin=row.get('candidate_origin'),
               checkpoint_status=info.get('status') or 'withdrawn',
               gpe_checkpoint_summary=row.get('gpe_summary'), reconciled=False,
               matched=False, pairing_key=None)
    for key in ('candidate_id', 'candidate_statement', 'candidate_origin', 'candidate_origins',
                'descriptor', 'publication_status', 'artifact_kind', 'artifact_path', 'artifact_sha256', 'gpe_summary'):
        row.pop(key, None)
    if info.get('status') != 'evaluated':
        row['synthesis_status'] = info.get('status', 'unavailable')
        row['lifecycle'] = ('interrupted' if info.get('status') in ('interrupted', 'cancelled') else 'failed')
    row['termination'] = info.get('reason') or info.get('error') or 'publication withdrawn by attempt receipt'


def _validate_frozen_source(saved, expected):
    if expected.get('input_mode') != 'frozen':
        return
    actual = saved.get('frozen_inputs') or {}
    selected = expected.get('frozen_inputs') or {}
    if (saved.get('input_mode') != 'frozen' or any(key not in selected or key not in actual
            or actual[key] != selected[key] for key in ('view_id', 'input_digest', 'time_basis', 'cutoff_ms'))):
        raise ValueError('GPE frozen input binding mismatch or missing saved declaration')


def _validate_final_source(final, synthesis):
    if not synthesis or synthesis.get('candidate_role') != 'selected':
        raise ValueError('GPE FINAL has no eligible publication in this attempt')
    if any(final.get(key) != synthesis.get(key) for key in
           ('generation_id', 'context', 'epoch_id', 'scope_digest', 'descriptor',
            'artifact_sha256', 'candidate_id', 'candidate_statement', 'candidate_origin')):
        raise ValueError('GPE FINAL source identity/scope mismatch')
    _validate_frozen_source(final, synthesis)
    publication = synthesis.get('publication_identity') or {}
    source = final.get('saved_metadata', {}).get('source_publication', {})
    if publication and source.get('sha256') != publication.get('sha256'):
        raise ValueError('GPE FINAL source publication checksum mismatch')


def _reference(reference, base, read):
    """Read only a receipt-pinned JSON object; never follow an artifact locator."""
    _object(reference, 'GPE metadata reference')
    relative = Path(_text(reference.get('path'), 'GPE metadata reference.path'))
    if relative.is_absolute() or relative.name == 'latest' or relative.suffix != '.json':
        raise ValueError('GPE metadata reference must name relative pinned JSON')
    # Parent components are required for explicit reuse of an older attempt.
    # The caller applies the archive relocation boundary before any lookup.
    path = resolve_saved_path(str(relative), base)
    raw = read(path)
    digest = hashlib.sha256(raw).hexdigest()
    if reference.get('sha256') != digest:
        raise ValueError(f'GPE metadata checksum mismatch: {path}')
    return decode_metadata(raw, path), path


def pairing_basis(record):
    """A saved paired claim needs equal scope identities, never just equal budgets."""
    arms = record.get('paired_arms') or {}
    basis = {key: record.get(key) for key in
             ('generation_id', 'epoch_id', 'scope_digest', 'resident_id')}
    matched = (record.get('matched') is True and set(arms) == {'no-llm', 'llm'}
               and all(basis.get(key) for key in ('generation_id', 'epoch_id', 'scope_digest')))
    for arm in arms.values():
        matched = matched and arm.get('candidate_role') == 'selected' and all(
            arm.get(key) == basis[key] for key in ('generation_id', 'epoch_id', 'scope_digest'))
    inventories = [arms.get(name, {}).get('gpe_case_rows') for name in ('no-llm', 'llm')]
    left, right = inventories
    keys = ('id', 'domain', 'scope', 'case_identity', 'evidence_id')
    equal = (isinstance(left, list) and isinstance(right, list) and len(left) == len(right)
             and all(all(a.get(key) == b.get(key) for key in keys) for a, b in zip(left, right)))
    if left is None and right is None:
        digests = [arms.get(name, {}).get('case_inventory_digest') for name in ('no-llm', 'llm')]
        equal = isinstance(digests[0], str) and digests[0] == digests[1]
    basis['ordered_cases_equal'] = equal
    basis['source'] = 'saved-paired-result'
    basis['execution_sha256'] = record.get('saved_metadata', {}).get('execution_sha256')
    basis['denominators'] = {name: (arm.get('gpe_summary') or {}).get('domains') for name, arm in arms.items()}
    return bool(matched and equal), basis


def merge_saved_rows(rows):
    """Keep one saved subject/attempt/arm/stage row; contradictions remain gaps."""
    unique = []
    positions = {}
    for row in rows:
        if not row.get('attempt_id') or not row.get('arm'):
            unique.append(row)
            continue
        key = (row.get('campaign_id'), row.get('subject'), row['attempt_id'], row['arm'],
               row.get('evidence_stage'), row.get('verification_attempt_id'))
        if key not in positions:
            positions[key] = len(unique)
            unique.append(row)
        else:
            previous = unique[positions[key]]
            # Equal result bytes do not override a newer receipt's withdrawal.
            identities = ('saved_metadata', 'candidate_role',
                          'verified', 'verification_status', 'final_observed', 'collection_error')
            if not previous.get('metadata_conflicts') and all(previous.get(field) == row.get(field)
                                                              for field in identities):
                continue
            conflict = {**row, 'collection_status': 'collection_error',
                'collection_error': 'conflicting saved metadata for the same GPE attempt/arm/stage',
                'verified': False, 'verification_status': 'unavailable', 'final_observed': False,
                'binradar_verification': 'not_run', 'matched': False, 'pairing_key': None,
                'candidate_role': 'none', 'publication_status': None,
                'final_admission': 'unavailable', 'coverage': 'unavailable',
                'metadata_conflicts': [*(previous.get('metadata_conflicts') or [previous.get('saved_metadata')]),
                                       row.get('saved_metadata')]}
            for field in ('candidate_id', 'candidate_statement', 'candidate_origin', 'candidate_origins',
                          'descriptor', 'artifact_kind', 'artifact_path', 'artifact_sha256'):
                conflict[field] = None
            unique[positions[key]] = conflict
    def arm_key(row):
        return (row.get('campaign_id'), row.get('subject'), row.get('attempt_id'), row.get('arm'))
    withdrawn = {arm_key(row) for row in unique if row.get('evidence_stage') == 'synthesis'
                 and row.get('candidate_role') != 'selected'}
    unmatched = {key[:3] for key in withdrawn}
    for row in unique:
        key = arm_key(row)
        if key[:3] in unmatched:
            row.update(matched=False, pairing_key=None)
        if key in withdrawn and row.get('evidence_stage') == 'final' and row.get('final_observed'):
            row.update(_gap('GPE FINAL has conflicting or withdrawn synthesis authorization', error=True))
            row.update(final_admission='unavailable', publication_status=None, collection_status='collection_error')
            for field in ('candidate_id', 'candidate_statement', 'candidate_origin', 'candidate_origins',
                          'descriptor', 'artifact_kind', 'artifact_path', 'artifact_sha256'):
                row[field] = None
    return unique


def project_saved(record, base, read, *, include_verification=True, details=True, arms=None):
    """Expand pinned saved metadata to one row per named arm and evidence stage.

    ``read(Path) -> bytes`` records dependencies for already base-resolved paths.
    ``arms`` limits named-arm reads; ``details=False`` omits inline detail enrichment.
    No run discovery, execution module, corpus or artifact access occurs here.
    """
    format_ = record.get('format')
    if format_ not in ('gpe-campaign-attempt-v1', 'gpe-verification-summary-v1'):
        projected = project_gpe(record, details=details)
        if 'paired_arms' not in projected:
            return [{**projected, 'evidence_stage': 'final' if format_ == _VERIFICATION else 'synthesis'}]
        matched, basis = pairing_basis(projected)
        matched = matched and (arms is None or set(projected["paired_arms"]) <= set(arms))
        return [{**arm, 'arm': name, 'evidence_stage': 'synthesis', 'matched': matched,
                 'pairing_basis': basis, 'pairing_key': basis if matched else None}
                for name, arm in projected['paired_arms'].items() if arms is None or name in arms]
    if format_ == 'gpe-verification-summary-v1' and not record.get('attempt_id'):
        historical_arms = _object(record.get('arms'), 'historical GPE summary arms')
        rows = []
        if any(name not in ('no-llm', 'llm') for name in historical_arms):
            raise ValueError('historical GPE summary has an invalid arm name')
        for name in ('no-llm', 'llm'):
            if name not in historical_arms or arms is not None and name not in arms:
                continue
            info = _object(historical_arms[name], 'historical GPE summary arm')
            row = (project_gpe(info, details=details) if info.get('format') == _VERIFICATION else
                   {**_gap('Historical FINAL reference has no pinned metadata checksum'),
                    'verification_status': 'unavailable', 'saved_metadata': info,
                    'recorded_verdict': info.get('verdict')})
            rows.append({**row, 'arm': name, 'evidence_stage': 'final', 'matched': False,
                         'identity_status': 'historical-unpinned', 'attempt_metadata': record})
        return rows
    attempt = _text(record.get('attempt_id'), 'GPE attempt_id')
    raw_arms = _object(record.get('arms'), 'GPE attempt arms')
    if not raw_arms or any(name not in ('no-llm', 'llm') for name in raw_arms):
        raise ValueError('GPE attempt has an invalid arm name')
    summary_error = None
    summary_rows = None
    if format_ == 'gpe-campaign-attempt-v1' and include_verification and record.get('verification_summary'):
        try:
            summary, summary_path = _reference(record['verification_summary'], base, read)
            if (summary.get('format') != 'gpe-verification-summary-v1' or summary.get('attempt_id') != attempt
                    or set(summary.get('arms', {})) != set(raw_arms)):
                raise ValueError('GPE attempt verification summary identity mismatch')
            summary_rows = project_saved(summary, summary_path.parent, read, details=details, arms=arms)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            summary_error = str(exc)
    common = {key: record.get(key) for key in
              ('attempt_id', 'source_attempt_id', 'source', 'mode', 'execution_policy', 'schedule')}
    common.update(_input_fields(record))
    if not details:
        common = _summary_metadata(common)
    common['attempt_mode'] = common.pop('mode')
    common['attempt_metadata'] = record if details else _summary_metadata(record)
    common['matched'] = False
    paired_arms = {}
    if record.get('paired_result') and (arms is None or set(raw_arms) <= set(arms)):
        try:
            paired, _ = _reference(record['paired_result'], base, read)
            projected_pair = project_gpe(paired, details=details)
            paired_arms = projected_pair.get('paired_arms', {})
            matched, common['pairing_basis'] = pairing_basis(projected_pair)
            common['matched'] = matched and record.get('mode') == 'paired' and set(raw_arms) == {'no-llm', 'llm'}
            common['pairing_key'] = common['pairing_basis'] if common['matched'] else None
        except (OSError, ValueError, KeyError, TypeError) as exc:
            common['pairing_error'] = str(exc)
    rows = []
    source_arms = {}
    source_error = None
    if format_ == 'gpe-verification-summary-v1':
        try:
            snapshot, snapshot_path = _reference(record.get('source'), base, read)
            if snapshot.get('format') != 'gpe-campaign-attempt-v1' or snapshot.get('attempt_id') != attempt:
                raise ValueError('GPE verification summary source attempt mismatch')
            source_rows = project_saved(snapshot, snapshot_path.parent, read, include_verification=False, details=details, arms=arms)
            source_arms = {row['arm']: row for row in source_rows if row.get('evidence_stage') == 'synthesis'}
            common['schedule'] = snapshot.get('schedule')
            common.update(_input_fields(snapshot))
            common.update(_input_fields(record))
            if record.get('mode') == 'paired' and set(raw_arms) == {'no-llm', 'llm'} and source_rows:
                for key in ('matched', 'pairing_basis', 'pairing_key', 'pairing_error'):
                    common[key] = source_rows[0].get(key)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            source_error = str(exc)
    for name in ('no-llm', 'llm'):
        if name not in raw_arms or arms is not None and name not in arms:
            continue
        info = raw_arms[name]
        _object(info, 'GPE attempt arm')
        synthesis = source_arms.get(name)
        if synthesis:
            rows.append({**common, **synthesis, 'mode': 'gpe', 'arm': name,
                         'evidence_stage': 'synthesis', 'attempt_id': attempt})
        if format_ == 'gpe-campaign-attempt-v1':
            reference = info.get('result') or info.get('publication')
            try:
                if reference is None:
                    synthesis = _gap(info.get('reason') or info.get('error'), status=info.get('status', 'unavailable'))
                else:
                    saved, path = _reference(reference, base, read)
                    synthesis = project_gpe(saved, details=details)
                    _validate_frozen_source(synthesis, common)
                    synthesis['saved_file'] = str(path)
                    synthesis['saved_sha256'] = reference['sha256']
                    publication = info.get('publication')
                    if publication:
                        _object(publication, 'GPE receipt publication')
                        if synthesis.get('candidate_role') != 'selected':
                            raise ValueError('GPE receipt publication is not reconciled')
                        if any(publication.get(key) != reference.get(key) for key in ('path', 'sha256')):
                            raise ValueError('GPE receipt result/publication reference mismatch')
                        for key, projected in (('generation_id', 'generation_id'), ('artifact_id', 'artifact_sha256'),
                                               ('descriptor_id', 'descriptor'), ('scope_digest', 'scope_digest'),
                                               ('context', 'context'), ('epoch_id', 'epoch_id'), ('candidate_id', 'candidate_id')):
                            if key in publication and publication[key] != synthesis.get(projected):
                                raise ValueError(f'GPE receipt publication {key} mismatch')
                    if synthesis.get('candidate_role') == 'selected' and (
                            not publication or info.get('status') != 'evaluated'):
                        _withdraw_selection(synthesis, info)
                synthesis['publication_identity'] = info.get('publication')
                rows.append({**common, **synthesis, 'mode': 'gpe', 'arm': name,
                             'evidence_stage': 'synthesis', 'attempt_id': attempt,
                             'arm_status': info.get('status'), 'publication_identity': info.get('publication')})
            except (OSError, ValueError, KeyError, TypeError) as exc:
                synthesis = _gap(str(exc), error=True)
                rows.append({**common, **synthesis, 'arm': name, 'evidence_stage': 'synthesis'})
        if not include_verification:
            continue
        if summary_rows is not None:
            for final in summary_rows:
                if final.get('arm') != name or final.get('evidence_stage') != 'final':
                    continue
                final = {**common, **final, 'evidence_stage': 'final'}
                try:
                    if final.get('final_observed'):
                        _validate_final_source(final, {**(synthesis or {}),
                            'publication_identity': info.get('publication')})
                except (ValueError, KeyError, TypeError) as exc:
                    final = {**common, **_gap(str(exc), error=True), 'arm': name,
                             'evidence_stage': 'final',
                             'verification_attempt_id': final.get('verification_attempt_id')}
                rows.append(final)
            continue
        if summary_error:
            rows.append({**common, **_gap(summary_error, error=True), 'arm': name, 'evidence_stage': 'final'})
            continue
        verification = info.get('verification')
        if format_ == 'gpe-verification-summary-v1':
            verification = verification or info
        if verification is None:
            continue
        try:
            _object(verification, 'GPE verification reference')
            verification_info = info if format_ == 'gpe-verification-summary-v1' else verification
            if source_error:
                raise ValueError(source_error)
            if format_ == 'gpe-verification-summary-v1' and name not in source_arms:
                raise ValueError('GPE verification arm absent from named source attempt')
            expected_verification = record.get('verification_attempt_id')
            if expected_verification and verification.get('attempt_id', expected_verification) != expected_verification:
                raise ValueError('GPE verification attempt identity mismatch')
            if not verification.get('path'):
                if (verification_info.get('verified') is True
                        or verification_info.get('verdict') in ('not_rejected', 'rejected')
                        or verification_info.get('status') == 'completed'):
                    raise ValueError('GPE FINAL completion requires pinned verification metadata')
                final = _gap(verification_info.get('reason') or verification_info.get('error'),
                             status=verification_info.get('status', 'unavailable'))
            else:
                saved, path = _reference(verification, base, read)
                final = project_gpe(saved, details=details)
                if saved.get('format') != _VERIFICATION:
                    raise ValueError('GPE FINAL reference is not independent verification')
                publication = info.get('publication') or (synthesis or {}).get('publication_identity') or {}
                _validate_final_source(final, synthesis)
                source = saved.get('source_publication', {})
                if publication and source.get('sha256') != publication.get('sha256'):
                    raise ValueError('GPE FINAL source publication checksum mismatch')
                if ((format_ == 'gpe-verification-summary-v1' or 'status' in verification_info)
                        and verification_info.get('status') != 'completed'):
                    raise ValueError('GPE FINAL verification arm is not completed')
                for key, projected in (('verdict', 'verification_status'), ('verified', 'verified'),
                                       ('coverage', 'coverage')):
                    if key in verification_info and verification_info[key] != final.get(projected):
                        raise ValueError(f'GPE FINAL {key} disagrees with verification arm')
                for key in ('generation_id', 'scope_digest'):
                    if key in publication and source.get(key) != publication[key]:
                        raise ValueError(f'GPE FINAL publication {key} mismatch')
                final['saved_file'] = str(path)
                final['saved_sha256'] = verification['sha256']
            rows.append({**common, **final, 'mode': 'gpe', 'arm': name,
                         'evidence_stage': 'final', 'attempt_id': attempt,
                         'verification_identity': verification,
                         'verification_attempt_id': record.get('verification_attempt_id', verification.get('attempt_id'))})
        except (OSError, ValueError, KeyError, TypeError) as exc:
            rows.append({**common, **_gap(str(exc), error=True), 'arm': name, 'evidence_stage': 'final',
                         'verification_attempt_id': record.get('verification_attempt_id')})
    if common.get('matched') and paired_arms:
        identity_keys = ('generation_id', 'epoch_id', 'scope_digest', 'descriptor', 'candidate_id')
        synthesis_rows = [row for row in rows if row.get('evidence_stage') == 'synthesis']
        mismatch = (len(synthesis_rows) != 2 or any(row.get('candidate_role') != 'selected'
                    or not row.get('publication_identity')
                    or any(row.get(key) != paired_arms.get(row['arm'], {}).get(key) for key in identity_keys)
                    for row in synthesis_rows))
        if mismatch:
            for row in rows:
                row.update(matched=False, pairing_key=None,
                           pairing_error='attempt arms do not match the pinned paired result')
    return rows
