"""Web-only projections of saved patch results. No execution or candidate ranking."""
from __future__ import annotations

from html import escape, unescape
from math import isfinite
from typing import NamedTuple

from experiment_monitor import _Row, _elapsed, _gpe_fields, _saved_value
from experiment_patch_cache import PatchCache
from experiment_patch_data import MODES, PAIRED, REUSED_SINGLE, SELECT, SINGLE
from experiment_web import _header, _options, _url, _View

_DOMAINS = {'all': 'All cases', 'system': 'System', 'function': 'Function'}
_SELECTIONS = {'all': 'All patch types', 'hide': 'Hide Single', 'single': 'Single only'}
_FILTERS = {'all': 'All results', 'evaluated': 'Evaluated', 'matched': 'Matched pairs',
            'unavailable': 'Missing / invalid', 'none': 'No candidate', 'active': 'Running',
            'candidate_target_crashes': 'Target present', 'branch_regressions': 'Branch regressions',
            'candidate_other_crashes': 'Other crashes', 'candidate_unknown': 'Unknown outcomes',
            'predicate_traps': 'Predicate traps', 'gpe_candidate': 'GPE candidate',
            'gpe_partial': 'GPE partial', 'gpe_infrastructure_error': 'GPE infrastructure error',
            'final_not_rejected': 'FINAL · Not rejected', 'final_rejected': 'FINAL · Rejected',
            'final_unavailable': 'FINAL · Unavailable'}
_GPE_RATES = {
    'target_fixed': ('Target removed', 'target_removed', 'target_observed',
                     'Target crashes that became normal or another crash, among observed target cases.'),
    'target_normal': ('Target → normal', 'target_normal', 'target_observed',
                      'Target crashes that ended normally, among observed target cases.'),
    'branch_match': ('Branch match', 'branch_match', 'branch_comparable',
                     'Comparable normal controls with the same hit count as neutral and no repair or trap.'),
}
# Numerators, denominators and raw counters all come from the selected evaluation.
_RATES = {'target_fixed': ('Target removed', 'target_baselines'),
          'target_normal': ('Target → normal', 'target_baselines'),
          'branch_match': ('Branch match', 'branch_comparable'),
          'candidate_known': ('Known outcomes', 'candidate_total')}
_COUNTS = {'target_remaining': 'Remaining target crashes', 'target_unobserved': 'Unobserved target cases',
           'candidate_target_crashes': 'All candidate target crashes', 'new_target_failures': 'New target failures',
           'candidate_other_crashes': 'Other crashes', 'candidate_unknown': 'Unknown outcomes',
           'branch_regressions': 'Branch regressions', 'branch_comparison_unavailable': 'Branch comparison unavailable',
           'predicate_traps': 'Predicate traps'}
_METRICS = {**{key: value[0] for key, value in _RATES.items()}, **_COUNTS}
_SINGLE_RATES = {'crash_normal': ('Crash → normal', 'crashes'),
                 'target_normal': ('Target → normal', 'targets'),
                 'normal_normal': ('Normal → normal', 'normals'),
                 'branch_zero': ('Branch 0 only', 'branch_observed'),
                 'zero_same_hits': ('All 0 + same hits', 'hits_comparable'),
                 'branch_match': ('Branch match', 'branch_comparable')}
_SORTS = {'subject': 'Subject A–Z', **{f'{mode}:{key}': f'{mode.upper()} · {label}'
          for mode in MODES for key, label in _METRICS.items()},
          **{f'single:{key}': f'Single · {label}' for key, (label, _) in _SINGLE_RATES.items()}}
_CASE_FILTERS = {'all': 'All observations', 'target_crash': 'Target crash', 'other_crash': 'Other crash',
                 'unknown': 'Unknown', 'different': 'Branch regression', 'trapped': 'Trap',
                 'normal': 'Normal outcome', 'held-out': 'Held-out', 'target': 'Target scope',
                 'unavailable': 'Unavailable evidence'}
_GPE_CASE_FILTERS = {**_CASE_FILTERS, 'controls': 'Normal controls', 'equal': 'Branch match',
                     'frozen-tail': 'Frozen tail'}
_SINGLE_CASE_FILTERS = {'all': 'All observations', 'target': 'Target cases', 'normal': 'Normal controls',
                        'other-crash': 'Other crash cases', 'unavailable': 'Unavailable outcomes',
                        'fired': 'Repair fired', 'not fired': 'Repair not fired', 'zero hits': 'Zero hits',
                        'equal': 'Branch match', 'different': 'Branch difference'}
_PAGE_SIZE = 50


class _Result(NamedTuple):
    subject: str
    arms: dict[str, dict]
    matched: bool
    loading: bool


def _candidate(arm: dict) -> bool:
    return bool(arm.get('predicate') and arm.get('target_status') != 'no_candidate'
                and arm.get('final_admission') == 'eligible' and not arm.get('collection_error'))


def _single(row: _Row) -> bool:
    return any(cell.selection == 'single' for cell in row.cells)


def _result(view: _View, row: _Row, cache: PatchCache, detail: str | None = None, *, history=False) -> _Result:
    source = view.sources[row.subject]
    if row.gpe is not None:
        if detail and (row.gpe.get('preparation_status') or row.gpe.get('input_mode') == 'collection'):
            raise ValueError('Preparation and collection have no saved candidate cases.')
        named = row.gpe.get('named_arms') or {'gpe': row.gpe}
        loading = bool(row.gpe.get('loading'))
        if detail:
            if loading:
                named = {detail: {'mode': 'gpe', 'loading': True}}
            else:
                if detail not in named:
                    raise ValueError('Unknown saved GPE arm.')
                summary = named[detail]
                data = source.monitor._saved_detail(source.subject, summary.get('source_stage'), detail)
                if data is None:
                    loading = True
                    named = {detail: {**summary, 'loading': True}}
                elif 'error' in data:
                    named = {detail: {**summary, 'collection_error': data['error']}}
                else:
                    detailed = data.get('named_arms', data.get('arms')) or {'gpe': data}
                    arm = detailed.get(detail)
                    if arm is None:
                        raise ValueError('Unknown saved GPE arm.')
                    named = {detail: {**arm, 'source_stage': summary.get('source_stage'),
                                      'scheduler_status': summary.get('scheduler_status', 'saved')}}
        from experiment_epochs import lookup
        arms = {}
        for name, item in named.items():
            arm = {**item, 'stage': item.get('scheduler_status', 'saved'),
                   'evidence_rows': item.get('evidence_rows', [item])}
            if not detail:
                synthesis = _gpe_evidence(arm).get('synthesis', {})
                epochs = lookup(cache, synthesis, name, running=arm['stage'] == 'running', history=history)
                loading |= epochs is None
                arm['epochs'] = epochs
            arms[name] = arm
        matched = bool(row.gpe.get('matched'))
        if not detail and matched and not loading and all(mode in arms for mode in MODES):
            # The paired second arm shares the closing seal, never the
            # first arm's incumbent or selection time.
            first, second = (arms[mode]['epochs'] for mode in MODES)
            closing = first.get('closing')
            if closing and second.get('epochs'):
                shared = second['epochs'][0]
                if closing['id'] == shared['id']:
                    second['offset'] = first['offset']
                    shared.update({key: closing[key] for key in ('started', 'system', 'function')})
        for arm in arms.values():
            arm['first_pick'] = _first_pick(arm.get('epochs'))
        return _Result(row.subject, arms, matched, loading)
    cells = {s: c for s, c in zip(view.stages, row.cells) if c.status != 'absent'}
    if _single(row):
        stage = SINGLE if SINGLE in cells and cells[SINGLE].status not in ('blocked', 'skipped') else SELECT
        groups = {stage: ('single',)}
    elif PAIRED in cells:
        groups = {PAIRED: MODES}
    else:
        groups = {f'post-patch-{mode}': (mode,) for mode in MODES}
    arms: dict[str, dict] = {}
    loading = matched = False
    for stage, modes in groups.items():
        if detail and detail not in modes:
            continue
        status = cells[stage].status if stage in cells else 'missing'
        reused = stage == SELECT and status == 'skipped'
        if not reused and status not in ('ok', 'failed', 'cancelled'):
            arms.update({m: {'stage': status} for m in modes})
            continue
        key = (source.monitor.campaign, source.subject, REUSED_SINGLE if reused else stage, detail or '')
        data = cache.lookup(key, priority=detail is not None)
        if data is None:
            loading = True
            arms.update({m: {'stage': status, 'loading': True} for m in modes})
        elif 'error' in data:
            arms.update({m: {'stage': status, 'collection_error': data['error']} for m in modes})
        else:
            for name, arm in data['arms'].items():
                arms[name] = {**arm, 'stage': status}
            matched = (stage == PAIRED and status == 'ok' and data.get('matched') is True
                       and all(_candidate(arms[m]) for m in MODES))
    if 'single' in arms and SINGLE in cells:
        arms['single']['mutation_cell'] = cells[SINGLE]
    if detail and detail not in arms:
        raise ValueError('Unknown arm for this subject.')
    return _Result(row.subject, arms, matched, loading)


def _text(value) -> str:
    return escape(str(value)) if value is not None else 'N/A'


def _native(arm: dict, prefix: str) -> dict:
    return {} if prefix == 'function_' or arm.get('collection_error') else arm.get('native_counts', {})


def _rate(count: int, total: int) -> tuple[float, str]:
    rate = 100 * count / total
    return rate, f'{rate:.1f}% <small>{count}/{total}</small>'


def _measure(arm: dict, prefix: str, key: str) -> tuple[float | int | None, str]:
    if arm.get('mode') == 'single':
        counts = _native(arm, prefix)
        total = counts.get(_SINGLE_RATES[key][1])
        return _rate(counts[key], total) if total else (None, 'N/A')
    count = arm.get(prefix + ('branch_regressions' if key == 'branch_match' else key))
    if count is None or arm.get('collection_error'):
        return None, 'N/A'
    if key not in _RATES:
        return count, str(count)
    total = arm.get(prefix + _RATES[key][1])
    if key in ('target_fixed', 'target_normal') and total is not None:
        total -= arm.get(prefix + 'target_unobserved') or 0
    if not total or total < 0 or not _candidate(arm):
        return None, 'N/A'
    if key == 'branch_match':
        count = total - count
    return _rate(count, total)


def _single_metrics(arm: dict, prefix: str) -> str:
    return ''.join(f'<div><small>{label}</small><b data-native="{label}">{_measure(arm, prefix, key)[1]}</b></div>'
                   for key, (label, _) in _SINGLE_RATES.items())


def _status(arm: dict) -> str:
    if arm.get('loading'):
        return 'Loading…'
    if arm.get('collection_error'):
        return 'Unavailable'
    if arm.get('mode') == 'collection':
        return arm.get('collection_status') or 'Unavailable'
    if arm.get('mode') == 'gpe':
        return arm.get('synthesis_status') or 'Unavailable'
    if arm.get('mode') == 'single':
        return 'Fixed artifact'
    if arm.get('target_status') == 'no_candidate':
        return 'Rejected' if arm.get('predicate') else 'Checkpoint' if arm.get('checkpoint_predicate') else 'No candidate'
    return arm.get('publication_status') or arm.get('synthesis_status') or arm['stage']


def _facts(fields: dict) -> str:
    return ''.join(f'<span>{label}: <b data-field="{label}">{_text(value)}</b></span>'
                   for label, value in fields.items() if value is not None)


def _mutation(arm: dict) -> str:
    cell = arm.get('mutation_cell')
    details = ''
    field = 'Mutation result'
    if cell and cell.status != 'ok':
        field, verdict = 'Mutation stage', cell.status
    elif arm.get('verification_kind') == 'mutation' and not arm.get('collection_error'):
        verdict = arm['verification_status']
        details = _facts({'Mutation coverage': arm['mutation_coverage'], 'Observed mutations': arm['mutation_observed'],
                          'Committed mutations': arm['mutation_committed'], 'Reason': arm['mutation_reason'],
                          'Iteration': arm['mutation_iteration'], 'Stop reason': arm['mutation_stop_reason'],
                          'Normal branch differences': arm['mutation_normal_branch_differences']})
    elif cell:
        # The saved scheduler verdict is independent of report availability.
        verdict = cell.verification
        status = 'loading report' if arm.get('loading') else 'report unavailable'
        details = f'<small data-field="Report">Campaign status only · {status}</small>'
    else:
        return ''  # Historical SELECT without a mutation stage.
    tone = 'failed' if verdict in ('rejected', 'failed') else 'waiting' if verdict == 'unavailable' else ''
    return (f'<div class="mutation facts"><strong>{SINGLE}</strong>'
            f'<b class="{tone}" data-field="{field}">{_text(verdict)}</b>{details}</div>')


def _matches(result: _Result, kind: str, prefix: str) -> bool:
    arms = result.arms.values()
    if kind == 'all':
        return True
    if kind == 'matched':
        return result.matched
    if kind == 'active':
        return any(a['stage'] == 'running' for a in arms)
    if _gpe(result):
        if kind.startswith('final_'):
            return any(item.get('evidence_stage') == 'final' and not item.get('collection_error')
                       and item.get('verification_status') == kind.removeprefix('final_')
                       for arm in arms for item in arm['evidence_rows'])
        counter = {'branch_regressions': 'regressions', 'candidate_target_crashes': 'target_crashes',
                   'candidate_other_crashes': 'other_crashes', 'candidate_unknown': 'unknown_outcomes'}.get(kind)
        if counter:
            return any(counts[counter] for arm in arms for item in arm['evidence_rows']
                       if not item.get('collection_error') and item.get('candidate_role') == 'selected'
                       for domain, counts in item['gpe_summary']['domains'].items()
                       if (not prefix and domain in ('system', 'function')) or prefix == domain + '_')
        return any((kind == 'unavailable' and (bool(arm.get('collection_error'))
                                               or arm.get('coverage') == 'unavailable'))
                   or (not arm.get('collection_error') and (
                       kind == 'evaluated' and arm.get('synthesis_status') in ('evaluated', 'published', 'not_rejected', 'rejected')
                       or kind == 'none' and arm.get('synthesis_status') == 'no_candidate'
                       or kind == 'gpe_candidate' and arm.get('candidate_role') in ('selected', 'verified')
                       or kind == 'gpe_partial' and arm.get('synthesis_status') == 'partial'
                       or kind == 'gpe_infrastructure_error' and arm.get('synthesis_status') in ('infrastructure_error', 'error')))
                   for current in result.arms.values() for arm in current.get('evidence_rows', [current]))
    if 'single' in result.arms:
        counts = _native(result.arms['single'], prefix)
        if kind == 'evaluated':
            return bool(counts.get('crashes') or counts.get('normals'))
        if kind == 'branch_regressions':
            return bool(counts and counts['branch_comparable'] > counts['branch_match'])
    if kind == 'evaluated':
        return any(_candidate(a) and a.get(prefix + 'candidate_total') for a in arms)
    if kind == 'none':
        return any(a.get('target_status') == 'no_candidate' and not a.get('collection_error') for a in arms)
    if kind == 'unavailable':
        return any(a.get('collection_error') or a['stage'] in ('missing', 'unknown') for a in arms)
    return any(a.get(prefix + kind) for a in arms)


def _link(params: dict, **changes: str) -> str:
    return _url('/patches', **{k: v for k, v in (params | changes).items() if v})


def _predicate(arm: dict) -> str:
    if arm.get('collection_error'):
        return ''
    expression = arm.get('predicate')
    if expression:
        label = 'Predicate' if _candidate(arm) else 'Diagnostic only'
    else:
        expression = arm.get('checkpoint_predicate')
        label = 'Checkpoint only'
    if not expression:
        return ''
    return f'<span>{label}</span><code>{_text(expression)}</code>'


def _gpe(result):
    return any(arm.get('mode') in ('gpe', 'collection') for arm in result.arms.values())


def _export_link(view: _View, records) -> str:
    url = view.exports.pin(records)
    return f'<a href="{url}" data-full-tsv download="saved-results.tsv">Download full TSV</a>'


def _gpe_export(view: _View, results, params):
    def records():
        for result in results:
            source = view.sources[result.subject]
            for name, arm in result.arms.items():
                if arm.get('mode') in ('gpe', 'collection'):
                    for item in arm.get('evidence_rows', [arm]):
                        context = {'subject': result.subject, 'arm': item.get('arm', name),
                                   'Run': source.run, 'Workdir': unescape(source.workdir),
                                   'Domain': params.get('domain', 'all')}
                        epochs = arm.get('epochs') or {}
                        if item.get('evidence_stage') == 'synthesis' and 'count' in epochs:
                            context.update(epoch_count=epochs['count'], completed_epochs=epochs['completed'],
                                           **arm['first_pick'], **_search_fields(arm))
                        yield item, context
    return _export_link(view, records())


def _gpe_evidence(arm: dict) -> dict[str, dict]:
    return {item.get('evidence_stage') or 'synthesis': item for item in arm['evidence_rows']}


def _gpe_counts(synthesis: dict, domain: str) -> dict:
    observations = synthesis.get('gpe_observations')
    if not observations or synthesis.get('collection_error') or synthesis.get('candidate_role') != 'selected':
        return {}
    if domain != 'all':
        return observations[domain]
    return {key: value + observations['function'][key] for key, value in observations['system'].items()}


def _gpe_rates(counts: dict) -> str:
    parts = []
    for key, (_, numerator, denominator, _) in _GPE_RATES.items():
        if not counts:
            value = '—'
        elif counts[denominator]:
            value = _rate(counts[numerator], counts[denominator])[1]
        elif denominator == 'branch_comparable':
            value = 'N/A <small>' + ('No comparison' if counts['controls'] else 'No controls') + '</small>'
        else:
            value = 'N/A <small>' + ('Unobserved' if counts['targets'] else 'No targets') + '</small>'
        parts.append(f'<td data-rate="{key}">{value}</td>')
    return ''.join(parts)


def _gpe_reason(item: dict) -> str:
    error = item.get('collection_error') or item.get('run_error')
    reason = error or (item.get('termination') if not item.get('candidate_statement') else None)
    if not reason:
        return ''
    return f'<small class="{"failed" if error else ""}">{_text(_saved_value(reason))}</small>'


def _gpe_final(final: dict, domain: str) -> str:
    verdict = final.get('verification_status')
    if final.get('collection_error'):
        verdict = 'unavailable'
    elif not verdict or verdict == 'not_run':
        verdict = final.get('synthesis_status') or 'not_run'
    tone = {'not_rejected': 'ok', 'rejected': 'failed', 'unavailable': 'waiting', 'running': 'running'}.get(verdict, '')
    parts = [f'<b class="{tone}">{_text(verdict)}</b>']
    if final.get('verification_contract') == 'historical-domain-or':
        parts.append('<small>Historical</small>')
    if final.get('final_observed') and not final.get('collection_error'):
        concrete = final.get('concrete_counts') or {}
        mutation = final.get('mutation_counts') or {}
        if domain != 'function' and isinstance(concrete, dict):
            for label, key, total in (('repairs', 'repairs', 'targets'), ('normal preserved', 'normal_preserved', 'normals')):
                if type(concrete.get(key)) is int and type(concrete.get(total)) is int and concrete[total] > 0:
                    parts.append(f'<small>{label} {concrete[key]}/{concrete[total]}</small>')
        if domain != 'system' and isinstance(mutation, dict) and type(mutation.get('crash_normal')) is int:
            parts.append(f'<small>mutation crash → normal {mutation["crash_normal"]}</small>')
    return ''.join(parts) + _gpe_reason(final)


def _first_pick(epochs):
    pick = (epochs or {}).get('first_pick')
    if not pick:
        return {}
    offset = epochs.get('offset')
    fields = {'first_pick_epoch': pick['number'], 'first_pick_epoch_id': pick['id'],
              'first_pick_elapsed_ms': _clock_ms(offset, pick.get('first_at')),
              'first_pick_seal_ms': _clock_ms(offset, pick.get('started'))}
    if 'source_times' in epochs:
        fields['first_pick_live_lower_bound_ms'] = epochs['source_times'].get(pick['id'])
    return fields


def _pick_cell(arm, synthesis):
    if synthesis.get('candidate_role') != 'selected':
        return '—'
    pick = arm['first_pick']
    if not pick:
        return '…' if arm['epochs'] is None else 'N/A'
    stamp = _elapsed_ms(pick['first_pick_elapsed_ms'])
    parts = [f'<b title="{_text(pick["first_pick_epoch_id"])}">#{pick["first_pick_epoch"]} · {stamp}</b>']
    if 'first_pick_live_lower_bound_ms' in pick:
        bound = pick['first_pick_live_lower_bound_ms']
        label = f'Live ≥ {_elapsed_ms(bound)}' if bound is not None else 'Live N/A'
        parts.append(f'<small class="pick-bound">{label}</small>')
    parts.append(f'<small>Sealed {_elapsed_ms(pick["first_pick_seal_ms"])}</small>')
    return ''.join(parts)


def _search_fields(arm):
    epochs = arm.get('epochs') or {}
    if 'count' not in epochs:
        return {}
    fields = {key: epochs.get(key) for key in
              ('search_stop_status', 'search_stop_reason', 'last_search_operation_reason', 'reconciliation_reason')}
    synthesis = _gpe_evidence(arm).get('synthesis', {})
    if synthesis.get('candidate_role') == 'selected':
        fields.update(additional_host_reports_after_first_pick=epochs.get('additional_host_reports_after_first_pick'),
                      last_incumbent_replacement_elapsed_ms=_clock_ms(
                          epochs.get('offset'), epochs.get('last_incumbent_replacement')),
                      last_improvement_time_basis='last-recorded-within-scope-incumbent-replacement')
    return fields


def _search_cells(arm, synthesis):
    selected = synthesis.get('candidate_role') == 'selected'
    if arm.get('epochs') is None:
        loading = '…' if selected else '—'
        return (f'<td data-field="Additional host reports after first pick">{loading}</td>'
                f'<td data-field="Last incumbent replacement (proxy)">{loading}</td>'
                f'<td data-field="Search stop reason"><b>…</b></td>')
    fields = _search_fields(arm)
    reports = _text(fields.get('additional_host_reports_after_first_pick')) if selected else '—'
    replacement = _elapsed_ms(fields.get('last_incumbent_replacement_elapsed_ms')) if selected else '—'
    status = fields.get('search_stop_status')
    label = {'live': 'Live', 'paused': 'Paused', 'stopped': 'Stopped',
             'reconciling': 'Reconciling', 'reconciled': 'Reconciled', 'gap': 'Recording gap'}.get(status, 'N/A')
    reason = fields.get('search_stop_reason')
    if status == 'stopped' and not reason:
        reason = 'Reason not recorded'
    if not reason and status in ('reconciled', 'gap'):
        reason = fields.get('reconciliation_reason')
    note = f'<small>{_text(reason)}</small>' if reason else ''
    return (f'<td data-field="Additional host reports after first pick">{reports}</td>'
            f'<td data-field="Last incumbent replacement (proxy)">{replacement}</td>'
            f'<td data-field="Search stop reason"><b>{label}</b>{note}</td>')


def _has_final(view, results, *, all_monitors=False):
    monitors = view.monitors.values() if all_monitors else (
        {view.sources[result.subject].monitor for result in results} or view.monitors.values())
    return (any('final' in _gpe_evidence(arm) for result in results if _gpe(result)
                and not view.sources[result.subject].monitor.manifest.get('synthesis_only')
                for arm in result.arms.values())
            or any(not monitor.manifest.get('synthesis_only') and (
                'gpe-verify' in monitor.stages or monitor.saved_file in ('summary.json', 'gpe-final.json'))
                for monitor in monitors))


def _gpe_cells(arm: dict, domain: str, *, final_visible: bool) -> str:
    columns = 10 + final_visible
    if arm.get('loading'):
        return f'<td colspan="{columns}">Reading saved results…</td>'
    if arm.get('input_mode') == 'collection' or arm.get('preparation_status'):
        status = arm.get('preparation_status') or arm.get('collection_status')
        label = 'GPE preparation' if arm.get('preparation_status') else 'Source collection stage'
        return f'<td colspan="{columns}">{label} status only · <b>{_text(status)}</b>{_gpe_reason(arm)}</td>'

    evidence = _gpe_evidence(arm)
    synthesis = evidence.get('synthesis', {})
    final = evidence.get('final', {})
    epochs = arm['epochs']
    count = '…' if epochs is None else 'N/A'
    if epochs and 'count' in epochs:
        note = 'live · ' if epochs.get('live') else ''
        count = f'<b>{epochs["count"]}</b><small>{note}{epochs["completed"]} completed</small>'
    status = _text(_status(synthesis)) if synthesis else '—'
    coverage = synthesis.get('coverage')
    parts = [f'<td data-field="Epochs">{count}</td>',
             f'<td data-field="First pick">{_pick_cell(arm, synthesis)}</td>',
             f'<td data-field="Synthesis"><b>{status}</b>',
             f'<small>{_text(coverage)} coverage</small>' if coverage else '', _gpe_reason(synthesis),
             '</td><td class="gpe-patch">']
    patch = synthesis or final
    checkpoint = patch.get('candidate_role') == 'checkpoint'
    statement = patch.get('checkpoint_statement' if checkpoint else 'candidate_statement')
    if statement and not patch.get('collection_error'):
        origin = patch.get('checkpoint_candidate_origin' if checkpoint else 'candidate_origin')
        info = ['Checkpoint only' if checkpoint else 'Patch', _text(origin)]
        if 'gpe_site' in patch:
            info.append(hex(patch['gpe_site']))
            if 'gpe_destination' in patch:
                destination = patch['gpe_destination']
                info[-1] += ' → ' + (hex(destination) if destination else 'exit(128)')
        parts.append(f'<code>{_text(statement)}</code><small>{" · ".join(info)}</small>')
    else:
        parts.append('—')
    counts = _gpe_counts(synthesis, domain)
    if counts:
        missing = counts['targets'] - counts['target_observed']
        other = counts['target_removed'] - counts['target_normal']
        gaps = counts['controls'] - counts['branch_comparable']
        notes = [f'{n} {label}' for n, label in ((other, 'target → other crash'), (missing, 'target unknown'),
                                                (gaps, 'controls not comparable')) if n]
        if notes:
            parts.append(f'<small class="waiting">{" · ".join(notes)}</small>')
    parts.extend(('</td>', _gpe_rates(counts), _search_cells(arm, synthesis)))
    if final_visible:
        parts.append(f'<td data-field="FINAL">{_gpe_final(final, domain)}</td>')
    return ''.join(parts)


def _gpe_table(view: _View, rows: list[_Result], params: dict) -> str:
    overview = 'subject' not in params
    kind = 'overview' if overview else 'summary'
    final_visible = _has_final(view, rows)
    parts = [f'<table class="gpe-grid" data-gpe="{kind}"><thead><tr>']
    if overview:
        parts.append(f'<th>Subject · {len(rows)}</th>')
    parts.append('<th>Arm</th><th title="Sealed scopes, including incomplete searches">Epochs</th>'
                 '<th title="First recorded selection of the published patch: epoch and elapsed time. '
                 'Live ≥ is the original input lower bound; Sealed is when membership was fixed.">First pick</th>'
                 '<th>Synthesis</th><th class="gpe-patch">Patch</th>')
    parts.extend(f'<th title="{hint}">{label}</th>' for label, _, _, hint in _GPE_RATES.values())
    parts.append('<th title="Completed host reports after the first recorded pick of the finally selected candidate; '
                 'cumulative across search and reconciliation, excluding reservations.">'
                 'Reports after pick</th>'
                 '<th title="Last recorded replacement of an existing incumbent within the same sealed scope; '
                 'a proxy, not a measured quality gain. Coordinator elapsed time including earlier actions; '
                 'frozen runs use consumer time. N/A when not inferable.">Last switch</th>'
                 '<th title="Recorded search stop, separate from final reconciliation. '
                 'Live, paused and recording gaps are not search termination.">Search stop reason</th>')
    if final_visible:
        parts.append('<th>Independent FINAL</th>')
    parts.append('</tr></thead>')
    for result in rows:
        parts.append(f'<tbody {view.sources[result.subject].attributes()}>')
        for index, (name, arm) in enumerate(result.arms.items()):
            parts.append('<tr>')
            if overview and not index:
                url = _link(params, subject=result.subject)
                parts.append(f'<th scope="rowgroup" rowspan="{len(result.arms)}"><a href="{url}">'
                             f'{_text(result.subject)}</a>{view.badge(result.subject)}')
                if result.matched:
                    parts.append('<small>Matched pair</small>')
                parts.append('</th>')
            parts.append(f'<td data-arm="{_text(name)}">{_text(name.upper())}</td>')
            parts.append(_gpe_cells(arm, params.get('domain', 'all'), final_visible=final_visible))
            parts.append('</tr>')
        parts.append('</tbody>')
    return ''.join(parts) + '</table>'


def _overview(view: _View, results: list[_Result], params: dict, prefix: str) -> str:
    kind = params.get('filter', 'all')
    rows = [r for r in results if _matches(r, kind, prefix)]
    if not rows:
        return '<p class="empty">No matching results.</p>'
    rows.sort(key=lambda r: r.subject.casefold())
    order = params.get('sort', 'subject')
    if order != 'subject':
        mode, key = order.split(':')
        direction = 1 if params.get('direction') == 'asc' else -1

        def metric(result):
            arm = result.arms.get(mode, {})
            if arm and _gpe(result) and key in _GPE_RATES:
                _, numerator, denominator, _ = _GPE_RATES[key]
                counts = _gpe_counts(_gpe_evidence(arm).get('synthesis', {}), params.get('domain', 'all'))
                value = 100 * counts[numerator] / counts[denominator] if counts.get(denominator) else None
            else:
                value = _measure(arm, prefix, key)[0]
            return value is None, direction * (value or 0)

        rows.sort(key=metric)
    gpe = [r for r in rows if _gpe(r)]
    saved = _gpe_table(view, gpe, params) + _gpe_export(view, gpe, params) if gpe else ''
    rows = [r for r in rows if not _gpe(r)]
    if not rows:
        return saved
    if params.get('selection') == 'single':
        headings = f'<th>Subject · {len(rows)}</th><th colspan="10">Single · Concrete observations and mutation checks</th>'
    else:
        headers = '<th>Result</th>' + ''.join(f'<th>{name}</th>' for name, _ in _RATES.values())
        headings = (f'<th rowspan="2">Subject · {len(rows)}</th><th colspan="5">NO-LLM</th>'
                    f'<th colspan="5">LLM</th></tr><tr>{headers * 2}')
    parts = [f'<table class="results"><thead><tr>{headings}</tr></thead><tbody>']
    for result in rows:
        url = _link(params, subject=result.subject)
        badge = 'Matched pair' if result.matched else 'Single' if 'single' in result.arms else ''
        expressions = [_predicate(arm) for arm in result.arms.values()]
        span = ' rowspan="2"' if any(expressions) else ''
        source = view.sources[result.subject]
        parts.append(f'<tr {source.attributes()}><th{span}><a href="{url}">{escape(result.subject)}</a>'
                     f'<small>{badge}</small>{view.badge(result.subject)}</th>')
        for mode, arm in result.arms.items():
            tone = 'failed' if arm.get('collection_error') or arm['stage'] == 'failed' else ''
            if mode == 'single':
                source = arm.get('selector_run')
                prior = f'<small>Prior SELECT · {_text(source)}</small>' if source and arm['stage'] == 'skipped' else ''
                parts.append(f'<td colspan="10" class="{tone}" data-arm="single" data-source="{_text(source)}">'
                             f'<div class="native"><a href="{url}"><span>{_text(_status(arm))}</span>'
                             f'<small>{_text(arm.get("patch_format"))}</small>{prior}</a>'
                             f'{_single_metrics(arm, prefix)}</div>{_mutation(arm)}</td>')
            else:
                other = arm.get(prefix + 'candidate_other_crashes')
                unknown = arm.get(prefix + 'candidate_unknown')
                notes = [f'{count} {label}' for count, label in ((other, 'other'), (unknown, 'unknown')) if count]
                parts.append(f'<td class="{tone}" data-arm="{mode}" data-other="{_text(other)}" '
                             f'data-unknown="{_text(unknown)}"><a href="{url}">{_text(_status(arm))}</a>'
                             f'<small>{" · ".join(notes)}</small></td>')
                parts.extend(f'<td>{_measure(arm, prefix, key)[1]}</td>' for key in _RATES)
        parts.append('</tr>')
        if span:
            parts.append('<tr class="predicates">')
            parts.extend(f'<td colspan="5">{expr}</td>' for expr in expressions)
            parts.append('</tr>')
    return saved + ''.join(parts) + '</tbody></table>'


def _short_id(value: str) -> str:
    return f'<small title="{_text(value)}">{_text(value.removeprefix("epoch:")[:12])}</small>'


def _elapsed_ms(ms):
    if ms is None:
        return 'N/A'
    seconds, fraction = divmod(ms, 1000)
    return f'+{_elapsed(seconds)}.{fraction:03d}'


def _clock_ms(offset, elapsed):
    if any(type(t) not in (int, float) or t < 0 or not isfinite(t) for t in (offset, elapsed)):
        return None
    return round((offset + elapsed) * 1000)


def _epoch_table(data, synthesis):
    if data is None:
        return '<p>Reading epoch history…</p>'
    if 'count' not in data:
        return f'<p>{_text(data.get("error", "Epoch history unavailable"))}.</p>'
    if not data['count']:
        return '<p>No sealed epochs.</p>'
    source_times = data.get('source_times')
    parts = ['<table data-gpe="epochs"><thead><tr><th>Epoch</th>']
    if source_times is not None:
        parts.append('<th title="Latest original SYSTEM result since minimizer start">Live lower bound</th>')
    parts.append('<th title="Elapsed since coordinator start, including earlier actions">Sealed after</th>'
                 '<th>System</th><th>Function</th><th>Search</th><th class="gpe-patch">Patch at epoch end</th>'
                 '<th>Next recheck</th><th>Reason / example case</th></tr></thead><tbody>')
    for number, epoch in enumerate(data['epochs'], 1):
        identity = epoch['id']
        status = 'Completed' if epoch['completed'] else 'Incomplete'
        selected = identity == synthesis.get('epoch_id') and synthesis.get('candidate_role') == 'selected'
        pick = synthesis['candidate_id'] if selected else epoch.get('pick')
        statement = synthesis.get('candidate_statement') if selected else epoch.get('statement')
        origin = synthesis.get('candidate_origin') if selected else epoch.get('origin')
        parts.append(f'<tr><th scope="row">#{number}{_short_id(identity)}</th>')
        if source_times is not None:
            parts.append(f'<td class="epoch-source">{_elapsed_ms(source_times.get(identity))}</td>')
        sealed = _clock_ms(data.get('offset'), epoch.get('started'))
        parts.append(f'<td class="epoch-seal">{_elapsed_ms(sealed)}</td>'
                     f'<td>{_text(epoch.get("system"))}</td><td>{_text(epoch.get("function"))}</td>'
                     f'<td>{status}')
        if epoch.get('reason'):
            parts.append(f'<small>{_text(epoch["reason"])}</small>')
        parts.append('</td><td class="gpe-patch">')
        if pick:
            label = 'Selected' if selected else 'Checkpoint'
            parts.append(f'<code>{_text(statement or pick)}</code><small>{label}'
                         + (f' · {_text(origin)}' if origin else '') + '</small>')
            if statement:
                parts.append(_short_id(pick))
        else:
            parts.append('No recorded pick')
        check = epoch.get('recheck')
        if check:
            tone = {'Rejected': 'failed', 'Fixed rejected': 'failed', 'Counterexample': 'waiting'}.get(check['status'], '')
            parts.append(f'</td><td><b class="{tone}">#{check["number"]} · {check["status"]}</b></td>'
                         f'<td>{_text(check.get("reason", "—"))}')
            if check.get('case') is not None:
                parts.append(f'<small>{_text(check["case"])}</small>')
        else:
            note = 'Not recorded' if pick and number < data['count'] else '—'
            parts.append(f'</td><td>{note}</td><td>—')
        parts.append('</td></tr>')
    parts.append('</tbody></table>')
    if data.get('archive_error'):
        parts.append(f'<p class="waiting">{_text(data["archive_error"])}</p>')
    return ''.join(parts)


def _gpe_detail(mode, arm, params):
    title = 'GPE' if mode == 'gpe' else f'GPE {mode.upper()}'
    parts = [f'<article data-gpe="detail" data-arm="{_text(mode)}"><h3>{title}</h3>']
    evidence = _gpe_evidence(arm)
    if 'synthesis' in evidence and not arm.get('loading'):
        parts.append(_epoch_table(arm['epochs'], evidence['synthesis']))
    links, metadata = [], []
    for stage, item in evidence.items():
        label = 'Independent FINAL' if stage == 'final' else stage.title()
        if item.get('gpe_case_details_available') and not item.get('collection_error'):
            url = _link(params, cases=mode, evidence=stage if len(evidence) > 1 or stage == 'final' else '',
                        page='', outcome='')
            links.append(f'<a href="{url}">Inspect cases · {label} →</a>')
        fields = ''.join(f'<tr><th scope="row">{escape(key)}</th><td data-field="{escape(key)}">'
                         f'{_text(_saved_value(value))}</td></tr>'
                         for key, value in _gpe_fields(item).items() if value is not None)
        metadata.append(f'<details><summary>{label} metadata</summary>'
                        f'<table data-gpe="metadata"><tbody>{fields}</tbody></table></details>')
    if not links and arm.get('mode') == 'gpe' and not arm.get('preparation_status') and not arm.get('loading'):
        links.append('<small>Saved case rows unavailable.</small>')
    stage = arm.get('source_stage')
    if stage:
        log = _url('/log', run=params['run'], subject=params['subject'], stage=stage, stream='stderr')
        links.append(f'<a href="{log}">Arm log/progress</a>')
    return ''.join(parts) + f'<nav>{"".join(links)}</nav>{"".join(metadata)}</article>'


def _card(mode: str, arm: dict, params: dict) -> str:
    pieces = [f'<article><h3>{mode.upper()} <span data-field="Result">{_text(_status(arm))}</span></h3>']
    if mode == 'single':
        pieces.append(_mutation(arm))
    if arm.get('collection_error'):
        pieces.append(f'<p class="failed">{_text(arm["collection_error"])}</p>')
    elif not arm.get('mode'):
        pieces.append('<p>No saved result yet.</p>')
    else:
        pieces.append(f'<p data-field="Patch">{_text(arm.get("patch_format"))} · {_text(arm.get("patch_location"))} → '
                      f'{_text(arm.get("patch_destination"))}</p>')
        if mode == 'single':
            pieces.append(f'<pre data-field="Artifact">{_text(arm.get("artifact_path"))}</pre>')
            if params.get('domain') == 'function':
                pieces.append('<p>Single has system cases only.</p>')
            else:
                pieces.append(f'<div class="native">{_single_metrics(arm, "")}</div>')
                counts = arm['native_counts']
                missing = counts['normal_normal'] - counts['branch_comparable']
                pieces.append(f'<p>Outcome gaps: <b data-field="Outcome gaps">{counts["gaps"]}</b> · '
                              f'Normal → normal without comparable vectors: <b data-field="Branch unavailable">{missing}</b></p>')
                if arm['native']:
                    pieces.append('<p data-field="Selector observations">Selector observations: ' + ' · '.join(
                        f'{k} {_text(arm["native"].get(k))}' for k in ('repaired', 'preserved', 'rejected', 'unavailable')) + '</p>')
        elif arm.get('predicate'):
            label = 'Predicate' if _candidate(arm) else 'Diagnostic only'
            pieces.append(f'<pre data-field="{label}">{_text(arm["predicate"])}</pre>')
        if arm.get('checkpoint_predicate'):
            pieces.append(f'<p>Checkpoint only · {_text(arm.get("checkpoint_status"))}</p>'
                          f'<pre data-field="Checkpoint only">{_text(arm["checkpoint_predicate"])}</pre>')
        facts = {'Run': arm.get('run'), 'Stage': arm['stage'], 'SELECT run': arm.get('selector_run'),
                 'Runner': arm.get('lifecycle'),
                 'Round': arm.get('selected_round'),
                 'Synthesis': arm.get('synthesis_status'), 'Stop': arm.get('termination'),
                 'Publication': arm.get('publication_status'), 'Admission': arm.get('final_admission'),
                 'Target': arm.get('target_status') if mode != 'single' else None, 'Verified': arm.get('verified'),
                 'BinRadar': arm.get('binradar_verification'), 'FINAL observed': arm.get('final_observed')}
        pieces.append(f'<div class="facts">{_facts(facts)}</div>')
        if mode == 'single' or arm.get('candidate_total'):
            pieces.append(f'<a href="{_link(params, cases=mode)}">Inspect cases →</a>')
    return ''.join(pieces) + '</article>'


def _comparison(result: _Result, params: dict, prefix: str, paired: bool, view: _View) -> str:
    if _gpe(result):
        parts = [_gpe_table(view, [result], params)]
        if any((arm.get('epochs') or {}).get('count') for arm in result.arms.values()):
            parts.append('<p>Epochs count sealed scopes for this action. Checkpoints are provisional. '
                         'Rechecks follow the same candidate across scopes; a change alone is not a rejection. '
                         'Counterexamples are provisional search observations. '
                         'Last incumbent replacement is a within-scope proxy, not a measured quality gain.</p>')
        if any('source_times' in (arm.get('epochs') or {}) for arm in result.arms.values()):
            parts.append('<p>Live lower bound: when the last SYSTEM input in this epoch was recorded, '
                         'measured from original minimizer start. Live warming and search may take longer. '
                         'Sealed after uses the separate frozen consumer clock.</p>')
        parts.extend(_gpe_detail(mode, arm, params) for mode, arm in result.arms.items())
        if all(arm.get('input_mode') == 'collection' or arm.get('preparation_status') for arm in result.arms.values()):
            return ''.join(parts) + _gpe_export(view, [result], params)
        if not result.matched:
            parts.append('<p>No matched comparison. Independent or incomplete evidence; no paired delta.</p>')
        if all(mode in result.arms for mode in MODES):
            parts.append('<table data-gpe="comparison"><thead><tr><th>Synthesis · by domain</th>'
                         '<th>NO-LLM</th><th>LLM</th><th>Δ LLM − NO-LLM</th></tr></thead><tbody>')
            for domain in ('system', 'function'):
                if prefix and prefix != domain + '_':
                    continue
                counts = [_gpe_counts(_gpe_evidence(result.arms[m]).get('synthesis', {}), domain) for m in MODES]
                for label, key, denominator, _ in _GPE_RATES.values():
                    (a, da), (b, db) = [(c.get(key), c.get(denominator)) for c in counts]
                    cells = ''.join(f'<td>{_rate(n, d)[1] if d else "N/A"}</td>' for n, d in ((a, da), (b, db)))
                    delta = f'{100 * (b - a) / da:+.1f} pp' if result.matched and da and da == db else '—'
                    parts.append(f'<tr><th>{domain.title()} · {label}</th>{cells}<td>{delta}</td></tr>')
            parts.append('</tbody></table>')
        return ''.join(parts) + _gpe_export(view, [result], params)
    parts = ['<div class="cards">', *(_card(m, a, params) for m, a in result.arms.items()), '</div>']
    if 'single' in result.arms:
        return ''.join(parts) + ('<p>Single · Native selector, not synthesis. Crash includes non-target crashes. '
                                 'Transitions exclude unavailable observations. On normal → normal cases, Branch 0 only '
                                 'means the repair never fired on a complete, nonempty candidate trace. All 0 + same hits '
                                 'also requires the same number of site visits as the original. Branch match requires '
                                 'two complete traces; originals normally record hits but no branch vector.</p>')
    if result.matched:
        note = 'Matched evidence · Δ = LLM − NO-LLM. Rates use each arm’s displayed denominator.'
    elif paired:
        note = 'No matched comparison: both finished arms, matching pair evidence and eligible candidates are required.'
    else:
        note = 'Independent runs may cover different cases. No paired delta.'
    parts.append(f'<p>{note}</p><table><thead><tr><th>Metric</th><th>NO-LLM</th><th>LLM</th><th>Δ</th></tr></thead><tbody>')
    for key, label in _METRICS.items():
        (a, left), (b, right) = [_measure(result.arms[m], prefix, key) for m in MODES]
        delta = '—'
        if result.matched and a is not None and b is not None:
            delta = f'{b - a:+.1f} pp' if key in _RATES else f'{b - a:+}'
        parts.append(f'<tr><th>{label}</th><td>{left}</td><td>{right}</td><td>{delta}</td></tr>')
    return ''.join(parts) + '</tbody></table>'


def _gpe_cases(arm, params, page, view):
    available = _gpe_evidence(arm)
    evidence = params.get('evidence', 'synthesis')
    rows = available.get(evidence, {}).get('gpe_case_rows')
    if rows is None:
        return '<p>Saved case rows unavailable for this historical evidence stage.</p>'
    domain, kind = params.get('domain', 'all'), params.get('outcome', 'all')
    def matches(row):
        if domain != 'all' and str(row.get('domain', 'system')).lower() != domain:
            return False
        if kind in ('equal', 'different'):
            return (evidence == 'synthesis' and row.get('scope') == 'normal' and row.get('hits') is not None
                    and row.get('regression') is not None and (row['regression'] or row['fired']) == (kind == 'different'))
        return (kind == 'all' or kind == row.get('evidence_population')
                or kind == 'controls' and row.get('scope') == 'normal'
                or kind == 'target' and row.get('scope') == 'target'
                or kind == 'normal' and row.get('outcome') == 'normal'
                or kind == 'target_crash' and row.get('outcome') == 'target'
                or kind == 'other_crash' and row.get('outcome') == 'other-crash'
                or kind in ('unknown', 'unavailable') and row.get('outcome') is None
                or kind == 'trapped' and row.get('trapped') is True)
    start = page * _PAGE_SIZE
    filtered = [row for row in rows if matches(row)]
    total = len(filtered)
    selected = filtered[start:start + _PAGE_SIZE]
    source = view.sources[params['subject']]
    export = _export_link(view, ((row, {'subject': params['subject'], 'arm': params['cases'],
        'evidence_stage': evidence, 'Run': source.run, 'Workdir': unescape(source.workdir),
        'Domain': domain}) for row in filtered))
    parts = [f'<div class="page-links">{_text(params["cases"])} · {evidence} · {total} saved GPE observations {export}']
    if page:
        parts.append(f'<a href="{_link(params, page=str(page - 1))}">← Previous</a>')
    if start + _PAGE_SIZE < total:
        parts.append(f'<a href="{_link(params, page=str(page + 1))}">Next →</a>')
    columns = ('id', 'domain', 'scope', 'outcome', 'hits', 'fired', 'trapped', 'regression',
               'reason', 'evidence_population', 'original', 'neutral')
    parts.append('</div><p>Original and neutral fields are unavailable unless saved. '
                 'On comparable synthesis controls, regression=false means a neutral branch match.</p>'
                 '<table data-gpe="cases"><thead><tr>' + ''.join(f'<th>{key}</th>' for key in columns) + '</tr></thead><tbody>')
    for row in selected:
        parts.append('<tr>' + ''.join(f'<td>{_text(_saved_value(row[key])) if row.get(key) is not None else "N/A"}</td>'
                                      for key in columns) + '</tr>')
    if not selected:
        parts.append('<tr><td class="empty">No matching saved observations.</td></tr>')
    return ''.join(parts) + '</tbody></table>'


def _cases(result: _Result, params: dict, page: int, view: _View) -> str:
    mode = params['cases']
    arm = result.arms[mode]
    if arm.get('mode') == 'gpe':
        if arm.get('loading'):
            return '<p>Reading saved cases…</p>'
        return _gpe_cases(arm, params, page, view)
    if arm.get('collection_error'):
        return f'<p class="failed">{_text(arm["collection_error"])}</p>'
    domain = params.get('domain', 'all')
    kind = params.get('outcome', 'all')
    single = mode == 'single'

    def matches(case: dict) -> bool:
        if single:
            if kind == 'unavailable':
                return case['activation'] == 'unavailable'
            return kind in (case['baseline'], case['branch'], case['repair'])
        return kind in (case['outcome'], case['branch'], case['activation'])

    rows = [c for c in arm.get('case_rows', ()) if (domain == 'all' or c['domain'] == domain)
            and (kind == 'all' or matches(c))]
    start = page * _PAGE_SIZE
    parts = [f'<div class="page-links">{mode.upper()} · {len(rows)} observations']
    if single and arm.get('selector_run'):
        parts.append(f'<span data-source="{_text(arm["selector_run"])}">SELECT · {_text(arm["selector_run"])}</span>')
    if page:
        parts.append(f'<a href="{_link(params, page=str(page - 1))}">← Previous</a>')
    if start + _PAGE_SIZE < len(rows):
        parts.append(f'<a href="{_link(params, page=str(page + 1))}">Next →</a>')
    columns = ({'baseline': 'Scope', 'original': 'Original', 'outcome': 'Candidate',
                'original_hits': 'Original hits', 'candidate_hits': 'Candidate hits', 'repair': 'Repair',
                'branch': 'Branch match', 'activation': 'Status', 'reason': 'Reason'} if single else
               {'baseline': 'Baseline', 'outcome': 'Outcome', 'branch': 'Branch',
                'activation': 'Activation', 'reason': 'Reason'})
    parts.append('</div><table><thead><tr><th>Case</th>' + ''.join(
        f'<th>{label}</th>' for label in columns.values()) + '</tr></thead><tbody>')
    for case in rows[start:start + _PAGE_SIZE]:
        parts.append(f'<tr><th>{_text(case["case_id"])}</th>' + ''.join(
            f'<td>{_text(case[k])}</td>' for k in columns) + '</tr>')
    if not rows:
        parts.append(f'<tr><td colspan="{len(columns) + 1}" class="empty">No matching observations.</td></tr>')
    return ''.join(parts) + '</tbody></table>'


def _controls(view: _View, params: dict, gpe_only: bool, *, final_visible: bool) -> str:
    options = {'domain': _DOMAINS}
    subject = params.get('subject')
    if not subject:
        if view.cohorts:
            options['cohort'] = {'': 'All cohorts', **{c: c.title() for c in view.cohorts}}
        filters = _FILTERS if final_visible else {k: v for k, v in _FILTERS.items() if not k.startswith('final_')}
        if gpe_only:
            saved_only = all(m.saved_file for m in view.monitors.values())
            exclude = {'predicate_traps'}
            if saved_only:
                exclude.update(('active', 'matched'))
            options['filter'] = {key: label for key, label in filters.items() if key not in exclude}
            if not saved_only:
                options['sort'] = {key: label for key, label in _SORTS.items()
                                   if key == 'subject' or (not key.startswith('single:') and key.split(':')[-1] in _GPE_RATES)}
        else:
            options.update(selection=_SELECTIONS, filter=filters, sort=_SORTS)
        if 'sort' in options:
            options['direction'] = {'desc': 'High first', 'asc': 'Low first'}
    if 'cases' in params:
        options['outcome'] = _SINGLE_CASE_FILTERS if params['cases'] == 'single' else _GPE_CASE_FILTERS if gpe_only else _CASE_FILTERS
        if gpe_only:
            if final_visible:
                options['evidence'] = {'synthesis': 'Synthesis evidence', 'final': 'Independent FINAL evidence'}
            else:
                options['outcome'] = {key: label for key, label in _GPE_CASE_FILTERS.items()
                                      if key not in ('held-out', 'frozen-tail')}
    controls = ''.join(f'<select name="{key}" aria-label="{key.title()}">{_options(choices, params.get(key, ""))}</select>'
                       for key, choices in options.items())
    if not subject:
        controls += (f'<input type="search" name="q" aria-label="Find subject" placeholder="Find subject…" '
                     f'value="{escape(params.get("q", ""))}"><a href="{_url("/patches", run=view.ids)}">Reset</a>')
    hidden = view.inputs() + ''.join(
        f'<input type="hidden" name="{escape(k)}" value="{escape(v)}">' for k, v in params.items()
        if k not in options and k != 'page' and (subject or k != 'q'))
    return f'''<form id="filters" hx-get="/patches" hx-target="#patch-results" hx-sync="#patch-results:queue last"
        hx-trigger="submit, input delay:180ms" hx-swap="innerHTML scroll:#patch-results:top">{hidden}{controls}</form>'''


def patch_page(view: _View, cache: PatchCache, params: dict[str, str], *, fragment: bool) -> str:
    allowed = {'subject', 'cases', 'page', 'domain', 'selection', 'filter', 'cohort', 'q', 'sort', 'direction', 'outcome', 'evidence'}
    if params.keys() - allowed:
        raise ValueError('Unknown patch view parameter.')
    frame = view.snapshot()
    subject = params.get('subject')
    detail = params.get('cases', '')
    domain = params.get('domain', 'all')
    gpe_only = all(row.gpe is not None for row in frame.rows if not subject or row.subject == subject)
    selection = params.get('selection', 'all') if gpe_only else params.setdefault('selection', 'hide')
    page = int(params.get('page', '0'))
    outcomes = _SINGLE_CASE_FILTERS if detail == 'single' else _GPE_CASE_FILTERS if gpe_only else _CASE_FILTERS
    if (params.get('evidence', 'synthesis') not in ('synthesis', 'final')
            or domain not in _DOMAINS or params.get('filter', 'all') not in _FILTERS or page < 0
            or selection not in _SELECTIONS
            or params.get('sort', 'subject') not in _SORTS or params.get('outcome', 'all') not in outcomes
            or (detail and (not subject or detail not in (*MODES, 'single', 'gpe')))):
        raise ValueError('Invalid patch view or filter.')
    prefix = '' if domain == 'all' else domain + '_'
    links = {'run': view.ids, **params}
    origin = ''
    if subject:
        row = next((r for r in frame.rows if r.subject == subject), None)
        if not row:
            raise ValueError('Subject is not in this campaign.')
        source = view.sources[subject]
        origin = source.attributes()
        if detail and row.gpe is not None and 'evidence' not in params:
            summary = (row.gpe.get('named_arms') or {'gpe': row.gpe}).get(detail, {})
            if any(item.get('evidence_stage') == 'final' and item.get('gpe_case_details_available')
                   for item in summary.get('evidence_rows', [summary])):
                links['evidence'] = params['evidence'] = 'final'
        result = _result(view, row, cache, detail, history=not detail)
        loading = result.loading
        active = not frame.terminal and any(a['stage'] in ('running', 'blocked', 'queued') for a in result.arms.values())
        paired = PAIRED in source.monitor.stages
        body = _cases(result, links, page, view) if detail else _comparison(result, links, prefix, paired, view)
        back = _link(links, subject=subject if detail else '', cases='', page='', outcome='')
        title = f'<a href="{back}">← {"Comparison" if detail else "Subjects"}</a> {_text(subject)}{view.badge(subject)}'
    else:
        query, cohort = params.get('q', '').casefold(), params.get('cohort', '')
        results = [_result(view, r, cache) for r in frame.rows if query in r.subject.casefold()
                   and (not cohort or r.subject.startswith(cohort + '/'))
                   and (selection == 'all' or _single(r) == (selection == 'single'))]
        loading = sum(r.loading for r in results)
        active = not frame.terminal
        title = f'Patch results · {len(results) - loading}/{len(results)} rows loaded'
        body = _overview(view, results, links, prefix)
    final_visible = _has_final(view, [result] if subject else results, all_monitors=not subject)
    # Explicit saved directories can be opened with a historical evidence
    # link even when that stage is missing. The case page reports the gap.
    saved = source.monitor.saved_file if subject else any(m.saved_file for m in view.monitors.values())
    if gpe_only and not saved and not final_visible and (params.get('evidence') == 'final'
            or params.get('filter', '').startswith('final_')
            or params.get('outcome') in ('held-out', 'frozen-tail')):
        raise ValueError('Independent verification evidence is not part of this synthesis view.')
    poll = ''
    if loading or active:
        refresh = _link(links)
        poll = f' hx-get="{refresh}" hx-trigger="every 2s" hx-target="#patch-results" hx-sync="#patch-results:drop"'
    badge = 'Reading saved results…' if loading else 'Saved observations'
    copy = 'Copy page TSV' if detail else 'Copy TSV'
    output = f'''<div id="summary" class="patch-title"{poll}><h2>{title}</h2><span>{badge}</span>
      <button type="button" id="copy-tsv" data-domain="{domain}" data-subject="{escape(subject or '')}"
        {origin} data-mode="{detail}"{' disabled' if loading else ''}>{copy}</button></div>{body}'''
    if fragment:
        return output
    return _header(view, patches=True) + f'''<main class="patches">{_controls(view, params, gpe_only, final_visible=final_visible)}
      <div id="patch-results">{output}</div>
      <output id="copy-status" aria-live="polite"></output>
      <dialog id="copy-manual"><p>Automatic copy unavailable. Press Ctrl+C or ⌘C, then paste into Sheets.</p>
        <textarea aria-label="TSV results" readonly></textarea><form method="dialog"><button>Close</button></form>
      </dialog></main></body></html>'''
