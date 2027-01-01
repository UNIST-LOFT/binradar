"""Web-only projections of saved patch results. No execution or candidate ranking."""
from __future__ import annotations

from html import escape, unescape
from typing import NamedTuple

from experiment_monitor import _Row, _gpe_fields, _saved_value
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
            'gpe_partial': 'GPE partial', 'gpe_infrastructure_error': 'GPE infrastructure error'}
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


def _result(view: _View, row: _Row, cache: PatchCache, detail: str | None = None) -> _Result:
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
        return _Result(row.subject, {name: {**arm, 'stage': arm.get('scheduler_status', 'saved'),
                           'evidence_rows': arm.get('evidence_rows', [arm])} for name, arm in named.items()},
                       bool(row.gpe.get('matched')), loading)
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
                        yield item, {'subject': result.subject, 'arm': item.get('arm', name),
                                     'Run': source.run, 'Workdir': unescape(source.workdir),
                                     'Domain': params.get('domain', 'all')}
    return _export_link(view, records())


def _gpe_overview(view: _View, rows: list[_Result], params: dict) -> str:
    labels = ('Saved status', 'Input mode', 'Budget scope', 'Requested cut ms', 'Offered SYSTEM',
              'Excluded by cut', 'Used SYSTEM scope', 'FUNCTION scope', 'Collection status',
              'Candidate role', 'Candidate', 'Scope digest', 'Coverage',
              'Verified', 'Verification', 'BinRadar', 'Collection error')
    collection_only = all(arm.get('input_mode') == 'collection' for result in rows for arm in result.arms.values())
    title = ('Source collection · stage status only · no synthesis or FINAL' if collection_only else
             'Saved GPE · synthesis is unverified · independent FINAL is separate')
    parts = [f'<h3>{title}</h3>',
             '<table class="results" data-gpe="overview"><thead><tr><th>Subject</th><th>Arm</th><th>Attempt</th><th>Stage</th>',
             *(f'<th>GPE {label}</th>' for label in labels), '</tr></thead><tbody>']
    for result in rows:
        for name, current in result.arms.items():
            for arm in current.get('evidence_rows', [current]):
                fields = _gpe_fields(arm)
                url = _link(params, subject=result.subject)
                parts.append(f'<tr {view.sources[result.subject].attributes()}><th><a href="{url}">'
                             f'{_text(result.subject)}</a>{view.badge(result.subject)}</th>'
                             f'<td>{_text(name)}</td><td>{_text(arm.get("attempt_id"))}</td>'
                             f'<td>{_text(arm.get("evidence_stage"))}</td>')
                parts.extend(f'<td>{_text(_saved_value(fields[label])) if fields[label] is not None else "N/A"}</td>'
                             for label in labels)
                parts.append('</tr>')
    return ''.join(parts) + '</tbody></table>' + _gpe_export(view, rows, params)


def _overview(view: _View, results: list[_Result], params: dict, prefix: str) -> str:
    kind = params.get('filter', 'all')
    rows = [r for r in results if _matches(r, kind, prefix)]
    gpe = sorted((r for r in rows if _gpe(r)), key=lambda r: r.subject.casefold())
    saved = _gpe_overview(view, gpe, params) if gpe else ''
    rows = [r for r in rows if not _gpe(r)]
    if saved and not rows:
        return saved
    rows.sort(key=lambda r: r.subject.casefold())
    order = params.get('sort', 'subject')
    if order != 'subject':
        mode, key = order.split(':')
        direction = 1 if params.get('direction') == 'asc' else -1

        def metric(result):
            value = _measure(result.arms.get(mode, {}), prefix, key)[0]
            return value is None, direction * (value or 0)

        rows.sort(key=metric)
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
    if not rows:
        parts.append('<tr><td colspan="11" class="empty">No matching results.</td></tr>')
    return saved + ''.join(parts) + '</tbody></table>'


def _card(mode: str, arm: dict, params: dict) -> str:
    if arm.get('mode') in ('gpe', 'collection'):
        fields = ''.join(f'<div><dt>{escape(key)}</dt><dd data-field="{escape(key)}">'
                         f'{_text(_saved_value(value))}</dd></div>'
                         for key, value in _gpe_fields(arm).items() if value is not None)
        if arm.get('input_mode') == 'collection':
            note = 'Source collection stage status only; no synthesis candidate or FINAL verification.'
        elif arm.get('preparation_status'):
            note = 'GPE preparation status only; no candidate, run directory or execution evidence is inferred.'
        elif arm.get('format') == 'gpe-verification-v1':
            note = 'Independent GPE verification (gpe-verification-v1 · FINAL).'
        elif arm.get('evidence_stage') == 'final':
            note = 'Independent FINAL pending or unavailable. Pinned synthesis evidence remains separate and unverified.'
        else:
            note = ('Unverified · not_run · not FINAL. Saved metadata consistency is not '
                    'independent verification or scheduler success.')
        cases = (f'<a href="{_link(params, cases=mode)}">Inspect cases →</a>'
                 if arm.get('gpe_case_rows') is not None or arm.get('gpe_case_details_available') or any(
                     item.get('gpe_case_rows') is not None or item.get('gpe_case_details_available') for item in arm.get('evidence_rows', ()) )
                 else '<p>Saved case rows unavailable.</p>')
        stage = arm.get('source_stage')
        logs = (f'<a href="{_url("/log", run=params.get("run", ()), subject=params.get("subject", ""), stage=stage, stream="stderr")}">'
                'Arm log/progress</a>' if stage else '')
        history = ''.join('<details><summary>Synthesis evidence · unverified · not FINAL</summary><dl>'
                          + ''.join(f'<div><dt>{escape(key)}</dt><dd>{_text(_saved_value(value))}</dd></div>'
                                    for key, value in _gpe_fields(item).items() if value is not None)
                          + '</dl></details>' for item in arm.get('evidence_rows', ())
                          if item.get('evidence_stage') == 'synthesis' and arm.get('evidence_stage') == 'final')
        title = 'GPE' if mode == 'gpe' else f'GPE {mode.upper()}'
        return (f'<article data-gpe="detail" data-arm="{_text(mode)}"><h3>{title} · {_text(_status(arm))}</h3>'
                f'<p>{note}</p><dl>{fields}</dl>{history}{cases} {logs}</article>')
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
    parts = ['<div class="cards">', *(_card(m, a, params) for m, a in result.arms.items()), '</div>']
    if _gpe(result):
        if all(arm.get('input_mode') == 'collection' for arm in result.arms.values()):
            return ''.join(parts) + _gpe_export(view, [result], params)
        parts.append('<p>Matched evidence only; zero or unequal comparable support has no delta.</p>'
                     if result.matched else '<p>No matched comparison. Independent or incomplete evidence; no paired delta.</p>')
        parts.append('<h4>Synthesis support · not independent FINAL</h4>'
                     '<table data-gpe="comparison"><thead><tr><th>Domain / metric</th><th>NO-LLM</th><th>LLM</th><th>Δ</th></tr></thead><tbody>')
        for domain in ('system', 'function'):
            for metric, denominator in (('known_outcomes', 'total'), ('regressions', 'comparable')):
                values = []
                for mode in MODES:
                    arm = result.arms.get(mode, {})
                    summary = arm.get('gpe_summary') or next((item.get('gpe_summary')
                        for item in arm.get('evidence_rows', ()) if item.get('evidence_stage') == 'synthesis'
                        and item.get('gpe_summary')), {})
                    counts = summary.get('domains', {}).get(domain, {})
                    values.append((counts.get(metric), counts.get(denominator)))
                cells = [f'{n}/{d}' if n is not None and d is not None else 'N/A' for n, d in values]
                (a, da), (b, db) = values
                delta = (f'{100 * (b - a) / da:+.1f} pp' if result.matched and da and da == db
                         and a is not None and b is not None else '—')
                parts.append(f'<tr><th>{domain} {metric} / {denominator}</th><td>{cells[0]}</td><td>{cells[1]}</td><td>{delta}</td></tr>')
        return ''.join(parts) + '</tbody></table>' + _gpe_export(view, [result], params)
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
    available = {item.get('evidence_stage', 'synthesis'): item for item in arm.get('evidence_rows', [arm])}
    evidence = params.get('evidence') or next((key for key in ('final', 'synthesis')
                                              if available.get(key, {}).get('gpe_case_rows') is not None), 'synthesis')
    rows = available.get(evidence, {}).get('gpe_case_rows')
    if rows is None:
        return '<p>Saved case rows unavailable for this historical evidence stage.</p>'
    domain, kind = params.get('domain', 'all'), params.get('outcome', 'all')
    def matches(row):
        if domain != 'all' and str(row.get('domain', 'system')).lower() != domain:
            return False
        return (kind == 'all' or kind == row.get('scope') or kind == row.get('evidence_population')
                or kind == 'normal' and row.get('outcome') == 'normal'
                or kind == 'target_crash' and row.get('outcome') == 'target'
                or kind == 'other_crash' and row.get('outcome') == 'other-crash'
                or kind in ('unknown', 'unavailable') and row.get('outcome') is None
                or kind == 'different' and row.get('regression') is True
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
    columns = ('id', 'domain', 'scope', 'original', 'neutral', 'outcome', 'hits', 'fired',
               'trapped', 'regression', 'reason', 'evidence_population')
    parts.append('</div><p>Original and neutral fields are unavailable unless saved. '
                 'Regression uses GPE comparability, not inferred legacy branch equality.</p>'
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


def _controls(view: _View, params: dict) -> str:
    saved_only = all(m.saved_file for m in view.monitors.values())
    options = {} if saved_only else {'domain': _DOMAINS}
    subject = params.get('subject')
    if not subject and saved_only:
        keys = ('all', 'evaluated', 'unavailable', 'none', 'gpe_candidate', 'gpe_partial', 'gpe_infrastructure_error')
        options['filter'] = {key: _FILTERS[key] for key in keys}
    elif not subject:
        if view.cohorts:
            options['cohort'] = {'': 'All cohorts', **{c: c.title() for c in view.cohorts}}
        options.update(selection=_SELECTIONS, filter=_FILTERS, sort=_SORTS,
                       direction={'desc': 'High first', 'asc': 'Low first'})
    if 'cases' in params:
        options['outcome'] = _SINGLE_CASE_FILTERS if params['cases'] == 'single' else _CASE_FILTERS
        options['domain'] = _DOMAINS
        options['evidence'] = {'synthesis': 'Synthesis evidence', 'final': 'Independent FINAL evidence'}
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
    selection = params.setdefault('selection', 'hide')
    page = int(params.get('page', '0'))
    outcomes = _SINGLE_CASE_FILTERS if detail == 'single' else _CASE_FILTERS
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
        result = _result(view, row, cache, detail)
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
    if all(m.saved_file for m in view.monitors.values()):
        return _header(view, patches=True) + f'''<main class="patches">{_controls(view, params)}
          <div id="patch-results">{output}</div><output id="copy-status" aria-live="polite"></output>
          <dialog id="copy-manual"><p>Copy the selected saved metadata as text.</p>
            <textarea aria-label="TSV results" readonly></textarea>
            <form method="dialog"><button>Close</button></form></dialog>
          <footer>Saved GPE metadata only · unverified · not_run · not FINAL</footer></main></body></html>'''
    return _header(view, patches=True) + f'''<main class="patches">{_controls(view, params)}
      <div id="patch-results">{output}</div>
      <output id="copy-status" aria-live="polite"></output>
      <dialog id="copy-manual"><p>Automatic copy unavailable. Press Ctrl+C or ⌘C, then paste into Sheets.</p>
        <textarea aria-label="TSV results" readonly></textarea><form method="dialog"><button>Close</button></form>
      </dialog>
      <footer><div><b>Known outcomes</b> = (normal + target crashes + other crashes) / all cases, including unknowns.
        This is not a pass rate.<br>Target removed (includes other crashes) and Target → normal exclude unobserved/unknown outcomes from the denominator. Branch match requires comparable normal-control vectors.<br>
        Single: Branch 0 only = no repair fired on a nonempty normal → normal trace, not a match against the original.</div>
        <span>Observed cases · not FINAL verification</span></footer></main></body></html>'''
