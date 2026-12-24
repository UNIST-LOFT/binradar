"""Web-only projections of saved patch results. No execution or candidate ranking."""
from __future__ import annotations

from html import escape
from typing import NamedTuple

from experiment_monitor import Monitor, _Row, _Snapshot
from experiment_patch_cache import PatchCache
from experiment_patch_data import MODES, PAIRED, SELECT
from experiment_web import _header, _options, _url

_DOMAINS = {'all': 'All cases', 'system': 'System', 'function': 'Function'}
_SELECTIONS = {'all': 'All patch types', 'hide': 'Hide Single', 'single': 'Single only'}
_FILTERS = {'all': 'All results', 'evaluated': 'Evaluated', 'matched': 'Matched pairs',
            'unavailable': 'Missing / invalid', 'none': 'No candidate', 'active': 'Running',
            'candidate_target_crashes': 'Target present', 'branch_regressions': 'Branch regressions',
            'candidate_other_crashes': 'Other crashes', 'candidate_unknown': 'Unknown outcomes',
            'predicate_traps': 'Predicate traps'}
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
_SORTS = {'subject': 'Subject A–Z', **{f'{mode}:{key}': f'{mode.upper()} · {label}'
          for mode in MODES for key, label in _METRICS.items()}}
_CASE_FILTERS = {'all': 'All observations', 'target_crash': 'Target crash', 'other_crash': 'Other crash',
                 'unknown': 'Unknown', 'different': 'Branch regression', 'trapped': 'Trap'}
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


def _result(frame: _Snapshot, row: _Row, cache: PatchCache, detail: str | None = None) -> _Result:
    cells = dict(zip(frame.stages, row.cells))
    if _single(row):
        groups = {SELECT: ('single',)}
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
        if status not in ('ok', 'failed', 'cancelled'):
            arms.update({m: {'stage': status} for m in modes})
            continue
        data = cache.lookup((frame.campaign, row.subject, stage, detail or ''), priority=detail is not None)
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
    if detail and detail not in arms:
        raise ValueError('Unknown arm for this subject.')
    return _Result(row.subject, arms, matched, loading)


def _text(value) -> str:
    return escape(str(value)) if value is not None else 'N/A'


def _measure(arm: dict, prefix: str, key: str) -> tuple[float | int | None, str]:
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
    rate = 100 * count / total
    return rate, f'{rate:.1f}% <small>{count}/{total}</small>'


def _status(arm: dict) -> str:
    if arm.get('loading'):
        return 'Loading…'
    if arm.get('collection_error'):
        return 'Unavailable'
    if arm.get('mode') == 'single':
        return 'Fixed artifact'
    if arm.get('target_status') == 'no_candidate':
        return 'Rejected' if arm.get('predicate') else 'Checkpoint' if arm.get('checkpoint_predicate') else 'No candidate'
    return arm.get('publication_status') or arm.get('synthesis_status') or arm['stage']


def _matches(result: _Result, kind: str, prefix: str) -> bool:
    arms = result.arms.values()
    if kind == 'all':
        return True
    if kind == 'matched':
        return result.matched
    if kind == 'active':
        return any(a['stage'] == 'running' for a in arms)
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


def _overview(results: list[_Result], params: dict, prefix: str) -> str:
    kind = params.get('filter', 'all')
    rows = [r for r in results if _matches(r, kind, prefix)]
    rows.sort(key=lambda r: r.subject.casefold())
    order = params.get('sort', 'subject')
    if order != 'subject':
        mode, key = order.split(':')
        direction = 1 if params.get('direction') == 'asc' else -1

        def metric(result):
            value = _measure(result.arms.get(mode, {}), prefix, key)[0]
            return value is None, direction * (value or 0)

        rows.sort(key=metric)
    headers = '<th>Result</th>' + ''.join(f'<th>{name}</th>' for name, _ in _RATES.values())
    parts = [f'''<table class="results"><thead><tr><th rowspan="2">Subject · {len(rows)}</th>
        <th colspan="5">NO-LLM</th><th colspan="5">LLM</th></tr><tr>{headers * 2}</tr></thead><tbody>''']
    for result in rows:
        url = _link(params, subject=result.subject)
        badge = 'Matched pair' if result.matched else 'Single' if 'single' in result.arms else ''
        expressions = [_predicate(arm) for arm in result.arms.values()]
        span = ' rowspan="2"' if any(expressions) else ''
        parts.append(f'<tr><th{span}><a href="{url}">{escape(result.subject)}</a><small>{badge}</small></th>')
        for mode, arm in result.arms.items():
            tone = 'failed' if arm.get('collection_error') or arm['stage'] == 'failed' else ''
            if mode == 'single':
                parts.append(f'<td colspan="10" class="{tone}" data-arm="single"><a href="{url}">'
                             f'<span>{_text(_status(arm))}</span> · <span>{_text(arm.get("patch_format"))}</span>'
                             ' · Native selector, not synthesis</a></td>')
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
    return ''.join(parts) + '</tbody></table>'


def _card(mode: str, arm: dict, params: dict) -> str:
    pieces = [f'<article><h3>{mode.upper()} <span data-field="Result">{_text(_status(arm))}</span></h3>']
    if arm.get('collection_error'):
        pieces.append(f'<p class="failed">{_text(arm["collection_error"])}</p>')
    elif not arm.get('mode'):
        pieces.append('<p>No saved result yet.</p>')
    else:
        pieces.append(f'<p data-field="Patch">{_text(arm.get("patch_format"))} · {_text(arm.get("patch_location"))} → '
                      f'{_text(arm.get("patch_destination"))}</p>')
        if mode == 'single':
            pieces.append(f'<pre data-field="Artifact">{_text(arm.get("artifact_path"))}</pre>')
            counts = arm.get('native') or {}
            pieces.append('<p data-field="Selector observations">Selector observations: ' + ' · '.join(
                f'{k} {_text(counts.get(k))}' for k in ('repaired', 'preserved', 'rejected', 'unavailable')) + '</p>')
        elif arm.get('predicate'):
            label = 'Predicate' if _candidate(arm) else 'Diagnostic only'
            pieces.append(f'<pre data-field="{label}">{_text(arm["predicate"])}</pre>')
        if arm.get('checkpoint_predicate'):
            pieces.append(f'<p>Checkpoint only · {_text(arm.get("checkpoint_status"))}</p>'
                          f'<pre data-field="Checkpoint only">{_text(arm["checkpoint_predicate"])}</pre>')
        facts = {'Run': arm.get('run'), 'Stage': arm['stage'], 'Runner': arm.get('lifecycle'),
                 'Round': arm.get('selected_round'),
                 'Synthesis': arm.get('synthesis_status'), 'Stop': arm.get('termination'),
                 'Publication': arm.get('publication_status'), 'Admission': arm.get('final_admission'),
                 'Target': arm.get('target_status'), 'Verified': arm.get('verified'),
                 'BinRadar': arm.get('binradar_verification'), 'FINAL observed': arm.get('final_observed')}
        pieces.append('<div class="facts">' + ''.join(f'<span>{k}: <b data-field="{k}">{_text(v)}</b></span>'
                                                      for k, v in facts.items() if v is not None) + '</div>')
        if mode == 'single' or arm.get('candidate_total'):
            pieces.append(f'<a href="{_link(params, cases=mode)}">Inspect cases →</a>')
    return ''.join(pieces) + '</article>'


def _comparison(result: _Result, params: dict, prefix: str, paired: bool) -> str:
    parts = ['<div class="cards">', *(_card(m, a, params) for m, a in result.arms.items()), '</div>']
    if 'single' in result.arms:
        return ''.join(parts) + '<p>Single uses native selector observations. No ERM predicate or branch score.</p>'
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


def _cases(result: _Result, params: dict, page: int) -> str:
    mode = params['cases']
    arm = result.arms[mode]
    if arm.get('collection_error'):
        return f'<p class="failed">{_text(arm["collection_error"])}</p>'
    domain = params.get('domain', 'all')
    kind = params.get('outcome', 'all')
    rows = [c for c in arm.get('case_rows', ()) if (domain == 'all' or c['domain'] == domain)
            and (kind == 'all' or kind in (c['outcome'], c['branch'], c['activation']))]
    start = page * _PAGE_SIZE
    single = mode == 'single'
    parts = [f'<div class="page-links">{mode.upper()} · {len(rows)} observations']
    if page:
        parts.append(f'<a href="{_link(params, page=str(page - 1))}">← Previous</a>')
    if start + _PAGE_SIZE < len(rows):
        parts.append(f'<a href="{_link(params, page=str(page + 1))}">Next →</a>')
    parts.append(f'</div><table><thead><tr><th>Case</th><th>{"Scope" if single else "Baseline"}</th>'
                 f'<th>Outcome</th><th>Branch</th><th>{"Status" if single else "Activation"}</th><th>Reason</th></tr></thead><tbody>')
    for case in rows[start:start + _PAGE_SIZE]:
        parts.append(f'<tr><th>{_text(case["case_id"])}</th>' + ''.join(
            f'<td>{_text(case[k])}</td>' for k in ('baseline', 'outcome', 'branch', 'activation', 'reason')) + '</tr>')
    if not rows:
        parts.append('<tr><td colspan="6" class="empty">No matching observations.</td></tr>')
    return ''.join(parts) + '</tbody></table>'


def _controls(monitor: Monitor, params: dict) -> str:
    options = {'domain': _DOMAINS}
    subject = params.get('subject')
    if not subject:
        if monitor.manifest.get('cohorts'):
            options['cohort'] = {'': 'All cohorts', **{c: c.title() for c in monitor.manifest['cohorts']}}
        options.update(selection=_SELECTIONS, filter=_FILTERS, sort=_SORTS,
                       direction={'desc': 'High first', 'asc': 'Low first'})
    if 'cases' in params:
        options['outcome'] = _CASE_FILTERS
    controls = ''.join(f'<select name="{key}" aria-label="{key.title()}">{_options(choices, params.get(key, ""))}</select>'
                       for key, choices in options.items())
    if not subject:
        controls += (f'<input type="search" name="q" aria-label="Find subject" placeholder="Find subject…" '
                     f'value="{escape(params.get("q", ""))}"><a href="{_url("/patches", run=params["run"])}">Reset</a>')
    hidden = ''.join(f'<input type="hidden" name="{escape(k)}" value="{escape(v)}">' for k, v in params.items()
                     if k not in options and k != 'page' and (subject or k != 'q'))
    return f'''<form id="filters" hx-get="/patches" hx-target="#patch-results" hx-sync="#patch-results:queue last"
        hx-trigger="submit, input delay:180ms" hx-swap="innerHTML scroll:#patch-results:top">{hidden}{controls}</form>'''


def patch_page(monitor: Monitor, cache: PatchCache, params: dict[str, str], *, fragment: bool) -> str:
    allowed = {'run', 'subject', 'cases', 'page', 'domain', 'selection', 'filter', 'cohort', 'q', 'sort', 'direction', 'outcome'}
    if params.keys() - allowed:
        raise ValueError('Unknown patch view parameter.')
    frame = monitor.snapshot()
    subject = params.get('subject')
    detail = params.get('cases', '')
    domain = params.get('domain', 'all')
    selection = params.setdefault('selection', 'hide')
    page = int(params.get('page', '0'))
    if (domain not in _DOMAINS or params.get('filter', 'all') not in _FILTERS or page < 0
            or selection not in _SELECTIONS
            or params.get('sort', 'subject') not in _SORTS or params.get('outcome', 'all') not in _CASE_FILTERS
            or (detail and (not subject or detail not in (*MODES, 'single')))):
        raise ValueError('Invalid patch view or filter.')
    prefix = '' if domain == 'all' else domain + '_'
    if subject:
        row = next((r for r in frame.rows if r.subject == subject), None)
        if not row:
            raise ValueError('Subject is not in this campaign.')
        result = _result(frame, row, cache, detail)
        loading = result.loading
        active = not frame.terminal and any(a['stage'] in ('running', 'blocked', 'queued') for a in result.arms.values())
        body = _cases(result, params, page) if detail else _comparison(result, params, prefix, PAIRED in frame.stages)
        back = _link(params, subject=subject if detail else '', cases='', page='', outcome='')
        title = f'<a href="{back}">← {"Comparison" if detail else "Subjects"}</a> {_text(subject)}'
    else:
        query, cohort = params.get('q', '').casefold(), params.get('cohort', '')
        results = [_result(frame, r, cache) for r in frame.rows if query in r.subject.casefold()
                   and (not cohort or r.subject.startswith(cohort + '/'))
                   and (selection == 'all' or _single(r) == (selection == 'single'))]
        loading = sum(r.loading for r in results)
        active = not frame.terminal
        title = f'Patch results · {len(results) - loading}/{len(results)} rows loaded'
        body = _overview(results, params, prefix)
    poll = ''
    if loading or active:
        refresh = _link(params)
        poll = f' hx-get="{refresh}" hx-trigger="every 2s" hx-target="#patch-results" hx-sync="#patch-results:drop"'
    badge = 'Reading saved results…' if loading else 'Saved observations'
    copy = 'Copy page TSV' if detail else 'Copy TSV'
    output = f'''<div id="summary" class="patch-title"{poll}><h2>{title}</h2><span>{badge}</span>
      <button type="button" id="copy-tsv" data-domain="{domain}" data-subject="{escape(subject or '')}"
        data-mode="{detail}"{' disabled' if loading else ''}>{copy}</button></div>{body}'''
    if fragment:
        return output
    return _header(monitor, params['run'], patches=True) + f'''<main class="patches">{_controls(monitor, params)}
      <div id="patch-results">{output}</div>
      <output id="copy-status" aria-live="polite"></output>
      <dialog id="copy-manual"><p>Automatic copy unavailable. Press Ctrl+C or ⌘C, then paste into Sheets.</p>
        <textarea aria-label="TSV results" readonly></textarea><form method="dialog"><button>Close</button></form>
      </dialog>
      <footer><div><b>Known outcomes</b> = (normal + target crashes + other crashes) / all cases, including unknowns.
        This is not a pass rate.<br>Target removed (includes other crashes) and Target → normal exclude unobserved/unknown outcomes from the denominator. Branch match uses comparable normal-control vectors only.</div>
        <span>Observed cases · not FINAL verification</span></footer></main></body></html>'''
