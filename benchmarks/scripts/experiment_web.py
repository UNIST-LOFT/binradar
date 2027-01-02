"""View saved campaigns, optionally enabling archival and permanent cleanup."""
from __future__ import annotations

import json
import secrets
import shutil
import sys
import threading
from collections import OrderedDict
from functools import lru_cache, partial
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from typing import NamedTuple, cast
from urllib.parse import parse_qs, urlencode, urlsplit

from experiment_archive import ArchiveJob, campaign_access, launch_root, open_archive, sibling
from experiment_cleanup import Deletion, plan_deletion
from experiment_monitor import (
    _LABELS,
    Monitor,
    _campaign,
    _Cell,
    _elapsed,
    _log_paths,
    _MonitorError,
    _read_json,
    _Row,
    _Snapshot,
)
from experiment_patch_cache import PatchCache
from experiment_patch_data import read_stage

_ASSETS = Path(__file__).with_name("web")
_HTMX = "htmx-2.0.11.min.js"
_FILTERS = {"all": "All", "running": "Running", "failed": "Failed", "fallback": "K=0 fallback"}
_SORTS = {"active": "Running first", "longest": "Longest first", "shortest": "Shortest first",
          "subject": "Subject A–Z"}
_STREAMS = ("stdout", "stderr")


def _url(path: str, **params: str | tuple[str, ...]) -> str:
    return escape(path + "?" + urlencode(params, doseq=True))


class _Source(NamedTuple):
    run: str
    monitor: Monitor
    subject: str  # Original manifest spelling, even if the view adds a cohort prefix.
    workdir: str

    def attributes(self) -> str:
        return f'data-run="{escape(self.run)}" data-workdir="{self.workdir}"'


class _Exports:
    """Retain immutable projected rows by reference; serialize only on demand."""

    def __init__(self):
        self._lock = threading.Lock()
        self._snapshots = OrderedDict()
        self._keys = {}

    def pin(self, records):
        records = tuple(records)
        key = tuple((id(row), tuple(context.items())) for row, context in records)
        with self._lock:
            token = self._keys.get(key)
            if token is None:
                token = secrets.token_urlsafe(18)
                self._keys[key] = token
                self._snapshots[token] = key, records, None
                if len(self._snapshots) > 64:
                    _, (expired, _, _) = self._snapshots.popitem(last=False)
                    del self._keys[expired]
            self._snapshots.move_to_end(token)
        return _url('/patches.tsv', snapshot=token)

    @staticmethod
    def _expand(records):
        """Load exact saved case payloads only for an explicitly requested export."""
        import hashlib
        from experiment_patch_data import _projection
        projector = _projection()
        loaded = {}
        expanded = []
        for row, context in records:
            path, digest = row.get('saved_file'), row.get('saved_sha256')
            if (row.get('mode') == 'gpe' and row.get('gpe_case_rows') is None
                    and row.get('gpe_case_details_available') and path and digest):
                key = path, digest
                if key not in loaded:
                    raw = Path(path).read_bytes()
                    if hashlib.sha256(raw).hexdigest() != digest:
                        raise ValueError('Saved export metadata changed; refresh the patch view.')
                    saved = projector.decode_metadata(raw, path)
                    loaded[key] = projector.project_gpe(saved, details=True)
                detail = loaded[key]
                if 'paired_arms' in detail:
                    detail = detail['paired_arms'][row['arm']]
                # Keep receipt withdrawal, scheduler and provenance decisions;
                # only the deferred payload fields come from the exact saved file.
                row = {**row, **{name: detail[name] for name in
                    ('saved_metadata', 'gpe_case_rows', 'gpe_case_details',
                     'verification_domains', 'held_out', 'frozen_tail') if name in detail}}
            expanded.append((row, context))
        return tuple(expanded)

    def render(self, token, *, as_json=False):
        with self._lock:
            snapshot = self._snapshots.get(token)
            if snapshot is None:
                raise FileNotFoundError('Saved export expired; refresh the patch view.')
            self._snapshots.move_to_end(token)
            records = snapshot[1] if snapshot[2] is None else snapshot[2]
        if snapshot[2] is None:
            records = self._expand(records)
            with self._lock:
                if self._snapshots.get(token) is snapshot:
                    self._snapshots[token] = snapshot[0], snapshot[1], records
        rows = [{**row, **context} for row, context in records]
        if as_json:
            return json.dumps(rows, ensure_ascii=True, default=str).encode()
        columns = list(dict.fromkeys(key for row in rows for key in row))

        def field(value):
            if isinstance(value, (dict, list, tuple, bool)):
                value = json.dumps(value, ensure_ascii=True, default=str)
            text = ' '.join(str(value if value is not None else '').replace('\0', ' ').split())
            return "'" + text if text.startswith(('=', '+', '@', '-', '"', "'")) else text

        return '\n'.join('\t'.join(field(value) for value in values) for values in
                         [columns, *([row.get(key) for key in columns] for row in rows)]).encode()


class _View:
    """Resolve whole subject rows before filtering, reading logs or collecting reports."""

    def __init__(self, monitors: dict[str, Monitor], *, preserve: bool = False, exports=None):
        self.exports = exports if exports is not None else _Exports()
        self.monitors = monitors
        self.preserve = preserve
        self.ids = tuple(monitors)
        self.merged = len(monitors) > 1
        self.sources: dict[str, _Source] = {}
        self.groups: list[tuple[Monitor, dict[str, str]]] = []
        cohorts = dict.fromkeys(c for m in monitors.values() for c in m.manifest.get('cohorts', ()))
        # Only the top-level server exposes standalone runs under cohort-qualified IDs.
        prefixes = {key: key.split('/')[0] for key in monitors if key.startswith(('loftix/', 'arvo/'))}
        if self.merged and (cohorts or len(set(prefixes.values())) > 1):
            cohorts.update(dict.fromkeys(prefixes.values()))
        self.cohorts = tuple(cohorts)

        def newest(key: str):
            monitor = monitors[key]
            return monitor.manifest.get('created') or 0, monitor.campaign.name, key

        stages: dict[str, None] = {}
        for key in sorted(monitors, key=newest, reverse=True):
            monitor = monitors[key]
            subjects = monitor.manifest.get('subjects')
            if not subjects:
                raise _MonitorError('Campaign manifest has no subjects')
            prefix = prefixes[key] + '/' if cohorts and key in prefixes else ''
            names = {s: prefix + s for s in subjects if prefix + s not in self.sources}
            if not names:
                continue
            workdir = _workdir(monitor.campaign, monitor.manifest)
            for original, display in names.items():
                self.sources[display] = _Source(key, monitor, original, workdir)
            self.groups.append((monitor, names))
            stages.update(dict.fromkeys(monitor.stages))
        self.stages = tuple(stages)
        if any(m.stages != self.stages for m, _ in self.groups):
            self.stages = tuple(s for s in _LABELS if s in stages) + tuple(s for s in stages if s not in _LABELS)

    def inputs(self) -> str:
        return ''.join(f'<input type="hidden" name="run" value="{escape(key)}">' for key in self.ids)

    def badge(self, subject: str) -> str:
        if not self.merged:
            return ''
        source = self.sources[subject]
        return f'<small class="source">{escape(source.run)} · {source.workdir}</small>'

    def snapshot(self, *, include_evidence: bool = True) -> _Snapshot:
        if not self.merged:
            return self.groups[0][0].snapshot(include_evidence=include_evidence)
        rows = []
        completed = failed = cancelled = 0
        terminal = True
        unknown = False
        absent = _Cell('absent', None, None, None, None)
        for monitor, names in self.groups:
            frame = monitor.snapshot(list(names), include_evidence=include_evidence)
            terminal &= frame.terminal
            unknown |= frame.status.startswith('UNKNOWN')
            completed += frame.completed
            failed += frame.failed
            cancelled += frame.cancelled
            for row in frame.rows:
                cells = row.cells
                if frame.stages != self.stages:
                    by_stage = dict(zip(frame.stages, cells))
                    cells = [by_stage.get(s, absent) for s in self.stages]
                rows.append(row._replace(subject=names[row.subject], cells=cells))
        rows.sort(key=lambda r: (not r.active, -max((c.elapsed or 0 for c in r.cells if c.status == 'running'),
                                                  default=0), not r.failures))
        status = 'MERGED' + (' · LIVE' if not terminal else '') + (' · UNKNOWN' if unknown else '')
        return _Snapshot(None, self.stages, rows, status, '', terminal, completed, failed, cancelled)


def _tail(path: Path) -> str:
    # A runner can emit one very large JSON line. Bound bytes as well as lines.
    limit = 64 * 1024
    try:
        with path.open("rb") as stream:
            size = stream.seek(0, 2)
            stream.seek(max(0, size - limit))
            data = stream.read(limit)
    except FileNotFoundError:
        return "No log available for this stream."
    except OSError as exc:
        return f"Cannot read log: {exc.strerror}"
    if not data:
        return "This stream is empty."
    lines = data.decode("utf-8", errors="replace").splitlines()
    prefix = "… truncated …\n" if size > limit or len(lines) > 100 else ""
    return prefix + "\n".join(lines[-100:])


def _log(view: _View, params: dict[str, str]) -> str:
    subject, stage, stream = (params.get(key, "") for key in ("subject", "stage", "stream"))
    source = view.sources.get(subject)
    if not source or stage not in source.monitor.stages or stream not in _STREAMS:
        raise ValueError("Choose a campaign subject, stage and output stream.")
    paths = _log_paths(source.monitor.campaign, source.subject, stage)
    return _tail(paths[_STREAMS.index(stream)])


def _rows(frame: _Snapshot, params: dict[str, str]) -> list[_Row]:
    mode = params.get("status", "all")
    cohort = params.get("cohort", "")
    query = params.get("q", "").casefold()
    rows = [r for r in frame.rows if (
        mode == "all" or mode == "running" and r.active or mode == "failed" and r.failures
        or mode == "fallback" and r.fallback
    ) and (not cohort or r.subject.startswith(cohort + "/")) and (not query or query in r.subject.casefold())]
    stage, _, order = params.get("sort", "active").rpartition(":")
    if stage in frame.stages and order in ('active', 'longest', 'shortest'):
        index = frame.stages.index(stage)

        def stage_key(row: _Row):
            cell = row.cells[index]
            if order == 'active' and cell.status != 'running':
                return (True, False, 0)
            duration = cell.elapsed
            return (False, duration is None, (duration or 0) * (1 if order == 'shortest' else -1))

        rows.sort(key=stage_key)
    elif order == "subject":
        rows.sort(key=lambda r: r.subject.casefold())
    elif order in ("longest", "shortest"):
        direction = -1 if order == "longest" else 1
        rows.sort(key=lambda r: (r.elapsed is None, direction * (r.elapsed or 0)))
    return rows


def _summary(frame: _Snapshot, params: dict[str, str]) -> str:
    poll = ''
    loading = any((row.gpe or {}).get('loading') for row in frame.rows)
    if (loading or not frame.terminal) and not params.get("pause"):
        poll = (' hx-get="/dashboard" hx-trigger="every 2s" hx-include="#filters, #selection"'
                ' hx-sync="#dashboard:drop"')
    loading_note = "<p>Reading saved results…</p>" if loading else ""
    waiting = sum(any(c.phase == "WAIT_LLM" for c in r.cells) for r in frame.rows)
    metrics = (("Running", sum(r.active for r in frame.rows), "running"),
               ("Failed", frame.failed, "failed"), ("Cancelled", frame.cancelled, "cancelled"),
               ("Pending", frame.pending, "pending"), ("Wait LLM", waiting, "waiting"),
               ("K=0 fallback", sum(bool(r.fallback) for r in frame.rows), "fallback"))
    counts = ''.join(f'<div><dt>{name}</dt><dd class="{tone if value else ""}">{value}</dd></div>'
                     for name, value, tone in metrics)
    total = sum(row.gpe is None or any(cell.status != 'absent' for cell in row.cells) for row in frame.rows)
    if not total and any(row.gpe is not None for row in frame.rows):
        if any(item.get('evidence_stage') == 'final' or item.get('format') == 'gpe-verification-v1'
               for row in frame.rows
               for arm in ((row.gpe or {}).get('named_arms') or {'gpe': row.gpe or {}}).values()
               for item in arm.get('evidence_rows', [arm])):
            return (f'<section id="summary" hx-swap-oob="true"{poll}><h2>Saved GPE independent FINAL</h2>'
                    '<p>Independent verdicts, domain coverage and gaps remain separate.</p></section>')
        return (f'<section id="summary" hx-swap-oob="true"{poll}><h2>Saved GPE synthesis</h2>'
                f'{loading_note}<p>Unverified · not_run · not FINAL. Diagnostic metadata only; '
                'no scheduler lifecycle or success inferred.</p></section>')
    timing = f'Elapsed <b>{frame.elapsed}</b>' if frame.elapsed else 'Newest campaign per subject'
    return f'''<section id="summary" hx-swap-oob="true"{poll}>
      <div class="overview"><span class="state {escape(frame.status.partition(' ')[0].lower())}">{escape(frame.status)}</span>
        <span>{timing}</span></div>{loading_note}
      <dl><div class="progress"><dt>Completed</dt><dd>{frame.completed} <small>/ {total}</small></dd>
        <progress value="{frame.completed}" max="{total}" aria-label="Completed subjects"></progress></div>
        {counts}</dl></section>'''


def _matrix(view: _View, frame: _Snapshot, params: dict[str, str]) -> str:
    rows = _rows(frame, params)
    stage_sort, _, order = params.get('sort', '').rpartition(':')
    direction = {'longest': 'descending', 'shortest': 'ascending', 'active': 'other'}.get(order)
    show_times = not params.get('hide_times')
    headers = ''.join(f'<th title="{escape(s)}" aria-sort="{direction if s == stage_sort and direction else "none"}">'
                      f'{escape(_LABELS.get(s, s))}</th>' for s in frame.stages)
    parts = [(f'<table><thead><tr><th>Subject <span>{len(rows)} / {len(frame.rows)}</span></th>'
              f'<th>Elapsed</th>{headers}</tr></thead><tbody>')]
    for row in rows:
        duration = _elapsed(row.elapsed) if row.elapsed is not None else '—'
        patches = _url('/patches', run=view.ids, subject=row.subject)
        parts.append(f'<tr><th scope="row"><a href="{patches}" title="View patch results">{escape(row.subject)}</a>'
                     f'{view.badge(row.subject)}</th><td>{duration}</td>')
        for stage, cell in zip(frame.stages, row.cells):
            if cell.status == 'absent':
                parts.append('<td title="Stage not in this campaign">—</td>')
                continue
            selected = params.get("subject") == row.subject and params.get("stage") == stage
            stream = "stderr" if cell.status == "failed" else "stdout"
            url = _url('/dashboard', subject=row.subject, stage=stage, stream=stream)
            label = cell.phase or (cell.verification or cell.status).upper()
            if cell.selection in ('erm', 'single'):
                label = cell.selection.upper() + (' (skipped)' if cell.status == 'skipped' else '')
            title = f'View {stream} log below · {stage} · {cell.status}'
            timing = ''
            if cell.elapsed is not None:
                elapsed = _elapsed(cell.elapsed)
                title += f' · {elapsed}'
                if show_times:
                    timing = f'<small>{elapsed}</small>'
            tone = cell.status
            if cell.fallback:
                label += '*'
                title += f' · K=0 fallback: {cell.fallback}'
                tone += ' fallback'
            if cell.phase == 'WAIT_LLM':
                tone += ' waiting'
            parts.append(f'<td><button class="cell {tone}" hx-get="{url}" title="{escape(title)}"'
                         f' aria-pressed="{str(selected).lower()}">{escape(label)}{timing}</button></td>')
        parts.append('</tr>')
    if not rows:
        parts.append(f'<tr><td class="empty" colspan="{len(frame.stages) + 2}">No matching subjects.</td></tr>')
    parts.append('</tbody></table>')
    return ''.join(parts)


def _selection(view: _View, frame: _Snapshot, params: dict[str, str]) -> str:
    if 'stage' not in params and 'stream' not in params:
        return '<aside id="selection" hx-swap-oob="innerHTML"></aside>'
    text = _log(view, params)
    subject, stage = params["subject"], params["stage"]
    row = next(row for row in frame.rows if row.subject == subject)
    cell = row.cells[frame.stages.index(stage)]
    info = [escape(f) for f in row.failures if f == stage or f.startswith(stage + ':')]
    if cell.fallback:
        info.append('K=0 fallback: ' + escape(cell.fallback))
    fields = ''.join(f'<input type="hidden" name="{k}" value="{escape(params[k])}">'
                     for k in ("subject", "stage", "stream"))
    tabs = ''.join(f'<button hx-get="{_url("/dashboard", subject=subject, stage=stage, stream=s)}"'
                   f' aria-pressed="{str(s == params["stream"]).lower()}">{s}</button>' for s in _STREAMS)
    raw = _url('/log', run=view.ids, subject=subject, stage=stage, stream=params['stream'])
    return f'''<aside id="selection" hx-swap-oob="innerHTML">{fields}
      <div class="log-head" aria-label="Stage log"><strong>{escape(subject)}</strong>{view.badge(subject)}<code>{escape(stage)}</code>
        <span class="{cell.status}">{escape(cell.label())}</span>
        <div class="tabs">{tabs}<a href="{raw}" target="_blank" rel="noreferrer">Text ↗</a>
        <button hx-get="/dashboard" aria-label="Close log">×</button></div></div>
      {''.join(f'<p>{line}</p>' for line in info)}
      <div class="tail"><pre>{escape(text)}</pre></div></aside>'''


def _options(choices: dict[str, str], selected: str) -> str:
    return ''.join(f'<option value="{escape(k)}"{" selected" if k == selected else ""}>{escape(v)}</option>'
                   for k, v in choices.items())


def _page(view: _View, params: dict[str, str], *, fragment: bool) -> str:
    frame = view.snapshot(include_evidence=False)
    summary = _summary(frame, params)
    selection = _selection(view, frame, params)
    matrix = _matrix(view, frame, params)
    if fragment:
        # Swap only the table inside its scroll container. Keep controls and focus intact.
        return matrix + summary + selection
    cohort = ''
    if view.cohorts:
        choices = {"": "All cohorts", **{c: c.title() for c in view.cohorts}}
        cohort = f'<select name="cohort" aria-label="Cohort">{_options(choices, params.get("cohort", ""))}</select>'
    order = params.get('sort', 'active')
    sorts = _options(_SORTS, order)
    for stage in frame.stages:
        label = _LABELS.get(stage, stage)
        choices = {f'{stage}:{key}': f'{label} · {_SORTS[key]}' for key in ('active', 'longest', 'shortest')}
        sorts += f'<optgroup label="{escape(stage)}">{_options(choices, order)}</optgroup>'
    pills = ''.join(f'<label><input type="radio" name="status" value="{key}"'
                    f'{" checked" if key == params.get("status", "all") else ""}><span>{label}</span></label>'
                    for key, label in _FILTERS.items())
    if not frame.stages and all(row.gpe is not None for row in frame.rows):
        footer = 'Saved metadata only · synthesis unverified · not_run · not FINAL; independent FINAL is separate'
    else:
        fallback = ' · * K=0 fallback' if 'post-patch-plan' in frame.stages else ''
        footer = f'Click a subject for patches · Click a stage for logs{fallback} <span>Refresh every 2s while active</span>'
    return _header(view, patches=False) + f'''<main hx-target="#dashboard" hx-include="#filters" hx-sync="#dashboard:replace">
  {summary}
  <form id="filters" hx-get="/dashboard" hx-include="#selection" hx-swap="innerHTML scroll:#dashboard:top"
        hx-trigger="submit, input delay:160ms" hx-sync="#dashboard:queue last">
    {view.inputs()}<div class="pills">{pills}</div>
    {cohort}<select name="sort" aria-label="Sort subjects">{sorts}</select>
    <label class="pause"><input type="checkbox" name="hide_times" value="1"{' checked' if params.get('hide_times') else ''}>Hide stage times</label>
    <input id="query" type="search" name="q" placeholder="Find subject…" value="{escape(params.get('q', ''))}" aria-label="Find subject">
    <label class="pause"><input type="checkbox" name="pause" value="1"{' checked' if params.get('pause') else ''}>Pause</label>
    <a href="{_url('/', run=view.ids)}">Reset</a>
  </form>
  <div id="dashboard">{matrix}</div>
  {selection}
  <footer>{footer}</footer>
</main></body></html>'''


def _scope(root: Path, manifest: dict) -> str:
    base = root.parent.parent
    archived = base.name == 'old' and base.parent.name == 'logs'
    directory = (base.parent if archived else base).parent.name
    cohort = manifest.get('cohort') or directory
    label = 'Combined' if manifest.get('cohorts') else {'arvo': 'ARVO', 'loftix': 'Loftix'}.get(cohort, 'Local')
    return f'{label} · Archive' if archived else label


def _workdir(root: Path, manifest: dict) -> str:
    workdir = manifest.get('workdir') or _read_json(root / 'state.json').get('workdir')
    return escape(workdir) if isinstance(workdir, str) and workdir else 'Workdir unavailable'


def _document(title: str, *, patches: bool = False) -> str:
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · BinRadar Experiments</title>
<meta name="htmx-config" content='{{"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false}}'>
<link rel="stylesheet" href="/experiment.css"><script defer src="/{_HTMX}"></script>
{'<script defer src="/copy-tsv.js"></script>' if patches else ''}</head>
<body hx-history="false">'''


def _header(view: _View, *, patches: bool) -> str:
    source = next(iter(view.sources.values()))
    monitor = source.monitor
    if view.merged:
        run = f'{len(view.ids)} runs'
        scope = 'Merged'
        workdir = 'Newest campaign per subject'
    else:
        run = escape(monitor.campaign.name)
        scope = _scope(monitor.campaign, monitor.manifest)
        workdir = source.workdir
    mode = 'Saved GPE · unverified' if monitor.saved_file else 'Independent'
    if monitor.saved_file == 'gpe-final.json':
        mode = 'Saved GPE · FINAL'
    elif monitor.manifest.get('workflow') == 'gpe':
        mode = 'GPE Paired' if 'gpe-paired' in view.stages else 'GPE Independent'
    elif 'post-patch-paired' in view.stages:
        mode = 'Mixed modes' if 'post-patch-llm' in view.stages else 'Paired'
    return _document(f'{workdir} · {run}', patches=patches) + f'''<header><h1><svg viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
  <circle cx="16" cy="16" r="14"/><circle cx="16" cy="16" r="8"/><path d="M16 16 26 6"/>
  <circle cx="10" cy="21" r="2" fill="currentColor"/></svg>BinRadar <span>Experiments</span></h1>
  <nav class="views" aria-label="View">
    <a href="{_url('/', run=view.ids)}" aria-current="{str(not patches).lower()}">Progress</a>
    <a href="{_url('/patches', run=view.ids)}" aria-current="{str(patches).lower()}">Patches</a>
  </nav><span class="scope">{escape(scope)} · {mode}</span>
  <details><summary hx-get="{_url('/runs', run=view.ids, view='patches' if patches else 'progress')}"
    hx-target="#runs" hx-trigger="click"><b>History</b> · {run}<span id="workdir">{workdir}</span></summary>
  <nav id="runs" aria-label="Campaigns"></nav></details>{_preserve_panel() if view.preserve else ''}</header>'''


def _preserve_panel() -> str:
    return '''<details class="preserve"><summary hx-get="/preserve" hx-target="#archive-status">
    <b>Preserve</b></summary><section>
    <strong>Preserve experiment</strong>
    <p>All subjects in the selected cohort, including the selected runs’ original logs and workdirs.
    Search and status filters do not apply. Stop writers first.</p>
    <form hx-post="/preserve" hx-include="#filters" hx-target="#archive-status" hx-disabled-elt="find button">
      <select name="compression" aria-label="Archive format">
        <option value="xz">.tar.xz · Smaller</option><option value="gz">.tar.gz · Faster</option>
      </select><button type="submit">Create archive</button>
    </form><div id="archive-status" role="status"></div></section></details>'''


def _archive_status(job: ArchiveJob | None) -> str:
    if job is None:
        return 'Saved on this server in logs/archives/.'
    title = escape(', '.join(job.view.ids))
    if job.error:
        return f'<span class="failed">{title}: {escape(job.error)}</span>'
    path = job.path
    if path is None:
        return (f'<div hx-get="/preserve" hx-trigger="every 2s" hx-target="#archive-status">'
                f'{title} · Archiving… {job.count:,} entries</div>')
    warning = (f'<p class="waiting">{job.warnings} missing or omitted paths. Check archive.json.</p>'
               if job.warnings else '')
    return (f'{title} · {job.count:,} entries{warning}<p><code>{escape(str(path))}</code></p>'
            f'<a href="/archives/{path.name}" download>Download {job.compression} archive</a>')


def _deletion_page(root: Path, runs: tuple[str, ...], plan: Deletion, token: str) -> str:
    def paths(title: str, files: list[Path]) -> str:
        if not files:
            return ''
        items = ''.join(f'<li>{escape(str(path.relative_to(root)))}</li>' for path in files)
        return f'<h2>{title} ({len(files)})</h2><ul>{items}</ul>'

    selection = ''.join(f'<input type="hidden" name="run" value="{escape(run)}">' for run in runs)
    data = (f'<label><input type="checkbox" name="data" value="yes" checked> '
            f'Also delete the {len(plan.data)} data directories listed above</label>' if plan.data else '')
    return _document('Review deletion') + f'''<main class="cleanup">
    <h1>Review permanent deletion</h1>
    <p>Whole campaigns, including matching cohort logs. Filters do not apply. Paths relative to
    <code>{escape(str(root))}</code>. Saved archives are not deleted.</p>
    {paths('Campaign logs', plan.campaigns)}{paths('Stage logs', plan.stages)}
    {paths('Data directories', plan.data)}{paths('Kept · shared or protected', plan.kept)}
    <p class="waiting">Stop other writers first. Deleted logs can no longer supply prior selection evidence.
    This cannot be undone.</p>
    <form method="post" action="/delete" hx-post="/delete" hx-target="#deletion" hx-disabled-elt="find button">
      {selection}<input type="hidden" name="token" value="{token}">{data}
      <label>Type <b>DELETE</b> to confirm <input name="confirm" autocomplete="off" required pattern="DELETE"></label>
      <button class="danger" type="submit">Delete permanently</button>
      <a href="{_url('/', run=runs)}">Cancel</a>
    </form><div id="deletion" role="status"></div></main></body></html>'''


class _Server(ThreadingHTTPServer):
    def __init__(self, run: str, stages: tuple[str, ...], address: tuple[str, int], *, destructive: bool = False):
        self.archive_lock = threading.Lock()
        self.exports = _Exports()
        self.job: ArchiveJob | None = None
        self.downloads: dict[str, Path] = {}
        self.action_root = None
        relocation = None
        if (Path(run) / 'archive.json').is_file():
            runs, relocation = open_archive(Path(run))
            self.initial_runs = tuple(runs)
            self.initial = next(iter(runs.values()))
            self.bases = {key.removesuffix(path.name): path.parent for key, path in runs.items()}
        else:
            self.initial = _campaign(run)
            base = self.initial.parent
            archived = (base.name == 'experiment-taosc-llm' and base.parent.name == 'old'
                        and base.parent.parent.name == 'logs')
            self.initial_runs = (('old/' if archived else '') + self.initial.name,)
            self.bases = {'': base.parent.parent / base.name if archived else base}
        self.patches = PatchCache(partial(read_stage, relocation=relocation))
        self.monitor = lru_cache(maxsize=32)(partial(Monitor, stages=stages, relocation=relocation,
                                                   cache=self.patches))
        initial = self.monitor(self.initial)
        base = self.initial.parent
        self.saved_file = initial.saved_file
        if (destructive and relocation is None and not self.saved_file and base.name == 'experiment-taosc-llm'
                and (base.parent.name == 'logs' or base.parent.name == 'old' and base.parent.parent.name == 'logs')):
            root = launch_root(self.initial)
            # A direct path inside an extracted bundle must stay read-only too.
            if not any(p.name == 'data' and (p.parent / 'archive.json').is_file() for p in (root, root.parent)):
                self.action_root = root
                self.delete_key = secrets.token_bytes()
        history = self.bases.get('')
        if relocation is None and history and history.name == 'experiment-taosc-llm' and history.parent.name == 'logs':
            launch = history.parent.parent
            if launch.name == 'benchmarks' or initial.manifest.get('cohorts'):
                for cohort in ('loftix', 'arvo'):
                    self.bases[cohort + '/'] = launch / cohort / 'logs' / base.name
            for prefix, directory in tuple(self.bases.items()):
                self.bases[prefix + 'old/'] = directory.parent / 'old' / directory.name
        self.assets = {f'/{name}': (mime, (_ASSETS / name).read_bytes()) for name, mime in (
            (_HTMX, 'text/javascript'), ('copy-tsv.js', 'text/javascript'), ('experiment.css', 'text/css'))}
        super().__init__(address, _Handler)

    def preserve(self, runs: tuple[str, ...], cohort: str, compression: str) -> ArchiveJob:
        if self.action_root is None or not runs:
            raise ValueError('Select a campaign on a dashboard started with --destructive.')
        monitors = {key: self.monitor(self.campaign(key)) for key in runs}
        if cohort and (cohort not in ('loftix', 'arvo') or cohort not in _View(monitors).cohorts):
            raise ValueError('Invalid cohort.')
        # Keep the scheduler's local views for cohort-only exports and prior SELECT
        # lookups by a local retry. Never cut subjects out of a saved manifest/TSV.
        selected = {}
        siblings = set()
        for key, monitor in monitors.items():
            if not cohort or key.startswith(cohort + '/'):
                selected[key] = monitor
            for name in monitor.manifest.get('cohorts', ()):
                if name not in ('loftix', 'arvo') or (cohort and name != cohort):
                    continue
                match = sibling(monitor.campaign, monitor.manifest, name)
                if match:
                    local, path = match
                    if cohort:
                        selected[local] = self.monitor(path)
                    else:
                        siblings.add(path)
                elif cohort:
                    raise ValueError(f'No matching {cohort} campaign logs for {key}.')
        if not selected:
            raise ValueError('No campaigns in this cohort.')
        with self.archive_lock:
            if self.job and self.job.thread.is_alive():
                raise ValueError('An archive is already in progress. Reopen Preserve to see its status.')
            job = ArchiveJob(self.action_root, _View(selected), cohort, compression, runs, siblings)
            if self.job and self.job.path:
                self.downloads[self.job.path.name] = self.job.path
            self.job = job
            job.thread.start()
            return job

    def deletion(self, runs: tuple[str, ...], form: dict[str, list[str]] | None = None) -> str:
        root = self.action_root
        if root is None:
            raise ValueError('Deletion is disabled.')
        if form is not None and form.get('confirm') != ['DELETE']:
            raise ValueError('Type DELETE to confirm.')
        with campaign_access(root, delete=form is not None):
            plan = plan_deletion(root, set(self.bases.values()), {self.campaign(run) for run in runs})
            token = plan.token(self.delete_key)
            if form is None:
                return _deletion_page(root, runs, plan, token)
            if form.get('token') != [token]:
                raise ValueError('Selection or files changed. Review the deletion again.')
            data = form.get('data') == ['yes']
            try:
                plan.remove(include_data=data)
            except OSError as exc:
                raise ValueError(f'Deletion stopped; some paths may already be removed: {exc}') from exc
            self.monitor.cache_clear()
        return (f'<p class="completed">Deleted {len(plan.campaigns)} campaign log directories, '
                f'{len(plan.stages)} stage paths and {len(plan.data) if data else 0} data directories.</p>'
                '<a href="/">Return to dashboard</a>')

    def server_close(self) -> None:
        if self.job:
            self.job.cancel.set()
            self.job.thread.join()
        self.patches.close()
        super().server_close()

    def campaign(self, name: str) -> Path:
        # Prefixes select configured roots, never filesystem paths from a request.
        prefix, sep, leaf = name.rpartition('/')
        base = self.bases.get(prefix + sep)
        if base is None or leaf in ('', '.', '..', 'latest') or '\0' in leaf:
            raise ValueError('Invalid campaign ID.')
        root = base / leaf
        saved_initial = root == self.initial and self.saved_file is not None
        if root.is_symlink() or not ((root / 'manifest.json').is_file() or saved_initial):
            raise FileNotFoundError('Campaign not found.')
        return root

    def runs(self, current: tuple[str, ...], *, patches: bool) -> str:
        if self.saved_file:
            return ('<p>Explicit saved GPE directory · pinned metadata only. '
                    'Open a campaign separately for campaign history.</p>')
        path = '/patches' if patches else '/'
        entries = []
        combined = set()
        for prefix, base in self.bases.items():
            if not base.is_dir():
                continue
            for root in base.iterdir():
                if root.name == 'latest' or root.is_symlink() or not (root / 'state.json').is_file():
                    continue
                try:
                    manifest = _read_json(root / 'manifest.json')
                    workdir = _workdir(root, manifest)
                except _MonitorError:
                    continue  # An incomplete run should not hide the rest of the history.
                key = prefix + root.name
                selected = key in current
                title = f'{escape(root.name)} · {_scope(root, manifest)}'
                item = (f'<div><input type="checkbox" name="run" value="{escape(key)}" '
                        f'aria-label="Include {title}"{" checked" if selected else ""}>'
                        f'<a href="{_url(path, run=key)}" aria-current="{str(selected).lower()}">'
                        f'{title}<span>{workdir}</span></a></div>')
                # Sibling views share the reservation and creation time, even if archived separately.
                identity = (root.name, manifest.get('created'), workdir)
                if manifest.get('cohorts'):
                    combined.update((identity, name) for name in manifest['cohorts'])
                cohort = manifest.get('cohort') or prefix.partition('/')[0]
                entries.append((identity, cohort, selected, item))
        entries.sort(key=lambda item: item[0][0], reverse=True)
        choices = ''.join(item for identity, cohort, selected, item in entries
                          if selected or (identity, cohort) not in combined)
        if not choices:
            return '<p>No campaigns in this history.</p>'
        delete = ('<button class="danger" type="submit" formaction="/delete">Delete selected…</button>'
                  if self.action_root is not None else '')
        return (f'<form action="{path}" method="get"><div class="merge">'
                '<span>Check runs to merge.<br>Newest campaign wins per subject.</span>'
                f'<button type="submit">Merge selected</button>{delete}</div>{choices}</form>')


class _Handler(BaseHTTPRequestHandler):
    def log_request(self, code='-', size='-') -> None:
        # A live tab polls every two seconds; don't emit a stream of query strings.
        if isinstance(code, int) and code >= 400:
            self.log_error('HTTP %s (%s bytes)', code, size)

    def _send(self, body: bytes, mime: str, *, status: int = 200, url: str = '') -> None:
        self.send_response(status)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'")
        if url:
            self.send_header('Location' if status == 303 else 'HX-Replace-Url', url)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        server = cast(_Server, self.server)
        if self.path not in ('/preserve', '/delete') or server.action_root is None:
            self._send(b'Not found.', 'text/plain', status=404)
            return
        # A cross-origin form cannot set this HTMX header. No CORS is enabled.
        if self.headers.get('HX-Request') != 'true':
            self._send(b'Use the dashboard for campaign actions.', 'text/plain', status=403)
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 65536:
                raise ValueError('Invalid campaign request size.')
            params = parse_qs(self.rfile.read(size).decode(), max_num_fields=256)
            runs = tuple(dict.fromkeys(params.get('run', ())))
            if self.path == '/delete':
                html = server.deletion(runs, params)
            else:
                job = server.preserve(runs, params.get('cohort', [''])[-1], params.get('compression', ['xz'])[-1])
                html = _archive_status(job)
        except (ValueError, OSError, _MonitorError) as exc:
            html = f'<span class="failed">{escape(str(exc))}</span>'
        self._send(html.encode(), 'text/html')

    def do_GET(self) -> None:
        server = cast(_Server, self.server)
        try:
            request = urlsplit(self.path)
            if request.path == '/patches.tsv':
                query = parse_qs(request.query, max_num_fields=4)
                as_json = query.get('format') == ['json']
                if query.keys() - {'snapshot', 'format'} or query.get('format', ['tsv']) not in (['json'], ['tsv']):
                    raise ValueError('Invalid saved export request.')
                token, = query.get('snapshot', [''])
                body = server.exports.render(token, as_json=as_json)
                self._send(body, 'application/json' if as_json else 'text/tab-separated-values')
                return
            if request.path == '/preserve' and server.action_root is not None:
                self._send(_archive_status(server.job).encode(), 'text/html')
                return
            if request.path.startswith('/archives/') and server.action_root is not None:
                name = request.path.removeprefix('/archives/')
                path = server.job.path if server.job else None
                if not path or path.name != name:
                    path = server.downloads.get(name)
                if not path:
                    raise FileNotFoundError('Archive not found.')
                with path.open('rb') as stream:
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/octet-stream')
                    self.send_header('Content-Disposition', f'attachment; filename="{path.name}"')
                    self.send_header('Content-Length', str(path.stat().st_size))
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    shutil.copyfileobj(stream, self.wfile, 1024 * 1024)
                return
            if request.path in server.assets:
                mime, data = server.assets[request.path]
                self._send(data, mime)
                return
            if request.path == '/delete' and server.action_root is not None:
                query = parse_qs(request.query, max_num_fields=253)
                runs = tuple(dict.fromkeys(query.get('run', ())))
                self._send(server.deletion(runs).encode(), 'text/html')
                return
            if request.path not in ('/', '/runs', '/dashboard', '/log', '/patches'):
                raise FileNotFoundError('Not found.')
            query = parse_qs(request.query, max_num_fields=256)
            runs = tuple(dict.fromkeys(query.pop('run', ())))
            params = {key: values[-1] for key, values in query.items()}
            if not runs:
                if request.path == '/runs' and not server.initial.exists():
                    self._send(server.runs((), patches=params.get('view') == 'patches').encode(), 'text/html')
                    return
                if request.path in ('/', '/patches') and not server.initial.exists():
                    history = server.runs((), patches=request.path == '/patches')
                    page = (_document('History') + '<main class="cleanup"><h1>Campaign history</h1>'
                            f'<p>The initial campaign was removed.</p><nav id="runs">{history}</nav></main></body></html>')
                    self._send(page.encode(), 'text/html')
                    return
                runs = server.initial_runs
                if request.path in ('/', '/patches'):
                    url = request.path + '?' + urlencode({'run': runs, **params}, doseq=True)
                    self._send(b'', 'text/plain', status=303, url=url)
                    return
            roots = {key: server.campaign(key) for key in runs}
            if request.path == '/runs':
                self._send(server.runs(runs, patches=params.get('view') == 'patches').encode(), 'text/html')
                return
            view = _View({key: server.monitor(root) for key, root in roots.items()},
                         preserve=server.action_root is not None, exports=server.exports)
            if request.path == '/log':
                self._send(_log(view, params).encode(), 'text/plain')
                return
            if request.path == '/patches':
                from experiment_patch_view import patch_page
                fragment = self.headers.get('HX-Request') == 'true'
                html = patch_page(view, server.patches, params, fragment=fragment)
                path = '/patches'
            else:
                fragment = request.path == '/dashboard'
                html = _page(view, params, fragment=fragment)
                path = '/'
            update_url = fragment and self.headers.get('HX-Trigger') != 'summary'
            url = path + '?' + urlencode({'run': runs, **params}, doseq=True) if update_url else ''
            self._send(html.encode(), 'text/html', url=url)
        except ValueError as exc:
            self._send(str(exc).encode(), 'text/plain', status=400)
        except FileNotFoundError:
            self._send(b'Campaign or resource not found.', 'text/plain', status=404)
        except (BrokenPipeError, ConnectionResetError):
            return
        except (_MonitorError, OSError) as exc:
            self._send(str(exc).encode(), 'text/plain', status=503)


def serve(run: str, stages: tuple[str, ...], bind: IPv4Address, port: int, *, destructive: bool = False) -> int:
    try:
        with _Server(run, stages, (str(bind), port), destructive=destructive) as server:
            if not bind.is_loopback or server.action_root is not None:
                actions = ('read, archive, download and permanently delete campaign logs and data'
                           if server.action_root is not None else 'read campaigns and logs')
                print(f'Warning: listening on {server.server_address[0]}:{server.server_port}; '
                      f'anyone who can connect can {actions} without authentication.', file=sys.stderr)
            host = '127.0.0.1' if bind.is_unspecified else str(bind)
            print(f'Campaign: {server.initial}\nDashboard: http://{host}:{server.server_port}/', flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except _MonitorError as exc:
        print(f'experiment: {exc}', file=sys.stderr)
        return 1
    return 0
