"""Read-only HTML view of saved experiment campaigns; local by default."""
from __future__ import annotations

import sys
from functools import lru_cache, partial
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from typing import cast
from urllib.parse import parse_qsl, urlencode, urlsplit

from experiment_monitor import (
    _LABELS,
    Monitor,
    _campaign,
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


def _url(path: str, **params: str) -> str:
    return escape(path + "?" + urlencode(params))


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


def _log(monitor: Monitor, params: dict[str, str]) -> str:
    subject, stage, stream = (params.get(key, "") for key in ("subject", "stage", "stream"))
    if subject not in (monitor.manifest.get("subjects") or []) or stage not in monitor.stages or stream not in _STREAMS:
        raise ValueError("Choose a campaign subject, stage and output stream.")
    paths = _log_paths(monitor.campaign, subject, stage)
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
    if not frame.terminal and not params.get("pause"):
        poll = (' hx-get="/dashboard" hx-trigger="every 2s" hx-include="#filters, #selection"'
                ' hx-sync="#dashboard:drop"')
    waiting = sum(any(c.phase == "WAIT_LLM" for c in r.cells) for r in frame.rows)
    metrics = (("Running", sum(r.active for r in frame.rows), "running"),
               ("Failed", frame.failed, "failed"), ("Cancelled", frame.cancelled, "cancelled"),
               ("Pending", frame.pending, "pending"), ("Wait LLM", waiting, "waiting"),
               ("K=0 fallback", sum(bool(r.fallback) for r in frame.rows), "fallback"))
    counts = ''.join(f'<div><dt>{name}</dt><dd class="{tone if value else ""}">{value}</dd></div>'
                     for name, value, tone in metrics)
    total = len(frame.rows)
    return f'''<section id="summary" hx-swap-oob="true"{poll}>
      <div class="overview"><span class="state {escape(frame.status.partition(' ')[0].lower())}">{escape(frame.status)}</span>
        <span>Elapsed <b>{frame.elapsed}</b></span></div>
      <dl><div class="progress"><dt>Completed</dt><dd>{frame.completed} <small>/ {total}</small></dd>
        <progress value="{frame.completed}" max="{total}" aria-label="Completed subjects"></progress></div>
        {counts}</dl></section>'''


def _matrix(frame: _Snapshot, params: dict[str, str]) -> str:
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
        parts.append(f'<tr><th scope="row">{escape(row.subject)}</th><td>{duration}</td>')
        for stage, cell in zip(frame.stages, row.cells):
            selected = params.get("subject") == row.subject and params.get("stage") == stage
            stream = "stderr" if cell.status == "failed" else "stdout"
            url = _url('/dashboard', subject=row.subject, stage=stage, stream=stream)
            label = cell.phase or (cell.verification or cell.status).upper()
            if cell.selection in ('erm', 'single'):
                label = cell.selection.upper() + (' (skipped)' if cell.status == 'skipped' else '')
            title = f'{stage} · {cell.status}'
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


def _selection(monitor: Monitor, frame: _Snapshot, params: dict[str, str]) -> str:
    if not any(key in params for key in ("subject", "stage", "stream")):
        return '<aside id="selection" hx-swap-oob="true" hidden></aside>'
    text = _log(monitor, params)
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
    raw = _url('/log', run=params['run'], subject=subject, stage=stage, stream=params['stream'])
    return f'''<aside id="selection" hx-swap-oob="true" aria-label="Stage log">{fields}
      <div class="log-head"><strong>{escape(subject)}</strong><code>{escape(stage)}</code>
        <span class="{cell.status}">{escape(cell.label())}</span>
        <div class="tabs">{tabs}<a href="{raw}" target="_blank" rel="noreferrer">Text ↗</a>
        <button hx-get="/dashboard" aria-label="Close log">×</button></div></div>
      {''.join(f'<p>{line}</p>' for line in info)}
      <div class="tail"><pre>{escape(text)}</pre></div></aside>'''


def _options(choices: dict[str, str], selected: str) -> str:
    return ''.join(f'<option value="{escape(k)}"{" selected" if k == selected else ""}>{escape(v)}</option>'
                   for k, v in choices.items())


def _page(monitor: Monitor, params: dict[str, str], *, fragment: bool) -> str:
    frame = monitor.snapshot()
    summary = _summary(frame, params)
    selection = _selection(monitor, frame, params)
    matrix = _matrix(frame, params)
    if fragment:
        # Swap only the table inside its scroll container. Keep controls and focus intact.
        return matrix + summary + selection
    run = escape(params['run'])
    manifest = monitor.manifest
    cohort = ''
    if manifest.get('cohorts'):
        choices = {"": "All cohorts", **{c: c.title() for c in manifest['cohorts']}}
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
    return _header(monitor, params['run'], patches=False) + f'''<main hx-target="#dashboard" hx-include="#filters" hx-sync="#dashboard:replace">
  {summary}
  <form id="filters" hx-get="/dashboard" hx-include="#selection" hx-swap="innerHTML scroll:#dashboard:top"
        hx-trigger="submit, input delay:160ms" hx-sync="#dashboard:queue last">
    <input type="hidden" name="run" value="{run}"><div class="pills">{pills}</div>
    {cohort}<select name="sort" aria-label="Sort subjects">{sorts}</select>
    <label class="pause"><input type="checkbox" name="hide_times" value="1"{' checked' if params.get('hide_times') else ''}>Hide stage times</label>
    <input id="query" type="search" name="q" placeholder="Find subject…" value="{escape(params.get('q', ''))}" aria-label="Find subject">
    <label class="pause"><input type="checkbox" name="pause" value="1"{' checked' if params.get('pause') else ''}>Pause</label>
    <a href="{_url('/', run=params['run'])}">Reset</a>
  </form>
  <div id="dashboard">{matrix}</div>
  {selection}
  <footer>Click a stage to inspect its logs · * K=0 fallback <span>Read only · Refresh every 2s while active</span></footer>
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


def _header(monitor: Monitor, run_id: str, *, patches: bool) -> str:
    manifest = monitor.manifest
    run = escape(monitor.campaign.name)
    scope = _scope(monitor.campaign, manifest)
    workdir = _workdir(monitor.campaign, manifest)
    mode = 'Paired' if 'post-patch-paired' in monitor.stages else 'Independent'
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{workdir} · {run} · BinRadar Experiments</title>
<meta name="htmx-config" content='{{"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false}}'>
<link rel="stylesheet" href="/experiment.css"><script defer src="/{_HTMX}"></script>
{'<script defer src="/copy-tsv.js"></script>' if patches else ''}</head>
<body hx-history="false"><header><h1><svg viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
  <circle cx="16" cy="16" r="14"/><circle cx="16" cy="16" r="8"/><path d="M16 16 26 6"/>
  <circle cx="10" cy="21" r="2" fill="currentColor"/></svg>BinRadar <span>Experiments</span></h1>
  <nav class="views" aria-label="View">
    <a href="{_url('/', run=run_id)}" aria-current="{str(not patches).lower()}">Progress</a>
    <a href="{_url('/patches', run=run_id)}" aria-current="{str(patches).lower()}">Patches</a>
  </nav><span class="scope">{escape(scope)} · {mode}</span>
  <details><summary hx-get="{_url('/runs', run=run_id, view='patches' if patches else 'progress')}"
    hx-target="#runs" hx-trigger="click"><b>History</b> · {run}<span id="workdir">{workdir}</span></summary>
  <nav id="runs" aria-label="Campaigns"></nav></details></header>'''


class _Server(ThreadingHTTPServer):
    def __init__(self, run: str, stages: tuple[str, ...], address: tuple[str, int]):
        self.initial = _campaign(run)
        self.monitor = lru_cache(maxsize=4)(partial(Monitor, stages=stages))
        initial = self.monitor(self.initial)
        base = self.initial.parent
        self.bases = {'': base}
        if base.name == 'experiment-taosc-llm' and base.parent.name == 'logs':
            launch = base.parent.parent
            if launch.name == 'benchmarks' or initial.manifest.get('cohorts'):
                for cohort in ('loftix', 'arvo'):
                    self.bases[cohort + '/'] = launch / cohort / 'logs' / base.name
            for prefix, directory in tuple(self.bases.items()):
                self.bases[prefix + 'old/'] = directory.parent / 'old' / directory.name
        self.assets = {f'/{name}': (mime, (_ASSETS / name).read_bytes()) for name, mime in (
            (_HTMX, 'text/javascript'), ('copy-tsv.js', 'text/javascript'), ('experiment.css', 'text/css'))}
        self.patches = PatchCache(read_stage)
        super().__init__(address, _Handler)

    def server_close(self) -> None:
        self.patches.close()
        super().server_close()

    def campaign(self, name: str) -> Path:
        # Prefixes select configured roots, never filesystem paths from a request.
        prefix, sep, leaf = name.rpartition('/')
        base = self.bases.get(prefix + sep)
        if base is None or leaf in ('', '.', '..', 'latest') or '\0' in leaf:
            raise ValueError('Invalid campaign ID.')
        root = base / leaf
        if root.is_symlink() or not (root / 'manifest.json').is_file():
            raise FileNotFoundError('Campaign not found.')
        return root

    def runs(self, current: Path, *, patches: bool) -> str:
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
                link = _url(path, run=prefix + root.name)
                item = (f'<a href="{link}" aria-current="{str(root == current).lower()}">'
                        f'{escape(root.name)} · {_scope(root, manifest)}<span>{workdir}</span></a>')
                # Sibling views share the reservation and creation time, even if archived separately.
                identity = (root.name, manifest.get('created'), workdir)
                if manifest.get('cohorts'):
                    combined.update((identity, name) for name in manifest['cohorts'])
                cohort = manifest.get('cohort') or prefix.partition('/')[0]
                entries.append((identity, cohort, item))
        entries.sort(key=lambda item: item[0][0], reverse=True)
        return ''.join(link for identity, cohort, link in entries if (identity, cohort) not in combined)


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

    def do_GET(self) -> None:
        server = cast(_Server, self.server)
        try:
            request = urlsplit(self.path)
            if request.path in server.assets:
                mime, data = server.assets[request.path]
                self._send(data, mime)
                return
            if request.path not in ('/', '/runs', '/dashboard', '/log', '/patches'):
                raise FileNotFoundError('Not found.')
            params = dict(parse_qsl(request.query, max_num_fields=20))
            if 'run' not in params:
                params['run'] = server.initial.name
                if request.path in ('/', '/patches'):
                    self._send(b'', 'text/plain', status=303, url=request.path + '?' + urlencode(params))
                    return
            root = server.campaign(params['run'])
            if request.path == '/runs':
                self._send(server.runs(root, patches=params.get('view') == 'patches').encode(), 'text/html')
                return
            monitor = server.monitor(root)
            if request.path == '/log':
                self._send(_log(monitor, params).encode(), 'text/plain')
                return
            if request.path == '/patches':
                from experiment_patch_view import patch_page
                fragment = self.headers.get('HX-Request') == 'true'
                html = patch_page(monitor, server.patches, params, fragment=fragment)
                path = '/patches'
            else:
                fragment = request.path == '/dashboard'
                html = _page(monitor, params, fragment=fragment)
                path = '/'
            update_url = fragment and self.headers.get('HX-Trigger') != 'summary'
            url = path + '?' + urlencode(params) if update_url else ''
            self._send(html.encode(), 'text/html', url=url)
        except ValueError as exc:
            self._send(str(exc).encode(), 'text/plain', status=400)
        except FileNotFoundError:
            self._send(b'Campaign or resource not found.', 'text/plain', status=404)
        except (BrokenPipeError, ConnectionResetError):
            return
        except (_MonitorError, OSError) as exc:
            self._send(str(exc).encode(), 'text/plain', status=503)


def serve(run: str, stages: tuple[str, ...], bind: IPv4Address, port: int) -> int:
    try:
        with _Server(run, stages, (str(bind), port)) as server:
            if not bind.is_loopback:
                print(f'Warning: listening on {server.server_address[0]}:{server.server_port}; '
                      'anyone who can connect can read campaigns and logs without authentication.', file=sys.stderr)
            host = '127.0.0.1' if bind.is_unspecified else str(bind)
            print(f'Campaign: {server.initial}\nDashboard: http://{host}:{server.server_port}/', flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except _MonitorError as exc:
        print(f'experiment: {exc}', file=sys.stderr)
        return 1
    return 0
