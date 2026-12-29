"""Exercise saved campaign merges through the dashboard's HTTP interface."""

import json
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen

import pytest


def campaign(base, name, created, rows, **metadata):
    root = base / 'logs' / 'experiment-taosc-llm' / name
    root.mkdir(parents=True)
    manifest = dict(created=created, subjects=list(rows), stages=list(next(iter(rows.values()))),
                    workdir=f'work-{name}', **metadata)
    (root / 'manifest.json').write_text(json.dumps(manifest))
    (root / 'state.json').write_text(json.dumps({'status': 'completed', 'subjects': rows}))
    return root


@pytest.fixture
def dashboard(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'benchmarks/scripts'))
    web = import_module('experiment_web')

    @contextmanager
    def serve(initial):
        with web._Server(str(initial), (), ('127.0.0.1', 0)) as server:
            thread = Thread(target=server.serve_forever, args=(0.01,))
            thread.start()

            def get(path, runs, **params):
                query = urlencode({'run': runs, **params}, doseq=True)
                with urlopen(f'http://127.0.0.1:{server.server_port}{path}?{query}', timeout=3) as response:
                    return response.read().decode(), response.headers.get('HX-Replace-Url')

            try:
                yield get
            finally:
                server.shutdown()
                thread.join()

    return serve


def test_newest_whole_row_wins_before_filters_and_log_lookup(tmp_path, dashboard):
    ok = {'taosc-init': {'status': 'ok'}, 'br-gen-con': {'status': 'ok'}}
    first = campaign(tmp_path, 'z-base', 10, {'shared': ok, 'base-only': ok})
    retry = campaign(tmp_path, 'a-retry', 20, {
        'shared': {'taosc-init': {'status': 'failed'}, 'br-gen-con': {'status': 'blocked'}},
        'retry-only': ok,
    })
    for root in (first, retry):
        (root / 'taosc-init').mkdir()
        (root / 'taosc-init/shared.err').write_text(root.name)
    with dashboard(first) as get:
        for runs in ([first.name, retry.name], [retry.name, first.name, retry.name]):
            page, _ = get('/', runs)
            assert '<progress value="2" max="3"' in page
            assert page.count('scope="row">shared') == 1
            assert 'base-only' in page and 'retry-only' in page
            failed, link = get('/dashboard', runs, status='failed', subject='shared',
                               stage='taosc-init', stream='stderr')
            assert set(parse_qs(urlsplit(link).query)['run']) == {first.name, retry.name}
            assert 'base-only' not in failed and 'retry-only' not in failed
            assert 'BLOCKED' in failed and '<pre>a-retry</pre>' in failed
            assert get('/log', runs, subject='shared', stage='taosc-init', stream='stderr')[0] == 'a-retry'
        assert get('/log', first.name, subject='shared', stage='taosc-init', stream='stderr')[0] == 'z-base'
        with pytest.raises(HTTPError) as error:
            get('/', [first.name, '../invalid', retry.name])
        assert error.value.code == 400


def test_cross_scope_merge_preserves_cohorts_and_source_stage_layout(tmp_path, dashboard):
    base = tmp_path / 'benchmarks'
    paired = {'post-patch-paired': {'status': 'blocked'}}
    combined = campaign(base, 'both', 1, {'loftix/p/a': paired, 'arvo/p/a': paired}, cohorts=['loftix', 'arvo'])
    local = campaign(base / 'arvo', 'rerun', 2, {'p/a': {
        'post-patch-no-llm': {'status': 'skipped'}, 'post-patch-llm': {'status': 'queued'}}})
    (local / 'post-patch-llm').mkdir()
    (local / 'post-patch-llm/p_a').write_text('standalone log')
    runs = ['arvo/rerun', 'both']
    with dashboard(combined) as get:
        page, _ = get('/', runs)
        assert 'arvo/p/a' in page and 'loftix/p/a' in page and 'max="2"' in page
        assert get('/log', runs, subject='arvo/p/a', stage='post-patch-llm', stream='stdout')[0] == 'standalone log'
        patches, _ = get('/patches', runs, cohort='arvo')
        assert 'loftix/p/a' not in patches and '>arvo/p/a</a>' in patches
        assert 'data-run="arvo/rerun" data-workdir="work-rerun"' in patches
        assert '>queued</a>' in patches and '>skipped</a>' in patches
        assert 'Independent runs' in get('/patches', runs, subject='arvo/p/a')[0]
        assert 'No matched comparison' in get('/patches', runs, subject='loftix/p/a')[0]
        with pytest.raises(HTTPError) as error:
            get('/log', runs, subject='arvo/p/a', stage='post-patch-paired', stream='stdout')
        assert error.value.code == 400
