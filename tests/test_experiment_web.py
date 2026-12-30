"""Exercise saved campaign merges through the dashboard's HTTP interface."""

import io
import json
import re
import subprocess
import tarfile
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen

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

            def preserve(runs, **params):
                form = urlencode({'run': runs, **params}, doseq=True).encode()
                request = Request(f'http://127.0.0.1:{server.server_port}/preserve', data=form,
                                  headers={'HX-Request': 'true'})
                with urlopen(request, timeout=3) as response:
                    html = response.read().decode()
                if server.job is None:
                    return html
                server.job.thread.join(3)
                status, _ = get('/preserve', ())
                if 'class="failed"' in status:
                    return status
                link = re.search(r'href="(/archives/[^"/]+)"', status)
                assert link, status
                with urlopen(f'http://127.0.0.1:{server.server_port}{link[1]}', timeout=3) as response:
                    return response.read()

            get.preserve = preserve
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


def unpack(payload, destination, compression):
    with tarfile.open(fileobj=io.BytesIO(payload), mode=f'r:{compression}') as archive:
        names = archive.getnames()
        assert len(names) == len(set(names))
        assert all(not Path(n).is_absolute() and '..' not in Path(n).parts for n in names)
        for member in archive.getmembers():
            if member.issym() or member.islnk():
                parent = destination / Path(member.name).parent if member.issym() else destination
                assert (parent / member.linkname).resolve().is_relative_to(destination)
    # Use the documented extractor. Some Python 3.10 data filters incorrectly
    # validate a symlink relative to the archive root instead of its parent.
    destination.mkdir()
    subprocess.run(['tar', '-xJf' if compression == 'xz' else '-xzf', '-', '-C', destination],
                   input=payload, check=True)
    root, = destination.iterdir()
    return root, json.loads((root / 'archive.json').read_text())


def test_preserve_joint_and_local_retry_portably(tmp_path, dashboard):
    base = tmp_path / 'benchmarks'
    ok = {'taosc-init': {'status': 'ok'}}
    joint = campaign(base, 'joint', 10, {'arvo/p/a': ok, 'loftix/p/a': ok}, cohorts=['arvo', 'loftix'])
    local = campaign(base / 'arvo', 'joint', 10, {'p/a': ok}, cohort='arvo')
    retry = campaign(base / 'arvo', 'retry', 20, {'p/a': {'taosc-init': {'status': 'failed'}}},
                     patchdir='chosen', plan='separate/plan')
    # As in a real campaign, follow two levels of pinned relative log links.
    stage = base / 'arvo/logs/taosc-init/joint'
    stage.mkdir(parents=True)
    (stage / 'p_a').write_text('first')
    stage.with_suffix('.tsv').write_text('recorded command')
    (local / 'taosc-init').symlink_to('../../taosc-init/joint')
    (local / 'taosc-init.tsv').symlink_to('../../taosc-init/joint.tsv')
    (joint / 'taosc-init').mkdir()
    (joint / 'taosc-init/arvo_p_a').symlink_to('../../../../arvo/logs/taosc-init/joint/p_a')
    (joint / 'taosc-init/loftix_p_a').write_text('loftix only')
    (retry / 'taosc-init').mkdir()
    (retry / 'taosc-init/p_a.err').write_text('retry failed')
    (retry / 'events.jsonl').write_text('{"saved":true}\n')
    for scope in ('arvo', 'loftix'):
        for path in ('work-joint', 'work-joint-patch/out/observations'):
            directory = base / scope / 'p/a' / path
            directory.mkdir(parents=True)
            (directory / 'evidence').write_text(scope)
    for path in ('work-retry', 'chosen', 'separate/plan', 'unrelated'):
        directory = base / 'arvo/p/a' / path
        directory.mkdir(parents=True)
        (directory / 'evidence').write_text(path)
    (base / 'arvo/p/a/chosen/reference').symlink_to(base / 'arvo/p/a/work-retry/evidence')
    (base / 'arvo/p/a/chosen/external').symlink_to(base / 'arvo/p/a/unrelated/evidence')
    runs = ['arvo/retry', 'joint']
    with dashboard(joint) as get:
        both = get.preserve(runs, q='not-a-subject', status='failed')
        only = get.preserve(runs, cohort='arvo', compression='gz')
    base.rename(tmp_path / 'source-offline')
    root, index = unpack(both, tmp_path / 'moved', 'xz')
    assert index['subjects'] == {'arvo/p/a': {'run': 'arvo/retry', 'subject': 'p/a'},
                                 'loftix/p/a': {'run': 'joint', 'subject': 'loftix/p/a'}}
    subject = root / 'data/arvo/p/a'
    assert (subject / 'work-joint-patch/out/observations/evidence').read_text() == 'arvo'
    assert (subject / 'separate/plan/evidence').read_text() == 'separate/plan'
    assert (subject / 'chosen/reference').read_text() == 'work-retry'
    assert not (subject / 'unrelated').exists()
    assert index['omitted'] == ['arvo/p/a/chosen/external']
    assert (root / 'data' / index['runs']['arvo/retry'] / 'events.jsonl').read_text() == '{"saved":true}\n'
    with dashboard(root) as get:
        page, _ = get('/', ())
        assert 'Merged' in page and 'max="2"' in page and 'Preserve' not in page
        assert get('/log', (), subject='arvo/p/a', stage='taosc-init', stream='stderr')[0] == 'retry failed'
        assert get('/log', 'joint', subject='arvo/p/a', stage='taosc-init', stream='stdout')[0] == 'first'
        assert get('/log', (), subject='loftix/p/a', stage='taosc-init', stream='stdout')[0] == 'loftix only'
    root, index = unpack(only, tmp_path / 'cohort', 'gz')
    assert not (root / 'data/loftix').exists() and not (root / 'data/logs').exists()
    assert (root / 'data' / index['runs']['arvo/joint'] / 'taosc-init.tsv').read_text() == 'recorded command'
    with dashboard(root) as get:
        assert get('/log', (), subject='p/a', stage='taosc-init', stream='stderr')[0] == 'retry failed'


def test_preserve_downstream_retry_keeps_displaced_logs_and_shared_tree_once(tmp_path, dashboard):
    base = campaign(tmp_path, 'base', 1, {'a': {'taosc-init': {'status': 'ok'}}})
    (base / 'taosc-init').mkdir()
    (base / 'taosc-init/a').write_text('initial evidence')
    old = tmp_path / 'logs/old/experiment-taosc-llm/base'
    old.parent.mkdir(parents=True)
    base.rename(old)
    retry = campaign(tmp_path, 'retry', 2, {'a': {'taosc-init': {'status': 'skipped'}}})
    (retry / 'manifest.json').write_text(json.dumps({**json.loads((retry / 'manifest.json').read_text()),
                                                      'workdir': 'work-base'}))
    work = tmp_path / 'a/work-base'
    work.mkdir(parents=True)
    (work / 'original').write_bytes(b'old data')
    with dashboard(retry) as get:
        payload = get.preserve(['old/base', 'retry'])
    root, index = unpack(payload, tmp_path / 'copy', 'xz')
    assert (root / 'data/a/work-base/original').read_bytes() == b'old data'
    assert index['missing'] == ['a/work-base-patch']
    with dashboard(root) as get:
        assert get('/log', 'old/base', subject='a', stage='taosc-init', stream='stdout')[0] == 'initial evidence'
        assert 'No log available' in get('/log', (), subject='a', stage='taosc-init', stream='stdout')[0]


@pytest.mark.parametrize('invalid', ['running', 'unknown', 'escaping'])
def test_unsettled_or_invalid_source_never_publishes(tmp_path, dashboard, invalid):
    root = campaign(tmp_path, 'active', 1, {'p': {'taosc-init': {'status': 'running'}}},
                    patchdir='../elsewhere' if invalid == 'escaping' else 'patch')
    if invalid != 'escaping':
        (root / 'state.json').write_text(json.dumps({'status': invalid}))
    with dashboard(root) as get:
        result = get.preserve(root.name)
        assert ('Invalid relative' if invalid == 'escaping' else 'not settled') in result
    assert not list((tmp_path / 'logs/archives').glob('*'))
