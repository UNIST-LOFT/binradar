"""Exercise saved campaign merges through the dashboard's HTTP interface."""

import hashlib
import io
import json
import os
from copy import deepcopy
import re
import sqlite3
import subprocess
import sys
import tarfile
import time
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


def saved_gpe_publication():
    candidate = {'id': 'candidate-1', 'statement': 'saved <candidate> & text',
                 'descriptor': '0100', 'origin': 'manual'}
    identity = {'generation_id': 'generation-1', 'context': 'context-1',
                'epoch_id': 'epoch-1', 'scope_digest': 'scope-1', 'evaluation_id': 'evaluation-1'}
    counts = dict.fromkeys(('total', 'known_outcomes', 'unknown_outcomes', 'target_crashes',
                           'other_crashes', 'comparable', 'regressions', 'normal_fires',
                           'repairs', 'traps', 'gaps', 'excluded'), 0)
    system = {**counts, 'total': 1, 'known_outcomes': 1, 'comparable': 1}
    summary = {'total': 1, 'domains': {'system': system, 'function': counts}, 'excluded': 0,
               'known_trap_rejected': False, 'fixed_qualification': {}, 'oracle_basis': {}, 'verified': False}
    report = {'format': 'gpe-synthesis-v1', **identity, 'candidate': candidate, 'mode': 'host',
              'rows': [{'id': 'system:0', 'domain': 'system', 'scope': 'normal', 'outcome': 'normal',
                        'hits': 1, 'fired': False, 'trapped': False, 'regression': False}],
              'exclusions': [], 'qualification': {}, 'oracle_basis': {}, 'rejected': False,
              'trap_witness': None, 'verified': False}
    return {'format': 'gpe-synthesis-publication-v1', 'kind': 'gpe-direct-candidate',
            'status': 'published', **identity, 'candidate': candidate, 'origins': ['manual'],
            'descriptor': '0100', 'artifact': {'path': '/missing/not-opened', 'sha256': 'a' * 64},
            'report': report, 'summary': summary, 'coverage': 'complete',
            'verified': False, 'verification': 'not_run', 'binradar_verification': 'not_run'}


def saved_gpe_subject(status='evaluated'):
    candidate = saved_gpe_publication() if status in ('evaluated', 'partial') else None
    return {'format': 'gpe-subject-result-v1', 'status': status, 'candidate': candidate,
            'reconciled': status in ('evaluated', 'no_candidate'), 'generation_id': 'generation-1',
            'final_epoch': 'epoch-1', 'last_completed_epoch': 'epoch-1',
            'closure': {'warm': {}, 'gaps': {}, 'exclusions': 0},
            'budget': {'elapsed': 1.0, 'evaluations': 1}, 'archive': {'state': 'paused'},
            'cleanup_gaps': {}, 'elapsed_seconds': 1.0,
            'coverage': 'complete' if status == 'evaluated' else 'partial',
            'verified': False, 'verification': 'not_run', 'binradar_verification': 'not_run'}


@pytest.fixture(autouse=True)
def close_monitors(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'benchmarks/scripts'))
    monitor = import_module('experiment_monitor').Monitor
    initialize = monitor.__init__
    owners = []

    def tracked(self, *args, **kwargs):
        initialize(self, *args, **kwargs)
        owners.append(self)

    monkeypatch.setattr(monitor, '__init__', tracked)
    yield
    for owner in owners:
        owner.close()


@pytest.fixture
def dashboard(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'benchmarks/scripts'))
    web = import_module('experiment_web')

    @contextmanager
    def serve(initial, *, bind='127.0.0.1', destructive=False):
        with web._Server(str(initial), (), (bind, 0), destructive=destructive) as server:
            thread = Thread(target=server.serve_forever, args=(0.01,))
            thread.start()

            def get(path, runs, *, _htmx=False, _wait=True, **params):
                query = urlencode({'run': runs, **params}, doseq=True)
                request = Request(f'http://127.0.0.1:{server.server_port}{path}?{query}',
                                  headers={'HX-Request': 'true'} if _htmx else {})
                deadline = time.monotonic() + 3
                while True:
                    with urlopen(request, timeout=3) as response:
                        page = response.read().decode()
                        result = page, response.headers.get('HX-Replace-Url')
                    if not _wait or 'Reading saved results…' not in page or time.monotonic() >= deadline:
                        return result
                    server.patches.wait_for_change(0.05)

            class Client:
                __call__ = staticmethod(get)

                @staticmethod
                def export(page, *, as_json=True):
                    from html import unescape
                    link = re.search(r'href="([^"]+)" data-full-tsv', page)
                    assert link, page
                    path = unescape(link[1])
                    if as_json:
                        path += '&format=json'
                    with urlopen(f'http://127.0.0.1:{server.server_port}{path}', timeout=3) as response:
                        data = response.read().decode()
                    return json.loads(data) if as_json else data

                @staticmethod
                def post(path, runs, *, _htmx=True, **params):
                    form = urlencode({'run': runs, **params}, doseq=True).encode()
                    request = Request(f'http://127.0.0.1:{server.server_port}{path}', data=form,
                                      headers={'HX-Request': 'true'} if _htmx else {})
                    with urlopen(request, timeout=3) as response:
                        return response.read().decode()

                def preserve(self, runs, **params):
                    html = self.post('/preserve', runs, **params)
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

            try:
                yield Client()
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
            assert page.count('>shared</a>') == 1
            link = re.search(r'href="(/patches\?[^\"]+)"[^>]*>shared</a>', page)[1]
            params = parse_qs(urlsplit(link.replace('&amp;', '&')).query)
            assert set(params['run']) == {first.name, retry.name} and params['subject'] == ['shared']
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


def deletion_token(page):
    match = re.search(r'name="token" value="([^"]+)"', page)
    assert match, page
    return match[1]


@pytest.mark.parametrize('bind', ['127.0.0.1', '0.0.0.0'])
def test_dashboard_actions_require_explicit_permission(tmp_path, dashboard, bind):
    root = campaign(tmp_path, 'trial', 1, {'p': {'taosc-init': {'status': 'ok'}}})
    work = tmp_path / 'p/work-trial'
    work.mkdir(parents=True)
    (work / 'original').write_text('experiment')
    with dashboard(root, bind=bind) as readonly, dashboard(root, bind=bind, destructive=True) as manage:
        assert 'Create archive' not in readonly('/', root.name)[0]
        assert 'Delete selected' not in readonly('/runs', root.name)[0]
        assert 'Create archive' in manage('/', root.name)[0]
        assert 'Delete selected' in manage('/runs', root.name)[0]
        saved = manage.preserve(root.name, compression='gz')
        extracted, _ = unpack(saved, tmp_path / 'unpacked', 'gz')
        assert (extracted / 'data/p/work-trial/original').read_text() == 'experiment'
        archive, = (tmp_path / 'logs/archives').glob('*.tar.gz')
        for path in ('/delete', '/preserve', '/archives/' + archive.name):
            with pytest.raises(HTTPError) as denied:
                readonly(path, root.name)
            assert denied.value.code == 404
        page, _ = manage('/delete', root.name)
        token = deletion_token(page)
        for path in ('/delete', '/preserve'):
            with pytest.raises(HTTPError) as denied:
                readonly.post(path, root.name, confirm='DELETE', token=token, data='yes')
            assert denied.value.code == 404
            with pytest.raises(HTTPError) as denied:
                manage.post(path, root.name, _htmx=False, confirm='DELETE', token=token, data='yes')
            assert denied.value.code == 403
        assert 'Type DELETE' in manage.post('/delete', root.name, token=token, data='yes')
        assert 'Review' in manage.post('/delete', root.name, confirm='DELETE', data='yes')
        assert root.exists() and work.exists()
        result = manage.post('/delete', root.name, token=token, confirm='DELETE', data='yes')
        assert 'Deleted 1 campaign' in result and not root.exists() and not work.exists()
        assert archive.read_bytes() == saved
        assert 'No campaigns' in manage('/', ())[0]
        assert 'No campaigns' in readonly('/', ())[0]
    with dashboard(extracted / 'data/logs/experiment-taosc-llm/trial', destructive=True) as get:
        assert 'Create archive' not in get('/', 'trial')[0]
        with pytest.raises(HTTPError) as denied:
            get('/delete', 'trial')
        assert denied.value.code == 404


def test_bulk_delete_pinned_stage_logs_and_exact_cohort_trees(tmp_path, dashboard):
    base = tmp_path / 'benchmarks'
    ok = {'taosc-init': {'status': 'ok'}}
    joint = campaign(base, 'joint', 2, {'arvo/p': ok, 'loftix/p': ok}, cohorts=['arvo', 'loftix'])
    local = campaign(base / 'arvo', 'joint', 2, {'p': ok}, cohort='arvo')
    other = campaign(base / 'loftix', 'joint', 2, {'p': ok}, cohort='loftix')
    old = base / 'loftix/logs/old/experiment-taosc-llm/joint'
    old.parent.mkdir(parents=True)
    other.rename(old)
    retry = campaign(base / 'arvo', 'retry', 3, {'p': ok}, patchdir='chosen', plan='separate/plan')
    retained = campaign(base, 'earlier', 1, {'arvo/p': ok}, cohorts=['arvo'])
    (joint.parent / 'latest').symlink_to('joint')
    stage = base / 'arvo/logs/taosc-init/joint'
    stage.mkdir(parents=True)
    (stage / 'p').write_text('subject log')
    stage.with_suffix('.tsv').write_text('command')
    (stage.parent / 'earlier').mkdir()
    (stage.parent / 'earlier.tsv').write_text('other command')
    for suffix in ('', '.tsv'):
        (local / ('taosc-init' + suffix)).symlink_to('../../taosc-init/joint' + suffix)
        (stage.parent / ('latest' + suffix)).symlink_to('joint' + suffix)
    unrelated = base / 'arvo/logs/taosc-init/retry'
    unrelated.mkdir()
    paths = [base / scope / 'p' / name for scope in ('loftix', 'arvo') for name in ('work-joint', 'work-joint-patch')]
    paths += [base / 'arvo/p' / name for name in ('work-retry', 'chosen', 'separate/plan')]
    for path in paths:
        path.mkdir(parents=True)
    original = base / 'arvo/p/input'
    original.mkdir()
    (paths[0] / 'guest-link').symlink_to(original)
    with dashboard(local, destructive=True) as get:
        with pytest.raises(HTTPError) as denied:
            get('/delete', 'joint')
        assert denied.value.code == 400
    with dashboard(joint, destructive=True) as get:
        runs = ['joint', 'arvo/retry']
        page, _ = get('/delete', runs, cohort='arvo', q='hidden')
        assert all(str(path.relative_to(base)) in page for path in [*paths, old, stage])
        token = deletion_token(page)
        assert 'Review' in get.post('/delete', 'joint', confirm='DELETE', token=token, data='yes')
        assert joint.exists() and retry.exists()
        assert 'Deleted 4 campaign' in get.post('/delete', runs, token=token, confirm='DELETE', data='yes')
        assert 'earlier' in get('/', ())[0]
    assert not any(path.exists() for path in [joint, local, old, retry, stage, stage.with_suffix('.tsv'), *paths])
    assert (joint.parent / 'latest').resolve() == retained
    assert (stage.parent / 'latest.tsv').read_text() == 'other command'
    assert (stage.parent / 'latest').resolve() == stage.parent / 'earlier'
    assert original.exists() and unrelated.exists()


def test_deletion_rechecks_shared_and_pinned_data_before_removal(tmp_path, dashboard):
    ok = {'taosc-init': {'status': 'ok'}}
    root = campaign(tmp_path, 'source', 1, {'a': ok, 'b': ok, 'c': ok}, plan='external')
    work = tmp_path / 'a/work-source'
    patch = tmp_path / 'a/work-source-patch'
    pinned = tmp_path / 'b/work-source'
    independent = tmp_path / 'c/external'
    for path in (work, patch, pinned, independent):
        path.mkdir(parents=True)
    pinned.with_suffix('.frozen-pins.json').write_text('{}')
    with dashboard(root, destructive=True) as get:
        token = deletion_token(get('/delete', 'source')[0])
        retry = campaign(tmp_path, 'retry', 2, {'a': ok}, plan='work-source-patch/plan', frozen_from='work-source')
        old = tmp_path / 'logs/old/experiment-taosc-llm/retry'
        old.parent.mkdir(parents=True)
        retry.rename(old)
        assert 'Review' in get.post('/delete', 'source', token=token, confirm='DELETE', data='yes')
        assert root.exists() and independent.exists()
        page, _ = get('/delete', 'source')
        assert 'Kept · shared or protected (3)' in page
        assert 'Deleted 1 campaign' in get.post('/delete', 'source', token=deletion_token(page), confirm='DELETE', data='yes')
        assert not root.exists() and not independent.exists()
        assert all(path.exists() for path in (work, patch, pinned, old))
        output = tmp_path / 'a/work-retry-patch'
        output.mkdir()
        page, _ = get('/delete', 'old/retry')
        assert 'a/work-retry-patch' in page
        get.post('/delete', 'old/retry', token=deletion_token(page), confirm='DELETE')
        assert not old.exists() and output.exists() and patch.exists()


def test_delete_rejects_redirected_paths_and_busy_or_replaced_outputs(tmp_path, dashboard):
    import fcntl
    root = campaign(tmp_path, 'target', 1, {'p': {'taosc-init': {'status': 'ok'}}})
    work = tmp_path / 'p/work-target'
    work.mkdir(parents=True)
    with dashboard(root, destructive=True) as get:
        token = deletion_token(get('/delete', 'target')[0])
        with (work.parent / 'work-target.source.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            assert 'Active writer' in get.post('/delete', 'target', token=token, confirm='DELETE', data='yes')
        with import_module('experiment_archive').campaign_access(tmp_path):
            assert 'busy' in get.post('/delete', 'target', token=token, confirm='DELETE', data='yes')
        original = tmp_path / 'original'
        work.rename(original)
        work.mkdir()
        assert 'Review' in get.post('/delete', 'target', token=token, confirm='DELETE', data='yes')
        work.rmdir()
        work.symlink_to(original)
        assert 'Not a local output' in get.post('/delete', 'target', token=token, confirm='DELETE', data='yes')
        work.unlink()
        (root / 'taosc-init').symlink_to(original)
        assert 'Unexpected stage log link' in get.post('/delete', 'target', token=token, confirm='DELETE', data='yes')
        assert root.exists() and original.exists()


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
    with dashboard(joint, destructive=True) as get:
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
    with dashboard(root, destructive=True) as get:
        page, _ = get('/', ())
        assert 'Merged' in page and 'max="2"' in page and 'Preserve' not in page
        with pytest.raises(HTTPError) as denied:
            get.post('/delete', runs, confirm='DELETE')
        assert denied.value.code == 404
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
    with dashboard(retry, destructive=True) as get:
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
    with dashboard(root, destructive=True) as get:
        result = get.preserve(root.name)
        with pytest.raises(HTTPError) as denied:
            get('/delete', root.name)
        assert denied.value.code == 400 and root.exists()
        assert ('Invalid relative' if invalid == 'escaping' else 'not settled') in result
    assert not list((tmp_path / 'logs/archives').glob('*'))


@pytest.mark.parametrize('status', ['evaluated', 'no_candidate', 'partial', 'infrastructure_error', 'published'])
def test_explicit_saved_gpe_http_keeps_quality_separate_from_campaign_success(tmp_path, dashboard, status):
    root = tmp_path / status
    root.mkdir()
    filename = 'candidate.json' if status == 'published' else 'result.json'
    record = saved_gpe_publication() if status == 'published' else saved_gpe_subject(status)
    (root / filename).write_text(json.dumps(record))
    with dashboard(root, destructive=True) as get:
        progress, _ = get('/', root.name)
        assert 'Saved GPE synthesis' in progress and f'/patches?run={root.name}&amp;subject={root.name}' in progress
        assert 'not_run' in progress and 'not FINAL' in progress
        assert '<progress ' not in progress and 'Create archive' not in progress
        overview, _ = get('/patches', root.name)
        assert 'data-gpe="overview"' in overview and f'data-field="Synthesis"><b>{status}</b>' in overview
        assert '>Single' not in overview and '>NO-LLM<' not in overview and 'Matched pair' not in overview
        if record.get('candidate'):
            assert 'saved &lt;candidate&gt; &amp; text' in overview and '<candidate>' not in overview
            assert ('Checkpoint only' in overview) == (status == 'partial')
            if status != 'partial':
                assert 'data-field="First pick">N/A</td>' in overview
            assert ('data-rate="branch_match">100.0%' in overview) == (status != 'partial')
        detail, _ = get('/patches', root.name, subject=root.name)
        assert f'data-field="Synthesis"><b>{status}</b>' in detail and 'data-field="Verified">false' in detail
        assert 'data-field="Verification">not_run' in detail and 'data-field="Coverage">' in detail
        if status in ('evaluated', 'published', 'partial'):
            assert 'saved &lt;candidate&gt; &amp; text' in detail and '<candidate>' not in detail
        if status == 'partial':
            assert 'data-field="Checkpoint candidate">candidate-1' in detail
            assert 'data-field="Candidate">' not in detail
            assert 'data-field="Checkpoint summary">' in detail
        else:
            assert 'Checkpoint candidate' not in detail
        selected, _ = get('/patches', root.name, filter=(
            'none' if status == 'no_candidate' else 'gpe_' + status if status in ('partial', 'infrastructure_error')
            else 'gpe_candidate'))
        assert 'data-gpe="overview"' in selected
        with pytest.raises(HTTPError) as error:
            get('/log', root.name, subject=root.name, stage='gpe', stream='stdout')
        assert error.value.code == 400
        with pytest.raises(HTTPError) as error:
            get('/patches', root.name, subject=root.name, cases='no-llm')
        assert error.value.code == 400


def test_saved_gpe_watch_prints_metadata_and_pins_missing_or_invalid_sources(tmp_path, monkeypatch, capsys):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'benchmarks/scripts'))
    monitor_module = import_module('experiment_monitor')
    watch = import_module('experiment_watch')
    first, second = tmp_path / 'first', tmp_path / 'second'
    first.mkdir()
    second.mkdir()
    source = first / 'result.json'
    source.write_text(json.dumps(saved_gpe_subject()))
    (first / 'candidate.json').write_text(json.dumps(saved_gpe_publication()))
    (second / 'result.json').write_text(json.dumps(saved_gpe_subject('no_candidate')))
    latest = tmp_path / 'latest'
    latest.symlink_to(first)
    monitor = monitor_module.Monitor(monitor_module._campaign(str(latest)), ('taosc-init',))
    latest.unlink()
    latest.symlink_to(second)
    frame = monitor.wait_snapshot()
    assert frame.campaign == first and frame.stages == ()
    assert frame.completed == frame.failed == frame.cancelled == frame.pending == 0
    assert frame.terminal and not frame.rows[0].active and frame.rows[0].failures == []
    assert frame.rows[0].gpe['synthesis_status'] == 'evaluated'
    monkeypatch.setattr(watch.curses, 'wrapper', lambda callback, snapshot: snapshot())
    assert watch.interactive(monitor.wait_snapshot) == 0
    printed = capsys.readouterr().out
    assert 'Saved status: evaluated' in printed and 'Scope digest: scope-1' in printed
    assert 'Coverage: complete' in printed and 'Verified: false' in printed and 'not FINAL' in printed
    source.write_text(json.dumps(saved_gpe_subject('infrastructure_error')))
    changed = monitor.wait_snapshot()
    assert changed.rows[0].gpe['synthesis_status'] == 'infrastructure_error'
    assert changed.completed == changed.failed == 0  # Not a failed scheduler job either.
    source.write_text('{')
    invalid = monitor.wait_snapshot().rows[0].gpe['collection_error']
    assert invalid and 'FileNotFoundError' not in invalid
    source.unlink()
    missing = monitor.wait_snapshot().rows[0].gpe
    assert 'FileNotFoundError' in missing['collection_error']
    assert missing.get('candidate_id') is None  # Never use the stale publication instead.


def test_explicit_gpe_projection_never_dispatches_legacy_runner_or_reads_artifacts(tmp_path, monkeypatch):
    import builtins

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'benchmarks/scripts'))
    data = import_module('experiment_patch_data')
    root = tmp_path / 'saved'
    root.mkdir()
    source = root / 'result.json'
    source.write_text(json.dumps(saved_gpe_subject()))
    (root / 'run.json').write_text('{"engine":"taosc-llm-run","artifact":"/must/not/open"}')
    collector = data._collector()
    def forbidden(*args, **kwargs):
        raise AssertionError('saved GPE view entered executable or legacy artifact handling')
    monkeypatch.setattr(collector, 'collect_report', forbidden)
    real_read = Path.read_bytes
    def metadata_only(path):
        assert path == source, f'unexpected saved view read: {path}'
        return real_read(path)
    monkeypatch.setattr(Path, 'read_bytes', metadata_only)
    real_import = builtins.__import__
    def safe_import(name, *args, **kwargs):
        assert name not in ('taosc_llm.runtime', 'taosc_llm.incremental.coordinator',
                            'taosc_llm.incremental.evaluation', 'taosc_llm.incremental.publication',
                            'binradar.general_patch', 'binradar.native_exec')
        return real_import(name, *args, **kwargs)
    monkeypatch.setattr(builtins, '__import__', safe_import)
    saved = data.read_saved_gpe(root, 'result.json', details=False)
    assert saved['collection_error'] is None
    assert saved['candidate_id'] == 'candidate-1'


def test_campaign_scheduler_authority_ignores_incidental_saved_gpe_result(tmp_path, monkeypatch):
    import os

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'benchmarks/scripts'))
    web = import_module('experiment_web')
    rows = {'running': {'post-patch-paired': {'status': 'running'}},
            'failed': {'post-patch-paired': {'status': 'failed', 'exit': 1}}}
    root = campaign(tmp_path, 'campaign', 1, rows)
    (root / 'state.json').write_text(json.dumps({'status': 'running', 'pid': os.getpid(), 'subjects': rows}))
    (root / 'result.json').write_text(json.dumps(saved_gpe_subject()))
    legacy = web.Monitor(root, ())
    current = legacy.snapshot()
    assert legacy.saved_file is None and current.completed == 0 and current.failed == 1
    assert not current.terminal and next(r for r in current.rows if r.subject == 'running').active
    assert all(r.gpe is None for r in current.rows)
    saved = tmp_path / 'saved'
    saved.mkdir()
    (saved / 'result.json').write_text(json.dumps(saved_gpe_subject('no_candidate')))
    saved_monitor = web.Monitor(saved, ())
    saved_monitor.wait_snapshot()
    view = web._View({'campaign': legacy, 'saved': saved_monitor})
    merged = view.snapshot()
    assert merged.completed == 0 and merged.failed == 1 and merged.pending == 1
    assert not merged.terminal
    matrix = web._matrix(view, merged, {})
    assert 'RUNNING' in matrix and 'FAILED' in matrix and 'no_candidate' not in matrix
    assert '>saved</a>' in matrix
    summary = web._summary(merged, {})
    assert '<progress value="0" max="2"' in summary


def save_gpe_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(value, sort_keys=True).encode()
    path.write_bytes(raw)
    return {'path': path.name, 'sha256': hashlib.sha256(raw).hexdigest()}


def saved_gpe_attempt(root, statuses=None, *, paired=False, zero_comparable=False):
    statuses = statuses or {'no-llm': 'evaluated', 'llm': 'evaluated'}
    record = {'format': 'gpe-campaign-attempt-v1', 'attempt_id': root.name,
              'mode': 'paired' if paired else 'independent', 'source': None,
              'execution_policy': {'effective': {'case_timeout': 180, 'memory_mb': 12288}},
              'schedule': {'subject_timeout': 600, 'verification_end': 600}, 'arms': {}}
    results = {}
    for name, status in statuses.items():
        arm = record['arms'][name] = {'status': status}
        if status in ('missing', 'error'):
            arm['reason'] = 'saved arm unavailable'
            continue
        saved = saved_gpe_subject(status)
        saved['llm_slot_wait_seconds'] = 3 if name == 'llm' else 0
        saved['observation_plan'] = {'k0_fallback': True, 'reason': 'diagnostic-empty'}
        if saved['candidate']:
            pub = saved['candidate']
            row = pub['report']['rows'][0]
            if zero_comparable:
                row['regression'] = None
                pub['summary']['domains']['system']['comparable'] = 0
            pub['case_details'] = {'format': 'gpe-case-details-v1', 'rows': [
                {**{key: row.get(key) for key in ('id', 'domain', 'scope', 'case_identity', 'evidence_id')},
                 'original': {'classification': 'normal'},
                 'neutral': {'alignment': 'normal', 'outcome': 'normal'}}]}
        reference = save_gpe_json(root / name / 'result.json', saved)
        reference['path'] = f'{name}/result.json'
        arm['result'] = reference
        results[name] = saved
        if status == 'evaluated':
            pub = saved['candidate']
            arm['publication'] = {**reference, 'generation_id': pub['generation_id'],
                'artifact_id': pub['artifact']['sha256'], 'descriptor_id': pub['descriptor'],
                'scope_digest': pub['scope_digest'], 'corpus_digest': None,
                'context': pub['context'], 'epoch_id': pub['epoch_id'],
                'candidate_id': pub['candidate']['id']}
    if paired:
        pair = {'format': 'gpe-paired-result-v1', 'schema_version': 1, 'status': 'evaluated',
                'matched': True, 'generation_id': 'generation-1', 'final_epoch': 'epoch-1',
                'scope_digest': 'scope-1', 'resident_id': 'resident-1', 'arms': results,
                'verified': False, 'verification': 'not_run', 'binradar_verification': 'not_run'}
        record['paired_result'] = save_gpe_json(root / 'paired-result.json', pair)
    save_gpe_json(root / 'attempt.json', record)
    return record


def saved_gpe_final(source, reference, verdict):
    pub = source['candidate']
    candidate = pub['candidate']
    return {'format': 'gpe-verification-v1', 'schema_version': 1, 'verdict': verdict,
            'verified': verdict != 'unavailable', 'final_observed': True, 'coverage': 'partial',
            'source_publication': {'generation_id': pub['generation_id'], 'context': pub['context'],
                'epoch_id': pub['epoch_id'], 'scope_digest': pub['scope_digest'],
                'candidate_id': candidate['id'], 'statement': candidate['statement'],
                'origin': candidate['origin'], 'descriptor': candidate['descriptor'],
                'artifact_path': '../../../../missing/artifact', 'artifact_sha256': pub['artifact']['sha256'],
                'sha256': reference['sha256']},
            'concrete': {'engine': 'qasan', 'status': verdict, 'coverage': 'partial',
                'counts': {'total': 1, 'evaluated': 1},
                'cases': [{'id': 'concrete:0', 'scope': 'normal', 'outcome': 'normal', 'status': 'evaluated'}],
                'held_out': {'total': 1, 'evaluated': 0, 'gaps': 1,
                             'cases': [{'id': 'held-out:0', 'status': 'unavailable', 'outcome': None}]}},
            'mutation': {'status': 'unavailable', 'coverage': 'unavailable', 'counts': {'total': 0}},
            'elapsed_seconds': 1.25}


def saved_gpe_summary(root, attempt_root, receipt, *, stale=None):
    snapshot = deepcopy(receipt)
    for arm in snapshot['arms'].values():
        for key in ('result', 'publication'):
            if key in arm:
                arm[key]['path'] = os.path.relpath(attempt_root / arm[key]['path'], root)
    if snapshot.get('paired_result'):
        snapshot['paired_result']['path'] = os.path.relpath(attempt_root / snapshot['paired_result']['path'], root)
    source = save_gpe_json(root / 'source-attempt.json', snapshot)
    summary = {'format': 'gpe-verification-summary-v1', 'attempt_id': receipt['attempt_id'],
               'source_attempt_id': receipt['attempt_id'], 'verification_attempt_id': root.name,
               'mode': receipt['mode'], 'execution_policy': receipt['execution_policy'],
               'source': source, 'arms': {}}
    for name, arm in snapshot['arms'].items():
        if 'publication' not in arm:
            summary['arms'][name] = {'status': 'unavailable', 'verdict': 'unavailable',
                                    'reason': 'no reconciled published candidate'}
            continue
        saved = json.loads((root / arm['result']['path']).read_bytes())
        verdict = 'not_rejected' if name == 'no-llm' else 'rejected'
        final = saved_gpe_final(saved, arm['publication'], verdict)
        if stale == name:
            final['source_publication']['scope_digest'] = 'different-scope'
        reference = save_gpe_json(root / name / 'gpe-final.json', final)
        reference.update(path=f'{name}/gpe-final.json', attempt_id=root.name)
        summary['arms'][name] = {'status': 'completed', 'verdict': verdict,
                                 'publication': arm['publication'], 'verification': reference}
    save_gpe_json(root / 'summary.json', summary)
    return summary


def gpe_campaign_fixture(base, *, statuses=None, paired=False, verify=False, stale=None, zero_comparable=False):
    root = campaign(base, 'parity', 1, {'pkg/case': {'gpe-paired' if paired else 'gpe-no-llm': {'status': 'ok'}}},
                    workflow='gpe')
    attempt_root = base / 'pkg/case/work-parity-gpe/attempts/attempt-A'
    receipt = saved_gpe_attempt(attempt_root, statuses, paired=paired, zero_comparable=zero_comparable)
    manifest = json.loads((root / 'manifest.json').read_text())
    manifest['patchdir'] = 'work-parity-gpe'
    stages = ('gpe-paired',) if paired else tuple('gpe-' + name for name in receipt['arms'])
    cells = {name: {'status': 'ok', 'attempt_id': receipt['attempt_id'],
                    'attempt_receipt': os.path.relpath(attempt_root / 'attempt.json', root)}
             for name in stages}
    if verify:
        summary_root = attempt_root / 'verification/verify-1'
        saved_gpe_summary(summary_root, attempt_root, receipt, stale=stale)
        cells['gpe-verify'] = {'status': 'ok', 'attempt_id': receipt['attempt_id'],
                             'verification_summary': os.path.relpath(summary_root / 'summary.json', root)}
    manifest['stages'] = list(cells)
    save_gpe_json(root / 'manifest.json', manifest)
    save_gpe_json(root / 'state.json', {'status': 'completed', 'subjects': {'pkg/case': cells}})
    return root, attempt_root, receipt


def embedded_gpe_rows(page, get):
    return get.export(page)


@pytest.mark.parametrize('status', ['queued', 'running', 'ok', 'failed'])
def test_gpe_prepare_http_is_status_not_candidate_evidence(tmp_path, dashboard, status):
    root = campaign(tmp_path, 'prepare', 1, {'pkg/case': {
        'gpe-prepare': {'status': status}}}, workflow='gpe')
    with dashboard(root) as get:
        progress, _ = get('/', root.name)
        assert 'PREPARE' in progress and status.upper() in progress and '>pkg/case</a>' in progress
        page, _ = get('/patches', root.name, subject='pkg/case')
        assert 'GPE preparation status only' in page
        row, = get.export(page)
        assert row['evidence_stage'] == 'preparation' and row['preparation_status'] == status
        assert not row.get('collection_error') and not row.get('run_directory')
        assert not row.get('candidate_id') and not row.get('gpe_case_rows')
        assert not row.get('verified')


@pytest.mark.parametrize('other,expected', [('failed', 'failed'), ('running', 'running'),
                                           ('queued', 'queued'), ('blocked', 'blocked')])
def test_gpe_overall_status_does_not_hide_failed_or_unfinished_arm(tmp_path, other, expected):
    root, _, _ = gpe_campaign_fixture(tmp_path)
    state = json.loads((root / 'state.json').read_text())
    state['subjects']['pkg/case']['gpe-llm']['status'] = other
    save_gpe_json(root / 'state.json', state)
    monitor = import_module('experiment_monitor').Monitor(root, ())
    row, = monitor.wait_snapshot().rows
    assert row.gpe['synthesis_status'] == expected
    assert row.gpe['named_arms']['no-llm']['candidate_role'] == 'selected'
    assert row.gpe['named_arms'].get('llm', {}).get('scheduler_status', other) == other


def test_gpe_worker_reads_shared_scheduler_once_per_identity(tmp_path, monkeypatch):
    root, _, _ = gpe_campaign_fixture(tmp_path)
    data = import_module('experiment_patch_data')
    data._state_json.cache_clear()
    original = Path.read_bytes
    reads = []
    def read(path):
        if path == root / 'state.json':
            reads.append(path)
        return original(path)
    monkeypatch.setattr(Path, 'read_bytes', read)
    for stage in ('gpe-no-llm', 'gpe-llm', 'gpe-no-llm'):
        result, dependencies = data.read_stage(root, 'pkg/case', stage, '')
        assert 'error' not in result and root / 'state.json' not in dependencies
    assert reads == [root / 'state.json']
    state = json.loads((root / 'state.json').read_text())
    state['subjects']['pkg/case']['gpe-llm']['attempt_id'] = 'different-attempt'
    save_gpe_json(root / 'state.json', state)
    result, _ = data.read_stage(root, 'pkg/case', 'gpe-llm', '')
    assert 'attempt identity mismatch' in result['error']
    assert len(reads) == 2


def test_gpe_poll_decodes_scheduler_only_on_source_identity_changes(tmp_path, monkeypatch):
    root, _, _ = gpe_campaign_fixture(tmp_path)
    module = import_module('experiment_monitor')
    monitor = module.Monitor(root, ())
    monitor.wait_snapshot()
    original = module._read_json
    reads = []
    def read(path):
        if path == root / 'state.json':
            reads.append(path)
        return original(path)
    monkeypatch.setattr(module, '_read_json', read)
    monitor.snapshot()
    monitor.snapshot()
    assert reads == []
    state = json.loads((root / 'state.json').read_text())
    state['subjects']['pkg/case']['gpe-llm']['status'] = 'failed'
    save_gpe_json(root / 'state.json', state)
    assert monitor.wait_snapshot().rows[0].gpe['synthesis_status'] == 'failed'
    assert reads == [root / 'state.json']


def test_gpe_http_required_final_domain_gap_is_not_a_sibling_success(tmp_path, dashboard):
    root, attempt_root, _ = gpe_campaign_fixture(tmp_path, verify=True)
    summary_root = attempt_root / 'verification/verify-1'
    path = summary_root / 'llm/gpe-final.json'
    final = json.loads(path.read_text())
    final.update(required_domains=['concrete', 'mutation'], disabled_domains=[],
                 verdict='unavailable', verified=False)
    final['concrete'].update(status='not_rejected', coverage='complete', fault_reference={'valid': True})
    final['mutation'].update(status='unavailable', coverage='unavailable', fault_reference=None)
    reference = save_gpe_json(path, final)
    reference.update(path='llm/gpe-final.json', attempt_id='verify-1')
    summary = json.loads((summary_root / 'summary.json').read_text())
    summary['arms']['llm'].update(verdict='unavailable', verification=reference)
    save_gpe_json(summary_root / 'summary.json', summary)
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        finals = {row['arm']: row for row in get.export(page) if row['evidence_stage'] == 'final'}
        assert finals['llm']['verification_status'] == 'unavailable' and not finals['llm']['verified']
        assert finals['llm']['verification_contract'] == 'required-domains-v1'
        assert not finals['llm'].get('collection_error')
        assert finals['no-llm']['verification_contract'] == 'historical-domain-or'
        assert 'required-domains-v1' in page and 'historical-domain-or' in page
        progress, _ = get('/', root.name)
        assert 'required-domains-v1' not in progress and 'historical-domain-or' not in progress


def test_gpe_http_opposite_final_verdicts_keep_named_arms_and_full_source(tmp_path, dashboard):
    root, attempt_root, receipt = gpe_campaign_fixture(tmp_path, verify=True)
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        assert 'GPE NO-LLM' in page and 'GPE LLM' in page and 'Inspect cases' in page
        assert 'No matched comparison' in page
        rows = embedded_gpe_rows(page, get)
        finals = {row['arm']: row for row in rows if row['evidence_stage'] == 'final'}
        assert finals['no-llm']['verification_status'] == 'not_rejected'
        assert finals['llm']['verification_status'] == 'rejected'
        assert all(row['verified'] is True for row in finals.values())
        assert finals['llm']['held_out']['gaps'] == 1
        assert finals['llm']['mutation_counts'] == {'total': 0}
        source = json.loads((attempt_root / 'verification/verify-1/llm/gpe-final.json').read_text())
        assert finals['llm']['saved_metadata'] == source
        synth = [row for row in rows if row['evidence_stage'] == 'synthesis']
        assert len(synth) == 2 and all(row['verified'] is False for row in synth)
        assert all(row['execution_policy'] == receipt['execution_policy'] for row in rows)
        cases, _ = get('/patches', root.name, subject='pkg/case', cases='llm', evidence='synthesis')
        assert 'system:0' in cases and 'classification' in cases and 'alignment' in cases
        held_out, _ = get('/patches', root.name, subject='pkg/case', cases='llm', evidence='final', outcome='held-out')
        assert 'held-out:0' in held_out and 'concrete:0' not in held_out
        overview, _ = get('/patches', root.name)
        assert {row['arm'] for row in embedded_gpe_rows(overview, get)} == {'no-llm', 'llm'}
        assert overview.count('>pkg/case</a>') == 1 and 'Hide Single' not in overview
        assert 'Known outcomes' not in overview and 'This is not a pass rate' not in overview
        left, right = overview.split('<td data-arm="llm">')
        assert 'data-field="FINAL"><b class="ok">not_rejected</b>' in left
        assert 'data-field="FINAL"><b class="failed">rejected</b>' in right
        for arm in (left, right):
            assert 'Historical' in arm and 'saved &lt;candidate&gt; &amp; text' in arm
            assert 'data-rate="branch_match">100.0% <small>1/1' in arm
        assert 'Inspect cases · Synthesis' in page and 'Inspect cases · Independent FINAL' in page
        assert 'pkg/case' in get('/patches', root.name, filter='final_rejected')[0]
        assert 'No matching results' in get('/patches', root.name, filter='final_unavailable')[0]
        progress, _ = get('/', root.name)
        assert '<progress value="1" max="1"' in progress
        fragment, _ = get('/dashboard', root.name, q='pkg')
        for matrix in (progress, fragment):
            assert '/patches?run=parity&amp;subject=pkg%2Fcase' in matrix
            assert 'GPE-NL' in matrix and 'GPE-LLM' in matrix and 'VERIFY' in matrix
            assert 'GPE evidence' not in matrix and ' / final / ' not in matrix
            assert 'saved &lt;candidate&gt;' not in matrix


@pytest.mark.parametrize('statuses', [
    {'no-llm': 'evaluated', 'llm': 'missing'}, {'no-llm': 'error', 'llm': 'evaluated'},
    {'no-llm': 'no_candidate', 'llm': 'partial'}, {'no-llm': 'evaluated'},
])
def test_gpe_http_missing_error_checkpoint_and_single_arm_never_substitute(tmp_path, dashboard, statuses):
    root, _, _ = gpe_campaign_fixture(tmp_path, statuses=statuses, verify=True)
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        rows = embedded_gpe_rows(page, get)
        assert {row['arm'] for row in rows} == set(statuses)
        for name, status in statuses.items():
            synth = next(row for row in rows if row['arm'] == name and row['evidence_stage'] == 'synthesis')
            if status == 'partial':
                assert synth['candidate_role'] == 'checkpoint' and 'candidate_id' not in synth
            if status != 'evaluated':
                final = next(row for row in rows if row['arm'] == name and row['evidence_stage'] == 'final')
                assert final['verified'] is False and final['verification_status'] == 'not_run'
        assert 'No matched comparison' in page


def test_gpe_http_stale_final_is_arm_local_and_watch_retains_verdicts(tmp_path, dashboard, monkeypatch, capsys):
    root, _, _ = gpe_campaign_fixture(tmp_path, verify=True, stale='llm')
    with dashboard(root) as get:
        rows = embedded_gpe_rows(get('/patches', root.name, subject='pkg/case')[0], get)
        finals = {row['arm']: row for row in rows if row['evidence_stage'] == 'final'}
        assert finals['no-llm']['verified'] is True
        assert finals['llm']['verified'] is False and 'mismatch' in finals['llm']['collection_error']
    watch = import_module('experiment_watch')
    monitor = import_module('experiment_monitor').Monitor(root, ())
    monkeypatch.setattr(watch.curses, 'wrapper', lambda callback, snapshot: snapshot())
    assert watch.interactive(monitor.wait_snapshot) == 0
    text = capsys.readouterr().out
    assert 'no-llm' in text and 'llm' in text and 'scope mismatch' in text
    assert monitor.wait_snapshot().pending == 0


def save_epoch_history(root, *, generation='generation-1'):
    import zlib
    root.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(root / 'coordinator.sqlite3')
    with db:
        db.executescript('''
            CREATE TABLE state(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE epochs(id TEXT PRIMARY KEY, parent TEXT, started REAL, completed REAL, detail TEXT, archive TEXT);
            CREATE TABLE work(kind TEXT, payload TEXT, result TEXT, finished REAL);
        ''')
        state = dict(generation_id=generation, layout='runs/current', lifecycle='completed',
                     current_epoch='epoch-1', final_epoch='epoch-1', last_completed_epoch='epoch-1')
        db.executemany('INSERT INTO state VALUES (?,?)', [(k, json.dumps(v)) for k, v in state.items()])
        for i, (epoch, parent, pick) in enumerate([('older', None, 'first'), ('middle', 'older', 'second'),
                                                   ('epoch-1', 'middle', 'candidate-1')]):
            db.execute('INSERT INTO epochs VALUES (?,?,?,?,?,?)', (epoch, parent, i * 3 + .125,
                None if i == 1 else i * 3 + 1, json.dumps({'system': min(i + 1, 2), 'function': i}),
                json.dumps({'incumbent': 'superseded'})))
            for incumbent, end in (('prior-slice', .5), (pick, .875)):
                db.execute('INSERT INTO work VALUES (?,?,?,?)', ('search', json.dumps({'epoch_id': epoch}),
                    json.dumps({'archive': {'epoch_id': epoch, 'incumbent': incumbent}}), i * 3 + end))
    db.close()
    search = root / 'runs/current/search'
    search.mkdir(parents=True)
    archive = sqlite3.connect(search / 'archive.sqlite3')
    with archive:
        archive.executescript('''
            CREATE TABLE metadata(key TEXT, value TEXT);
            CREATE TABLE candidates(id TEXT, value TEXT);
            CREATE TABLE reports(position INTEGER PRIMARY KEY, id TEXT, candidate_id TEXT, epoch_id TEXT,
                                 mode TEXT, value BLOB);
            CREATE TABLE host_admissions(candidate_id TEXT, evaluation_id TEXT, origin TEXT);
            CREATE TABLE assessment_payloads(id TEXT, value BLOB);
        ''')
        archive.executemany('INSERT INTO metadata VALUES (?,?)', [('generation_id', generation), ('context', 'context-1')])
        for candidate in ('first', 'second'):
            archive.execute('INSERT INTO candidates VALUES (?,?)', (candidate, json.dumps(
                {'id': candidate, 'statement': f'patch <{candidate}>'})))
        raw = json.dumps({'rows': [{'id': 'system:<42>', 'scope': 'normal', 'fired': True}]}).encode()
        digest = hashlib.sha256(raw).hexdigest()
        archive.execute('INSERT INTO assessment_payloads VALUES (?,?)', (digest, zlib.compress(raw)))
        for epoch, candidate, origin, reason in [('older', 'first', 'fixed', None),
                ('middle', 'first', 'fixed', 'normal_repair_fired'), ('middle', 'second', 'llm', None),
                ('epoch-1', 'second', 'llm', 'predicate-trap')]:
            identity = f'{epoch}:{candidate}'
            trap = reason == 'predicate-trap'
            report = {'evaluation_id': identity, 'candidate': {'id': candidate}, 'epoch_id': epoch,
                      'mode': 'host', 'rejected': trap, 'qualification': {'reason': reason, 'rejections': int(bool(reason))},
                      'trap_witness': {'case_id': 'function:9'} if trap else None, 'payload': digest}
            archive.execute('INSERT INTO reports VALUES (NULL,?,?,?,?,?)',
                            (identity, candidate, epoch, 'host', zlib.compress(json.dumps(report).encode())))
            archive.execute('INSERT INTO host_admissions VALUES (?,?,?)', (candidate, identity, origin))
    archive.close()


def save_search_progress(root, entries, **changes):
    """Small journal-only snapshots; no private GPE package or assessment archive."""
    root.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(root / 'coordinator.sqlite3')
    with db:
        db.executescript('''
            CREATE TABLE state(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE epochs(id TEXT PRIMARY KEY, parent TEXT, started REAL, completed REAL, detail TEXT, archive TEXT);
            CREATE TABLE work(kind TEXT, payload TEXT, result TEXT, finished REAL);
        ''')
        scopes = list(dict.fromkeys(entry[1] for entry in entries))
        state = dict(generation_id='generation-1', layout='runs/current', lifecycle='completed',
                     current_epoch=scopes[-1], final_epoch=scopes[-1], last_completed_epoch=scopes[-1])
        state.update(changes)
        db.executemany('INSERT INTO state VALUES (?,?)', [(key, json.dumps(value)) for key, value in state.items()])
        for index, scope in enumerate(scopes):
            first = next(entry for entry in entries if entry[1] == scope)
            db.execute('INSERT INTO epochs VALUES (?,?,?,?,?,?)',
                       (scope, scopes[index - 1] if index else None, first[0] - .25, first[0], '{}',
                        json.dumps({'epoch_id': scope, **first[2]})))
        for elapsed, scope, archive, kind, reason in entries:
            result = {'archive': {'epoch_id': scope, **archive}, 'reason': reason}
            db.execute('INSERT INTO work VALUES (?,?,?,?)',
                       (kind, json.dumps({'epoch_id': scope}), json.dumps(result), elapsed))
    db.close()


def test_gpe_search_metrics_table_and_export_include_reconciliation_not_reservations(tmp_path, dashboard):
    root = tmp_path / 'saved'
    trial = 'runs/outer/destination-search/0'
    save_search_progress(root / trial, [
        (1, 'older', {'incumbent': 'candidate-1', 'reports': 4}, 'search', 'coordinator-operation-boundary'),
        (2, 'older', {'incumbent': 'other', 'reports': 7}, 'search', 'coordinator-operation-boundary'),
        (3, 'older', {'incumbent': 'candidate-1', 'reports': 8}, 'search', 'exhausted'),
        (4, 'epoch-1', {'incumbent': 'other', 'reports': 10}, 'search', 'coordinator-operation-boundary'),
        (5, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 12}, 'search', 'exhausted'),
        (6, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 15}, 'reconcile', 'final-pool-reconciled'),
    ], archive_checkpoint={'epoch_id': 'epoch-1', 'incumbent': 'candidate-1', 'reports': 16, 'evaluations': 999})
    saved = saved_gpe_subject()
    saved['destination_search'] = {'result_index': 0, 'trials': [{'index': 0, 'generation_id': 'generation-1',
        'output': '/nonexistent/private-host/' + trial, 'allocated_elapsed': 100.25}]}
    save_gpe_json(root / 'result.json', saved)
    with dashboard(root) as get:
        overview, _ = get('/patches', root.name)
        assert 'data-field="Additional host reports after first pick">12</td>' in overview
        assert 'data-field="Last incumbent replacement (proxy)">+0:01:45.250</td>' in overview
        assert 'data-field="Search stop reason"><b>Stopped</b><small>exhausted</small>' in overview
        row, = get.export(overview)
        assert row['additional_host_reports_after_first_pick'] == 12
        assert row['last_incumbent_replacement_elapsed_ms'] == 105250
        assert row['last_improvement_time_basis'] == 'last-recorded-within-scope-incumbent-replacement'
        assert (row['search_stop_status'], row['search_stop_reason']) == ('stopped', 'exhausted')
        assert row['reconciliation_reason'] == 'final-pool-reconciled' and row['verified'] is False
        tsv = get.export(overview, as_json=False)
        assert 'additional_host_reports_after_first_pick' in tsv and 'last_incumbent_replacement_elapsed_ms' in tsv
        # Overview requires no assessment archive or source-host checkout.
        assert not (root / trial / 'runs/current').exists()


@pytest.mark.parametrize('entries,expected_reports,expected_replacement', [
    ([(1, 'old', {'incumbent': 'other', 'reports': 2}),
      (2, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5})], 0, None),
    ([(1, 'epoch-1', {'incumbent': None, 'reports': 2}),
      (2, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5})], 0, None),
    ([(1, 'epoch-1', {'incumbent': 'other', 'reports': 2, 'scope_digest': 'a'}),
      (2, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5, 'scope_digest': 'b'})], 0, None),
    ([(1, 'epoch-1', {'incumbent': 'candidate-1', 'evaluations': 8}),
      (2, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5})], None, None),
    ([(1, 'epoch-1', {'incumbent': 'candidate-1', 'reports': True}),
      (2, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5})], None, None),
    ([(1, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 8}),
      (2, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5})], None, None),
    ([(1, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5}),
      (2, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5, 'evaluations': 99})], 0, None),
    ([(1, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5}),
      (2, 'epoch-1', {'incumbent': None, 'reports': 6}),
      (3, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 8})], 3, None),
    ([(1, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5}),
      (2, 'epoch-1', {'incumbent': 'other', 'reports': 6}),
      (3, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 8})], 3, 3),
])
def test_gpe_search_progress_never_equates_scope_reset_or_readmission_with_improvement(
        tmp_path, entries, expected_reports, expected_replacement):
    from experiment_epochs import read_epochs
    from experiment_patch_cache import EpochQuery
    save_search_progress(tmp_path, [(*entry, 'search', 'exhausted') for entry in entries])
    data, files = read_epochs(tmp_path, EpochQuery('generation-1', 'candidate-1', False), False)
    assert data['additional_host_reports_after_first_pick'] == expected_reports
    assert data['last_incumbent_replacement'] == expected_replacement
    assert all(path.name.startswith('coordinator.sqlite3') for path in files)


def test_gpe_search_progress_ignores_unfinished_reservations_and_handles_null_seals(tmp_path):
    from experiment_epochs import read_epochs
    from experiment_patch_cache import EpochQuery
    save_search_progress(tmp_path, [
        (1, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5}, 'search', 'exhausted'),
    ], lifecycle='active', pending_operation={'kind': 'search', 'epoch_id': 'epoch-1'},
       archive_checkpoint={'epoch_id': 'epoch-1', 'reports': 5, 'evaluations': 500})
    db = sqlite3.connect(tmp_path / 'coordinator.sqlite3')
    with db:
        db.execute('INSERT INTO work VALUES (?,?,?,NULL)', ('search', json.dumps({'epoch_id': 'epoch-1'}),
            json.dumps({'archive': {'epoch_id': 'epoch-1', 'incumbent': 'other', 'reports': 500}})))
    data, _ = read_epochs(tmp_path, EpochQuery('', 'candidate-1', False), False)
    assert data['additional_host_reports_after_first_pick'] == 0
    assert data['last_incumbent_replacement'] is None and data['search_stop_status'] == 'live'
    with db:
        db.execute("INSERT INTO epochs VALUES ('new','epoch-1',2,NULL,'{}','null')")
        db.execute("UPDATE state SET value=? WHERE key='current_epoch'", (json.dumps('new'),))
        db.execute("DELETE FROM state WHERE key='final_epoch'")
    db.close()
    data, _ = read_epochs(tmp_path, EpochQuery('', None, False), False)
    assert data['count'] == 2 and data['completed'] == 1
    assert data['search_stop_status'] == 'gap' and data['search_stop_reason'] is None


@pytest.mark.parametrize('live,kind,reason,changes,status,search_reason', [
    (False, 'search', 'exhausted', {}, 'stopped', 'exhausted'),
    (False, 'search', 'coordinator-operation-boundary', {}, 'stopped', None),
    (False, 'search', 'coordinator-operation-boundary', {'reconciliation_reserve': {'search': .99}},
     'stopped', 'search-deadline-reached'),
    (False, 'search', 'coordinator-operation-boundary', {'effective_limits': {'search': 1}, 'paired_seconds': .5},
     'stopped', None),
    (True, 'search', 'coordinator-operation-boundary', {}, 'paused', 'coordinator-operation-boundary'),
    (True, 'search', 'exhausted', {'pending_operation': {'kind': 'reconcile'}}, 'reconciling', 'exhausted'),
    (False, 'reconcile', 'final-pool-reconciled', {}, 'reconciled', None),
    (False, 'search', None, {'reconcile_result': {'epoch_id': 'epoch-1', 'reason': 'final-pool-reconciled'}},
     'reconciled', None),
    (False, 'reconcile', 'reconciliation-incomplete', {}, 'gap', None),
    (True, 'search', 'fixed-qualified', {}, 'paused', 'fixed-qualified'),
    (True, 'search', 'exhausted', {'pending_operation': {'kind': 'search'}}, 'live', None),
    (True, 'search', None, {'archive_checkpoint': {'epoch_id': 'epoch-1', 'state': 'running'}}, 'live', None),
    (False, 'search', None, {}, 'gap', None),
    (False, 'search', None, {'search_state': {'epoch_id': 'epoch-1', 'reason': 'abstained'}}, 'stopped', 'abstained'),
    (False, 'search', None, {'search_state': {'epoch_id': 'old', 'reason': 'exhausted'}}, 'gap', None),
])
def test_gpe_search_stop_does_not_conflate_reconciliation_live_pause_or_missing_history(
        tmp_path, live, kind, reason, changes, status, search_reason):
    from experiment_epochs import read_epochs
    from experiment_patch_cache import EpochQuery
    save_search_progress(tmp_path, [(1, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 1}, kind, reason)],
                         lifecycle='active' if live else 'completed', **changes)
    data, _ = read_epochs(tmp_path, EpochQuery('' if live else 'generation-1', None, False), False)
    assert (data['search_stop_status'], data['search_stop_reason']) == (status, search_reason)
    assert 'additional_host_reports_after_first_pick' not in data


def test_gpe_search_stop_uses_saved_limit_before_reconciliation(tmp_path):
    from experiment_epochs import read_epochs
    from experiment_patch_cache import EpochQuery
    save_search_progress(tmp_path, [
        (60, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 4}, 'search', 'coordinator-operation-boundary'),
        (62, 'epoch-1', {'incumbent': 'candidate-1', 'reports': 5}, 'reconcile', 'final-pool-reconciled'),
    ])
    db = sqlite3.connect(tmp_path / 'coordinator.sqlite3')
    with db:
        db.execute('CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT)')
        db.execute('INSERT INTO metadata VALUES (?,?)', ('limits', json.dumps({'search': 60, 'end': 90})))
    db.close()
    data, _ = read_epochs(tmp_path, EpochQuery('generation-1', 'candidate-1', False), False)
    assert data['search_stop_status'] == 'stopped'
    assert data['search_stop_reason'] == 'search-deadline-reached'
    assert data['last_search_operation_reason'] == 'coordinator-operation-boundary'
    assert data['reconciliation_reason'] == 'final-pool-reconciled'


@pytest.mark.parametrize('marked', [False, True])
def test_gpe_synthesis_campaign_has_no_verification_column_filters_or_evidence_controls(tmp_path, dashboard, marked):
    root, _, _ = gpe_campaign_fixture(tmp_path)
    if marked:
        manifest = json.loads((root / 'manifest.json').read_text())
        manifest['synthesis_only'] = True
        save_gpe_json(root / 'manifest.json', manifest)
    with dashboard(root) as get:
        for params in ({}, {'subject': 'pkg/case'}, {'subject': 'pkg/case', 'cases': 'no-llm'}):
            page, _ = get('/patches', root.name, **params)
            assert 'Independent FINAL' not in page and 'data-field="FINAL"' not in page
            assert 'value="final_' not in page and 'name="evidence"' not in page
            assert 'value="held-out"' not in page and 'value="frozen-tail"' not in page
            if 'cases' not in params:
                assert all(row['evidence_stage'] == 'synthesis' and row['verified'] is False
                           for row in get.export(page))
        with pytest.raises(HTTPError) as error:
            get('/patches', root.name, filter='final_not_rejected')
        assert error.value.code == 400


def test_gpe_epoch_counts_history_and_witnesses_follow_saved_action(tmp_path, dashboard):
    root = tmp_path / 'saved'
    trial = 'runs/outer/destination-search/3'
    saved = saved_gpe_subject()
    saved['destination_search'] = {'result_index': 3, 'trials': [
        {'index': 3, 'generation_id': 'generation-1', 'output': '/old-host/' + trial, 'allocated_elapsed': 3599.937},
        {'index': 4, 'generation_id': 'generation-2', 'output': '/old-host/runs/outer/destination-search/4'}]}
    save_epoch_history(root / trial)
    save_gpe_json(root / 'result.json', saved)
    with dashboard(root) as get:
        overview, _ = get('/patches', root.name)
        assert 'data-field="Epochs"><b>3</b><small>2 completed' in overview
        assert 'system:&lt;42&gt;' not in overview and 'patch &lt;first&gt;' not in overview
        row, = get.export(overview)
        assert (row['epoch_count'], row['completed_epochs']) == (3, 2)
        assert '#3 · +1:00:06.812' in overview and 'Sealed +1:00:06.062' in overview
        assert (row['first_pick_epoch'], row['first_pick_elapsed_ms'], row['first_pick_seal_ms']) == (3, 3606812, 3606062)
        page, _ = get('/patches', root.name, subject=root.name)
        history = page.split('data-gpe="epochs"')[1].split('</table>')[0]
        first, second, third = history.split('<tbody>')[1].split('</tbody>')[0].split('</tr>')[:3]
        assert 'Live lower bound' not in history
        assert '+1:00:00.062' in first and '+1:00:03.062' in second and '+1:00:06.062' in third
        assert 'patch &lt;first&gt;' in first and '#2 · Fixed rejected' in first
        assert 'normal_repair_fired' in first and 'system:&lt;42&gt;' in first
        assert 'Incomplete' in second and 'patch &lt;second&gt;' in second
        assert '#3 · Rejected' in second and 'predicate-trap' in second and 'function:9' in second
        assert 'Selected' in third and 'saved &lt;candidate&gt;' in third
        assert 'superseded' not in history and 'prior-slice' not in history
        assert not list(root.rglob('*-wal')) and not list(root.rglob('*-shm'))


@pytest.mark.parametrize('status', ['evaluated', 'partial'])
def test_gpe_first_pick_survives_replacement_but_not_withdrawal(tmp_path, dashboard, status):
    root = tmp_path / 'saved'
    save_epoch_history(root)
    save_gpe_json(root / 'result.json', saved_gpe_subject(status))
    db = sqlite3.connect(root / 'coordinator.sqlite3')
    with db:
        # An earlier evaluation and a stale worker snapshot are not selections.
        db.execute('UPDATE work SET result=? WHERE rowid=1', (json.dumps({'archive': {
            'epoch_id': 'older', 'incumbent': 'other', 'last_evaluation': {'candidate': 'candidate-1'}}}),))
        db.execute('UPDATE work SET result=? WHERE rowid=2', (json.dumps({'archive': {
            'epoch_id': 'stale', 'incumbent': 'candidate-1'}}),))
        # The incomplete middle epoch briefly selects the final candidate,
        # then ends with a different pick. The last epoch selects it again.
        db.execute('UPDATE work SET result=? WHERE rowid=3', (json.dumps({'archive': {
            'epoch_id': 'middle', 'incumbent': 'candidate-1'}}),))
    db.close()
    with dashboard(root) as get:
        for params in ({}, {'subject': root.name}):
            page, _ = get('/patches', root.name, **params)
            row, = get.export(page)
            if status == 'evaluated':
                assert '#2 · +0:00:03.500' in page and 'Sealed +0:00:03.125' in page
                assert row['first_pick_epoch_id'] == 'middle' and row['first_pick_elapsed_ms'] == 3500
            else:
                assert 'data-field="First pick">—</td>' in page
                assert 'first_pick_epoch' not in row and row['candidate_role'] == 'checkpoint'


def test_gpe_live_epoch_counts_follow_named_arm_wal(tmp_path, dashboard):
    root, attempt, receipt = gpe_campaign_fixture(tmp_path, statuses={'no-llm': 'evaluated'})
    receipt['arms']['no-llm'] = {'status': 'pending'}
    save_gpe_json(attempt / 'attempt.json', receipt)
    state = json.loads((root / 'state.json').read_bytes())
    state['subjects']['pkg/case']['gpe-no-llm']['status'] = 'running'
    save_gpe_json(root / 'state.json', state)
    arm = attempt / 'no-llm'
    save_epoch_history(arm)
    db = sqlite3.connect(arm / 'coordinator.sqlite3')
    try:
        db.execute('PRAGMA journal_mode=WAL')
        with db:
            db.execute("UPDATE state SET value=? WHERE key='lifecycle'", (json.dumps('active'),))
            db.execute("DELETE FROM state WHERE key='final_epoch'")
        with dashboard(root) as get:
            page, _ = get('/patches', root.name)
            assert '<b>3</b><small>live · 2 completed' in page
            assert 'saved &lt;candidate&gt;' not in page
            with db:
                db.execute("INSERT INTO epochs VALUES ('new','epoch-1',99.25,NULL,'{}',NULL)")
                db.execute("UPDATE state SET value=? WHERE key='current_epoch'", (json.dumps('new'),))
            updated, _ = get('/patches', root.name, _htmx=True)
            assert '<b>4</b><small>live · 2 completed' in updated
            detail, _ = get('/patches', root.name, subject='pkg/case')
            assert '+0:01:39.250' in detail and 'Live lower bound' not in detail
    finally:
        db.close()


def test_gpe_epoch_history_is_arm_local_and_not_a_final_verdict(tmp_path, dashboard):
    root, attempt, _ = gpe_campaign_fixture(tmp_path, verify=True)
    save_epoch_history(attempt / 'no-llm')
    save_epoch_history(attempt / 'llm', generation='other')
    archive = attempt / 'no-llm/runs/current/search/archive.sqlite3'
    db = sqlite3.connect(archive)
    with db:
        db.execute("UPDATE host_admissions SET origin='no-llm' WHERE candidate_id='first'")
        db.execute("DELETE FROM reports WHERE candidate_id='second' AND epoch_id='epoch-1'")
    db.close()
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        left, right = page.split('<article data-gpe="detail" data-arm="llm">')
        assert '#2 · Counterexample' in left and 'Fixed rejected' not in left
        assert 'Not recorded' in left and '#3 · Rejected' not in left
        assert 'Epoch journal unavailable' in right and 'patch &lt;second&gt;' not in right
        rows = get.export(page)
        assert [(r['arm'], r['verification_status']) for r in rows if r['evidence_stage'] == 'final'] == [
            ('no-llm', 'not_rejected'), ('llm', 'rejected')]
        assert all('epoch_count' not in row for row in rows if row['arm'] == 'llm' or row['evidence_stage'] == 'final')


def test_gpe_paired_second_arm_shares_only_closing_seal_time(tmp_path, dashboard):
    root, attempt, _ = gpe_campaign_fixture(tmp_path, paired=True)
    save_epoch_history(attempt / 'no-llm')
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        first, second = page.split('<article data-gpe="detail" data-arm="llm">')
        assert '+0:00:06.125' in first and '+0:00:06.125' in second
        assert '+0:00:00.125' not in second and 'patch &lt;first&gt;' not in second
        overview, _ = get('/patches', root.name)
        left, right = overview.split('<td data-arm="llm">')
        assert '#3 · +0:00:06.875' in left and '#1 · N/A' in right
        assert 'Sealed +0:00:06.125' in right and '+0:00:06.875' not in right


def test_gpe_paired_zero_comparable_has_no_branch_delta(tmp_path, dashboard):
    root, _, _ = gpe_campaign_fixture(tmp_path, paired=True, zero_comparable=True)
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        rows = embedded_gpe_rows(page, get)
        assert all(row['matched'] is True and row['pairing_basis']['scope_digest'] == 'scope-1' for row in rows)
        assert 'System · Branch match</th><td>N/A</td><td>N/A</td><td>—</td>' in page
        assert {row['arm']: row.get('epoch_count') for row in rows} == {'llm': 1, 'no-llm': None}
        assert 'No comparison' in page and 'No controls' not in page
        assert 'branch_comparable' not in rows[0]  # Never populate legacy ERM metrics.


def test_gpe_archive_relative_receipts_remain_pinned_after_source_changes(tmp_path, dashboard):
    root, attempt_root, _ = gpe_campaign_fixture(tmp_path, verify=True)
    with dashboard(root, destructive=True) as get:
        before = embedded_gpe_rows(get('/patches', root.name, subject='pkg/case')[0], get)
        payload = get.preserve([root.name], compression='gz')
    archived, _ = unpack(payload, tmp_path / 'relocated', 'gz')
    (attempt_root / 'no-llm/result.json').write_text('{}')
    with dashboard(archived) as get:
        after = embedded_gpe_rows(get('/patches', (), subject='pkg/case')[0], get)
        assert [(row['arm'], row['evidence_stage'], row.get('saved_metadata')) for row in after] == [
            (row['arm'], row['evidence_stage'], row.get('saved_metadata')) for row in before]


@pytest.mark.parametrize('alias', ['metadata', 'workdir'])
def test_gpe_preserve_contains_local_saved_aliases_with_pinned_bytes(tmp_path, dashboard, alias):
    root, attempt_root, _ = gpe_campaign_fixture(tmp_path, verify=True)
    (tmp_path / 'pkg/case/work-parity').mkdir()
    source = attempt_root / 'no-llm/result.json' if alias == 'metadata' else attempt_root.parent.parent
    target = source.with_name(source.name + '.saved')
    source.rename(target)
    source.symlink_to(target.name, target_is_directory=target.is_dir())
    with dashboard(root, destructive=True) as get:
        before = get.export(get('/patches', root.name, subject='pkg/case')[0])
        payload = get.preserve([root.name], compression='gz')
    archived, index = unpack(payload, tmp_path / 'relocated', 'gz')
    assert not index['missing'] and not index['omitted']
    source.unlink()
    with dashboard(archived) as get:
        after = get.export(get('/patches', (), subject='pkg/case')[0])
    assert [(row['arm'], row['evidence_stage'], row.get('saved_metadata')) for row in after] == [
        (row['arm'], row['evidence_stage'], row.get('saved_metadata')) for row in before]
    assert all(not row.get('collection_error') for row in after)


@pytest.mark.parametrize('no_candidate', [False, True])
def test_gpe_preserve_moved_campaign_ignores_skipped_planned_final(tmp_path, dashboard, no_candidate):
    status = 'no_candidate' if no_candidate else 'evaluated'
    root, attempt_root, receipt = gpe_campaign_fixture(tmp_path, statuses={'no-llm': status})
    state = json.loads((root / 'state.json').read_text())
    planned = attempt_root / 'verification/not-started/summary.json'
    state['subjects']['pkg/case']['gpe-verify'] = {
        'status': 'skipped', 'attempt_id': receipt['attempt_id'],
        'verification_summary': os.path.relpath(planned, root), 'error': 'verification intentionally skipped'}
    save_gpe_json(root / 'state.json', state)
    (tmp_path / 'pkg/case/work-parity').mkdir()
    old = tmp_path / 'logs/old/experiment-taosc-llm/parity'
    old.parent.mkdir(parents=True)
    root.rename(old)
    with dashboard(old, destructive=True) as get:
        payload = get.preserve(['old/parity'], compression='gz')
    archived, index = unpack(payload, tmp_path / 'relocated', 'gz')
    assert not index['missing']
    assert all('not-started' not in path for path in index['metadata_files'])
    (attempt_root / 'no-llm/result.json').write_text('{}')
    with dashboard(archived) as get:
        rows = embedded_gpe_rows(get('/patches', (), subject='pkg/case')[0], get)
    synthesis, = [row for row in rows if row['evidence_stage'] == 'synthesis']
    assert synthesis['synthesis_status'] == status and not synthesis.get('collection_error')
    assert synthesis['candidate_role'] == ('none' if no_candidate else 'selected')
    assert all(not row.get('verified') for row in rows)


def test_gpe_projection_has_no_private_checkout_import_and_invalidates_missing_reference(tmp_path, monkeypatch):
    import builtins
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'benchmarks/scripts'))
    root = tmp_path / 'attempt-A'
    receipt = saved_gpe_attempt(root)
    source = root / 'llm/result.json'
    saved = source.read_bytes()
    source.unlink()
    real_import = builtins.__import__
    def guarded(name, *args, **kwargs):
        assert not name.startswith(('taosc_llm', 'pi_sdk', 'anthropic', 'openai'))
        return real_import(name, *args, **kwargs)
    monkeypatch.setattr(builtins, '__import__', guarded)
    monitor = import_module('experiment_monitor').Monitor(root, ())
    first = monitor.wait_snapshot().rows[0].gpe['named_arms']
    assert first['llm']['verified'] is False and first['llm']['collection_error']
    source.write_bytes(saved)
    second = monitor.wait_snapshot().rows[0].gpe['named_arms']
    assert second['llm']['candidate_role'] == second['no-llm']['candidate_role'] == 'selected'


def test_gpe_patch_rates_use_observed_targets_and_comparable_controls(tmp_path, dashboard):
    root = tmp_path / 'saved-rates'
    publication = saved_gpe_publication()
    publication.update(site={'address': 4096}, destination=0, coverage='partial')
    template = publication['report']['rows'][0]
    rows = [template,
            dict(template, id='changed', regression=True, fired=True),
            dict(template, id='no-vector', regression=None, hits=None),
            dict(template, id='new-crash', regression=None, outcome='target'),
            dict(template, id='removed', scope='target', outcome='normal', fired=True, regression=None),
            dict(template, id='different-crash', scope='target', outcome='other-crash', regression=None),
            dict(template, id='remaining', scope='target', outcome='target', regression=None),
            dict(template, id='gap', scope='target', outcome=None, hits=None, regression=None),
            dict(template, id='fn', scope='target', domain='function', regression=None, fired=True)]
    publication['report']['rows'] = rows
    publication['summary']['total'] = len(rows)
    domains = publication['summary']['domains']
    domains['system'].update(total=8, known_outcomes=7, unknown_outcomes=1, target_crashes=2,
                             other_crashes=1, comparable=2, regressions=1, normal_fires=1, repairs=1, gaps=2)
    domains['function'].update(total=1, known_outcomes=1, repairs=1)
    save_gpe_json(root / 'candidate.json', publication)
    with dashboard(root) as get:
        overview, _ = get('/patches', root.name)
        assert '0x1000 → exit(128)' in overview
        assert 'data-rate="target_fixed">75.0% <small>3/4' in overview
        assert 'data-rate="target_normal">50.0% <small>2/4' in overview
        assert 'data-rate="branch_match">50.0% <small>1/2' in overview
        assert '1 target → other crash' in overview and '1 target unknown' in overview
        assert '2 controls not comparable' in overview
        system, _ = get('/patches', root.name, domain='system', _htmx=True, filter='branch_regressions')
        assert 'data-rate="target_fixed">66.7% <small>2/3' in system
        assert 'data-rate="target_normal">33.3% <small>1/3' in system
        function, _ = get('/patches', root.name, domain='function')
        assert 'data-rate="target_fixed">100.0% <small>1/1' in function
        assert 'data-rate="branch_match">N/A <small>No controls' in function
        assert 'No matching results' in get('/patches', root.name, domain='function', filter='branch_regressions')[0]
        for kind, expected in [('equal', ['system:0']), ('different', ['changed']),
                               ('normal', ['system:0', 'changed', 'no-vector', 'removed', 'fn'])]:
            cases, _ = get('/patches', root.name, subject=root.name, cases='gpe', outcome=kind)
            assert [row['id'] for row in get.export(cases)] == expected


def test_gpe_actual_case_pages_are_bounded_and_keep_historical_unavailable_fields(tmp_path, dashboard):
    root = tmp_path / 'saved-many'
    publication = saved_gpe_publication()
    original = publication['report']['rows'][0]
    publication['report']['rows'] = [{**original, 'id': f'system:{number:03}'} for number in range(103)]
    publication['summary']['total'] = 103
    for key in ('total', 'known_outcomes', 'comparable'):
        publication['summary']['domains']['system'][key] = 103
    save_gpe_json(root / 'candidate.json', publication)
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject=root.name, cases='gpe')
        assert re.findall(r'<tr><td>(system:\d+)</td>', page) == [f'system:{number:03}' for number in range(50)]
        assert [row['id'] for row in get.export(page)] == [f'system:{number:03}' for number in range(103)]
        assert 'unless saved' in page and 'Next →' in page
        page, _ = get('/patches', root.name, subject=root.name, cases='gpe', page='2')
        assert re.findall(r'<tr><td>(system:\d+)</td>', page) == ['system:100', 'system:101', 'system:102']
        assert 'Next →' not in page
        unavailable, _ = get('/patches', root.name, subject=root.name, cases='gpe', evidence='final')
        assert 'Saved case rows unavailable' in unavailable


def test_gpe_saved_comparison_preserves_arm_rows_without_claiming_budget_match(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'benchmarks/scripts'))
    baseline, _, _ = gpe_campaign_fixture(tmp_path / 'baseline', verify=True)
    candidate, _, _ = gpe_campaign_fixture(tmp_path / 'candidate', statuses={'no-llm': 'no_candidate'})
    result = import_module('experiment_compare').compare(str(baseline), str(candidate))
    assert result['matched_evidence'] == 'not_assessed' and result['cutover'] == 'not_authorized'
    left = result['saved_evidence']['baseline']['rows']
    right = result['saved_evidence']['candidate']['rows']
    assert {(row['arm'], row['evidence_stage']) for row in left} == {
        ('no-llm', 'synthesis'), ('llm', 'synthesis'), ('no-llm', 'final'), ('llm', 'final')}
    assert len(left) == 4
    assert {row['arm'] for row in right} == {'no-llm'}
    assert next(row for row in left if row['arm'] == 'llm' and row['evidence_stage'] == 'final')['verification_status'] == 'rejected'
    assert right[0]['synthesis_status'] == 'no_candidate'


def test_gpe_scope_drift_and_receipt_identity_mismatch_never_show_paired_delta(tmp_path, dashboard):
    root, attempt_root, receipt = gpe_campaign_fixture(tmp_path, paired=True)
    paired_path = attempt_root / receipt['paired_result']['path']
    paired = json.loads(paired_path.read_text())
    drifted = paired['arms']['llm']['candidate']
    drifted['scope_digest'] = drifted['report']['scope_digest'] = 'different-scope'
    receipt['paired_result'] = save_gpe_json(paired_path, paired)
    save_gpe_json(attempt_root / 'attempt.json', receipt)
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        assert 'No matched comparison' in page
        assert all(not row['matched'] for row in embedded_gpe_rows(page, get))
        receipt['attempt_id'] = 'different-attempt'
        save_gpe_json(attempt_root / 'attempt.json', receipt)
        changed, _ = get('/patches', root.name, subject='pkg/case')
        assert 'attempt identity mismatch' in changed
        assert 'data-field="Candidate">' not in changed


def test_gpe_watch_cli_reports_both_actual_final_verdicts_and_failed_stage(tmp_path):
    root, _, _ = gpe_campaign_fixture(tmp_path, verify=True)
    state = json.loads((root / 'state.json').read_text())
    state['subjects']['pkg/case']['gpe-no-llm']['status'] = 'failed'
    state['subjects']['pkg/case']['gpe-no-llm']['error'] = 'bounded fixture failure'
    save_gpe_json(root / 'state.json', state)
    script = Path(__file__).resolve().parents[1] / 'benchmarks/scripts/experiment.py'
    result = subprocess.run([sys.executable, str(script), 'watch', str(root)], check=True,
                            capture_output=True, text=True, timeout=3, cwd=tmp_path)
    assert 'GPE pkg/case / no-llm' in result.stdout and 'GPE pkg/case / llm' in result.stdout
    assert 'Verification: not_rejected' in result.stdout and 'Verification: rejected' in result.stdout
    assert 'bounded fixture failure' in result.stdout and 'Held-out:' in result.stdout


def test_gpe_poll_reads_only_changed_pinned_metadata_not_unrelated_campaign_ticks(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / 'benchmarks/scripts'))
    root, attempt_root, _ = gpe_campaign_fixture(tmp_path)
    source = attempt_root / 'llm/result.json'
    monitor = import_module('experiment_monitor').Monitor(root, ())
    first = monitor.wait_snapshot().rows[0].gpe['named_arms']
    assert first['llm']['candidate_role'] == 'selected'
    state = json.loads((root / 'state.json').read_text())
    state['updated'] = 2
    state['subjects']['pkg/case']['gpe-llm']['status'] = 'failed'
    save_gpe_json(root / 'state.json', state)
    second = monitor.wait_snapshot().rows[0].gpe['named_arms']
    assert second['no-llm']['saved_metadata'] is first['no-llm']['saved_metadata']
    source.write_text('{}')
    changed = monitor.wait_snapshot().rows[0].gpe['named_arms']
    assert changed['llm']['verified'] is False and 'checksum mismatch' in changed['llm']['collection_error']
    assert changed['no-llm']['saved_metadata'] is first['no-llm']['saved_metadata']
    assert changed['no-llm']['source_stage'] == 'gpe-no-llm'
    assert changed['no-llm']['scheduler_status'] == 'ok'
    assert changed['llm']['source_stage'] == 'gpe-llm'
    assert changed['llm']['scheduler_status'] == 'failed'


def test_gpe_campaign_snapshot_checksum_pins_history_across_named_resume(tmp_path, dashboard):
    root, attempt_root, receipt = gpe_campaign_fixture(tmp_path)
    snapshot_root = root / 'receipts'
    snapshot = deepcopy(receipt)
    for arm in snapshot['arms'].values():
        for key in ('result', 'publication'):
            arm[key]['path'] = os.path.relpath(attempt_root / arm[key]['path'], snapshot_root)
    pin = save_gpe_json(snapshot_root / 'pkg_case.json', snapshot)
    state = json.loads((root / 'state.json').read_text())
    for cell in state['subjects']['pkg/case'].values():
        cell.update(attempt_receipt='receipts/pkg_case.json', attempt_receipt_sha256=pin['sha256'])
    save_gpe_json(root / 'state.json', state)
    with dashboard(root) as get:
        original = embedded_gpe_rows(get('/patches', root.name, subject='pkg/case')[0], get)
        receipt['arms'] = {'llm': {'status': 'error', 'reason': 'later resume failed'}}
        save_gpe_json(attempt_root / 'attempt.json', receipt)
        retained = embedded_gpe_rows(get('/patches', root.name, subject='pkg/case')[0], get)
        assert [(row['arm'], row['candidate_id']) for row in retained] == [
            (row['arm'], row['candidate_id']) for row in original]
        snapshot['arms']['llm']['status'] = 'error'
        save_gpe_json(snapshot_root / 'pkg_case.json', snapshot)
        mismatch, _ = get('/patches', root.name, subject='pkg/case')
        assert 'pinned metadata checksum mismatch' in mismatch and 'data-field="Candidate">' not in mismatch


def test_explicit_closed_receipt_uses_its_pinned_final_summary_only(tmp_path, dashboard):
    _, attempt_root, receipt = gpe_campaign_fixture(tmp_path, verify=True)
    summary_path = attempt_root / 'verification/verify-1/summary.json'
    receipt['verification_summary'] = {'path': 'verification/verify-1/summary.json',
                                       'sha256': hashlib.sha256(summary_path.read_bytes()).hexdigest()}
    # A stale incidental arm locator must not replace the named summary's FINAL.
    receipt['arms']['llm']['verification'] = {'path': 'unrelated/gpe-final.json', 'sha256': '0' * 64}
    save_gpe_json(attempt_root / 'attempt.json', receipt)
    with dashboard(attempt_root) as get:
        rows = embedded_gpe_rows(get('/patches', attempt_root.name, subject=attempt_root.name)[0], get)
        finals = {row['arm']: row for row in rows if row['evidence_stage'] == 'final'}
        assert finals['llm']['verification_status'] == 'rejected' and finals['no-llm']['verified'] is True
        summary_path.write_text('{}')
        broken = embedded_gpe_rows(get('/patches', attempt_root.name, subject=attempt_root.name)[0], get)
        assert all(row['verified'] is False for row in broken if row['evidence_stage'] == 'final')
        assert all('checksum mismatch' in row['collection_error'] for row in broken if row['evidence_stage'] == 'final')


def test_historical_gpe_rowless_summary_keeps_saved_arm_verdicts_without_following_mutable_outputs(tmp_path, dashboard):
    root = tmp_path / 'historical'
    saved = {'format': 'gpe-verification-summary-v1', 'mode': 'independent', 'arms': {
        'no-llm': {'verdict': 'not_rejected', 'output': '/unavailable/old/no-llm'},
        'llm': {'verdict': 'rejected', 'output': '/unavailable/old/llm'}}}
    save_gpe_json(root / 'summary.json', saved)
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject=root.name)
        rows = embedded_gpe_rows(page, get)
        assert {row['arm']: row['recorded_verdict'] for row in rows} == {
            'no-llm': 'not_rejected', 'llm': 'rejected'}
        assert all(row['identity_status'] == 'historical-unpinned' and row['verified'] is False for row in rows)
        assert all(row['saved_metadata'] == saved['arms'][row['arm']] for row in rows)
        assert 'Saved case rows unavailable' in page and 'Historical recorded verdict' in page


@pytest.mark.parametrize('failure', ['missing', 'running', 'running-unplanned', 'malformed', 'checksum', 'wrong-arms'])
@pytest.mark.parametrize('names', [('no-llm',), ('no-llm', 'llm')])
def test_gpe_unavailable_final_preserves_same_attempt_synthesis(tmp_path, dashboard, failure, names):
    root, attempt_root, receipt = gpe_campaign_fixture(tmp_path, statuses=dict.fromkeys(names, 'evaluated'), verify=True)
    summary = attempt_root / 'verification/verify-1/summary.json'
    state = json.loads((root / 'state.json').read_text())
    cell = state['subjects']['pkg/case']['gpe-verify']
    running = failure.startswith('running')
    if len(names) > 1 or failure == 'running-unplanned':
        cell['attempt_receipt'] = os.path.relpath(attempt_root / 'attempt.json', root)
    if failure in ('missing', 'running', 'running-unplanned'):
        summary.unlink()
        if failure == 'running-unplanned':
            del cell['verification_summary']
    elif failure == 'malformed':
        summary.write_text('{')
    elif failure == 'checksum':
        cell['verification_summary_sha256'] = '0' * 64
    else:
        saved = json.loads(summary.read_text())
        saved['arms'] = {'llm' if names == ('no-llm',) else 'no-llm': next(iter(saved['arms'].values()))}
        save_gpe_json(summary, saved)
    cell['status'] = 'running' if running else 'failed'
    if running:
        state.update(status='running', pid=os.getpid())
    save_gpe_json(root / 'state.json', state)
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        rows = get.export(page)
        assert {row['arm'] for row in rows} == set(names)
        synthesis = [row for row in rows if row['evidence_stage'] == 'synthesis']
        assert len(synthesis) == len(names)
        assert all(row['candidate_role'] == 'selected' and row['candidate_id'] == 'candidate-1' for row in synthesis)
        finals = [row for row in rows if row['evidence_stage'] == 'final']
        assert len(finals) == len(names) and all(not row['verified'] for row in finals)
        assert all(bool(row['collection_error']) == (not running) for row in finals)
        cases, _ = get('/patches', root.name, subject='pkg/case', cases='no-llm', evidence='synthesis')
        assert 'system:0' in cases
        if running:
            assert 'every 2s' in page
        text = import_module('experiment_monitor')._text(import_module('experiment_monitor').Monitor(root, ()).wait_snapshot())
        assert 'Candidate: candidate-1' in text and '/ synthesis:' in text and '/ final:' in text


def test_gpe_all_skipped_detail_is_not_a_legacy_comparison(tmp_path, dashboard):
    root = campaign(tmp_path, 'skipped', 1, {'pkg/case': {
        'gpe-no-llm': {'status': 'skipped'}, 'gpe-verify': {'status': 'skipped'}}}, workflow='gpe')
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        assert 'data-field="Synthesis"><b>skipped</b>' in page and 'No matched comparison' in page
        assert 'Independent runs may cover' not in page
        assert all(not row.get('verified') for row in get.export(page))


def test_gpe_htmx_exports_pin_full_rows_without_polling_case_payloads(tmp_path, dashboard):
    root = tmp_path / 'saved-many'
    publication = saved_gpe_publication()
    original = publication['report']['rows'][0]
    publication['report']['rows'] = [{**original, 'id': f'system:{number:03}',
                                    'reason': 'case-only-payload-' + 'x' * 200} for number in range(103)]
    publication['summary']['total'] = 103
    for key in ('total', 'known_outcomes', 'comparable'):
        publication['summary']['domains']['system'][key] = 103
    source = root / 'candidate.json'
    save_gpe_json(source, publication)
    with dashboard(root) as get:
        initial, _ = get('/patches', root.name)
        assert '"allowScriptTags":false' in initial
        old_rows = get.export(initial)
        for params in ({}, {'filter': 'gpe_candidate'}, {'q': 'saved'}):
            fragment, _ = get('/patches', root.name, _htmx=True, **params)
            assert '<script' not in fragment and 'case-only-payload' not in fragment
            assert 'saved_metadata' not in fragment and 'gpe_case_rows' not in fragment
            assert get.export(fragment) == old_rows
        cases, _ = get('/patches', root.name, _htmx=True, subject=root.name, cases='gpe', outcome='normal')
        assert '<script' not in cases
        full = get.export(cases)
        assert len(full) == 103 and full[-1]['id'] == 'system:102'
        assert len(re.findall(r'<tr><td>system:', cases)) == 50
        tsv = get.export(initial, as_json=False)
        assert 'saved_metadata' in tsv and 'case-only-payload' in tsv
        publication['status'] = 'invalid-later-publication'
        save_gpe_json(source, publication)
        changed, _ = get('/patches', root.name, _htmx=True)
        assert get.export(initial) == old_rows
        assert get.export(changed) != old_rows
        assert get.export(cases) == full


def test_full_export_defers_details_and_preserves_downloaded_snapshot(tmp_path, monkeypatch):
    projection = import_module('binradar.gpe_collection')
    publication = saved_gpe_publication()
    path = tmp_path / 'candidate.json'
    raw = json.dumps(publication).encode()
    path.write_bytes(raw)
    row = projection.project_gpe(publication, details=False)
    row.update(saved_file=str(path), saved_sha256=hashlib.sha256(raw).hexdigest())
    exports = import_module('experiment_web')._Exports()
    reads = []
    original_read = Path.read_bytes
    def read(source):
        reads.append(source)
        return original_read(source)
    monkeypatch.setattr(Path, 'read_bytes', read)
    link = exports.pin([(row, {'subject': 'fixture'})])
    token, = parse_qs(urlsplit(link).query)['snapshot']
    assert not reads and row['gpe_case_rows'] is None
    first = json.loads(exports.render(token, as_json=True))
    assert first[0]['gpe_case_rows'][0]['outcome'] == 'normal'
    assert first[0]['saved_metadata']['report']['rows'] == publication['report']['rows']
    assert reads == [path]
    path.unlink()
    assert json.loads(exports.render(token, as_json=True)) == first
    assert reads == [path]
    assert row['gpe_case_rows'] is None


@pytest.mark.parametrize('missing', [False, True])
def test_full_export_refuses_changed_metadata_before_first_download(tmp_path, missing):
    projection = import_module('binradar.gpe_collection')
    publication = saved_gpe_publication()
    path = tmp_path / 'candidate.json'
    raw = json.dumps(publication).encode()
    path.write_bytes(raw)
    row = projection.project_gpe(publication, details=False)
    row.update(saved_file=str(path), saved_sha256=hashlib.sha256(raw).hexdigest())
    exports = import_module('experiment_web')._Exports()
    token, = parse_qs(urlsplit(exports.pin([(row, {'subject': 'fixture'})])).query)['snapshot']
    if missing:
        path.unlink()
    else:
        path.write_bytes(raw + b'\n')
    with pytest.raises((OSError, ValueError)):
        exports.render(token, as_json=True)


def test_gpe_sibling_stage_error_remains_visible_with_correct_arm_logs(tmp_path, dashboard):
    root, _, _ = gpe_campaign_fixture(tmp_path)
    state = json.loads((root / 'state.json').read_text())
    state['subjects']['pkg/case']['gpe-llm'].update(
        status='failed', attempt_receipt='receipts/missing-llm.json')
    save_gpe_json(root / 'state.json', state)
    with dashboard(root) as get:
        overview, _ = get('/patches', root.name)
        assert 'missing-llm.json' in overview
        page, _ = get('/patches', root.name, subject='pkg/case')
        assert 'GPE NO-LLM' in page and 'GPE LLM' in page
        assert 'stage=gpe-no-llm' in page and 'stage=gpe-llm' in page
        rows = get.export(page)
        arms = {row['arm']: row for row in rows}
        assert arms['no-llm']['candidate_role'] == 'selected'
        assert 'missing-llm.json' in arms['llm']['collection_error']
        assert not arms['llm']['verified']


def test_gpe_verify_revalidates_withdrawn_live_synthesis_beside_immutable_final(tmp_path, dashboard):
    root, attempt_root, receipt = gpe_campaign_fixture(tmp_path, verify=True)
    withdrawn = save_gpe_json(attempt_root / 'no-llm/withdrawn.json', saved_gpe_subject('no_candidate'))
    withdrawn['path'] = 'no-llm/withdrawn.json'
    receipt['arms']['no-llm'] = {'status': 'no_candidate', 'result': withdrawn}
    save_gpe_json(attempt_root / 'attempt.json', receipt)
    with dashboard(root) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        finals = {row['arm']: row for row in get.export(page) if row['evidence_stage'] == 'final'}
        assert not finals['no-llm']['verified']
        assert finals['no-llm']['candidate_id'] is None
        assert 'withdrawn' in finals['no-llm']['collection_error']
        assert finals['llm']['verified'] and finals['llm']['verification_status'] == 'rejected'


def test_gpe_case_details_are_loaded_only_for_inspection_or_full_export(tmp_path, dashboard):
    root, _, _ = gpe_campaign_fixture(tmp_path)
    monitor = import_module('experiment_monitor').Monitor(root, ())
    summaries = monitor.wait_snapshot().rows[0].gpe['named_arms'].values()
    assert all(row['gpe_case_rows'] is None for row in summaries)
    assert all('case_details' not in row['saved_metadata'].get('candidate', {}) for row in summaries)
    with dashboard(root) as get:
        overview, _ = get('/patches', root.name)
        rows = get.export(overview)
        assert all(row['gpe_case_details_available'] for row in rows)
        assert all(row.get('gpe_case_details') is not None for row in rows)
        assert all(row['gpe_case_rows'][0].get('original') is not None for row in rows)
        detail, _ = get('/patches', root.name, subject='pkg/case')
        assert 'Inspect cases' in detail
        cases, _ = get('/patches', root.name, subject='pkg/case', cases='llm')
        inspected, = get.export(cases)
        assert inspected['original'] == {'classification': 'normal'}
        assert inspected['neutral'] == {'alignment': 'normal', 'outcome': 'normal'}
        after, _ = get('/patches', root.name)
        assert all(row.get('gpe_case_details') is not None for row in get.export(after))


def test_gpe_concurrent_snapshots_never_read_projection_metadata_in_callers(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    root, attempt_root, _ = gpe_campaign_fixture(tmp_path)
    monitor = import_module('experiment_monitor').Monitor(root, ())
    original = Path.read_bytes

    def only_worker(path):
        assert not path.is_relative_to(attempt_root), 'snapshot performed synchronous projection I/O'
        return original(path)

    monkeypatch.setattr(Path, 'read_bytes', only_worker)
    with ThreadPoolExecutor(max_workers=8) as executor:
        frames = list(executor.map(lambda _: monitor.snapshot(), range(16)))
    assert any(frame.rows[0].gpe['loading'] for frame in frames)
    ready = monitor.wait_snapshot()
    assert set(ready.rows[0].gpe['named_arms']) == {'no-llm', 'llm'}
    assert not ready.rows[0].gpe['loading']
    assert len(monitor.cache._summaries) <= monitor.cache._SUMMARY_LIMIT
    assert len(monitor.cache._details) <= monitor.cache._DETAIL_LIMIT


def test_gpe_cli_snapshot_finishes_with_more_rows_than_summary_cache(tmp_path):
    root, _, _ = gpe_campaign_fixture(tmp_path)
    state = json.loads((root / 'state.json').read_text())
    jobs = state['subjects']['pkg/case']
    names = [f'fixture/{number}' for number in range(7)]
    state['subjects'] = {name: deepcopy(jobs) for name in names}
    manifest = json.loads((root / 'manifest.json').read_text())
    manifest['subjects'] = names
    save_gpe_json(root / 'manifest.json', manifest)
    save_gpe_json(root / 'state.json', state)
    monitor = import_module('experiment_monitor').Monitor(root, ())
    monitor.cache._SUMMARY_LIMIT = 2
    frame = monitor.wait_snapshot()
    assert [row.subject for row in frame.rows] == names
    assert all(set(row.gpe['named_arms']) == {'no-llm', 'llm'} for row in frame.rows)
    assert all(arm['candidate_role'] == 'selected' for row in frame.rows
               for arm in row.gpe['named_arms'].values())
    assert len(monitor.cache._summaries) <= 2


@pytest.mark.parametrize('input_mode', ['live', 'frozen', 'collection'])
def test_gpe_watch_pty_keeps_outcomes_above_failure_and_running_phase(tmp_path, input_mode):
    import fcntl
    import pty
    import struct
    import termios

    output = tmp_path / 'screen.json'
    source = Path(__file__).resolve().parents[1] / 'benchmarks/scripts'
    script = r'''
import curses, json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from experiment_monitor import _Cell, _Row, _Snapshot
from experiment_watch import _View, _draw

def surface(screen):
    mode = sys.argv[3]
    saved = {'named_arms': {'no-llm': {'synthesis_status': 'evaluated'},
                            'llm': {'synthesis_status': 'partial'}}}
    stages = ('gpe-no-llm', 'gpe-llm')
    cells = [_Cell('failed', None, None, None, None), _Cell('running', 'LLM', 1, None, None)]
    if mode == 'frozen':
        for arm in saved['named_arms'].values():
            arm.update(input_mode='frozen', budget_scope='frozen-consumer',
                frozen_view={'path': '/not-opened/frozen-view.json', 'sha256': 'a' * 64},
                frozen_inputs={'cutoff_ms': 900, 'offered_count': 3, 'excluded_count': 2, 'source': 'saved-source'},
                system_scope={'total': 1, 'excluded': 0, 'gaps': 2}, function_scope={'total': 4},
                timing={'consumer_elapsed_seconds': 5, 'provider_slot_wait_seconds': 1})
    elif mode == 'collection':
        saved = {'input_mode': 'collection', 'collection_status': 'failed',
                 'collection_receipt': '/not-opened/frozen-corpus.json',
                 'frozen_corpus': {'retained_counts': {'normal': 2, 'target_crash': 1}}}
        stages = ('taosc-init', 'br-gen-con')
        cells = [_Cell('ok', None, None, None, None), _Cell('failed', None, None, None, None)]
    row = _Row('fixture', cells, ['fixture failed'], mode != 'collection', None, None, saved)
    frame = _Snapshot(Path('/tmp/logs/experiment-taosc-llm/fixture'),
        stages, [row], 'FAILED' if mode == 'collection' else 'RUNNING', '0:00:01', mode == 'collection', 0, 1, 0)
    view = _View()
    view.update(frame)
    _draw(screen, frame, view, {})
    height, _ = screen.getmaxyx()
    Path(sys.argv[2]).write_text(json.dumps([screen.instr(height-4, 0).decode().strip(),
                                           screen.instr(height-3, 0).decode().strip(),
                                           screen.instr(height-2, 0).decode().strip()]))
curses.wrapper(surface)
'''
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 380 if input_mode == 'frozen' else 140, 0, 0))
        completed = subprocess.run([sys.executable, '-c', script, str(source), str(output), input_mode],
                                   stdin=slave, stdout=slave, stderr=slave,
                                   env={**os.environ, 'TERM': 'xterm'}, timeout=3)
        assert completed.returncode == 0
    finally:
        os.close(slave)
        os.close(master)
    heading, outcomes, diagnostics = json.loads(output.read_text())
    assert outcomes.startswith('GPE ') and 'fixture failed' in diagnostics
    if input_mode == 'collection':
        assert 'collection failed' in outcomes and 'stage status only' in outcomes
        assert "'normal': 2" in outcomes and 'LLM' not in diagnostics
    else:
        assert 'no-llm: saved evaluated' in outcomes and 'llm: saved partial' in outcomes
        assert 'LLM' in diagnostics
        if input_mode == 'frozen':
            assert 'cut_ms=900 offered=3 excluded=2 source=saved-source' in heading
            assert outcomes.count('SYSTEM=1 excluded=0 FUNCTION=4 gaps=2 elapsed=5 slot_wait=1') == 2


def frozen_reporting_fixture(base, *, statuses=None):
    root, attempt, receipt = gpe_campaign_fixture(base, statuses=statuses)
    source = base / 'pkg/case/source-inputs'
    summary = {'input_mode': 'frozen', 'source': str(source), 'source_binding': 'a' * 64,
               'view_id': 'b' * 64, 'input_digest': 'c' * 64,
               'time_basis': 'minimizer-result-ms-v1', 'cutoff_ms': 900,
               'offered_count': 3, 'excluded_count': 2,
               'label_counts': {'target_crash': 1, 'normal': 2, 'other_crash': 0},
               'source_cost': {'elapsed_seconds': 7200}, 'parent_complete': False,
               'diagnostics': ['partial source']}
    inventory = save_gpe_json(attempt / 'frozen-view.rows.json', {'rows': [{'id': 0}]})
    view = {'format': 'gpe-frozen-view-v1', 'source': os.path.relpath(source, attempt),
            'concrete_run': os.path.relpath(source / 'out/br-gen-con', attempt),
            'inventory': inventory, 'view_id': summary['view_id'], 'input_digest': summary['input_digest']}
    reference = save_gpe_json(attempt / 'frozen-view.json', view)
    reference.update(view_id=summary['view_id'], input_digest=summary['input_digest'])
    fields = {'input_mode': 'frozen', 'budget_scope': 'frozen-consumer',
              'frozen_inputs': summary, 'frozen_view': reference,
              'input_supply': {'closed': True, 'offered_count': 3},
              'input_scope': {'system': {'states': {'usable': 1, 'unavailable': 2}, 'in_flight': 0},
                              'function': {'usable': 4}},
              'timing': {'consumer_elapsed_seconds': 2, 'provider_slot_wait_seconds': 1}}
    receipt.update(fields)
    for name, info in receipt['arms'].items():
        if not info.get('result'):
            continue
        path = attempt / info['result']['path']
        saved = json.loads(path.read_text())
        saved.update(fields)
        # References are relative to each metadata owner, not the attempt.
        saved['frozen_view'] = {**reference, 'path': '../frozen-view.json'}
        pin = save_gpe_json(path, saved)
        info['result']['sha256'] = pin['sha256']
        if info.get('publication'):
            info['publication']['sha256'] = pin['sha256']
    save_gpe_json(attempt / 'attempt.json', receipt)
    manifest = json.loads((root / 'manifest.json').read_text())
    manifest.update(input_mode='frozen', budget_scope='frozen-consumer')
    save_gpe_json(root / 'manifest.json', manifest)
    return root, attempt, source, summary


@pytest.mark.parametrize('times,expected', [
    ((0, 480), ['+0:00:00.000', '+0:00:00.480', '+0:00:00.480']),
    ((700, 215), ['+0:00:00.700'] * 3),
    ((10, None), ['+0:00:00.010', 'N/A', 'N/A']),
    ((100, True), ['+0:00:00.100', 'N/A', 'N/A']),
    ((900, 901), ['+0:00:00.900', 'N/A', 'N/A']),
])
def test_frozen_epoch_times_use_exact_system_members(tmp_path, dashboard, times, expected):
    root, attempt, source, summary = frozen_reporting_fixture(tmp_path, statuses={'no-llm': 'evaluated'})
    arm = attempt / 'no-llm'
    save_epoch_history(arm)
    # This early checkpoint was replaced before the end of the epoch.
    journal = sqlite3.connect(arm / 'coordinator.sqlite3')
    with journal:
        journal.execute("UPDATE epochs SET archive=? WHERE id='older'", (json.dumps(
            {'epoch_id': 'older', 'incumbent': 'candidate-1'}),))
    journal.close()
    pool = arm / 'runs/current/pool'
    pool.mkdir()
    db = sqlite3.connect(pool / 'pool.sqlite3')
    binding = {k: summary[k] for k in ('view_id', 'input_digest', 'time_basis', 'cutoff_ms')}
    identity = {'generation_id': 'generation-1', 'context': 'context-1', 'frozen_inputs': binding}
    with db:
        db.executescript('''
            CREATE TABLE pool_info(id INTEGER PRIMARY KEY, identity_json TEXT, invalid_reason TEXT);
            CREATE TABLE epoch_members(epoch_id TEXT, case_id TEXT);
            CREATE TABLE cases(case_id TEXT PRIMARY KEY, domain TEXT, original_json TEXT);
        ''')
        db.execute('INSERT INTO pool_info VALUES (1,?,NULL)', (json.dumps(identity),))
        # system:1 is offered, not warmed. The other two finish out of ID order.
        for case, ms in [('system:2', times[0]), ('system:0', times[1]), ('system:1', 899), ('function:9', 900)]:
            db.execute('INSERT INTO cases VALUES (?,?,?)', (case, case.partition(':')[0].upper(),
                json.dumps({'producer_row': {'original': {'time': ms}}})))
        for epoch, cases in [('older', ['system:2']), ('middle', ['system:0', 'system:2']),
                             ('epoch-1', ['system:0', 'system:2', 'function:9'])]:
            db.executemany('INSERT INTO epoch_members VALUES (?,?)', [(epoch, case) for case in cases])
    try:
        with dashboard(root) as get:
            overview, _ = get('/patches', root.name)
            assert '#1 · +0:00:01.000' in overview and 'Sealed +0:00:00.125' in overview
            assert 'Live ≥ ' + expected[0] in overview
            row, = get.export(overview)
            assert row['first_pick_live_lower_bound_ms'] == times[0]
            assert row['last_incumbent_replacement_elapsed_ms'] == 6875
            assert row['last_improvement_time_basis'] == 'last-recorded-within-scope-incumbent-replacement'
            assert row['additional_host_reports_after_first_pick'] is None
            page, _ = get('/patches', root.name, subject='pkg/case')
            assert re.findall(r'class="epoch-source">([^<]+)', page) == expected
            assert re.findall(r'class="epoch-seal">([^<]+)', page) == ['+0:00:00.125', '+0:00:03.125', '+0:00:06.125']
            assert not source.exists()
            with db:
                binding['view_id'] = 'different'
                db.execute('UPDATE pool_info SET identity_json=?', (json.dumps(identity),))
            changed, _ = get('/patches', root.name, subject='pkg/case', _htmx=True)
            assert re.findall(r'class="epoch-source">([^<]+)', changed) == ['N/A'] * 3
            assert 'system:&lt;42&gt;' in changed and '+0:00:06.125' in changed
            updated, _ = get('/patches', root.name)
            assert 'Live N/A' in updated and '#1 · +0:00:01.000' in updated
    finally:
        db.close()


@pytest.mark.parametrize('combined', [False, True])
def test_frozen_local_combined_monitor_web_and_exports_never_open_corpus(tmp_path, dashboard, combined):
    base = tmp_path / 'benchmarks'
    root, attempt, source, summary = frozen_reporting_fixture(
        base / 'arvo' if combined else base,
        statuses={'no-llm': 'evaluated', 'llm': 'infrastructure_error'})
    if combined:
        local = root
        state = json.loads((local / 'state.json').read_text())
        cells = state['subjects']['pkg/case']
        for cell in cells.values():
            cell['attempt_receipt'] = os.path.relpath(attempt / 'attempt.json', base / 'logs/experiment-taosc-llm/joint')
        root = campaign(base, 'joint', 2, {'arvo/pkg/case': cells}, workflow='gpe', cohorts=['arvo'])
    assert not source.exists()  # A refresh must work without touching even source metadata.
    data = import_module('experiment_patch_data')
    projected, dependencies = data.read_stage(root, 'arvo/pkg/case' if combined else 'pkg/case', 'gpe-no-llm', '')
    assert 'error' not in projected
    assert attempt / 'frozen-view.json' not in dependencies
    assert attempt / 'frozen-view.rows.json' not in dependencies
    monitor_module = import_module('experiment_monitor')
    monitor = monitor_module.Monitor(root, ())
    frame = monitor.wait_snapshot()
    text = monitor_module._text(frame)
    assert 'Requested cut ms: 900' in text and 'Offered SYSTEM: 3' in text
    assert 'FUNCTION scope' in text and 'Input scope' in text and 'partial source' in text
    assert monitor.wait_snapshot().rows[0].gpe['named_arms']['llm']['synthesis_status'] == 'infrastructure_error'
    with dashboard(root) as get:
        subject = 'arvo/pkg/case' if combined else 'pkg/case'
        progress, _ = get('/', root.name)
        assert f'>{subject}</a>' in progress and 'Requested cut ms' not in progress
        page, _ = get('/patches', root.name, subject=subject)
        assert 'Requested cut ms' in page and 'frozen-consumer' in page
        assert 'Offered SYSTEM' in page and 'FUNCTION scope' in page and 'No matched comparison' in page
        rows = get.export(page)
        assert {row['arm'] for row in rows} == {'no-llm', 'llm'}
        assert all(row['frozen_inputs'] == summary and not row['matched'] and not row['verified'] for row in rows)
        assert all(row['input_scope']['function']['usable'] == 4 for row in rows)
        assert 'frozen_inputs' in get.export(page, as_json=False)


@pytest.mark.parametrize('status', ['ok', 'failed'])
def test_collection_only_ui_and_export_are_stage_status_not_candidate_parser(tmp_path, dashboard, monkeypatch, status):
    source = tmp_path / 'pkg/case/work-collect'
    receipt = {'format': 'gpe-frozen-corpus-v1', 'subject': 'pkg/case',
               'status': 'completed' if status == 'ok' else 'failed', 'parent_complete': status == 'ok',
               'limits': {'collect_timeout_requested': 7200, 'collect_timeout_effective': 30},
               'retained_counts': {'normal': 2, 'target_crash': 1}, 'elapsed_seconds': 31,
               'terminal_reason': 'done' if status == 'ok' else 'cancelled'}
    reference = save_gpe_json(source / 'frozen-corpus.json', receipt)
    root = campaign(tmp_path, 'collect', 1, {'pkg/case': {
        'taosc-init': {'status': 'ok'}, 'br-gen-con': {'status': status,
            'collection_receipt': os.path.relpath(source / 'frozen-corpus.json', tmp_path / 'logs/experiment-taosc-llm/collect'),
            'collection_receipt_sha256': reference['sha256'], 'frozen_corpus': receipt}}},
        workflow='gpe', collect_only=True, input_mode='collection')
    projector = import_module('binradar.gpe_collection')
    monkeypatch.setattr(projector, 'project_saved', lambda *a, **kw: pytest.fail('collection entered candidate parser'))
    module = import_module('experiment_monitor')
    monitor = module.Monitor(root, ())
    frame = monitor.wait_snapshot()
    assert frame.stages == ('taosc-init', 'br-gen-con')
    assert 'stage status only; no synthesis or FINAL' in module._text(frame)
    with dashboard(root) as get:
        progress, _ = get('/', root.name)
        assert 'GEN' in progress and '>pkg/case</a>' in progress and 'retained_counts' not in progress
        page, _ = get('/patches', root.name, subject='pkg/case')
        assert 'retained_counts' in page
        assert 'Source collection stage status only' in page and 'Inspect cases' not in page
        assert 'Synthesis support' not in page
        row, = get.export(page)
        assert row['input_mode'] == 'collection' and row['evidence_stage'] == 'collection'
        assert row['frozen_corpus']['retained_counts']['normal'] == 2
        assert not row.get('candidate_id') and not row.get('verified') and not row.get('final_observed')


@pytest.mark.parametrize('status', ['skipped', 'failed'])
def test_collection_archive_records_absent_workdir_explicitly(tmp_path, status):
    from types import SimpleNamespace
    root = campaign(tmp_path, 'absent-collection', 1, {'pkg/case': {
        'taosc-init': {'status': status}, 'br-gen-con': {'status': status}}},
        workflow='gpe', collect_only=True, input_mode='collection')
    manifest = json.loads((root / 'manifest.json').read_text())
    view = SimpleNamespace(monitors={'collection': SimpleNamespace(campaign=root, manifest=manifest)},
                           sources={})
    index, trees = import_module('experiment_archive')._inventory(tmp_path, view, '')
    assert index['missing'] == ['pkg/case/work-absent-collection']
    assert not trees


def test_collection_archive_retains_adjacent_source_pin_without_consumer_view(tmp_path):
    from types import SimpleNamespace
    root = campaign(tmp_path, 'pinned-collection', 1, {'pkg/case': {
        'taosc-init': {'status': 'ok'}, 'br-gen-con': {'status': 'ok'}}},
        workflow='gpe', collect_only=True, input_mode='collection')
    manifest = json.loads((root / 'manifest.json').read_text())
    source = tmp_path / 'pkg/case' / manifest['workdir']
    source.mkdir(parents=True)
    marker = source.with_name(source.name + '.frozen-pins.json')
    marker.write_text(json.dumps({'format': 'gpe-frozen-source-pin-v1'}))
    view = SimpleNamespace(monitors={'collection': SimpleNamespace(campaign=root, manifest=manifest)},
                           sources={})
    index, trees = import_module('experiment_archive')._inventory(tmp_path, view, '')
    assert trees == {source, marker}
    assert str(marker.relative_to(tmp_path)) in index['metadata_files']
    assert not index['missing']


def test_frozen_archive_preserves_receipt_inventory_and_source_bytes_after_relocation(tmp_path, dashboard):
    root, attempt, source, summary = frozen_reporting_fixture(tmp_path)
    original = source / 'out/br-gen-con/minimized/0'
    original.parent.mkdir(parents=True)
    original.write_bytes(b'benign saved original')
    (source / 'init-context').write_text('retained init context')
    marker = source.with_name(source.name + '.frozen-pins.json')
    marker.write_text(json.dumps({'format': 'gpe-frozen-source-pin-v1'}))
    pinned = [attempt / 'attempt.json', attempt / 'frozen-view.json',
              attempt / 'frozen-view.rows.json', original, source / 'init-context', marker]
    before = {path.relative_to(tmp_path): path.read_bytes() for path in pinned}
    with dashboard(root, destructive=True) as get:
        payload = get.preserve(root.name, compression='gz')
    preserved, index = unpack(payload, tmp_path / 'extracted-frozen', 'gz')
    assert all((preserved / 'data' / relative).read_bytes() == raw for relative, raw in before.items())
    assert str(source.relative_to(tmp_path)) in index['directories']
    import shutil
    shutil.rmtree(source)
    shutil.rmtree(attempt)
    shutil.rmtree(root)
    with dashboard(preserved) as get:
        page, _ = get('/patches', root.name, subject='pkg/case')
        rows = get.export(page)
        assert len(rows) == 2 and all(not row.get('collection_error') for row in rows)
        assert all(row['frozen_inputs'] == summary for row in rows)
    copied = preserved / 'data' / (attempt / 'frozen-view.json').relative_to(tmp_path)
    receipt = json.loads(copied.read_text())
    assert (copied.parent / receipt['source'] / 'init-context').read_text() == 'retained init context'
    assert (copied.parent / receipt['inventory']['path']).is_file()
    assert all((preserved / 'data' / relative).read_bytes() == raw for relative, raw in before.items())


@pytest.mark.parametrize('collection', [False, True])
def test_watch_selected_subject_exposes_frozen_scope_or_collection_status(collection):
    monitor = import_module('experiment_monitor')
    watch = import_module('experiment_watch')
    saved = {'input_mode': 'collection', 'collection_status': 'failed',
             'frozen_corpus': {'retained_counts': {'normal': 2}}} if collection else {
        'named_arms': {'no-llm': {'synthesis_status': 'partial',
            'frozen_inputs': {'cutoff_ms': 900, 'offered_count': 3, 'excluded_count': 2, 'source': 'source-inputs'},
            'input_scope': {'system': {'states': {'usable': 1, 'unavailable': 2}}, 'function': {'usable': 4}},
            'timing': {'consumer_elapsed_seconds': 5, 'provider_slot_wait_seconds': 1}}}}
    row = monitor._Row('fixture', [monitor._Cell('failed', None, None, None, None)],
                       ['fixture failed'], False, None, None, saved)
    frame = monitor._Snapshot(Path('/tmp/logs/experiment-taosc-llm/fixture'), ('br-gen-con',),
                              [row], 'FAILED', '0:00:05', True, 0, 1, 0)
    class Screen:
        def __init__(self):
            self.lines = {}
        def getmaxyx(self):
            return 24, 1024
        def erase(self):
            self.lines.clear()
        def addstr(self, y, x, text, *attributes):
            self.lines[y] = self.lines.get(y, '') + text
        def refresh(self):
            pass
    screen = Screen()
    view = watch._View()
    view.update(frame)
    watch._draw(screen, frame, view, {})
    if collection:
        assert 'collection failed' in screen.lines[21] and 'stage status only' in screen.lines[21]
        assert "'normal': 2" in screen.lines[21]
    else:
        assert 'cut_ms=900 offered=3 excluded=2 source=source-inputs' in screen.lines[20]
        assert 'SYSTEM=1' in screen.lines[21] and 'FUNCTION=4' in screen.lines[21]
        assert 'gaps=2 elapsed=5 slot_wait=1' in screen.lines[21]
    assert 'fixture failed' in screen.lines[22]
