"""Bounded benign subprocess coverage of collection and interrupted admissions."""
from __future__ import annotations

import argparse
import asyncio
from importlib import import_module
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from test_experiment_gpe_campaign import (
    ROOT, SCRIPTS, _attempt, _campaign_fixture, _clean_environment,
    _collect_frozen_campaign_source, _install_verifier, _policy, _run_campaign, helper,
)


def test_collection_setup_subprocess_applies_typed_policy_over_conflicting_config(tmp_path):
    from binradar.binradar_utils import load_env
    config, work = tmp_path / 'config', tmp_path / 'work'
    config.mkdir(); work.mkdir()
    (config / 'inputs').mkdir()
    (config / 'inputs/benign').write_bytes(b'ordinary inert input')
    (config / 'patch-location').write_text('401000\n')
    (work / 'benign.orig').write_bytes(b'inert binary; setup must not execute it')
    (config / 'config.env').write_text(
        'BINARY=benign\nPOC_DIR=inputs\nPOC_INPUT=inputs/benign\nTEST_CMD=@@\n'
        'BINRADAR_QEMU_EXEC_TIMEOUT=91\nBINRADAR_QEMU_MEMORY_MB=512\n'
        'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP=99\nBINRADAR_FORKSERVER_CHILD_TIMEOUT=88\n'
        'QEMU_RAND_SEED=7\nBINRADAR_OBS_MAX_SLOTS=17\n'
        'BRCACHE_MAX_CAPTURE_BYTES=1024\nTAOSC_LLM_MOUNT_NAMESPACE=1\n')
    policy = _policy(config, case_timeout=2.5, memory_mb=96, concrete_child_timeout=3,
                     child_timeout=4, qemu_rand_seed='13')
    policy_path = tmp_path / 'policy.json'
    policy_path.write_text(json.dumps(policy))
    result = subprocess.run([sys.executable, str(ROOT / 'binradar-setup.py'),
        '-c', str(config), '-w', str(work), '--generate-concrete',
        '--collection-execution-policy', str(policy_path)], cwd=tmp_path,
        env={**_clean_environment(), 'PYTHONPATH': str(ROOT)}, capture_output=True,
        text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    saved = load_env(work / 'generate-concrete.env')
    assert {key: saved[key] for key in (
        'BINRADAR_QEMU_EXEC_TIMEOUT', 'BINRADAR_QEMU_MEMORY_MB',
        'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP', 'BINRADAR_FORKSERVER_CHILD_TIMEOUT',
        'QEMU_RAND_SEED')} == {
        'BINRADAR_QEMU_EXEC_TIMEOUT': '2.5', 'BINRADAR_QEMU_MEMORY_MB': '96',
        'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP': '3', 'BINRADAR_FORKSERVER_CHILD_TIMEOUT': '4',
        'QEMU_RAND_SEED': '13'}
    assert not any(key.startswith('BINRADAR_OBS_') for key in saved)
    assert 'BRCACHE_MAX_CAPTURE_BYTES' not in saved and 'TAOSC_LLM_MOUNT_NAMESPACE' not in saved
    assert (work / 'benign.orig').read_bytes() == b'inert binary; setup must not execute it'


@pytest.mark.parametrize('cohort', ['loftix', 'arvo'])
def test_collection_recipe_real_setup_retry_and_fresh_only_boundary(tmp_path, cohort):
    import shutil
    just = shutil.which('just')
    if just is None:
        pytest.skip('just is not installed')
    subject, tools = tmp_path / 'subject', tmp_path / 'tools'
    work = subject / 'init'
    work.mkdir(parents=True); tools.mkdir()
    (subject / 'Justfile').write_text(f'import "{ROOT / "benchmarks" / cohort / (cohort + ".justfile")}"\n')
    for name in ('args', 'poc', 'weakness', 'destinations', 'patch-format', 'trace/qasan.log'):
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('retained benign handoff\n')
    (work / 'patch-location').write_text('401000\n')
    (work / 'benign.orig').write_bytes(b'not executed')
    (work / 'inputs').mkdir()
    (work / 'inputs/benign').write_bytes(b'harmless')
    config = work / 'config.env'
    valid_config = ('BINARY=benign\nPOC_DIR=inputs\nPOC_INPUT=inputs/benign\nTEST_CMD=@@\n'
                    'BINRADAR_QEMU_EXEC_TIMEOUT=91\nBINRADAR_QEMU_MEMORY_MB=512\n'
                    'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP=99\n')
    config.write_text(valid_config)
    policy_path = tmp_path / 'policy.json'
    policy_path.write_text(json.dumps(_policy(work, case_timeout=2.5, memory_mb=96, concrete_child_timeout=3)))
    captured = tmp_path / 'producer.json'
    uv = tools / 'uv'
    uv.write_text(f'#!{sys.executable}\nimport json,os,sys\nfrom pathlib import Path\n'
                  'from binradar.binradar_utils import load_env\n'
                  'args=sys.argv[1:]; assert args.pop(0)=="run"\n'
                  'if Path(args[0]).name=="binradar-setup.py":\n'
                  '    os.execv(sys.executable,[sys.executable,*args])\n'
                  'work=Path(args[args.index("-w")+1]); output=Path(args[args.index("--output")+1])\n'
                  'output.mkdir(parents=True)\n'
                  f'Path({str(captured)!r}).write_text(json.dumps(dict(argv=args,environment=load_env(work/"generate-concrete.env"))))\n'
                  '(output/"saved").write_bytes(b"preserved collection")\n')
    uv.chmod(0o755)
    env = {**_clean_environment(), 'PATH': f'{tools}:{os.environ["PATH"]}', 'PYTHONPATH': str(ROOT),
           'BINARY': 'benign', 'POC_INPUT': 'inputs/benign', 'POC_DIR': 'inputs',
           'GUIX_SPEC': 'benign', 'TEST_CMD': '@@', 'BINRADAR_COLLECTION_OWNS_SOURCE': '1',
           'BINRADAR_COLLECTION_EXECUTION_POLICY': str(policy_path),
           'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP': '3'}
    command = [just, '--justfile', str(subject / 'Justfile'), 'br-gen-con', 'init', '17']
    config.write_text(valid_config.replace('POC_INPUT=inputs/benign', 'POC_INPUT=inputs/absent'))
    failed = subprocess.run(command, cwd=subject, env=env, capture_output=True, text=True, timeout=5)
    assert failed.returncode != 0 and not (work / 'out/br-gen-con').exists()
    assert not captured.exists()
    config.write_text(valid_config)
    completed = subprocess.run(command, cwd=subject, env=env, capture_output=True, text=True, timeout=5)
    assert completed.returncode == 0, completed.stderr
    producer = json.loads(captured.read_bytes())
    assert producer['environment']['BINRADAR_QEMU_EXEC_TIMEOUT'] == '2.5'
    assert producer['environment']['BINRADAR_QEMU_MEMORY_MB'] == '96'
    assert producer['environment']['BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP'] == '3'
    argv = producer['argv']
    assert argv[argv.index('--forkserver-child-timeout') + 1] == '3'
    assert argv[argv.index('--timeout') + 1] == '17'
    before = captured.read_bytes()
    repeated = subprocess.run(command, cwd=subject, env=env, capture_output=True, text=True, timeout=5)
    assert repeated.returncode != 0 and 'already exists' in repeated.stderr
    assert captured.read_bytes() == before
    assert (work / 'out/br-gen-con/saved').read_bytes() == b'preserved collection'


def test_collection_preserves_consumer_settings_without_saving_secrets(tmp_path):
    bench, env, _ = _campaign_fixture(tmp_path)
    config = bench / 'proj/bug/config.env'
    config.write_text(config.read_text() + 'BINRADAR_OBS_MAX_SLOTS=17\n'
                      'BINRADAR_OBS_MIN_HITS=2\nBRCACHE_MAX_CAPTURE_BYTES=1024\n'
                      'TAOSC_LLM_MOUNT_NAMESPACE=1\nAPI_KEY=must-not-save\n')
    env['BINRADAR_OBS_MAX_SLOTS'] = '9'
    result, _, _ = _run_campaign(bench, env, '--collect-only')
    assert result.returncode == 0, result.stderr
    receipt = json.loads((bench / 'proj/bug/init/frozen-corpus.json').read_bytes())
    assert receipt['consumer_settings'] == {
        'BINRADAR_OBS_MAX_SLOTS': '9', 'BINRADAR_OBS_MIN_HITS': '2',
        'BRCACHE_MAX_CAPTURE_BYTES': '1024', 'TAOSC_LLM_MOUNT_NAMESPACE': '1'}
    assert 'must-not-save' not in json.dumps(receipt)


@pytest.mark.parametrize('settings,corpus_status,usable', [
    ({'terminal': 'failed'}, 'partial', True),
    ({'missing_representative': True}, 'unusable', False),
    ({'missing_stream': True}, 'unusable', False),
])
def test_zero_exit_does_not_certify_collection_evidence(tmp_path, settings, corpus_status, usable):
    bench, env, _ = _campaign_fixture(tmp_path, {'proj/bug': settings})
    result, _, state = _run_campaign(bench, env, '--collect-only')
    assert result.returncode == 1
    receipt = json.loads((bench / 'proj/bug/init/frozen-corpus.json').read_bytes())
    assert receipt['process_status'] == 'completed'
    assert receipt['corpus_status'] == corpus_status and receipt['usable'] is usable
    assert receipt['status'] == 'failed' and receipt['parent_complete'] is False
    assert receipt['cleanup']['owned_processes_reaped'] is True
    assert state['subjects']['proj/bug']['br-gen-con']['exit'] == 0
    assert state['subjects']['proj/bug']['br-gen-con']['status'] == 'failed'


def test_collection_checks_manifest_and_only_representative_within_deadline(tmp_path, monkeypatch):
    from test_frozen_corpus import source
    monkeypatch.syspath_prepend(str(SCRIPTS))
    inspect = import_module('experiment').Campaign._inspect_collection
    init, run, _ = source(tmp_path)
    policy = _policy(init)
    opened = []
    original = Path.open
    def capture(path, *args, **kwargs):
        if path.parent == run / 'minimized':
            opened.append(path.name)
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', capture)
    assert inspect(init, policy, deadline=0)['budget_stop'] and not opened
    assert inspect(init, policy)['corpus_status'] == 'complete'
    assert opened == ['0_input']
    poc = run / 'minimized/0_input'
    saved = poc.read_bytes()
    poc.write_bytes(b'different')
    assert not inspect(init, policy)['usable']
    poc.write_bytes(saved)
    log = run / 'minimizer.sbsv'
    log.write_bytes(log.read_bytes().replace(b'[time 900]', b'[time 901]', 1))
    assert not inspect(init, policy)['usable']


def test_expired_verification_records_gap_without_loading_inventory(tmp_path, helper, monkeypatch):
    from binradar import frozen_corpus
    from test_frozen_corpus import source
    init, _, _ = source(tmp_path)
    receipt = _attempt(helper, tmp_path / 'selected', ('no-llm',))
    view = frozen_corpus.create_view(init, receipt.parent / 'frozen-view.json', cutoff_ms=900)
    attempt = helper._load_attempt(receipt)
    attempt.update(input_mode='frozen', frozen_view=view.reference(receipt.parent),
                   frozen_inputs=view.summary, verify_frozen_tail=True)
    helper._atomic(receipt, attempt)
    monkeypatch.setattr(frozen_corpus, 'load_view', lambda *a, **kw: pytest.fail('expired FINAL loaded a view'))
    summary = helper._verify(init, receipt, tmp_path / 'expired', deadline_monotonic=0)
    assert summary['verdict'] == 'unavailable' and not summary['verified']
    assert summary['arms']['no-llm']['reason'] == 'common subject verification deadline exhausted'
    assert summary['frozen_inputs']['cutoff_ms'] == 900


def test_collection_compares_actual_execution_without_relabelling(tmp_path, monkeypatch):
    from test_frozen_corpus import source
    from binradar.concrete_stream import WATERMARK
    monkeypatch.syspath_prepend(str(SCRIPTS))
    campaign = import_module('experiment').Campaign
    init, run, _ = source(tmp_path)
    boundary_path = run / WATERMARK
    boundary = json.loads(boundary_path.read_bytes())
    execution = {'settings': {'timeout': 91, 'memory_mb': 512,
                              'environment': {'QEMU_RAND_SEED': '7'}}}
    boundary['execution'] = execution
    boundary_path.write_text(json.dumps(boundary))
    facts = campaign._inspect_collection(init, _policy(case_timeout=2.5, memory_mb=96))
    assert facts['producer_execution'] == execution
    assert facts['boundary']['execution']['settings']['timeout'] == 91
    assert facts['usable'] is False and facts['corpus_status'] == 'unusable'
    assert 'differs' in facts['diagnostics'][0]
    assert json.loads(boundary_path.read_bytes()) == boundary


@pytest.mark.parametrize('field', ['run_id', 'producer_identity', 'boundary', 'producer_execution'])
def test_frozen_policy_authenticates_collection_facts_before_overrides(tmp_path, field):
    from binradar.gpe_policy import resolve_frozen_policy
    bench, _, _, _ = _collect_frozen_campaign_source(tmp_path)
    source = bench / 'proj/bug/init'
    path = source / 'frozen-corpus.json'
    receipt = json.loads(path.read_bytes())
    if field == 'run_id':
        receipt[field] = 'foreign-producer'
    elif field == 'producer_identity':
        receipt[field]['invocation'] = ['foreign-command', '@@']
    elif field == 'boundary':
        receipt[field]['sequence'] += 1
    else:
        receipt[field] = {'settings': {'timeout': 999}}
    path.write_text(json.dumps(receipt))
    before = path.read_bytes()
    with pytest.raises(ValueError, match='collection receipt'):
        resolve_frozen_policy(source, {'case_timeout': 2.5})
    assert path.read_bytes() == before


def test_campaign_tail_summary_references_details_without_repeating_cases(tmp_path, monkeypatch, helper):
    receipt = _attempt(helper, tmp_path / 'selected', ('no-llm',))
    cases = [{'id': 'tail-1', 'status': 'gap', 'reason': 'fixture-gap'}]
    def verify(path, output, options):
        output.mkdir(parents=True)
        record = {'format': 'gpe-verification-v1', 'verdict': 'not_rejected', 'verified': True,
                  'coverage': 'complete', 'final_observed': True,
                  'frozen_tail': {'verdict': 'unavailable', 'counts': {'total': 1, 'gaps': 1},
                                  'coverage': 'partial', 'elapsed_seconds': .01,
                                  'cases': cases, 'rejections': [], 'fault_reference': {'large': 'metadata'}}}
        (output / 'gpe-final.json').write_text(json.dumps(record))
        return record
    _install_verifier(monkeypatch, verify)
    out = tmp_path / 'verification'
    summary = helper._verify(tmp_path, receipt, out)
    tail = summary['arms']['no-llm']['frozen_tail']
    assert set(tail) == {'verdict', 'counts', 'coverage', 'elapsed_seconds', 'reference'}
    final = helper._referenced(tail['reference'], out)
    assert tail['reference']['section'] == 'frozen_tail'
    assert json.loads(final.read_bytes())['frozen_tail']['cases'] == cases


@pytest.mark.parametrize('bad_source', ['existing-file', 'incomplete-init'])
def test_collection_source_failure_is_subject_local(tmp_path, bad_source):
    bench, env, events = _campaign_fixture(tmp_path, {'proj/bad': {}, 'proj/good': {}})
    bad = bench / 'proj/bad/init'
    options = []
    if bad_source == 'existing-file':
        bad.write_text('preserved unrelated evidence')
    else:
        bad.mkdir()
        options = ['--from-stage', 'br-gen-con']
        good = bench / 'proj/good/init'
        for name in ('args', 'poc', 'weakness', 'patch-location', 'destinations', 'patch-format', 'trace/qasan.log'):
            path = good / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('benign handoff\n')
    result, _, state = _run_campaign(bench, env, '--collect-only', *options)
    assert result.returncode == 1
    assert all(cell['status'] in ('ok', 'skipped') for cell in state['subjects']['proj/good'].values())
    assert any(cell['status'] == 'failed' for cell in state['subjects']['proj/bad'].values())
    assert json.loads((bench / 'proj/good/init/frozen-corpus.json').read_bytes())['usable'] is True
    assert all(json.loads(line)['subject'] == 'proj/good' for line in events.read_text().splitlines())
    if bad_source == 'existing-file':
        assert bad.read_text() == 'preserved unrelated evidence'


def test_collection_more_than_default_executor_capacity_runs_owned_jobs_together(tmp_path, monkeypatch):
    """A socket barrier requires all 34 harmless jobs to start, not just 32."""
    monkeypatch.syspath_prepend(str(SCRIPTS))
    Campaign = import_module('experiment').Campaign
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'exp.list').write_text(''.join(f'proj/fixture{index}\n' for index in range(34)))
    campaign = Campaign(argparse.Namespace(
        workflow='gpe', collect_only=True, workdir='init', patchdir=None, plan=None,
        paired=False, from_stage='taosc-init', combined=False, exp_list=None,
        jobs=34, llm_jobs=1, llm_slots=1, graceful_timeout=.05, llm_slot_dir=tmp_path / 'slots'))
    for index in range(campaign.jobs):
        campaign.collection_locks[str(index)] = (tmp_path / f'{index}.lock').open('a')

    async def exercise():
        writers = []
        admitted = asyncio.Event()

        async def connected(reader, writer):
            writers.append(writer)
            if len(writers) == campaign.jobs:
                admitted.set()

        server = await asyncio.start_server(connected, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        guest = ('import socket; s=socket.create_connection(("127.0.0.1", ' + str(port) + '), 5); '
                 's.settimeout(5); assert s.recv(1)==b"x"; s.close()')
        tasks = [asyncio.create_task(campaign._collection_stage(str(index), 'benign',
                    [sys.executable, '-c', guest], os.environ.copy(),
                    tmp_path / f'{index}.out', tmp_path / f'{index}.err'))
                 for index in range(campaign.jobs)]
        try:
            await asyncio.wait_for(admitted.wait(), 4)
        finally:
            for writer in writers:
                writer.write(b'x')
                await writer.drain()
                writer.close()
            server.close()
            await server.wait_closed()
            outcomes = await asyncio.gather(*tasks)
        assert outcomes == [(0, False)] * campaign.jobs
        assert all(item['owned_processes_reaped'] for item in campaign.collection_cleanup.values())

    try:
        asyncio.run(exercise())
    finally:
        campaign.collection_executor.shutdown(wait=True)
        for lock in campaign.collection_locks.values():
            lock.close()
        campaign.output.events.close()


@pytest.mark.parametrize('phase', ['intent', 'inventory', 'unlinked-view', 'linked-view'])
def test_named_resume_recovers_exact_interrupted_frozen_admission(tmp_path, monkeypatch, helper, phase):
    from binradar import concrete_stream, frozen_corpus
    bench, env, events, offset = _collect_frozen_campaign_source(tmp_path)
    subject = bench / 'proj/bug'
    init = subject / 'init'
    path = subject / 'consume-gpe/attempts/pending/attempt.json'
    view_path = path.parent / 'frozen-view.json'
    policy = json.loads((init / 'frozen-corpus.json').read_bytes())['execution_policy']
    receipt = helper._new_attempt(path, attempt_id='pending', mode='independent', requested_arms=('llm',),
        policy=policy, schedule=helper.SubjectClock(30, verify=False).snapshot())
    receipt.update(status='interrupted', input_mode='frozen', dispatch={
        'shared_original': False, 'prepare_only': False, 'max_destinations': '16',
        'fixed_only': False, 'session_feedback': False, 'from_stage': 'gpe-llm', 'no_llm': False,
        'frozen_from': 'init', 'cutoff_ms': 900, 'verify_frozen_tail': False, 'held_out_inputs': []})
    helper._atomic(path, receipt)
    if phase in ('intent', 'inventory'):
        with monkeypatch.context() as interrupted:
            if phase == 'intent':
                def fail_scan(*args, **kwargs):
                    raise InterruptedError('interrupted before inventory')
                interrupted.setattr(frozen_corpus, '_scan', fail_scan)
            else:
                publish = concrete_stream._atomic_json
                def fail_receipt(destination, data):
                    if Path(destination) == view_path:
                        raise InterruptedError('interrupted after inventory')
                    return publish(destination, data)
                interrupted.setattr(concrete_stream, '_atomic_json', fail_receipt)
            with pytest.raises(InterruptedError):
                frozen_corpus.create_view(init, view_path, cutoff_ms=900, subject='proj/bug')
        assert not view_path.exists()
    else:
        view = frozen_corpus.create_view(init, view_path, cutoff_ms=900, subject='proj/bug')
        if phase == 'linked-view':
            receipt.update(frozen_view=view.reference(path.parent), frozen_inputs=view.summary)
            helper._atomic(path, receipt)
    result, root, state = _run_campaign(bench, env, '--resume-attempt', 'pending',
                                        '--no-gpe-verify', workdir='consume')
    assert result.returncode == 0, result.stderr
    saved = json.loads(path.read_bytes())
    assert tuple(saved['arms']) == ('llm',)
    assert saved['frozen_inputs']['cutoff_ms'] == 900 and saved['frozen_inputs']['offered_count'] == 3
    rows = [json.loads(line) for line in events.read_text().splitlines()[offset:]]
    assert [row['args'][0] for row in rows if row['kind'] == 'gpe-run'] == ['llm']
    assert not any(row['kind'] in ('taosc-init', 'br-gen-con', 'gpe-prepare') for row in rows)
    manifest = json.loads((root / 'manifest.json').read_bytes())
    assert manifest['requested_arms']['proj/bug'] == ['llm']
    assert manifest['subject_dispatch']['proj/bug']['from_stage'] == 'gpe-llm'
    cell = state['subjects']['proj/bug']['gpe-llm']
    assert cell['started'] <= cell['admission_finished'] <= cell['operation_started'] <= cell['finished']
    resources = json.loads((root / 'resources.json').read_bytes())
    assert resources['subject_elapsed_seconds']['min'] >= cell['finished'] - cell['started']


def test_pending_frozen_resume_rejects_changed_request_without_admission(tmp_path, helper):
    bench, env, events, offset = _collect_frozen_campaign_source(tmp_path)
    init = bench / 'proj/bug/init'
    path = bench / 'proj/bug/consume-gpe/attempts/pending/attempt.json'
    policy = json.loads((init / 'frozen-corpus.json').read_bytes())['execution_policy']
    receipt = helper._new_attempt(path, attempt_id='pending', mode='independent', requested_arms=('llm',),
        policy=policy, schedule=helper.SubjectClock(30, verify=False).snapshot())
    receipt.update(status='interrupted', input_mode='frozen', dispatch={
        'shared_original': False, 'prepare_only': False, 'max_destinations': '16',
        'fixed_only': False, 'session_feedback': False, 'from_stage': 'gpe-llm', 'no_llm': False,
        'frozen_from': 'init', 'cutoff_ms': 900, 'verify_frozen_tail': False, 'held_out_inputs': []})
    helper._atomic(path, receipt)
    before = path.read_bytes()
    result, _, _ = _run_campaign(bench, env, '--resume-attempt', 'pending', '--freeze-at', '.901',
                                 '--no-gpe-verify', workdir='consume')
    assert result.returncode == 1
    assert not (path.parent / 'frozen-view.json').exists()
    assert path.read_bytes() == before
    assert len(events.read_text().splitlines()) == offset


def test_partial_frozen_resume_inside_final_window_keeps_committed_arm(tmp_path, helper):
    bench, env, events, _ = _collect_frozen_campaign_source(tmp_path)
    result, root, state = _run_campaign(bench, env, '--frozen-from', 'init', '--freeze-at', '.900',
                                       '--subject-timeout', '120', workdir='consume')
    assert result.returncode == 0, result.stderr
    pinned = json.loads((root / state['subjects']['proj/bug']['gpe-verify']['attempt_receipt']).read_bytes())
    path = bench / 'proj/bug/consume-gpe/attempts' / pinned['attempt_id'] / 'attempt.json'
    saved = helper._load_attempt(path)
    committed = saved['arms']['no-llm'].copy()
    saved.update(status='interrupted')
    saved.pop('verification_summary')
    saved['arms']['llm'] = {'status': 'interrupted'}
    saved['schedule']['clock']['elapsed'] = 105
    helper._atomic(path, saved)
    offset = len(events.read_text().splitlines())
    resumed, resumed_root, resumed_state = _run_campaign(bench, env, '--resume-attempt', path.parent.name,
                                                        workdir='consume')
    assert resumed.returncode == 1
    arms = helper._load_attempt(path)['arms']
    assert arms['no-llm']['publication'] == committed['publication']
    assert arms['no-llm']['result'] == committed['result']
    assert arms['no-llm']['verification']['verified'] is True
    assert 'publication' not in arms['llm']
    assert not list(path.parent.glob('frozen-admission-*.json'))
    rows = [json.loads(line) for line in events.read_text().splitlines()[offset:]]
    assert [row['kind'] for row in rows] == ['gpe-verify', 'verify-done']
    cells = resumed_state['subjects']['proj/bug']
    assert cells['gpe-no-llm']['status'] == 'ok'
    assert cells['gpe-llm']['budget_stop'] and cells['gpe-verify']['status'] == 'ok'
    manifest = json.loads((resumed_root / 'manifest.json').read_bytes())
    assert manifest['frozen_inputs']['proj/bug']['view_id'] == saved['frozen_inputs']['view_id']
    assert all('frozen_inputs' not in cell for cell in cells.values())
    assert all('frozen_inputs' not in json.loads(line)
               for line in (resumed_root / 'events.jsonl').read_text().splitlines())


@pytest.mark.parametrize('mismatch', ['summary', 'source', 'cutoff', 'metadata-source'])
def test_partial_frozen_resume_binding_failure_cannot_erase_committed_result(tmp_path, helper, mismatch):
    bench, env, events, _ = _collect_frozen_campaign_source(tmp_path)
    result, root, state = _run_campaign(bench, env, '--frozen-from', 'init', '--freeze-at', '.900',
                                       workdir='consume')
    assert result.returncode == 0, result.stderr
    pinned = json.loads((root / state['subjects']['proj/bug']['gpe-verify']['attempt_receipt']).read_bytes())
    path = bench / 'proj/bug/consume-gpe/attempts' / pinned['attempt_id'] / 'attempt.json'
    saved = helper._load_attempt(path)
    saved.update(status='interrupted')
    saved['arms']['llm'] = {'status': 'interrupted'}
    if mismatch == 'summary':
        saved['frozen_inputs']['offered_count'] += 1
    elif mismatch == 'source':
        saved['dispatch']['frozen_from'] = 'different-inputs'
    elif mismatch == 'metadata-source':
        saved['frozen_inputs']['source'] = str(bench / 'different-inputs')
    else:
        saved['dispatch']['cutoff_ms'] += 1
    helper._atomic(path, saved)
    before, offset = path.read_bytes(), len(events.read_text().splitlines())
    resumed, _, _ = _run_campaign(bench, env, '--resume-attempt', path.parent.name, workdir='consume')
    assert resumed.returncode == 1
    assert path.read_bytes() == before
    assert len(events.read_text().splitlines()) == offset


def test_admission_error_does_not_withdraw_a_previously_committed_arm(tmp_path, helper, monkeypatch):
    bench, env, events, _ = _collect_frozen_campaign_source(tmp_path)
    result, root, state = _run_campaign(bench, env, '--frozen-from', 'init', '--freeze-at', '.900',
                                       workdir='consume')
    assert result.returncode == 0, result.stderr
    pinned = json.loads((root / state['subjects']['proj/bug']['gpe-verify']['attempt_receipt']).read_bytes())
    path = bench / 'proj/bug/consume-gpe/attempts' / pinned['attempt_id'] / 'attempt.json'
    saved = helper._load_attempt(path)
    committed = saved['arms']['no-llm'].copy()
    saved.update(status='interrupted')
    saved['arms']['llm'] = {'status': 'interrupted'}
    helper._atomic(path, saved)
    monkeypatch.syspath_prepend(str(SCRIPTS))
    monkeypatch.chdir(bench)
    for key in ('PATH', 'PYTHONPATH'):
        monkeypatch.setenv(key, env[key])
    module = import_module('experiment')
    campaign = module.Campaign(argparse.Namespace(
        workflow='gpe', workdir='consume', patchdir=None, plan=None, paired=False,
        resume_attempt=path.parent.name, from_stage='taosc-init', combined=False,
        exp_list=None, jobs=1, llm_jobs=1, llm_slots=1, graceful_timeout=.05,
        llm_slot_dir=tmp_path / 'slots'))

    async def fail_admission(subject):
        raise ValueError('saved input unavailable during admission')

    monkeypatch.setattr(campaign, '_admit_frozen', fail_admission)
    assert asyncio.run(campaign.run()) == 1
    after = helper._load_attempt(path)['arms']
    assert after['no-llm']['publication'] == committed['publication']
    assert after['no-llm']['result'] == committed['result']
    assert after['no-llm']['verification']['verified'] is True
    assert 'publication' not in after['llm']
    assert campaign.output.state['subjects']['proj/bug']['gpe-verify']['status'] == 'ok'


def test_frozen_source_attempt_without_candidate_remains_unavailable(tmp_path):
    bench, env, events, _ = _collect_frozen_campaign_source(tmp_path,
        subjects={'proj/bug': {'no-llm': 'no_candidate'}})
    first, root, state = _run_campaign(bench, env, '--frozen-from', 'init', '--freeze-at', '.900',
                                      '--no-llm', workdir='consume')
    assert first.returncode == 0, first.stderr
    receipt = json.loads((root / state['subjects']['proj/bug']['gpe-verify']['attempt_receipt']).read_bytes())
    offset = len(events.read_text().splitlines())
    result, verify_root, verified = _run_campaign(bench, env, '--from-stage', 'gpe-verify',
        '--source-attempt', f"consume-gpe/attempts/{receipt['attempt_id']}/attempt.json", workdir='retry')
    assert result.returncode == 0, result.stderr
    cell = verified['subjects']['proj/bug']['gpe-verify']
    assert cell['status'] == 'ok' and cell['verification'] == 'unavailable' and not cell['verified']
    final = json.loads((verify_root / cell['verification_summary']).read_bytes())
    assert final['arms']['no-llm']['status'] == 'unavailable'
    assert [json.loads(line)['kind'] for line in events.read_text().splitlines()[offset:]] == ['gpe-verify', 'verify-done']


def test_fresh_frozen_verification_can_disable_inherited_tail_but_resume_cannot(tmp_path):
    bench, env, events, _ = _collect_frozen_campaign_source(tmp_path)
    first, root, state = _run_campaign(bench, env, '--frozen-from', 'init', '--freeze-at', '.900',
                                      '--no-llm', '--verify-frozen-tail', workdir='consume')
    assert first.returncode == 0, first.stderr
    receipt = json.loads((root / state['subjects']['proj/bug']['gpe-verify']['attempt_receipt']).read_bytes())
    source = f"consume-gpe/attempts/{receipt['attempt_id']}/attempt.json"
    offset = len(events.read_text().splitlines())
    result, verify_root, verified = _run_campaign(bench, env, '--from-stage', 'gpe-verify',
        '--source-attempt', source, '--no-verify-frozen-tail', workdir='retry')
    assert result.returncode == 0, result.stderr
    cell = verified['subjects']['proj/bug']['gpe-verify']
    saved = json.loads((verify_root / cell['attempt_receipt']).read_bytes())
    assert saved['verify_frozen_tail'] is saved['dispatch']['verify_frozen_tail'] is False
    assert cell['verified']
    assert not any(json.loads(line)['kind'] == 'verify-tail' for line in events.read_text().splitlines()[offset:])
    refused, _, _ = _run_campaign(bench, env, '--resume-attempt', receipt['attempt_id'],
                                  '--no-verify-frozen-tail', workdir='consume')
    assert refused.returncode == 1


def test_direct_frozen_verifier_can_disable_inherited_tail(tmp_path, helper, monkeypatch):
    from binradar import frozen_corpus
    from test_frozen_corpus import source
    init, _, _ = source(tmp_path)
    path = _attempt(helper, tmp_path / 'selected', ('no-llm',))
    view = frozen_corpus.create_view(init, path.parent / 'frozen-view.json', cutoff_ms=900)
    saved = helper._load_attempt(path)
    result = path.parent / saved['arms']['no-llm']['result']['path']
    record = json.loads(result.read_bytes())
    record['candidate']['frozen_view'] = view.reference(result.parent)
    result.write_text(json.dumps(record))
    saved.update(input_mode='frozen', frozen_view=view.reference(path.parent),
                 frozen_inputs=view.summary, verify_frozen_tail=True)
    helper._atomic(path, saved)
    helper._record_result(path, {'no-llm': result})
    calls = _install_verifier(monkeypatch)
    summary = helper._verify(init, path, tmp_path / 'out', verify_frozen_tail=False)
    assert summary['verified'] and summary['verify_frozen_tail'] is False
    assert calls[0][2]['verify_frozen_tail'] is False


def test_frozen_verification_output_can_use_consumer_work_not_actual_source(tmp_path):
    bench, env, _, _ = _collect_frozen_campaign_source(tmp_path)
    command = [sys.executable, str(SCRIPTS / 'experiment.py'), 'run']
    options = ['--workflow', 'gpe', '--frozen-from', 'init', '--freeze-at', '.900', '--no-llm']
    result = subprocess.run([*command, 'consume', 'consume-gpe', 'consume/verify', *options],
                            cwd=bench, env=env, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    root = (bench / 'logs/experiment-taosc-llm/latest').resolve()
    state = json.loads((root / 'state.json').read_bytes())
    assert state['subjects']['proj/bug']['gpe-verify']['verified']
    refused = subprocess.run([*command, 'other', 'other-gpe', 'init/verify', *options],
                             cwd=bench, env=env, capture_output=True, text=True, timeout=15)
    assert refused.returncode != 0


def test_sigint_during_frozen_admission_records_cancelled_not_failed(tmp_path, monkeypatch):
    import signal
    bench, _, _, _ = _collect_frozen_campaign_source(tmp_path)
    monkeypatch.syspath_prepend(str(SCRIPTS))
    module = import_module('experiment')
    monkeypatch.chdir(bench)
    campaign = module.Campaign(argparse.Namespace(
        workflow='gpe', workdir='consume', patchdir=None, plan=None, paired=False,
        frozen_from='init', freeze_at='.900', from_stage='taosc-init', combined=False,
        exp_list=None, jobs=1, llm_jobs=1, llm_slots=1, graceful_timeout=.05,
        llm_slot_dir=tmp_path / 'slots'))
    create = asyncio.create_subprocess_exec

    async def admission_process(*args, **kwargs):
        assert args[2] == 'frozen-view'
        process = await create(sys.executable, '-c', 'import time; time.sleep(10)', **kwargs)
        campaign.stop(signal.SIGINT)
        return process

    monkeypatch.setattr(asyncio, 'create_subprocess_exec', admission_process)
    assert asyncio.run(campaign.run()) == 128 + signal.SIGINT
    cells = campaign.output.state['subjects']['proj/bug']
    assert cells['gpe-no-llm']['status'] == 'cancelled'
    assert not any(cell['status'] == 'failed' for cell in cells.values())
    attempt = json.loads(campaign.attempts['proj/bug'].read_bytes())
    assert attempt['status'] == 'interrupted'
    assert all(arm['status'] == 'interrupted' for arm in attempt['arms'].values())


def test_transition_persistence_is_ordered_coalesced_and_nonblocking(tmp_path, monkeypatch):
    import threading
    monkeypatch.syspath_prepend(str(SCRIPTS))
    RunLog = import_module('experiment')._RunLog
    root = tmp_path / 'logs/run'
    root.mkdir(parents=True)
    view = RunLog(root, ['subject'], None, created=0, workdir='init', stages=['stage'], workflow='staged')
    entered, release = threading.Event(), threading.Event()
    write = view._persist_snapshot
    writes = []

    def gated(state, events, manifest=None):
        writes.append((state['subjects']['subject']['stage']['status'], threading.get_ident()))
        if len(writes) == 1:
            entered.set()
            assert release.wait(3)
        write(state, events, manifest)

    monkeypatch.setattr(view, '_persist_snapshot', gated)

    async def exercise():
        view.transition('subject', 'stage', 'queued', 1, {})
        view.transition('subject', 'stage', 'running', 2, {})
        assert await asyncio.to_thread(entered.wait, 2)
        try:
            assert json.loads((root / 'state.json').read_bytes())['subjects']['subject']['stage']['status'] == 'blocked'
            view.transition('subject', 'stage', 'ok', 3, {})
        finally:
            release.set()
        await view.flush()

    try:
        asyncio.run(exercise())
        assert [status for status, _ in writes] == ['running', 'ok']
        assert all(worker != threading.get_ident() for _, worker in writes)
        assert json.loads((root / 'state.json').read_bytes())['subjects']['subject']['stage']['status'] == 'ok'
        assert [json.loads(line)['status'] for line in (root / 'events.jsonl').read_text().splitlines()] == ['queued', 'running', 'ok']
    finally:
        release.set()
        view.events.close()
