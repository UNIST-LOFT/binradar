"""GPE public-socket ABI admission without executing target programs."""
from dataclasses import replace
from pathlib import Path

import pytest

from binradar.binradar_replay import ReplayServer
from binradar.general_patch import Plan
from binradar.gpe_capture import Binding, plan_digest
from binradar.gpe_generation import Generation
from binradar.gpe_replay import GPEReplayClient


@pytest.fixture
def service(tmp_path):
    plan = Plan()
    binding = Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, 'a' * 64)
    generation = Generation('b' * 64, tmp_path / 'unused.brgpatched', plan, 0, binding)
    server = ReplayServer(str(tmp_path), 'GPE/1', gpe_generation=generation)
    server.execution_sha256 = 'c' * 64
    server._mutation_ids = list(range(100000, 112000))
    server.update_generation(state='ready', retained_mutations=len(server._mutation_ids),
                             generation_stop='exhausted', remaining_plans=0)
    server.start()
    try:
        yield server, generation
    finally:
        server.close()


def test_large_retained_inventory_has_no_unrelated_line_limit(service):
    server, generation = service
    client = GPEReplayClient(Path(server.path), generation)
    status = client.status()
    assert status['mutation_ids'] == list(range(100000, 112000))
    assert status['retained_mutations'] == 12000
    assert status['execution_sha256'] == server.execution_sha256
    assert client.resident_id == server.resident_id
    status['mutation_ids'].clear()
    assert client.inventory().mutation_ids == tuple(range(100000, 112000))
    assert 111999 in client.inventory().retained


def test_large_inventory_is_admitted_once_and_each_batch_pins_execution(service, monkeypatch):
    from hashlib import sha256
    from binradar.gpe_evaluation import Evaluator, Oracle, NATIVE_POLICY
    server, generation = service
    generation.artifact.write_bytes(b'local offline artifact')
    generation = replace(generation, manifest={
        'brgc_version': 1, 'selector_version': 1, 'policy': NATIVE_POLICY,
        'files': {generation.artifact.name: sha256(generation.artifact.read_bytes()).hexdigest()},
        'run': {'identity': {'invocation': []}},
    })
    evaluator = Evaluator(generation)
    counts = {'status': 0, 'evaluate': 0}
    request = GPEReplayClient._request

    def counted(self, payload):
        counts[payload['op']] += 1
        return request(self, payload)

    monkeypatch.setattr(GPEReplayClient, '_request', counted)
    cases = [evaluator.function_case(Path(server.path), i, oracle=Oracle('resident-normal', None))
             for i in range(100001, 100201)]
    assert cases[-1].execution_sha256 == server.execution_sha256
    explicit = evaluator.function_case(Path(server.path), cases[0].mutation_id,
                                       oracle=cases[0].oracle, timeout=120.0)
    assert explicit.identity == cases[0].identity
    # A stale cached scope may never be submitted to a different execution,
    # even if all the same mutation numbers still exist at that endpoint.
    server.execution_sha256 = 'd' * 64
    results = evaluator.evaluate_functions(cases, evaluator.selection('if (false) goto error_handling;'))
    assert len(results) == len(cases)
    assert all(row.verdict == 'unavailable' and 'execution changed' in row.reason for row in results)
    assert counts == {'status': 1, 'evaluate': 1}
    refreshed = evaluator.function_case(Path(server.path), cases[0].mutation_id,
                                       oracle=Oracle('resident-normal', None))
    assert refreshed.execution_sha256 == server.execution_sha256
    assert refreshed.identity != cases[0].identity
    assert counts == {'status': 2, 'evaluate': 1}


@pytest.mark.parametrize('change', ['generation', 'binding', 'resident'])
def test_client_rejects_foreign_execution_peer(service, change):
    server, generation = service
    if change == 'generation':
        generation = replace(generation, generation_id='d' * 64)
    elif change == 'binding':
        generation = replace(generation, binding=replace(generation.binding, destination=0x2000))
    client = GPEReplayClient(Path(server.path), generation,
                             resident_id='another-parent' if change == 'resident' else None)
    with pytest.raises(ValueError, match='another generation|snapshot changed'):
        client.status()


@pytest.mark.parametrize('mutations', [[], [99999], [100000, 100000], [True]])
def test_client_rejects_empty_or_unretained_scope(service, mutations):
    server, generation = service
    client = GPEReplayClient(Path(server.path), generation)
    with pytest.raises(ValueError, match='distinct retained mutations'):
        client.evaluate([{'id': 1, 'predicate': 'if (false) goto error_handling;'}],
                        mutation_ids=mutations)


@pytest.mark.parametrize('source,reason,flag', [
    ('cache', 'predicate-trap', True), ('executed', 'unknown-mutation', True),
    ('executed', 'incomplete-observation', 1), ('executed', 'invalid-descriptor', True)])
def test_only_positive_executed_prefix_can_accompany_gaps(service, monkeypatch, source, reason, flag):
    server, generation = service
    client = GPEReplayClient(Path(server.path), generation)
    client.inventory()
    row = {'mutation': 100000, 'patch': 1, 'outcome': 'unavailable', 'reason': reason,
           'source': source, 'prefix_fired': flag, 'capture': None}
    monkeypatch.setattr(client, '_request', lambda request: [row, {'done': True, 'cases': 1, 'patches': 1,
                        'mutations': 1, 'unavailable': 1, 'ignored': 0, 'coverage': 'partial'}])
    with pytest.raises(ValueError, match='prefix activity'):
        client.evaluate([{'id': 1, 'predicate': 'if (true) goto error_handling;'}], mutation_ids=[100000])


def test_legacy_socket_is_not_a_gpe_peer(tmp_path):
    server = ReplayServer(str(tmp_path), 'generic-erm')
    plan = Plan()
    binding = Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, 'a' * 64)
    generation = Generation('b' * 64, tmp_path / 'unused.brgpatched', plan, 0, binding)
    server.start()
    try:
        client = GPEReplayClient(Path(server.path), generation)
        with pytest.raises(ValueError, match='another generation or GPE ABI'):
            client.status()
        with pytest.raises(ValueError, match='unknown op'):
            client._request({'op': 'stop-generation'})
        assert not server.generation_stop_requested.is_set()
        assert not server.shutdown_requested.is_set()
    finally:
        server.close()


@pytest.mark.parametrize('observe_disconnect', [False, True])
def test_evaluator_admits_restarted_socket_without_rebinding_old_cases(tmp_path, monkeypatch, observe_disconnect):
    import hashlib
    import tempfile
    from binradar import binradar_replay
    from binradar.gpe_evaluation import Evaluator, Oracle, NATIVE_POLICY
    plan = Plan()
    binding = Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, 'a' * 64)
    artifact = tmp_path / 'offline.brgpatched'
    artifact.write_bytes(b'local offline artifact')
    generation = Generation('b' * 64, artifact, plan, 0, binding, {
        'brgc_version': 1, 'selector_version': 1, 'policy': NATIVE_POLICY,
        'files': {artifact.name: hashlib.sha256(artifact.read_bytes()).hexdigest()},
        'run': {'identity': {'invocation': []}},
    })
    evaluator = Evaluator(generation)
    oracle = Oracle('resident-normal', None)
    # Recreate the same short socket pathname, not merely a new symlink target.
    with tempfile.TemporaryDirectory(prefix='gpe-rebind-') as root:
        def fixed_socket_directory(**kwargs):
            directory = Path(root) / 'peer'
            directory.mkdir()
            return str(directory)
        monkeypatch.setattr(binradar_replay.tempfile, 'mkdtemp', fixed_socket_directory)
        def start(execution):
            server = ReplayServer(str(tmp_path / 'public'), 'GPE/1', gpe_generation=generation)
            server.execution_sha256 = execution
            server._mutation_ids = [7]
            server.update_generation(state='ready', retained_mutations=1,
                                     generation_stop='exhausted', remaining_plans=0)
            server.start()
            return server
        server = start('c' * 64)
        try:
            endpoint = Path(server.path).resolve(strict=True)
            old = evaluator.function_case(endpoint, 7, oracle=oracle)
            server.close()
            if observe_disconnect:
                result = evaluator.evaluate(old, evaluator.selection('if (false) goto error_handling;'))
                assert result.verdict == 'unavailable' and 'resident' in result.reason
            server = start('d' * 64)
            assert Path(server.path).resolve(strict=True) == endpoint
            # Without a failed request, explicitly admit the known new owner;
            # socket inode/timestamps can be reused by an immediate restart.
            new = evaluator.function_case(endpoint, 7, oracle=oracle,
                                          refresh=not observe_disconnect)
            assert new.resident_id == server.resident_id != old.resident_id
            assert new.execution_sha256 == server.execution_sha256 != old.execution_sha256
            assert new.identity != old.identity
            result = evaluator.evaluate(old, evaluator.selection('if (false) goto error_handling;'))
            assert result.verdict == 'unavailable' and 'resident execution mismatch' in result.reason
            assert evaluator.function_case(endpoint, 7, oracle=oracle) == new
        finally:
            server.close()


@pytest.mark.parametrize('timeout', [float('nan'), float('inf'), -float('inf')])
def test_resident_rejects_nonfinite_timeout_before_output(service, tmp_path, timeout):
    from binradar.gpe_replay import resident
    _, generation = service
    source, run = tmp_path / 'source', tmp_path / 'concrete'
    source.mkdir()
    run.mkdir()
    output = tmp_path / 'unstarted'
    with pytest.raises(ValueError, match='invalid resident time'):
        with resident(generation, source, run, output, timeout=timeout):
            pytest.fail('nonfinite deadlines must not start a resident')
    assert not output.exists()


@pytest.mark.parametrize('budget', [
    {'child_timeout': float('nan')}, {'child_timeout': float('inf')},
    {'child_timeout': 1.5}, {'child_timeout': True}, {'child_timeout': 1 << 31},
    {'attempts': float('inf')}, {'attempts': 1.5}, {'attempts': True},
])
def test_resident_rejects_invalid_native_budgets_before_output(service, tmp_path, budget):
    from binradar.gpe_replay import resident
    _, generation = service
    source, concrete = tmp_path / 'source', tmp_path / 'concrete'
    source.mkdir()
    concrete.mkdir()
    output = tmp_path / 'unstarted'
    with pytest.raises(ValueError, match='invalid resident time or attempt budget'):
        with resident(generation, source, concrete, output, **budget):
            pytest.fail('invalid child watchdogs must not start a resident')
    assert not output.exists()


@pytest.mark.parametrize('failure,timeout,message', [
    ('baseline', 10, 'no usable committed baseline'),
    ('resource', 10, 'failed at attempt 2: resource-failure'),
    ('resource', 0, 'failed at attempt 2: resource-failure'),
])
def test_generation_diagnostic_distinguishes_resource_failure(service, tmp_path, monkeypatch,
                                                            failure, timeout, message):
    from contextlib import nullcontext
    from types import SimpleNamespace
    from binradar import gpe_replay as replay
    _, generation = service
    generation = replace(generation, artifact=tmp_path / 'generation' / 'unused.brgpatched')
    source, run = tmp_path / 'source', tmp_path / 'concrete'
    source.mkdir()
    run.mkdir()
    stop = replay.runtime.StopReason
    def summary(attempt, reason, success):
        return SimpleNamespace(attempt=attempt, stop_reason=reason, success=success,
                               remaining_plans=1, retained_mutations=0)
    outcomes = ([summary(1, stop.BASELINE_UNAVAILABLE, False)] if failure == 'baseline' else
                [summary(1, stop.CONTINUE, True), summary(2, stop.RESOURCE_FAILURE, False)])
    outcomes = iter(outcomes)
    tracer = SimpleNamespace(run=lambda: next(outcomes), iter=0)
    session = SimpleNamespace(deadline=SimpleNamespace(expired=lambda: False),
                              shared_memory=lambda *args, **kwargs: None,
                              start_tracer=lambda **kwargs: tracer)
    closed = []
    listener = SimpleNamespace(start=lambda: None, update_generation=lambda **kwargs: None,
                               attach_tracer=lambda tracer: None, close=lambda: closed.append(True),
                               shutdown_requested=SimpleNamespace(is_set=lambda: False),
                               generation_stop_requested=SimpleNamespace(is_set=lambda: False))
    monkeypatch.setattr(replay, '_environment', lambda *args, **kwargs:
                        ({}, generation.artifact, '', source / 'input'))
    monkeypatch.setattr(replay, 'ReplayServer', lambda *args, **kwargs: listener)
    monkeypatch.setattr(replay.runtime, 'PhaseSession', lambda *args: nullcontext(session))
    with pytest.raises(RuntimeError, match=message):
        with replay.resident(generation, source, run, tmp_path / 'failed', timeout=timeout):
            pytest.fail('failed generation must not publish a ready session')
    assert closed == [True]
    assert not (tmp_path / 'failed' / 'gpe-run.json').exists()
