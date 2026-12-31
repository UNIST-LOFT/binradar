"""Cooperative GPE collection closure without executing a guest."""
from contextlib import nullcontext
from pathlib import Path
import json
import socket
import threading
from types import SimpleNamespace

import pytest

from binradar import gpe_replay
from binradar.binradar_replay import ReplayServer
from binradar.general_patch import Plan
from binradar.gpe_capture import Binding, plan_digest
from binradar.gpe_generation import Generation


def _request(endpoint, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        connection.connect(str(Path(endpoint).resolve(strict=True)))
        connection.sendall(json.dumps(payload).encode() + b'\n')
        with connection.makefile('rb') as stream:
            return json.loads(stream.readline())


@pytest.mark.parametrize('stop_attempt', [0, 1, 2])
def test_collection_stop_finishes_attempt_freezes_inventory_and_keeps_parent(
        tmp_path, monkeypatch, stop_attempt):
    plan = Plan()
    binding = Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, 'a' * 64)
    generation = Generation('b' * 64, tmp_path / 'generation' / 'unused', plan, 0, binding)
    source, concrete, output = (tmp_path / name for name in ('init', 'concrete', 'resident'))
    source.mkdir()
    concrete.mkdir()
    sequence = []
    servers = []

    class Tracer:
        iter = 0
        process = SimpleNamespace(poll=lambda: None)
        def run(self):
            self.iter += 1
            sequence.append('attempt-start')
            server = servers[0]
            if self.iter == stop_attempt:
                assert _request(server.path, {'op': 'stop-generation'}) == {'accepted': True}
            assert not server.shutdown_requested.is_set()
            # A closure acknowledgement is not native FINISH or READY.
            refused = _request(server.path, {'op': 'evaluate', 'patches': [
                {'id': 1, 'predicate': 'if (false) goto error_handling;'}]})
            assert 'cannot evaluate' in refused['error']
            sequence.append('attempt-complete')
            return SimpleNamespace(remaining_plans=3, retained_mutations=int(self.iter > 1),
                                   stop_reason=gpe_replay.runtime.StopReason.CONTINUE,
                                   success=True, attempt=self.iter)
        def retained_inventory(self, after_revision=0, timeout=10):
            ids = [2] if self.iter > 1 else []
            return len(ids), ids[after_revision:]
        def finish_generation(self):
            sequence.append('finish')
            ids = [2] if self.iter > 1 else []
            return {'mutation_ids': ids, 'remaining_plans': 3, 'retained_mutations': len(ids)}
        def cancel_replay_child(self):
            sequence.append('cancel')
        def shutdown_replay(self, timeout):
            sequence.append('shutdown')

    tracer = Tracer()
    def server_factory(*args, **kwargs):
        server = ReplayServer(*args, **kwargs)
        servers.append(server)
        if stop_attempt == 0:
            start = server.start
            def start_stopped():
                start()
                assert _request(server.path, {'op': 'stop-generation'}) == {'accepted': True}
            server.start = start_stopped
        return server
    def attach(server, attached):
        assert attached is tracer
        server._tracer = attached
        server.execution_sha256 = 'c' * 64
    session = SimpleNamespace(deadline=SimpleNamespace(expired=lambda: False),
                              shared_memory=lambda *args, **kwargs: None,
                              start_tracer=lambda **kwargs: tracer)
    monkeypatch.setattr(gpe_replay, 'ReplayServer', server_factory)
    monkeypatch.setattr(ReplayServer, 'attach_tracer', attach)
    monkeypatch.setattr(gpe_replay.runtime, 'PhaseSession', lambda *args: nullcontext(session))
    monkeypatch.setattr(gpe_replay, '_environment', lambda *args, **kwargs: (
        {'BINRADAR_FORKSERVER_CHILD_TIMEOUT': '1', 'BINRADAR_REPLAY_CHILD_TIMEOUT': '1'},
        generation.artifact, '', source / 'input'))
    with gpe_replay.resident(generation, source, concrete, output, timeout=5) as run:
        assert sequence == ['attempt-start', 'attempt-complete'] * max(1, stop_attempt) + ['finish']
        assert run.stop_reason == 'collection-stopped'
        assert run.inventory['mutation_ids'] == ([2] if stop_attempt > 1 else [])
        assert not run.service.shutdown_requested.is_set()
        assert json.loads((output / 'gpe-run.json').read_text())['generation_stop'] == 'collection-stopped'
        ready = threading.Event()
        update = run.service.update_generation
        def update_ready(**fields):
            update(**fields)
            if fields.get('state') == 'ready':
                ready.set()
        monkeypatch.setattr(run.service, 'update_generation', update_ready)
        failures = []
        def serve():
            try:
                run.serve()
            except BaseException as error:
                failures.append(error)
        worker = threading.Thread(target=serve)
        worker.start()
        try:
            assert ready.wait(2)
            status = _request(run.service.path, {'op': 'status'})
            assert status['state'] == 'ready'
            assert status['mutation_ids'] == run.inventory['mutation_ids']
            assert _request(run.service.path, {'op': 'stop-generation'}) == {'accepted': True}
            assert not run.service.shutdown_requested.is_set()
        finally:
            _request(run.service.path, {'op': 'shutdown'})
            worker.join(2)
        assert not worker.is_alive() and not failures
    assert sequence.index('shutdown') > sequence.index('finish')
