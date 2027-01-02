"""Owned replay layout/deadline boundaries use private, benign local workers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import shutil
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from binradar import _mount_namespace, gpe_replay as replay
from binradar.general_patch import Plan
from binradar.gpe_capture import Binding, plan_digest
from binradar.gpe_generation import Generation


def _paths(tmp_path):
    scratch, output = tmp_path / 'scratch with spaces', tmp_path / 'host evidence'
    scratch.mkdir()
    output.mkdir()
    binary, testcase = scratch / 'program', scratch / 'input.json'
    binary.write_bytes(b'not executed')
    testcase.write_bytes(b'benign input')
    return scratch, output, binary, testcase


@pytest.mark.parametrize('limit', [1, 8388608, 67108864])
def test_nonnamespace_layout_preserves_paths_and_guest_capture_policy(tmp_path, monkeypatch, limit):
    paths = _paths(tmp_path)
    monkeypatch.setattr(_mount_namespace, 'enter', lambda *args: pytest.fail('unexpected namespace'))
    env = {'HOME': str(paths[0]), 'SYMBOLIC_TESTCASE_NAME': str(paths[3])}
    result = replay._layout(*paths, env, mount_namespace=False, capture_max_bytes=limit)
    assert result == (str(paths[0]), paths[2], paths[3])
    assert env['BRCACHE_MAX_BYTES'] == str(limit)
    assert env['PWD'] == str(paths[0]) and env['BINRADAR_GPE_MOUNT_NAMESPACE'] == '0'


def test_namespace_layout_keeps_host_evidence_outside_guest_view(tmp_path, monkeypatch):
    scratch, output, binary, testcase = _paths(tmp_path)
    calls = []
    def enter(workdir, outdir, env, *, control_paths):
        calls.append((workdir, outdir, env, control_paths))
        return '/mnt'
    monkeypatch.setattr(_mount_namespace, 'enter', enter)
    monkeypatch.setattr(replay.threading, 'active_count', lambda: 1)
    env = {'PLT_INFO_FILE': str(output / 'models'), 'BINRADAR_REPLAY_DIR': str(output / 'replay')}
    result = replay._layout(scratch, output, binary, testcase, env,
                            mount_namespace=True, capture_max_bytes=64)
    assert result == ('/mnt', Path('/mnt/program'), Path('/mnt/input.json'))
    assert env['PWD'] == env['HOME'] == env['TMPDIR'] == '/mnt'
    assert env['SYMBOLIC_TESTCASE_NAME'] == '/mnt/input.json'
    assert env['PLT_INFO_FILE'] == str(output / 'models')
    assert env['BINRADAR_REPLAY_DIR'] == str(output / 'replay')
    assert calls == [(str(scratch), str(output), {'BINARY': 'program', 'POC_INPUT': 'input.json'},
                      (output / 'models', output / 'replay', Path(replay.paths.TRACER_BIN)))]


def test_workspace_below_mnt_selects_stable_nonhiding_mountpoint(monkeypatch):
    monkeypatch.setattr(Path, 'is_dir', lambda path: True)
    monkeypatch.setattr(Path, 'is_symlink', lambda path: False)
    assert _mount_namespace._target_for(Path('/mnt/work'), Path('/mnt/out')) == Path('/media')
    assert _mount_namespace._target_for(Path('/tmp/work'), Path('/tmp/out')) == Path('/mnt')
    assert _mount_namespace._target_for(Path('/mnt/work'), Path('/media/out')) == Path('/srv')


def test_namespace_denial_is_not_a_nonnamespace_fallback(tmp_path, monkeypatch):
    def denied(*args, **kwargs):
        raise PermissionError('fixture user namespace denied')
    monkeypatch.setattr(_mount_namespace, 'enter', denied)
    monkeypatch.setattr(replay.threading, 'active_count', lambda: 1)
    with pytest.raises(PermissionError, match='namespace denied'):
        replay._layout(*_paths(tmp_path), {}, mount_namespace=True, capture_max_bytes=32)


def test_namespace_never_enters_a_multithreaded_owner(tmp_path, monkeypatch):
    monkeypatch.setattr(replay.threading, 'active_count', lambda: 2)
    monkeypatch.setattr(_mount_namespace, 'enter', lambda *args: pytest.fail('unsafe parent unshare'))
    with pytest.raises(RuntimeError, match='single-threaded replay worker'):
        replay._layout(*_paths(tmp_path), {}, mount_namespace=True, capture_max_bytes=32)


def test_requested_namespace_delegates_before_parent_layout(tmp_path, monkeypatch):
    source, concrete = tmp_path / 'source', tmp_path / 'concrete'
    source.mkdir()
    concrete.mkdir()
    generation = Generation('a' * 64, tmp_path / 'generation' / 'artifact', Plan(), 0)
    child = SimpleNamespace(stop_reason='test-only')
    calls = []
    @contextmanager
    def worker(*args, **kwargs):
        calls.append(kwargs)
        yield child
    monkeypatch.setattr(replay, '_namespace_resident', worker)
    monkeypatch.setattr(replay, '_layout', lambda *a, **k: pytest.fail('parent layout entered'))
    with replay.resident(generation, source, concrete, tmp_path / 'output',
                         mount_namespace=True, capture_max_bytes=19, timeout=2) as active:
        assert active is child
    assert calls[0]['capture_max_bytes'] == 19
    assert not (tmp_path / 'output').exists()


@pytest.mark.parametrize('policy', [{'capture_max_bytes': 0}, {'capture_max_bytes': 67108865},
                                     {'capture_max_bytes': True}, {'mount_namespace': 1}])
def test_invalid_replay_policy_cannot_replace_an_output(tmp_path, policy):
    source, concrete = tmp_path / 'source', tmp_path / 'concrete'
    source.mkdir()
    concrete.mkdir()
    output = tmp_path / 'retained'
    output.mkdir()
    retained = output / 'retained'
    retained.write_bytes(b'old evidence')
    generation = Generation('a' * 64, tmp_path / 'generation' / 'artifact', Plan(), 0)
    with pytest.raises(ValueError, match='capture byte policy'):
        with replay.resident(generation, source, concrete, output, overwrite=True, **policy):
            pytest.fail('invalid policy admitted')
    assert retained.read_bytes() == b'old evidence'


def test_replay_deadline_bounds_stalled_local_peer(tmp_path):
    endpoint = tmp_path / 'peer.sock'
    plan = Plan()
    binding = Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, 'a' * 64)
    generation = Generation('b' * 64, tmp_path / 'unused', plan, 0, binding)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(endpoint))
        listener.listen(1)
        end = time.monotonic() + 0.05
        client = replay.GPEReplayClient(endpoint, generation, timeout=10,
                                       deadline_monotonic=lambda: end)
        with pytest.raises(TimeoutError):
            client.status()
        assert time.monotonic() < end + 1
    client.deadline_monotonic = lambda: time.monotonic() - 1
    with pytest.raises(TimeoutError, match='deadline reached'):
        client._remaining_timeout()


@pytest.mark.parametrize('timeout', [0, 0.001])
def test_owned_worker_cancellation_reaps_and_preserves_host_output(tmp_path, monkeypatch, timeout):
    output = tmp_path / 'output'
    output.mkdir()
    marker = output / 'cancelled'
    (output / 'gpe-run.json').write_text(json.dumps({'mutation_ids': [], 'retained_mutations': 0}))
    jobs = []
    start = replay.Supervisor.start
    script = '''import json, signal, sys, time
from pathlib import Path
def stop(*args):
    Path(sys.argv[2]).write_text('reaped through owned cancellation')
    raise SystemExit(0)
signal.signal(signal.SIGINT, stop)
time.sleep(0.05)
Path(sys.argv[1]).write_text(json.dumps({'stop_reason': 'fixture-ready'}))
while True:
    signal.pause()
'''
    def launch(supervisor, command, **kwargs):
        ready = command[command.index('--ready-file') + 1]
        job = start(supervisor, [sys.executable, '-c', script, ready, str(marker)], **kwargs)
        jobs.append(job)
        return job
    monkeypatch.setattr(replay.Supervisor, 'start', launch)
    generation = Generation('a' * 64, tmp_path / 'generation' / 'artifact', Plan(), 0)
    handler = signal.getsignal(signal.SIGTERM)
    with pytest.raises(InterruptedError):
        with replay._namespace_resident(generation, tmp_path, tmp_path, output, timeout=timeout,
                child_timeout=1, attempts=1, entrypoint=None, overwrite=False,
                capture_max_bytes=32, deadline_monotonic=None) as active:
            assert active.stop_reason == 'fixture-ready'
            assert signal.getsignal(signal.SIGTERM) is handler
            raise InterruptedError('fixture cancellation')
    assert signal.getsignal(signal.SIGTERM) is handler
    assert jobs[0].poll() == 0
    assert jobs[0].process.poll() == 0
    assert marker.read_text() == 'reaped through owned cancellation'
    assert (output / 'gpe-run.json').is_file()


def test_concurrent_private_layouts_have_identical_guest_paths_and_visible_outputs(tmp_path):
    script = '''import json, os, subprocess, sys
from pathlib import Path
from binradar.gpe_replay import _layout
scratch, output = map(Path, sys.argv[1:])
env = {'PATH': os.defpath}
try:
    cwd, binary, testcase = _layout(scratch, output, scratch/'program', scratch/'input.json',
        env, mount_namespace=True, capture_max_bytes=32)
except PermissionError as error:
    print('namespace-denied: ' + str(error), file=sys.stderr)
    raise SystemExit(125)
assert testcase.read_bytes() == b'benign input'
result = subprocess.run([str(binary), '-c', 'printf "%s\\n" "$0" "$PWD" "$1"', str(binary), str(testcase)],
    cwd=cwd, env=env, capture_output=True, check=True)
(output/'visible').write_bytes(result.stdout)
print(json.dumps(result.stdout.decode().splitlines()))
'''
    work = []
    for label in ('short', 'a substantially longer directory with spaces'):
        root = tmp_path / label
        root.mkdir()
        scratch, output, binary, testcase = _paths(root)
        shutil.copy2('/bin/sh', binary)
        work.append((scratch, output))
    def run(paths):
        return subprocess.run([sys.executable, '-c', script, *map(str, paths)],
                              capture_output=True, timeout=5)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(run, work))
    if all(result.returncode == 125 and b'namespace-denied:' in result.stderr for result in results):
        pytest.skip('host denies user namespaces; deterministic refusal is covered separately')
    for result, (scratch, output) in zip(results, work):
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == ['/mnt/program', '/mnt', '/mnt/input.json']
        assert (output / 'visible').read_text().splitlines() == ['/mnt/program', '/mnt', '/mnt/input.json']
        assert (scratch / 'input.json').read_bytes() == b'benign input'


def test_replay_deadline_bounds_a_partial_row_trickle(tmp_path):
    import threading
    endpoint = tmp_path / 'partial.sock'
    plan = Plan()
    binding = Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, 'a' * 64)
    generation = Generation('b' * 64, tmp_path / 'unused', plan, 0, binding)
    stopped = threading.Event()
    def respond(listener):
        connection, _ = listener.accept()
        with connection:
            connection.recv(4096)
            try:
                for byte in b'{"deliberately_partial": "' + b'x' * 100:
                    connection.sendall(bytes((byte,)))
                    if stopped.wait(.01):
                        return
            except (BrokenPipeError, ConnectionResetError):
                pass
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(endpoint))
        listener.listen(1)
        worker = threading.Thread(target=respond, args=(listener,))
        worker.start()
        try:
            end = time.monotonic() + .05
            client = replay.GPEReplayClient(endpoint, generation, timeout=5,
                                           deadline_monotonic=end)
            with pytest.raises(TimeoutError):
                client.status()
            assert time.monotonic() < end + 1
        finally:
            stopped.set()
            worker.join(timeout=1)
        assert not worker.is_alive()


def test_private_replay_copy_rejects_changed_bytes_before_use(tmp_path):
    import hashlib
    source = tmp_path / 'source'
    source.write_bytes(b'admitted input')
    expected = hashlib.sha256(source.read_bytes()).hexdigest()
    source.write_bytes(b'changed bytes!')
    destination = tmp_path / 'private input'
    with pytest.raises(ValueError, match='testcase changed'):
        replay._copy_testcase(source, destination, expected)


def _eventually(predicate, timeout=3):
    end = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < end, 'controlled subprocess did not finish'
        time.sleep(0.01)


@pytest.mark.parametrize('after_ready', [False, True])
def test_parent_death_reaps_namespace_worker_and_detached_native_child(tmp_path, after_ready):
    output = tmp_path / 'output'
    output.mkdir()
    (output / 'gpe-run.json').write_text('{}')
    native = '''import signal
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
while True:
    signal.pause()
'''
    worker = f'''import json, os, signal, subprocess, sys
from pathlib import Path
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = subprocess.Popen([sys.executable, '-c', {native!r}], start_new_session=True)
output = Path(sys.argv[2])
(output / 'native.json').write_text(json.dumps({{'pid': child.pid}}))
if sys.argv[3] == 'True':
    ready = Path(sys.argv[1])
    staging = ready.with_suffix('.tmp')
    staging.write_text(json.dumps({{'stop_reason': 'fixture-ready'}}))
    staging.replace(ready)
while True:
    signal.pause()
'''
    parent = f'''import json, signal, sys
from pathlib import Path
from binradar import gpe_replay as replay
from binradar.general_patch import Plan
from binradar.gpe_generation import Generation
output = Path(sys.argv[1])
start = replay.Supervisor.start
def launch(supervisor, command, **kwargs):
    ready = command[command.index('--ready-file') + 1]
    job = start(supervisor, [sys.executable, '-c', {worker!r}, ready, str(output), {str(after_ready)!r}], **kwargs)
    (output / 'worker.json').write_text(json.dumps({{'pid': job.pid, 'guardian': job.process.pid}}))
    return job
replay.Supervisor.start = launch
generation = Generation('a' * 64, output.parent / 'generation' / 'artifact', Plan(), 0)
with replay._namespace_resident(generation, output.parent, output.parent, output,
        timeout=0, child_timeout=1, attempts=1, entrypoint=None, overwrite=False,
        capture_max_bytes=32, deadline_monotonic=None):
    (output / 'yielded').write_text('ready')
    while True:
        signal.pause()
'''
    # The outer guardian also reaps the inner guardian after the simulated FINAL
    # process dies; the test never leaves zombies for the container's PID 1.
    with replay.Supervisor(graceful_timeout=0.25) as owner:
        job = owner.start([sys.executable, '-c', parent, str(output)],
                          stdout=Path(os.devnull), stderr=tmp_path / 'stderr', name='fixture FINAL')
        _eventually(lambda: (output / 'worker.json').exists() and (output / 'native.json').exists()
                    and (not after_ready or (output / 'yielded').exists()))
        worker_status = json.loads((output / 'worker.json').read_bytes())
        native_status = json.loads((output / 'native.json').read_bytes())
        os.kill(job.pid, signal.SIGKILL)
        assert owner.wait(job, timeout=3) == -signal.SIGKILL
        pids = [worker_status['pid'], worker_status['guardian'], native_status['pid']]
        _eventually(lambda: all(not Path(f'/proc/{pid}').exists() for pid in pids))
    assert (output / 'gpe-run.json').read_text() == '{}'


def test_absolute_deadline_bounds_unready_namespace_worker(tmp_path, monkeypatch):
    jobs = []
    start = replay.Supervisor.start
    def launch(supervisor, command, **kwargs):
        job = start(supervisor, [sys.executable, '-c', 'import time; time.sleep(30)'], **kwargs)
        jobs.append(job)
        return job
    monkeypatch.setattr(replay.Supervisor, 'start', launch)
    generation = Generation('a' * 64, tmp_path / 'generation' / 'artifact', Plan(), 0)
    end = time.monotonic() + 0.3
    with pytest.raises(TimeoutError, match='deadline reached'):
        with replay._namespace_resident(generation, tmp_path, tmp_path, tmp_path / 'output',
                timeout=0, child_timeout=1, attempts=1, entrypoint=None, overwrite=False,
                capture_max_bytes=32, deadline_monotonic=end):
            pytest.fail('unready worker was admitted')
    assert time.monotonic() < end + 1.5
    assert jobs[0].process.poll() == 0


@pytest.fixture
def environment_inputs(tmp_path, monkeypatch):
    import hashlib
    source, concrete, output, scratch = (tmp_path / name for name in ('source', 'concrete', 'output', 'scratch'))
    for path in (source, concrete, output, scratch):
        path.mkdir()
    artifact = tmp_path / 'generation' / 'artifact'
    artifact.parent.mkdir()
    artifact.write_bytes(b'benign fixture artifact')
    original = source / 'program'
    original.write_bytes(b'benign original')
    testcase = source / 'input'
    testcase.write_bytes(b'benign input')
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    plan = Plan()
    binding = Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, 'a' * 64)
    manifest = {
        'e9': {'num_traps': 0, 'exclude_ranges': '', 'relocated_calls': ''},
        'run': {'identity': {'binary': 'program', 'invocation': ['@@'],
                            'original_sha256': digest(original),
                            'poc': {'path': 'input', 'sha256': digest(testcase)}}},
        'observation': {}, 'providers': {}, 'files': {artifact.name: digest(artifact)},
        'runtime_manifest': 'runtime.json',
    }
    generation = Generation('b' * 64, artifact, plan, 0, binding, manifest)
    runner = SimpleNamespace(load_instruction_map=lambda _: {},
                             _original_executable_metadata=lambda: ([(0x1000, 0x2000)], 0x1000))
    monkeypatch.setattr(replay, '_source', lambda *args: (original, 0x1000))
    monkeypatch.setattr(replay._GenerationRunner, 'from_env', lambda *args: runner)
    monkeypatch.setattr(replay.observation_plan, 'artifact_observation_environment', lambda *a, **k: {})
    return generation, source, concrete, output, scratch


@pytest.mark.parametrize('wrong_locator', ['source', 'run'])
def test_frozen_replay_rejects_replaced_physical_source_before_runtime_preparation(
        environment_inputs, monkeypatch, wrong_locator):
    from binradar import gpe_generation
    generation, source, concrete, output, scratch = environment_inputs
    view = SimpleNamespace(source=source, run=concrete)
    monkeypatch.setattr(gpe_generation, 'generation_frozen_view', lambda *args: view)
    monkeypatch.setattr(replay, '_qasan_environment', lambda *args: pytest.fail('unbound replay started runtime preparation'))
    other = output / 'other'
    other.mkdir()
    with pytest.raises(ValueError, match='physical concrete run differs from frozen_view'):
        replay._environment(generation, other if wrong_locator == 'source' else source,
            other if wrong_locator == 'run' else concrete, output, scratch,
            timeout=10, child_timeout=1, entrypoint=0x1000)


def test_frozen_replay_uses_original_physical_probe_entrypoint(environment_inputs, monkeypatch):
    from binradar import gpe_generation
    generation, source, concrete, output, scratch = environment_inputs
    view = SimpleNamespace(source=source, run=concrete)
    monkeypatch.setattr(gpe_generation, 'generation_frozen_view', lambda *args: view)
    probes = []
    def probe(path):
        probes.append(Path(path))
        return SimpleNamespace(patch_loc=0x1000, patch_func_entry=0x1100)
    monkeypatch.setattr(replay.verifier.BinRadarProbeResult, 'from_sbsv', probe)
    monkeypatch.setattr(replay.paths, 'find_models_command', lambda *a, **k: ['inert-model-tool'])
    monkeypatch.setattr(replay, 'run_native', lambda *a, **k: None)
    environment, *_ = replay._environment(*environment_inputs, timeout=10, child_timeout=1, entrypoint=None)
    assert probes == [concrete / 'probe-results.sbsv']
    assert environment['BINRADAR_ENTRYPOINT'] == '0x1100'


def test_frozen_policy_keeps_generation_and_replay_limits_distinct(environment_inputs, monkeypatch):
    from binradar.gpe_policy import resolve_execution_policy
    monkeypatch.setenv('LC_ALL', 'C')
    policy = resolve_execution_policy(None, options={'child_timeout': 7,
        'replay_child_timeout': 11, 'replay_no_observation_limit': 9, 'qemu_rand_seed': '37'}, environ={})
    monkeypatch.setattr(replay.paths, 'find_models_command', lambda *a, **k: ['unused-fixture-tool'])
    monkeypatch.setattr(replay, 'run_native', lambda *a, **k: None)
    environment, *_ = replay._environment(*environment_inputs, timeout=20, child_timeout=7,
        entrypoint=0x1000, execution_policy=policy)
    assert environment['BINRADAR_FORKSERVER_CHILD_TIMEOUT'] == '7'
    assert environment['BINRADAR_REPLAY_CHILD_TIMEOUT'] == '11'
    assert environment['BINRADAR_REPLAY_NO_OBSERVATION_LIMIT'] == '9'
    assert environment['QEMU_RAND_SEED'] == '37'
    assert environment['LC_ALL'] == 'C.UTF-8'


def test_model_preparation_is_bounded_by_absolute_remaining_time(environment_inputs, monkeypatch):
    monkeypatch.setattr(replay.paths, 'find_models_command', lambda *a, **k:
                        [sys.executable, '-c', 'import time; time.sleep(30)'])
    end = time.monotonic() + 0.1
    with pytest.raises(subprocess.TimeoutExpired):
        replay._environment(*environment_inputs, timeout=0, child_timeout=1,
                            entrypoint=0x1000, deadline_monotonic=end)
    assert time.monotonic() < end + 1
    assert not (environment_inputs[3] / 'binradar-feedback').exists()


def test_model_preparation_uses_time_remaining_after_setup(environment_inputs, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(replay.time, 'monotonic', lambda: clock[0])
    original_source = replay._source
    def source(*args):
        clock[0] += 4
        return original_source(*args)
    monkeypatch.setattr(replay, '_source', source)
    monkeypatch.setattr(replay.paths, 'find_models_command', lambda *a, **k: ['fixture-models'])
    budgets = []
    def prepare(command, scratch, *, timeout):
        budgets.append(timeout)
        clock[0] += 2
    monkeypatch.setattr(replay, 'run_native', prepare)
    environment, *_ = replay._environment(*environment_inputs, timeout=20, child_timeout=1,
                                          entrypoint=0x1000, deadline_monotonic=110)
    assert budgets == [6]
    assert environment['BINRADAR_FORKSERVER_BASELINE_TIMEOUT'] == '4'


def test_absolute_deadline_interrupts_control_work_and_reaps_native_parent():
    import threading
    stopped = threading.Event()
    process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'],
                               start_new_session=True)
    service = SimpleNamespace(tracer=SimpleNamespace(process=process), request_shutdown=stopped.set)
    end = time.monotonic() + 0.05
    try:
        with pytest.raises(TimeoutError, match='deadline reached'):
            with replay._absolute_deadline(service, end):
                assert process.wait(timeout=2) == -signal.SIGKILL
        assert stopped.is_set()
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=2)
