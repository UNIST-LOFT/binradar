"""Real QEMU launch inputs, RSS accounting and cancellation boundaries."""
import os
import select
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from binradar import binradar_config, binradar_runtime, binradar_verifier, paths
from binradar import qasan_execution as qasan

_ACK = '[patch-info] [set true] [location 1000]\n[exit] [result ok]\n'


def _runner(tmp_path, monkeypatch, code, **settings):
    env = dict(BINARY='fixture', TEST_CMD='', PATCH_LOC='0x1000',
               BINRADAR_QEMU_EXEC_TIMEOUT='3', **settings)
    runner = binradar_verifier.BinRadarQemuRunner.from_env(str(tmp_path), env)
    monkeypatch.setattr(runner, 'get_qemu_stacktrace_command_for_binary',
                        lambda *a, **kw: [sys.executable, '-c', code])
    return runner


@pytest.mark.parametrize('trace', [False, True])
@pytest.mark.parametrize('action,reason', [
    ('os.kill(os.getpid(), signal.SIGKILL)', 'cancelled'),
    ('os.kill(os.getpid(), signal.SIGTERM)', 'cancelled'),
    ('os.kill(os.getpid(), signal.SIGABRT)', f'signal-{int(signal.SIGABRT)}'),
    ('sys.exit(86)', None),
])
def test_acknowledgement_cannot_hide_an_interruption(tmp_path, monkeypatch, trace, action, reason):
    runner = _runner(tmp_path, monkeypatch,
                     f'import os, signal, sys; sys.stderr.write({_ACK!r}); sys.stderr.flush(); {action}')
    result = (runner.test_with_file_trace('input', 42) if trace
              else runner.test_with_original('input'))
    assert runner.run_results.failure_reason == reason
    assert not runner.run_results.timed_out
    if reason:
        assert result is None and not runner.run_results.success
    else:
        assert result.is_normal_exit() and runner.run_results.success


@pytest.mark.parametrize('descendant', [False, True])
def test_rss_limit_rejects_partial_evidence(tmp_path, monkeypatch, descendant):
    action = 'import time; data = bytearray(48 << 20); time.sleep(5)'
    if descendant:
        action = f'import subprocess; subprocess.run([sys.executable, "-c", {action!r}])'
    runner = _runner(tmp_path, monkeypatch,
                     f'import sys; sys.stderr.write({_ACK!r}); sys.stderr.flush(); {action}',
                     BINRADAR_QEMU_MEMORY_MB='32')
    assert runner.test_with_original('input') is None
    assert runner.run_results.failure_reason == 'memory_limit'
    assert not runner.run_results.timed_out


def test_virtual_reservation_is_not_rss(tmp_path, monkeypatch):
    runner = _runner(tmp_path, monkeypatch,
                     'import mmap, time, sys; mapping = mmap.mmap(-1, 1 << 30); '
                     f'time.sleep(0.15); sys.stderr.write({_ACK!r})', BINRADAR_QEMU_MEMORY_MB='32')
    assert runner.test_with_original('input').is_normal_exit()


def test_cow_fork_does_not_double_count_rss(tmp_path, monkeypatch):
    if not Path('/proc/self/smaps_rollup').is_file():
        pytest.skip('requires /proc/<pid>/smaps_rollup')
    # Parent allocates 40 MiB and forks a child that shares it via COW without
    # modifying it; summed statm RSS would be ~80 MiB (> 64 MiB), while PSS is
    # ~40 MiB (<= 64 MiB).
    code = (
        'import os, sys, time\n'
        'data = bytearray(40 << 20)\n'
        'for i in range(0, len(data), 4096): data[i] = 1\n'
        'pid = os.fork()\n'
        'if pid == 0:\n'
        '    time.sleep(0.25)\n'
        '    os._exit(0)\n'
        'os.waitpid(pid, 0)\n'
        f'sys.stderr.write({_ACK!r})\n'
    )
    runner = _runner(tmp_path, monkeypatch, code, BINRADAR_QEMU_MEMORY_MB='64')
    result = runner.test_with_original('input')
    assert result is not None and result.is_normal_exit(), runner.run_results.failure_reason


def test_default_memory_limit():
    assert qasan.Limits().memory == 6144


def test_subject_limit_overrides_host_without_entering_symbolic_guest(tmp_path, monkeypatch):
    monkeypatch.setenv(qasan.MEMORY_KEY, '512')
    settings = dict(BINARY='fixture', POC_INPUT='input', TEST_CMD='', PATCH_LOC='0x1000',
                    BINRADAR_OUTDIR=str(tmp_path), BINRADAR_TIMEOUT='5',
                    BINRADAR_GENERATE_CONCRETE='1', BINRADAR_QEMU_MEMORY_MB='128')
    config = binradar_config.RunConfig.from_environment(str(tmp_path), settings)
    base = binradar_config.build_base_environment(config, 'unused')
    worker = binradar_config.build_worker_environment(config, base)
    assert qasan.Limits.from_env(worker).memory == 128
    phase = binradar_config.build_phase_environment(
        'probe', str(tmp_path), base, binradar_config.PhaseEnvironmentConfig(5, 5, False, 0))
    assert qasan.MEMORY_KEY not in phase


@pytest.mark.parametrize('empty_path', [False, True])
def test_supervision_preserves_real_guest_argv_and_envp(tmp_path, monkeypatch, empty_path):
    compiler = shutil.which('cc')
    if not compiler or not Path(paths.QASAN_QEMU_BIN).is_file() or not paths.qasan_library().is_file():
        pytest.skip('requires cc and the built BinRadar QEMU/preload pair')
    guest = tmp_path / 'guest'
    subprocess.run([compiler, '-x', 'c', '-', '-o', guest], check=True, text=True, input=r'''
#include <stdio.h>
int main(int argc, char **argv, char **envp) {
    FILE *out = fopen("observed", "w");
    if (!out) return 1;
    for (int i = 0; i < argc; ++i) fprintf(out, "arg=%s\n", argv[i]);
    for (; *envp; ++envp) fprintf(out, "env=%s\n", *envp);
    return fclose(out) != 0;
}
''')
    if empty_path:
        monkeypatch.setenv('PATH', '')
    command = [paths.QASAN_QEMU_BIN, '--asan', 'host', str(guest), '--', 'space here', 'last']
    env = {'FIRST': 'a=b', 'AFL_PATH': str(paths.qasan_library_dir()), 'LAST': 'z'}
    subprocess.run(command, env=env, cwd=tmp_path, timeout=5, check=True, capture_output=True)
    output = tmp_path / 'observed'
    expected = output.read_bytes()
    assert b'arg=space here\n' in expected and b'env=FIRST=a=b\n' in expected
    output.unlink()
    caller_env = dict(env, BINRADAR_QEMU_MEMORY_MB='128', QASAN_MAX_ALLOC_MB='1')
    result = qasan.execute(command, env=caller_env,
                           limits=qasan.Limits(memory=128), cwd=tmp_path, timeout=5)
    assert caller_env['BINRADAR_QEMU_MEMORY_MB'] == '128'
    assert caller_env['QASAN_MAX_ALLOC_MB'] == '1'
    assert result.success and result.exit_code == 0, result.stderr
    assert output.read_bytes() == expected


def test_tree_rss_ignores_task_and_descendant_permission_errors(tmp_path, monkeypatch):
    real_read_bytes = Path.read_bytes
    real_iterdir = Path.iterdir

    def fake_read_bytes(self):
        if self == Path('/proc/100/statm'):
            return b'100 10 0 0 0 0 0\n'
        if self == Path('/proc/100/task/100/children'):
            return b'200 201\n'
        if self == Path('/proc/200/statm'):
            raise PermissionError('non-dumpable descendant')
        if self == Path('/proc/201/statm'):
            return b'100 5 0 0 0 0 0\n'
        if self == Path('/proc/201/task/201/children'):
            raise PermissionError('unreadable children')
        return real_read_bytes(self)

    def fake_iterdir(self):
        if self == Path('/proc/100/task'):
            return iter([Path('/proc/100/task/100')])
        if self == Path('/proc/201/task'):
            return iter([Path('/proc/201/task/201')])
        return real_iterdir(self)

    monkeypatch.setattr(Path, 'read_bytes', fake_read_bytes)
    monkeypatch.setattr(Path, 'iterdir', fake_iterdir)
    assert qasan._tree_rss(100) == 15 * qasan._PAGE

    monkeypatch.setattr(Path, 'read_bytes', lambda self: (_ for _ in ()).throw(PermissionError('root')))
    with pytest.raises(PermissionError):
        qasan._tree_rss(100)


@pytest.mark.parametrize('interrupt', ['abort', 'exception'])
def test_supervisor_cleans_session_before_propagating(tmp_path, interrupt):
    registry = binradar_runtime.PROCESS_REGISTRY
    with pytest.raises(SystemExit):
        with qasan.spawn([sys.executable, '-c', 'import time; time.sleep(10)'],
                         limits=qasan.Limits(), env={}, cwd=tmp_path) as run:
            assert registry.contains(run.process)
            if interrupt == 'abort':
                registry.stop(run.process)
                assert run.process.wait(timeout=2) == -signal.SIGKILL
            raise SystemExit(1)
    assert not registry.contains(run.process)
    assert run.process.returncode == -signal.SIGKILL
    with pytest.raises(ProcessLookupError):
        os.killpg(run.process.pid, 0)


@pytest.mark.parametrize('empty_path', [False, True])
def test_parent_sigkill_terminates_executing_child(empty_path, monkeypatch):
    if empty_path:
        monkeypatch.setenv('PATH', '')
    script = '''
import sys
from binradar import qasan_execution as qasan
with qasan.spawn([sys.executable, '-c', 'import os,time; print(os.getpid(),flush=True); time.sleep(10)'],
                 env={}, limits=qasan.Limits()) as run:
    run.process.wait()
'''
    with subprocess.Popen([sys.executable, '-c', script], stdout=subprocess.PIPE) as owner:
        try:
            assert owner.stdout is not None
            assert select.select([owner.stdout], [], [], 5)[0]
            child = int(owner.stdout.readline())
            fd = os.pidfd_open(child)
            try:
                owner.kill()
                owner.wait(timeout=2)
                assert select.select([fd], [], [], 2)[0], 'QEMU session survived parent SIGKILL'
            finally:
                os.close(fd)
        finally:
            owner.kill()
