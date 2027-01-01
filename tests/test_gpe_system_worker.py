"""Benign SYSTEM worker lifecycle checks; no provider or vulnerable program."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

import pytest

from binradar import _gpe_system_worker as worker, qasan_execution
from binradar.binradar_runtime import PROCESS_REGISTRY
from binradar.native_exec import native_environment


def test_disabled_namespace_preserves_command_and_never_stages(tmp_path, monkeypatch):
    command = ['/unavailable-binary', 'argument with spaces']
    sentinel = object()
    @contextmanager
    def spawn(actual, **options):
        assert actual is command and options['pass_fds'] == ()
        yield sentinel
    monkeypatch.setattr(qasan_execution, 'spawn', spawn)
    with worker.spawn(command, env={}, work=tmp_path, binary=Path('/unavailable-binary'),
                      staged=tmp_path / 'absent-input') as actual:
        assert actual is sentinel
    assert not list(tmp_path.iterdir())


def test_namespace_denial_is_explicit(monkeypatch):
    root = str(Path(worker.__file__).resolve().parent.parent)
    code = (f'import sys; sys.path.insert(0, {root!r}); '
            'from binradar import _gpe_system_worker as w, _mount_namespace as m; '
            'm.unshare=lambda: (_ for _ in ()).throw(PermissionError("fixture denied")); '
            'w.keeper_main()')
    monkeypatch.setattr(worker, '_launcher', lambda: [sys.executable, '-I', '-c', code])
    before = {p.pid for p, _ in PROCESS_REGISTRY.snapshot()}
    fd_count = len(os.listdir('/proc/self/fd'))
    with pytest.raises(worker.NamespaceUnavailable, match='mount-namespace-unavailable: fixture denied'):
        worker._Keeper(time.monotonic() + 5, 64)
    assert {p.pid for p, _ in PROCESS_REGISTRY.snapshot()} == before
    assert len(os.listdir('/proc/self/fd')) == fd_count


def test_resident_reuse_has_no_case_limit_or_idle_watchdog(monkeypatch):
    created = []
    class Keeper:
        def __init__(self, deadline, memory_mb):
            self.closed = False
            self.process = type('Process', (), {'poll': lambda self: None})()
            created.append(self)
        def close(self):
            self.closed = True
    monkeypatch.setattr(worker, '_Keeper', Keeper)
    workers = worker.NamespaceWorkers()
    first = workers.acquire(None, 32)
    for _ in range(100):
        assert workers.acquire(None, 32) is first
    assert len(created) == 1
    workers.close()
    workers.close()
    assert first.closed
    with pytest.raises(RuntimeError, match='workers closed'):
        workers.acquire(None, 32)
    with pytest.raises(TimeoutError, match='execution-deadline'):
        worker.NamespaceWorkers().acquire(0, 32)


def test_close_cannot_lose_concurrent_acquire(monkeypatch):
    entered, release, closing = threading.Event(), threading.Event(), threading.Event()
    created = []
    class Keeper:
        def __init__(self, deadline, memory_mb):
            self.closed = False
            created.append(self)
            entered.set()
            assert release.wait(2)
        def close(self):
            self.closed = True
    monkeypatch.setattr(worker, '_Keeper', Keeper)
    workers = worker.NamespaceWorkers()
    def close():
        closing.set()
        workers.close()
    with ThreadPoolExecutor(max_workers=2) as pool:
        acquire = pool.submit(workers.acquire, None, 32)
        assert entered.wait(2)
        closed = pool.submit(close)
        assert closing.wait(2)
        release.set()
        acquire.result(timeout=2)
        closed.result(timeout=2)
    assert len(created) == 1 and created[0].closed
    assert workers.closed and not workers.workers
    with pytest.raises(RuntimeError, match='workers closed'):
        workers.acquire(None, 32)


@pytest.fixture
def inert_resident(monkeypatch):
    """Exercise real resident IPC/fork/reaping without requiring user namespaces."""
    root = str(Path(worker.__file__).resolve().parent.parent)
    code = f'''
import sys, os
sys.path.insert(0, {root!r})
from binradar import _gpe_system_worker as w, _mount_namespace as m
m.unshare = lambda: None
def execute(config, fds, parent):
    w._parent_death(parent)
    os.setpgrp()
    targets = [0, 1, 2, *config['pass_fds']]
    copies = [w.fcntl.fcntl(fd, w.fcntl.F_DUPFD_CLOEXEC, max(targets) + 1) for fd in fds]
    for fd in fds: os.close(fd)
    for source, target in zip(copies, targets):
        os.dup2(source, target, inheritable=True)
        os.close(source)
    os.chdir(config['work'])
    os.execvpe(config['command'][0], config['command'], config['env'])
w._exec_guest = execute
w.keeper_main()
'''
    monkeypatch.setattr(worker, '_launcher', lambda: [sys.executable, '-I', '-c', code])


def test_resident_fd_passing_cancellation_close_and_idle_ownership(tmp_path, inert_resident, monkeypatch):
    workers = worker.NamespaceWorkers()
    staged = tmp_path / 'input.ext'
    staged.write_bytes(b'benign')
    before = {p.pid for p, _ in PROCESS_REGISTRY.snapshot()}
    fd_count = len(os.listdir('/proc/self/fd'))
    watches = []
    original_watch = qasan_execution.Execution.watch
    def watch(run):
        watches.append(run.process.pid)
        original_watch(run)
    monkeypatch.setattr(qasan_execution.Execution, 'watch', watch)
    keeper = workers.acquire(time.monotonic() + 5, 128)
    assert watches == []  # No permanent 50 ms keeper watchdog.
    resident_pid = keeper.process.pid
    try:
        with (tmp_path / 'branches').open('w+b') as output:
            for _ in range(3):
                with worker.spawn(['/bin/bash', '-c', 'printf transferred >&"$PATCH_FD"'],
                        env={**native_environment(), 'PATCH_FD': str(output.fileno())},
                        work=tmp_path, binary=Path('/bin/bash'), staged=staged,
                        enabled=True, workers=workers, memory_mb=128,
                        pass_fds=(output.fileno(),)) as run:
                    assert run.process.wait(timeout=2) == 0
                assert keeper.process.pid == resident_pid
            output.seek(0)
            assert output.read() == b'transferred' * 3
        with worker.spawn(['/bin/sh', '-c', 'exec sleep 10'], env=native_environment(),
                work=tmp_path, binary=Path('/bin/sh'), staged=staged,
                enabled=True, workers=workers, memory_mb=128) as run:
            guest = run.process
            with pytest.raises(subprocess.TimeoutExpired):
                guest.wait(timeout=.01)
            # Concurrent owner close must interrupt the guest, reap it, and not
            # race a response FD being closed/reused by another thread.
            with ThreadPoolExecutor(max_workers=1) as pool:
                closed = pool.submit(workers.close)
                assert guest.wait(timeout=2) == -9
                closed.result(timeout=2)
        with pytest.raises(ChildProcessError):
            os.waitpid(resident_pid, os.WNOHANG)
        assert not Path(f'/proc/{guest.pid}').exists()
    finally:
        workers.close()
    assert len(watches) == 4
    assert {p.pid for p, _ in PROCESS_REGISTRY.snapshot()} == before
    assert len(os.listdir('/proc/self/fd')) == fd_count


def test_real_namespace_paths_mount_cleanup_and_concurrent_workdirs(tmp_path):
    binary = Path('/bin/sh').resolve(strict=True)
    workers = worker.NamespaceWorkers()
    host_namespace = os.readlink('/proc/self/ns/mnt')
    def execute(name):
        keeper = workers.acquire(time.monotonic() + 5, 128)
        mountinfo = Path(f'/proc/{keeper.process.pid}/mountinfo')
        initial_mounts = mountinfo.read_bytes()
        results = []
        for iteration in range(3):
            work = tmp_path / f'{name}-{iteration}'
            work.mkdir()
            staged = work / '.gpe-input.ext'
            staged.write_bytes(b'benign')
            output = work / 'stdout'
            with output.open('w+b') as stream, (work / 'stderr').open('w+b') as errors:
                with worker.spawn([str(binary), '-c',
                        'printf "%s|%s|%s|%s|" "$PWD" "$HOME" "$TMPDIR" "$0"; '
                        'cat .gpe-input.ext; printf visible > output'], env=native_environment(),
                        work=work, binary=binary, staged=staged, enabled=True, workers=workers,
                        deadline=time.monotonic() + 5, memory_mb=128, stdout=stream, stderr=errors) as run:
                    status = run.process.wait(timeout=2)
                errors.seek(0)
                assert status == 0, errors.read().decode(errors='replace')
                stream.seek(0)
                results.append(stream.read())
            assert (work / 'output').read_bytes() == b'visible'
            assert staged.read_bytes() == b'benign'
            assert mountinfo.read_bytes() == initial_mounts  # No mounts in the resident.
        return results
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(execute, name) for name in ('short', 'longer workdir with spaces')]
            try:
                results = [future.result() for future in futures]
            except worker.NamespaceUnavailable as exc:
                pytest.skip(f'kernel denies requested user/mount namespace: {exc}')
        expected = f'/mnt|/mnt|/mnt|/mnt/{binary.name}|benign'.encode()
        assert all(output == expected for outputs in results for output in outputs)
        assert os.readlink('/proc/self/ns/mnt') == host_namespace
        pids = [keeper.process.pid for keeper in workers.workers.values()]
    finally:
        workers.close()
    assert not workers.workers
    assert all(not Path(f'/proc/{pid}').exists() for pid in pids)


def test_real_namespace_workspace_under_mnt_keeps_output_and_control_visible():
    import tempfile
    try:
        temporary = tempfile.TemporaryDirectory(prefix='gpe-system-test-', dir='/mnt')
    except OSError as exc:
        pytest.skip(f'no writable /mnt fixture directory: {exc}')
    workers = worker.NamespaceWorkers()
    with temporary:
        root = Path(temporary.name)
        staged = root / '.input'
        staged.write_bytes(b'benign')
        try:
            with (root / 'stdout').open('w+b') as output:
                with worker.spawn(['/bin/sh', '-c', 'printf "%s|" "$PWD"; cat .input; printf visible > result'],
                        env=native_environment(), work=root, binary=Path('/bin/sh'), staged=staged,
                        enabled=True, workers=workers, deadline=time.monotonic() + 5,
                        memory_mb=128, stdout=output) as run:
                    assert run.process.wait(timeout=2) == 0
                output.seek(0)
                assert output.read() == b'/media|benign'
            assert (root / 'result').read_bytes() == b'visible'
            assert staged.read_bytes() == b'benign'
        except worker.NamespaceUnavailable as exc:
            pytest.skip(f'kernel denies requested user/mount namespace: {exc}')
        finally:
            workers.close()


def test_real_namespace_concurrent_close_reaps_active_guest(tmp_path):
    workers = worker.NamespaceWorkers()
    staged = tmp_path / 'input'
    staged.write_bytes(b'benign')
    host_namespace = os.readlink('/proc/self/ns/mnt')
    try:
        try:
            with worker.spawn(['/bin/sh', '-c', 'exec sleep 10'], env=native_environment(),
                    work=tmp_path, binary=Path('/bin/sh'), staged=staged,
                    enabled=True, workers=workers, deadline=time.monotonic() + 5,
                    memory_mb=128) as run:
                guest = run.process
                resident_pid = next(iter(workers.workers.values())).process.pid
                with pytest.raises(subprocess.TimeoutExpired):
                    guest.wait(timeout=.01)
                guest_namespace = os.readlink(f'/proc/{guest.pid}/ns/mnt')
                assert guest_namespace != host_namespace
                with ThreadPoolExecutor(max_workers=1) as pool:
                    closing = pool.submit(workers.close)
                    assert guest.wait(timeout=2) == -9
                    closing.result(timeout=2)
        except worker.NamespaceUnavailable as exc:
            pytest.skip(f'kernel denies requested user/mount namespace: {exc}')
    finally:
        workers.close()
    assert not Path(f'/proc/{guest.pid}').exists()
    assert not Path(f'/proc/{resident_pid}').exists()
    assert not workers.workers
    assert os.readlink('/proc/self/ns/mnt') == host_namespace


def test_concurrent_close_cancels_pending_namespace_setup(monkeypatch):
    root = str(Path(worker.__file__).resolve().parent.parent)
    code = (f'import sys, time; sys.path.insert(0, {root!r}); '
            'from binradar import _gpe_system_worker as w, _mount_namespace as m; '
            'm.unshare=lambda: time.sleep(10); w.keeper_main()')
    monkeypatch.setattr(worker, '_launcher', lambda: [sys.executable, '-I', '-c', code])
    started = threading.Event()
    processes = []
    popen = worker.subprocess.Popen
    def launch(*args, **kwargs):
        process = popen(*args, **kwargs)
        processes.append(process)
        started.set()
        return process
    monkeypatch.setattr(worker.subprocess, 'Popen', launch)
    workers = worker.NamespaceWorkers()
    before = {p.pid for p, _ in PROCESS_REGISTRY.snapshot()}
    fd_count = len(os.listdir('/proc/self/fd'))
    with ThreadPoolExecutor(max_workers=2) as pool:
        acquiring = pool.submit(workers.acquire, None, 128)
        assert started.wait(2)
        closing = pool.submit(workers.close)
        closing.result(timeout=2)
        with pytest.raises(RuntimeError, match='workers closed'):
            acquiring.result(timeout=2)
    assert processes[0].poll() is not None
    assert workers.closed and not workers.workers
    assert {p.pid for p, _ in PROCESS_REGISTRY.snapshot()} == before
    assert len(os.listdir('/proc/self/fd')) == fd_count
