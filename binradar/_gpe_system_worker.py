"""Private single-threaded SYSTEM fork workers; a mount view is not a sandbox."""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
import fcntl
import json
from multiprocessing.reduction import recvfds, sendfds
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time


class NamespaceUnavailable(ValueError):
    """A requested private mount view could not be established."""


def runtime_policy(manifest, policy=None):
    from .gpe_policy import (resolve_execution_policy, validate_execution_identity,
                             validate_execution_policy)
    if policy is not None:
        return validate_execution_policy(policy)
    supplied = manifest.get('execution_policy')
    if supplied is None:
        return resolve_execution_policy(None, environ={})
    if isinstance(supplied, dict) and 'effective' in supplied:
        return validate_execution_policy(supplied)
    # Generations save the execution-only identity, not scheduling settings.
    return resolve_execution_policy(None, options=validate_execution_identity(supplied), environ={})


def _launcher():
    root = str(Path(__file__).resolve().parent.parent)
    code = (f'import sys; sys.path.insert(0, {root!r}); '
            'from binradar._gpe_system_worker import keeper_main; keeper_main()')
    return [sys.executable, '-I', '-c', code]


def _send(channel, value):
    data = json.dumps(value).encode()
    channel.sendall(struct.pack('!I', len(data)) + data)


def _receive(channel):
    def exact(size):
        result = bytearray()
        while len(result) < size:
            chunk = channel.recv(size - len(result))
            if not chunk:
                raise EOFError('SYSTEM worker disconnected')
            result.extend(chunk)
        return result
    return json.loads(exact(struct.unpack('!I', exact(4))[0]))


def _kill_group(pid):
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _parent_death(parent):
    if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0):
        raise OSError(ctypes.get_errno(), 'SYSTEM parent-death signal')
    if os.getppid() != parent:
        raise RuntimeError('SYSTEM owner exited during startup')


class _Guest:
    def __init__(self, keeper, pid):
        self.keeper, self.pid = keeper, pid
        self.channel = keeper.channel.dup()
        self.lock = threading.Lock()
        self.returncode = None
        self.args = 'private SYSTEM guest'

    def wait(self, timeout=None):
        with self.lock:
            if self.returncode is None:
                try:
                    ready, _, _ = select.select([self.channel], [], [], timeout)
                    if not ready:
                        raise subprocess.TimeoutExpired(self.args, timeout)
                    self.returncode = _receive(self.channel)['status']
                except (EOFError, OSError) as exc:
                    raise RuntimeError('SYSTEM worker closed during execution') from exc
            return self.returncode

    def poll(self):
        try:
            return self.wait(timeout=0)
        except subprocess.TimeoutExpired:
            return None


class _Keeper:
    def __init__(self, deadline, memory_mb):
        from .binradar_runtime import PROCESS_REGISTRY
        from .native_exec import native_environment
        self.channel, child = socket.socketpair()
        self.process = None
        self.guest = None
        self.lock = threading.RLock()
        self.closed = False
        try:
            self.process = subprocess.Popen([*_launcher(), str(child.fileno()), str(os.getpid())],
                pass_fds=(child.fileno(),), env=native_environment(), start_new_session=True,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            PROCESS_REGISTRY.register(self.process, owner_waits=True)
            child.close()
            setup_end = time.monotonic() + 60
            while True:
                cutoff = deadline() if callable(deadline) else deadline
                stop = setup_end if cutoff is None else min(setup_end, cutoff)
                remaining = stop - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('execution-deadline during mount namespace setup')
                delay = min(.05, remaining) if callable(deadline) else remaining
                if select.select([self.channel], [], [], delay)[0]:
                    break
            try:
                reply = _receive(self.channel)
            except EOFError as exc:
                raise NamespaceUnavailable('mount-namespace-unavailable: worker exited during setup') from exc
            if 'error' in reply:
                raise NamespaceUnavailable(f'mount-namespace-unavailable: {reply["error"]}')
        except BaseException:
            self.close()
            raise
        finally:
            child.close()

    @contextmanager
    def spawn(self, config, fds, limits):
        from . import qasan_execution
        from .binradar_runtime import PROCESS_REGISTRY
        # A calling thread owns its resident; this lock only arbitrates close.
        with self.lock:
            if self.closed:
                raise RuntimeError('SYSTEM namespace workers closed')
            _send(self.channel, config)
            sendfds(self.channel, fds)
            try:
                reply = _receive(self.channel)
            except EOFError as exc:
                raise RuntimeError('SYSTEM worker exited before guest startup') from exc
            if 'error' in reply:
                raise NamespaceUnavailable(f'mount-namespace-unavailable: {reply["error"]}')
            guest = self.guest = _Guest(self, reply['pid'])
            run = qasan_execution.Execution(guest, limits)
            PROCESS_REGISTRY.register(guest, owner_waits=True)
            monitor = threading.Thread(target=run.watch, daemon=True)
            monitor.start()
        try:
            yield run
        finally:
            run.stop.set()
            monitor.join()
            with self.lock:
                try:
                    _kill_group(guest.pid)
                    if not self.closed:
                        guest.wait()
                finally:
                    PROCESS_REGISTRY.unregister(guest)
                    guest.channel.close()
                    if self.guest is guest:
                        self.guest = None

    def close(self):
        from .binradar_runtime import PROCESS_REGISTRY
        with self.lock:
            if self.closed:
                return
            self.closed = True
            if self.guest is not None:
                _kill_group(self.guest.pid)
                try:
                    self.guest.wait()
                except RuntimeError:
                    pass
            if self.process is not None:
                try:
                    _kill_group(self.process.pid)
                    self.process.wait()
                finally:
                    PROCESS_REGISTRY.unregister(self.process)
            # Wake a waiter without racing reuse of the descriptor number.
            try:
                self.channel.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.channel.close()


class NamespaceWorkers:
    """One idle-blocking resident per caller thread; close is terminal."""
    def __init__(self):
        self.workers = {}
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.closed = False

    def acquire(self, deadline, memory_mb):
        cutoff = deadline() if callable(deadline) else deadline
        if cutoff is not None and time.monotonic() >= cutoff:
            raise TimeoutError('execution-deadline')
        def startup_deadline():
            if self.stopping.is_set():
                raise RuntimeError('SYSTEM namespace workers closed')
            return deadline() if callable(deadline) else deadline

        # Construction stays owned until publication, including concurrent close.
        with self.lock:
            if self.stopping.is_set():
                raise RuntimeError('SYSTEM namespace workers closed')
            for thread, stale in list(self.workers.items()):
                if not thread.is_alive():
                    stale.close()
                    del self.workers[thread]
            key = threading.current_thread()
            keeper = self.workers.get(key)
            if keeper is not None and keeper.process.poll() is not None:
                keeper.close()
                del self.workers[key]
                keeper = None
            if keeper is None:
                keeper = _Keeper(startup_deadline, memory_mb)
                self.workers[key] = keeper
            return keeper

    def close(self):
        self.stopping.set()
        with self.lock:
            self.closed = True
            workers, self.workers = self.workers, {}
            for keeper in workers.values():
                keeper.close()


@contextmanager
def spawn(command, *, env, work, binary, staged, enabled=False, workers=None,
          deadline=None, memory_mb=6144, pass_fds=(), stdin=subprocess.DEVNULL,
          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
    """Keep mounts and forks outside the threaded parent, with active-only RSS checks."""
    from . import qasan_execution
    if not enabled:
        with qasan_execution.spawn(command, limits=qasan_execution.Limits(memory_mb),
                env=env, cwd=work, pass_fds=pass_fds, stdin=stdin, stdout=stdout, stderr=stderr) as run:
            yield run
        return
    work = Path(work).resolve(strict=True)
    binary_argument, input_argument = str(binary), str(staged)
    binary, staged = Path(binary).resolve(strict=True), Path(staged).resolve(strict=True)
    if not staged.is_relative_to(work):
        raise NamespaceUnavailable('mount-namespace-unavailable: SYSTEM input requires private scratch')
    from ._mount_namespace import _target_for
    try:
        control_paths = [Path(value).resolve() for value in (*command, *env.values())
                         if isinstance(value, str) and value.startswith('/')]
        target = _target_for(work, binary, *control_paths)
    except ValueError as exc:
        raise NamespaceUnavailable(f'mount-namespace-unavailable: {exc}') from exc
    owned = workers is None
    workers = NamespaceWorkers() if owned else workers
    opened = []
    try:
        standard = []
        for stream, flags in ((stdin, os.O_RDONLY), (stdout, os.O_WRONLY), (stderr, os.O_WRONLY)):
            if stream == subprocess.DEVNULL:
                fd = os.open(os.devnull, flags)
                opened.append(fd)
            else:
                fd = stream if isinstance(stream, int) else stream.fileno()
            standard.append(fd)
        guest_env = dict(env)
        guest_env.pop(qasan_execution.MEMORY_KEY, None)
        guest_env.pop('QASAN_MAX_ALLOC_MB', None)
        config = {'command': command, 'env': guest_env, 'work': str(work),
                  'target': str(target),
                  'binary': str(binary), 'input': str(staged), 'pass_fds': list(pass_fds),
                  'binary_argument': binary_argument, 'input_argument': input_argument}
        keeper = workers.acquire(deadline, memory_mb)
        with keeper.spawn(config, [*standard, *pass_fds], qasan_execution.Limits(memory_mb)) as run:
            yield run
    finally:
        for fd in opened:
            os.close(fd)
        if owned:
            workers.close()


def _exec_guest(config, fds, parent):
    from . import _mount_namespace as mounts
    try:
        _parent_death(parent)
        os.setpgrp()
        destinations = [0, 1, 2, *config['pass_fds']]
        # Received descriptors can overlap the requested guest numbers.
        copies = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, max(destinations) + 1) for fd in fds]
        for fd in fds:
            os.close(fd)
        for source, target in zip(copies, destinations, strict=True):
            os.dup2(source, target, inheritable=True)
            os.close(source)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.unshare(0x00020000):
            raise OSError(ctypes.get_errno(), 'private child mount namespace')
        work, binary, staged = (Path(config[key]) for key in ('work', 'binary', 'input'))
        identity = staged.stat()
        name = Path(config['binary_argument']).name
        target = Path(config['target'])
        guest_binary = target / name
        local_binary = work / name
        if local_binary.exists():
            raise ValueError('SYSTEM executable collides with scratch input')
        local_binary.touch(mode=0o700)
        mounts.bind(work, target)
        if (not target.samefile(work)
                or (target / staged.relative_to(work)).stat() != identity):
            raise ValueError('SYSTEM mount changed input identity or output visibility')
        mounts.bind(binary, guest_binary)
        mounts.readonly(guest_binary)
        guest_input = str(target / staged.relative_to(work))
        replacements = {str(binary): str(guest_binary), str(staged): guest_input,
                        config['binary_argument']: str(guest_binary),
                        config['input_argument']: guest_input}
        command = [replacements[arg] if arg in replacements else arg.replace(str(work) + '/', str(target) + '/')
                   for arg in config['command']]
        os.chdir(target)
        env = config['env']
        env.update(HOME=str(target), TMPDIR=str(target), PWD=str(target))
        env.pop('OLDPWD', None)
        os.execvpe(command[0], command, env)
    except (OSError, ValueError, RuntimeError) as exc:
        os.write(2, f'[gpe-error] mount-namespace-unavailable: {exc}\n'.encode())
    finally:
        os._exit(125)


def keeper_main():
    from . import _mount_namespace as mounts
    channel = socket.socket(fileno=int(sys.argv[1]))
    try:
        _parent_death(int(sys.argv[2]))
        mounts.unshare()
    except (OSError, ValueError, RuntimeError) as exc:
        _send(channel, {'error': str(exc)})
        return
    _send(channel, {'ready': True})
    while True:
        try:
            config = _receive(channel)
        except EOFError:
            return
        fds = recvfds(channel, 256)
        try:
            parent = os.getpid()
            pid = os.fork()
            if pid == 0:
                channel.close()
                _exec_guest(config, fds, parent)
            # Establish the group before publishing its PID to the supervisor.
            try:
                os.setpgid(pid, pid)
            except (ProcessLookupError, PermissionError):
                # The child establishes the same group before exec.
                pass
        finally:
            for fd in fds:
                os.close(fd)
        _send(channel, {'pid': pid})
        _, status = os.waitpid(pid, 0)
        _kill_group(pid)
        _send(channel, {'status': os.waitstatus_to_exitcode(status)})
