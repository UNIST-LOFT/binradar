"""Bounded Linux process supervision, including descendants that call setsid.

Each job has a small, dedicated subreaper. It never adopts another caller's
children, and remains alive after the command exits to own orphaned descendants.
PID file descriptors, rather than remembered process-group numbers, authorize
signals. No process-wide subreaper setting is changed in the calling process.
"""

import ctypes
import errno
import json
import math
import os
import select
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path

_POLL = 0.02
_KILL_WAIT = 1.0


class RunnerInterrupted(Exception):
    def __init__(self, signum: int = signal.SIGINT):
        self.signum = signum
        self.exit_code = 128 + signum
        super().__init__(f"runner interrupted by signal {signum}")


class RunnerTimeout(Exception):
    def __init__(self, job: "Job", timeout: float):
        self.job = job
        self.timeout = timeout
        self.exit_code = 124
        super().__init__(f"{job.name} exceeded {timeout:g}s wall timeout")


class _Channel:
    def __init__(self, connection: socket.socket):
        self.connection = connection
        self.buffer = b""
        self.eof = False

    def send(self, message: dict) -> None:
        self.connection.sendall(json.dumps(message).encode() + b"\n")

    def receive(self) -> list[dict]:
        try:
            data = self.connection.recv(65536)
        except BlockingIOError:
            return []
        except ConnectionResetError:
            # A guardian can close after its terminal record while our stop
            # request remains unread. Preserve that record and observe EOF.
            data = b""
        if not data:
            self.eof = True
        self.buffer += data
        lines = self.buffer.split(b"\n")
        self.buffer = lines.pop()
        return [json.loads(line) for line in lines]


@dataclass
class Job:
    """Command status is separate from its descendant-owning guardian status.

    ``process`` is the guardian Popen; use ``poll`` / ``returncode`` for the
    command, whose PID is ``pid``. The guardian may outlive a completed command.
    """

    process: subprocess.Popen
    name: str
    stdout_path: Path | None
    stderr_path: Path | None
    _channel: _Channel = field(repr=False)
    pid: int = 0
    _returncode: int | None = field(default=None, repr=False)
    _done: bool = field(default=False, repr=False)
    _final_code: int | None = field(default=None, repr=False)
    _survivors: list[int] = field(default_factory=list, repr=False)
    _error: str | None = field(default=None, repr=False)

    def _drain(self) -> None:
        connection = self._channel.connection
        if connection.fileno() < 0:
            return
        while not self._done and not self._channel.eof and select.select([connection], [], [], 0)[0]:
            for event in self._channel.receive():
                if "pid" in event:
                    self.pid = event["pid"]
                if "error" in event:
                    self._error = event["error"]
                if "survivors" in event:
                    self._survivors = event["survivors"]
                    self._final_code = event.get("returncode")
                    self._done = True
                elif "returncode" in event:
                    # The leader exited but the guardian still owns children.
                    self._returncode = event["returncode"]
        # Sending the terminal record and exiting are not atomic. Don't let a
        # caller stop polling a finished stage before we have reaped it. Never
        # block here, or retract an already reported leader exit.
        if (self._done or self._channel.eof) and self.process.poll() is not None:
            if self._final_code is not None:
                self._returncode = self._final_code
            connection.close()

    def poll(self) -> int | None:
        self._drain()
        if self._error:
            raise RuntimeError(f"{self.name}: {self._error}")
        if self._channel.eof and not self._done:
            raise RuntimeError(f"{self.name}: process guardian exited unexpectedly")
        return self._returncode

    @property
    def returncode(self) -> int | None:
        return self.poll()


class Supervisor:
    def __init__(self, graceful_timeout: float, *, held_fds: tuple[int, ...] = ()):
        if not math.isfinite(graceful_timeout) or graceful_timeout <= 0:
            raise ValueError("graceful_timeout must be positive and finite")
        self.graceful_timeout = graceful_timeout
        # Keep directory flock descriptions alive if the orchestrator dies.
        # Only guardians inherit them; their actual commands close all extra fds.
        self.held_fds = held_fds
        self.jobs: list[Job] = []
        self._active: list[Job] = []
        self._signal: int | None = None
        self._force = False
        self._handlers: dict[int, Callable | int | None] = {}
        self._closed = False
        self._entered = False
        self.survivors: list[int] = []
        self.cleanup_error: str | None = None

    @property
    def interrupted(self) -> bool:
        return self._signal is not None

    @property
    def exit_code(self) -> int | None:
        return 128 + self._signal if self._signal is not None else None

    def request_stop(self, signum: int = signal.SIGINT) -> None:
        # Signal handlers only update flags: no I/O, waits, or reentrant cleanup.
        if self._signal is None:
            self._signal = signum
        else:
            self._force = True

    def __enter__(self) -> "Supervisor":
        if self._entered or self._closed:
            raise RuntimeError("supervisor cannot be entered twice")
        self._entered = True
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGINT, signal.SIGTERM):
                self._handlers[signum] = signal.getsignal(signum)
                signal.signal(signum, lambda number, frame: self.request_stop(number))
        return self

    def check(self, guards: tuple[Job, ...] = ()) -> None:
        if self._signal is not None:
            raise RunnerInterrupted(self._signal)
        # A concurrent stage or the last orphan of an earlier launcher can
        # finish while we wait for a different command. Never waitpid(-1) in
        # the caller: it may also own processes outside this supervisor.
        for index in range(len(self._active) - 1, -1, -1):
            job = self._active[index]
            if job.process.poll() is not None:
                job._drain()
                self._active.pop(index)
        for guard in guards:
            status = guard.poll()
            if status is not None:
                raise RuntimeError(f"{guard.name} exited before shutdown (exit {status})")

    def start(self, argv: list[str], *, cwd: Path | None = None,
              stdout: Path | None = None, stderr: Path | None = None,
              env: dict | None = None, name: str, terminal: dict | None = None) -> Job:
        if self._closed:
            raise RuntimeError("supervisor is closed")
        self.check()
        if not argv:
            raise ValueError("empty command")
        stdout = Path(stdout) if stdout is not None else None
        stderr = Path(stderr) if stderr is not None else None
        parent, child = socket.socketpair()
        try:
            with ExitStack() as files:
                output = files.enter_context(open(stdout, "wb")) if stdout is not None else None
                errors = (subprocess.STDOUT if stdout is not None and stdout == stderr else
                          files.enter_context(open(stderr, "wb")) if stderr is not None else None)
                bootstrap = ("import sys;sys.path.insert(0,sys.argv.pop(1));"
                             "from binradar.process_supervisor import _guardian;_guardian()")
                process = subprocess.Popen(
                    [sys.executable, "-c", bootstrap, str(Path(__file__).parent.parent), str(child.fileno())],
                    stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                    pass_fds=(child.fileno(), *self.held_fds), start_new_session=True)
            child.close()
            channel = _Channel(parent)
            job = Job(process, name, Path(stdout) if stdout is not None else None,
                      Path(stderr) if stderr is not None else None, channel)
            self.jobs.append(job)
            self._active.append(job)
            parent.settimeout(10)
            channel.send({"argv": argv, "cwd": str(cwd) if cwd is not None else None,
                          "env": env, "grace": self.graceful_timeout, "terminal": terminal})
            parent.setblocking(False)
            startup_deadline = time.monotonic() + 10
            while True:
                self.check()
                job.poll()
                if job.pid:
                    return job
                if time.monotonic() >= startup_deadline:
                    raise RuntimeError(f"{name}: process startup handshake exceeded 10s")
                time.sleep(_POLL)
        except BaseException:
            child.close()
            if not any(job._channel.connection is parent for job in self.jobs):
                parent.close()
            raise

    def wait(self, job: Job, *, timeout: float = 0,
             guards: tuple[Job, ...] = (), tick: Callable[[], None] | None = None) -> int:
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("timeout must be nonnegative and finite")
        deadline = time.monotonic() + timeout if timeout else None
        while True:
            self.check(guards)
            if tick is not None:
                tick()
            self.check()
            status = job.poll()
            if status is not None:
                return status
            if deadline is not None and time.monotonic() >= deadline:
                raise RunnerTimeout(job, timeout)
            time.sleep(_POLL)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        failures = []
        forced = False

        def drain(job):
            try:
                job._drain()
            except (OSError, ValueError) as error:
                # A broken status channel must not skip cleanup of other jobs.
                # EOF tells this guardian to clean its own descendants too.
                job._error = f"guardian status channel failed: {error}"
                job._channel.connection.close()

        try:
            for job in self.jobs:
                if job._done:
                    continue
                try:
                    job._channel.send({"stop": True, "force": self._force})
                except OSError:
                    pass
            deadline = time.monotonic() + self.graceful_timeout + min(self.graceful_timeout, 1) + _KILL_WAIT + 2
            while True:
                pending = []
                for job in self.jobs:
                    drain(job)
                    if job.process.poll() is None:
                        pending.append(job)
                if not pending or time.monotonic() >= deadline:
                    break
                if self._force and not forced:
                    for job in pending:
                        try:
                            job._channel.send({"force": True})
                        except OSError:
                            pass
                    forced = True
                time.sleep(_POLL)
            for job in self.jobs:
                drain(job)
                self.survivors.extend(job._survivors)
                if job._error:
                    failures.append(f"{job.name}: {job._error}")
                if not job._done or job.process.poll() is None:
                    failures.append(f"{job.name}: guardian did not finish bounded cleanup (pid {job.process.pid})")
                job._channel.connection.close()
            if self.survivors:
                failures.append(f"owned processes survived SIGKILL: {self.survivors}")
        finally:
            self._active.clear()
            for signum, handler in self._handlers.items():
                signal.signal(signum, handler)
            self._handlers.clear()
        if failures:
            self.cleanup_error = "; ".join(failures)
            raise RuntimeError(self.cleanup_error)

    def __exit__(self, kind, error, traceback) -> bool:
        pending_interrupt = RunnerInterrupted(self._signal) if error is None and self._signal is not None else None
        try:
            self.close()
        except BaseException as cleanup_error:
            self.cleanup_error = str(cleanup_error)
            try:
                print(f"runner cleanup: {self.cleanup_error}", file=sys.stderr)
            except (OSError, ValueError):
                pass  # A closed diagnostic stream must not replace the original failure.
            original = error or pending_interrupt
            if original is None and self._signal is not None:
                original = pending_interrupt = RunnerInterrupted(self._signal)
            if original is None:
                raise
        if pending_interrupt is not None:
            raise pending_interrupt
        if error is None and self._signal is not None:
            raise RunnerInterrupted(self._signal)
        return False


def _stat(pid: int) -> tuple[int, int] | None:
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
        return int(fields[1]), int(fields[19])  # ppid and starttime
    except (OSError, IndexError, ValueError):
        return None


def _descendants(owner: int) -> dict[int, tuple[int, int]]:
    """Follow each thread's children, including forks outside the main thread."""
    candidates = {}
    pending = [owner]
    while pending:
        parent = pending.pop()
        tasks = Path(f"/proc/{parent}/task")
        try:
            tids = os.listdir(tasks)
        except (FileNotFoundError, ProcessLookupError):
            continue
        for tid in tids:
            try:
                children = (tasks / tid / "children").read_bytes().split()
            except (FileNotFoundError, ProcessLookupError):
                if parent == owner:
                    raise  # The guardian itself cannot have exited.
                continue
            for child in children:
                pid = int(child)
                if pid in candidates:
                    continue
                identity = _stat(pid)
                if identity is not None and identity[0] == parent:
                    candidates[pid] = identity
                    pending.append(pid)
    return candidates


def _discover(owned: dict[int, tuple[int, int]], owner: int) -> None:
    """Pin verified descendants before using their PID as a signal target."""
    try:
        candidates = _descendants(owner)
    except OSError:
        # Kernels without CONFIG_PROC_CHILDREN or restricted task directories
        # still support the PPID walk. This is a shutdown-only compatibility path.
        candidates = {}
        for entry in Path("/proc").iterdir():
            if entry.name.isdecimal():
                pid = int(entry.name)
                identity = _stat(pid)
                if identity is not None:
                    candidates[pid] = identity
    changed = True
    while changed:
        changed = False
        for pid, (ppid, started) in tuple(candidates.items()):
            if pid in owned or (ppid != owner and ppid not in owned):
                continue
            try:
                descriptor = os.pidfd_open(pid)
            except OSError as error:
                # /proc snapshots race exit/exec: the task may disappear or
                # cease to be a TGID (pidfd_open(..., flags=0) then gives EINVAL).
                # A non-leader TID is not a separately signalable owned process.
                if error.errno not in (errno.ESRCH, errno.EINVAL):
                    raise
                continue
            # Re-read after pinning. The parent must still have the identity we
            # own; stale /proc snapshots must not turn PID reuse into ownership.
            current = _stat(pid)
            parent = _stat(ppid) if ppid != owner else None
            if current != (ppid, started) or (ppid != owner and
                    (parent is None or parent[1] != owned[ppid][0])):
                os.close(descriptor)
                continue
            owned[pid] = (started, descriptor)
            candidates.pop(pid)
            changed = True


def _guardian() -> None:
    """Private subprocess entrypoint; all adopted children belong to one job."""
    connection = socket.socket(fileno=int(sys.argv[1]))
    connection.set_inheritable(False)
    channel = _Channel(connection)
    initial = []
    while not initial:
        initial = channel.receive()
        if channel.eof:
            return
    configuration = initial[0]
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        channel.send({"error": f"cannot enable child subreaper: errno {ctypes.get_errno()}", "survivors": []})
        return
    stop_signal = [False, False]

    def interrupted(number, frame):
        # SIGINT is an idempotent cooperative wakeup for reattached owners;
        # escalation is explicit, not an accidental duplicate cancellation.
        if number == signal.SIGTERM:
            stop_signal[1] = True
        stop_signal[0] = True

    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    # A wakeup FD closes the signal-before-poll race, including for adopted
    # children. Only this dedicated subprocess changes signal dispositions.
    signal.signal(signal.SIGCHLD, lambda number, frame: None)
    with connection, ExitStack() as resources:
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        resources.callback(os.close, reader)
        resources.callback(os.close, writer)
        signal.set_wakeup_fd(writer, warn_on_full_buffer=False)
        resources.callback(signal.set_wakeup_fd, -1)
        try:
            command = subprocess.Popen(configuration["argv"], cwd=configuration["cwd"],
                                       env=configuration["env"], start_new_session=True)
        except (OSError, ValueError) as error:
            channel.send({"error": str(error), "survivors": []})
            return
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGCHLD, signal.SIGINT, signal.SIGTERM})
        # A cancellation can share the first recv with the configuration.
        _watch(command, channel, reader, stop_signal, configuration["grace"], initial[1:],
               terminal=configuration.get("terminal"))


def _watch(command: subprocess.Popen, channel: _Channel, reader: int,
           stop_signal: list[bool], grace: float, requests: list[dict], *,
           terminal: dict | None = None) -> None:
    connection = channel.connection
    connection.setblocking(False)
    events = select.poll()
    events.register(connection, select.POLLIN)
    events.register(reader, select.POLLIN)
    owned: dict[int, tuple[int, int]] = {}
    sent: dict[int, int] = {}
    stopping = None
    disconnected = False
    force_at = None

    def notify(event):
        nonlocal disconnected
        if not disconnected:
            try:
                channel.send(event)
            except OSError:
                disconnected = True

    notify({"pid": command.pid})
    try:
        while True:
            leader_exited = False
            while True:
                try:
                    pid, status = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    # ECHILD, unlike a /proc snapshot, establishes that the
                    # subreaper has no live or newly adopted children left.
                    result = {"returncode": command.returncode, "survivors": []}
                    if terminal is not None:
                        path = Path(terminal["path"])
                        temporary = path.with_name(path.name + '.tmp')
                        temporary.write_text(json.dumps({**result, "token": terminal["token"],
                            "guardian_pid": os.getpid(), "command_pid": command.pid}) + '\n')
                        temporary.replace(path)
                    notify(result)
                    return
                if not pid:
                    break
                if pid == command.pid:
                    command.returncode = os.waitstatus_to_exitcode(status)
                    leader_exited = True
            if leader_exited:
                notify({"returncode": command.returncode})
            for request in requests:
                if request.get("stop"):
                    stop_signal[0] = True
                if request.get("force"):
                    stop_signal[1] = True
                requested_force = request.get("force_at")
                if isinstance(requested_force, (int, float)) and math.isfinite(requested_force):
                    force_at = requested_force if force_at is None else min(force_at, requested_force)
            requests.clear()
            if stop_signal[0] or channel.eof or disconnected:
                # Only shutdown needs signal targets. Rescan through escalation
                # for late forks and orphans, never during normal execution.
                for pid, (_, descriptor) in tuple(owned.items()):
                    if select.select([descriptor], [], [], 0)[0]:
                        os.close(descriptor)
                        owned.pop(pid)
                        sent.pop(pid, None)
                _discover(owned, os.getpid())
                now = time.monotonic()
                if stopping is None:
                    stopping = now
                # Reattached owners have no status socket. Their authenticated
                # control file carries the same absolute shutdown budget; the
                # signal merely wakes this guardian to consume it.
                if terminal is not None and terminal.get("control_path"):
                    try:
                        control = json.loads(Path(terminal["control_path"]).read_bytes())
                        requested_force = control.get("force_at")
                        if (control.get("token") == terminal["token"]
                                and isinstance(requested_force, (int, float))
                                and math.isfinite(requested_force)):
                            force_at = requested_force if force_at is None else min(force_at, requested_force)
                    except FileNotFoundError:
                        pass
                elapsed = now - stopping
                signum = signal.SIGINT
                if force_at is None and elapsed >= grace:
                    signum = signal.SIGTERM
                if stop_signal[1] or (now >= force_at if force_at is not None
                                      else elapsed >= grace + min(grace, 1)):
                    signum = signal.SIGKILL
                for pid, (_, descriptor) in owned.items():
                    if sent.get(pid) != signum:
                        try:
                            signal.pidfd_send_signal(descriptor, signum)
                        except ProcessLookupError:
                            pass
                        sent[pid] = signum
                # Only ECHILD above establishes a drained tree. A fixed local
                # post-kill timer can expire while adopted children are still
                # being discovered/reaped, and its pre-signal PID snapshot is
                # not proof that SIGKILL failed. The caller bounds its wait;
                # retain the subreaper and writer lock until cleanup completes.
            for fd, _ in events.poll(None if stopping is None else int(_POLL * 1000)):
                if fd == reader:
                    os.read(reader, 65536)
                else:
                    try:
                        requests = channel.receive()
                    except OSError:
                        channel.eof = True
                    if channel.eof:
                        events.unregister(connection)
    finally:
        for _, descriptor in owned.values():
            os.close(descriptor)
