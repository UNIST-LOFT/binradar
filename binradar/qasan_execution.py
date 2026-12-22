"""Host-side RSS and session ownership for concrete QASAN children."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import binradar_utils, logger

MEMORY_KEY = "BINRADAR_QEMU_MEMORY_MB"
_PAGE = os.sysconf("SC_PAGE_SIZE")
_CANCELLATION_SIGNALS = frozenset((
    signal.SIGTERM, signal.SIGINT, signal.SIGHUP,
    signal.SIGQUIT, signal.SIGKILL))


@dataclass(frozen=True)
class Limits:
    memory: int = 6144  # MiB per execution, including descendants

    @classmethod
    def from_env(cls, settings):
        text = str(settings.get(MEMORY_KEY, os.environ.get(MEMORY_KEY, cls.memory)))
        if not (text.isascii() and text.isdecimal() and 0 < int(text) < 1 << 43):
            raise ValueError(f"{MEMORY_KEY} must be a positive decimal number of MiB below 2^43")
        return cls(int(text))


def _proc_pss(pid: int) -> int | None:
    try:
        data = Path(f"/proc/{pid}/smaps_rollup").read_bytes()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    for line in data.splitlines():
        if line.startswith(b"Pss:"):
            parts = line.split()
            if len(parts) >= 2:
                return int(parts[1]) * 1024
    return None


def _tree_rss(pid, max_rss=None):
    """Count descendant processes once, not each QEMU thread's shared mm.

    When multiple processes exceed ``max_rss`` by summed ``statm`` RSS (for
    example during a short ``fork()``/``popen()`` window such as QEMU's
    ``addr2line`` symbolizer), refine with ``smaps_rollup`` PSS in
    parent-before-child order so copy-on-write pages are not double-counted.
    """
    pending = [pid]
    order = {}
    rss = 0
    while pending:
        child = pending.pop(0)
        if child in order:
            continue
        proc = Path(f"/proc/{child}")
        try:
            fields = (proc / "statm").read_bytes().split()
            child_rss = int(fields[1]) * _PAGE if fields else 0
            rss += child_rss
            order[child] = child_rss
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            if child == pid:
                raise
            continue
        try:
            for task in (proc / "task").iterdir():
                try:
                    pending.extend(map(int, (task / "children").read_bytes().split()))
                except (FileNotFoundError, ProcessLookupError, PermissionError):
                    continue
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    if max_rss is not None and rss > max_rss and len(order) > 1:
        pss_total = 0
        for child, fallback in order.items():
            pss = _proc_pss(child)
            if pss is not None:
                pss_total += pss
            elif Path(f"/proc/{child}/statm").exists():
                pss_total += fallback
        return pss_total
    return rss


class Execution:
    def __init__(self, process, limits):
        self.process = process
        self.max_rss = limits.memory << 20
        self.failure = None
        self.stop = threading.Event()

    def watch(self):
        try:
            while not self.stop.wait(0.05):
                if _tree_rss(self.process.pid, self.max_rss) > self.max_rss:
                    self.failure = "memory_limit"
                    break
        except OSError as exc:
            logger.error(f"[QASAN] RSS monitoring failed: {exc}")
            self.failure = "memory_monitor_failed"
        if self.failure and not self.stop.is_set():
            binradar_utils.kill_process_group(self.process.pid, grace=0, first_signal=signal.SIGKILL)

    def classify(self, result):
        # Only our watchdog can attribute a kill to the RSS limit. A guest
        # status or diagnostic is not authoritative for host cancellation.
        reason = self.failure or result.failure_reason
        if reason is None and result.exit_code < 0:
            sig = -result.exit_code
            reason = "cancelled" if sig in _CANCELLATION_SIGNALS else f"signal-{sig}"
        if reason is None and not result.success:
            reason = "execution_failed"
        if reason:
            result.success = False
            result.failure_reason = reason
        return result


# Guix util-linux omits setpriv. Arm PR_SET_PDEATHSIG in an isolated
# interpreter, never preexec_fn in a threaded parent. Reuse the original
# exec environment, not Python's possibly locale-coerced environment.
_PDEATH = '''
import ctypes, os, signal, sys
if ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0):
    sys.exit('QASAN: PR_SET_PDEATHSIG failed')
if os.getppid() != int(sys.argv[1]):
    sys.exit(1)
with open('/proc/self/environ', 'rb') as stream:
    env = dict(item.split(b'=', 1) for item in stream.read().split(bytes(1)) if item)
os.execvpe(sys.argv[2], sys.argv[2:], env)
'''


@contextmanager
def spawn(command, *, limits, env, **options):
    from .binradar_runtime import PROCESS_REGISTRY

    # Avoid a shell: it can change PWD, SHLVL and the ordering of envp, all
    # of which feed the QEMU guest's initial stack. Keep policy host-only.
    env = dict(env)
    env.pop(MEMORY_KEY, None)
    env.pop("QASAN_MAX_ALLOC_MB", None)
    if os.path.isabs(command[0]):
        # Preserve missing executables as launch errors through the wrapper.
        os.stat(command[0])
    setpriv = shutil.which("setpriv")
    launcher = ([setpriv, "--pdeathsig", "KILL", "--"] if setpriv else
                [sys.executable, "-IS", "-c", _PDEATH, str(os.getpid())])
    process = monitor = None
    try:
        process = subprocess.Popen([*launcher, *command], env=env, start_new_session=True, **options)
        run = Execution(process, limits)
        PROCESS_REGISTRY.register(process, owner_waits=True)
        monitor = threading.Thread(target=run.watch, daemon=True)
        monitor.start()
        yield run
    finally:
        if process is not None:
            try:
                if monitor is not None:
                    run.stop.set()
                    if monitor.ident is not None:
                        monitor.join()
                binradar_utils.kill_process_group(process.pid, grace=0, first_signal=signal.SIGKILL)
                process.wait()
                for name in ("stdout", "stderr"):
                    if options.get(name) == subprocess.PIPE:
                        getattr(process, name).close()
            finally:
                PROCESS_REGISTRY.unregister(process)


def execute(command, *, limits, env, cwd, timeout, stdout=subprocess.PIPE, **options):
    with spawn(command, limits=limits, env=env, cwd=cwd, stdout=stdout,
               stderr=subprocess.PIPE, **options) as run:
        result = binradar_utils.execute_await(run.process, timeout=timeout)
    return run.classify(result)
