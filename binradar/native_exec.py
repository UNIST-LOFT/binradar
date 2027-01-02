"""Host-owned native execution and QASAN helpers with an allowlisted environment."""

import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile

from . import binradar_verifier as verifier, paths


_SAFE_INPUT_SUFFIX_RE = re.compile(r'\.[A-Za-z0-9]{1,16}')


def safe_input_suffix(path: str | Path | None) -> str:
    """Keep only a final ASCII alphanumeric extension for a private input name."""
    if not path:
        return ''
    suffix = Path(path).suffix
    return suffix if _SAFE_INPUT_SUFFIX_RE.fullmatch(suffix) else ''


def native_environment() -> dict[str, str]:
    """Allowlist host settings, but fix the guest locale independently of the caller."""
    allowed = ("PATH", "LANG", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES",
               "LC_NUMERIC", "LC_TIME", "E9TOOL", "E9COMPILE", "E9PATCH",
               "C_INCLUDE_PATH", "LIBRARY_PATH")
    environment = {name: os.environ[name] for name in allowed if name in os.environ}
    environment['LC_ALL'] = 'C.UTF-8'
    return environment


def run_native(command: list[str], scratch: Path, *, timeout: int = 300,
               extra_env: dict[str, str] | None = None,
               check: bool = True) -> subprocess.CompletedProcess:
    """Run an argv directly with a private cwd, HOME and TMPDIR.

    Container permissions and inherited resource limits apply. Extra environment
    is restricted to the fixture selector, never arbitrary preload, shell,
    dynamic-loader or provider configuration.
    """
    if not command:
        raise ValueError("empty native command")
    environment = native_environment()
    if extra_env:
        if set(extra_env) - {"PATCH_ID", "TAOSC_PRED", "BRCACHE_STACK_SIZE"}:
            raise ValueError("unsupported native environment field")
        environment.update(extra_env)
    executable = shutil.which(command[0], path=environment.get("PATH"))
    if executable is None:
        raise FileNotFoundError("native executable is unavailable")
    command = [str(Path(executable).absolute()), *command[1:]]
    scratch = Path(scratch).resolve(strict=True)
    with TemporaryDirectory(prefix=".native-", dir=scratch) as temporary:
        environment.update(HOME=temporary, TMPDIR=temporary)
        with TemporaryFile() as output, TemporaryFile() as errors:
            process = subprocess.Popen(command, cwd=scratch, env=environment,
                                       stdin=subprocess.DEVNULL, stdout=output,
                                       stderr=errors, start_new_session=True)
            try:
                returncode = process.wait(timeout=timeout)
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise
            output.seek(0)
            errors.seek(0)
            # Native tools spool to disk while running, so verbose objdump/ldd
            # output cannot block the child or turn success into a failure.
            # stdout is a parser input and must remain complete. Only the
            # human-facing stderr diagnostic is reduced to its bounded tail.
            stdout = output.read()
            errors.seek(max(0, os.fstat(errors.fileno()).st_size - 65536))
            stderr = errors.read()
            result = subprocess.CompletedProcess(command, returncode, stdout, stderr)
    if check and returncode:
        if stderr:
            sys.stderr.write(stderr.decode("utf-8", errors="replace"))
        raise subprocess.CalledProcessError(returncode, command, stdout, stderr)
    return result


def build_command(command: list[str], stage: Path) -> None:
    run_native(command, stage)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def file_version(state: os.stat_result) -> tuple[int, ...]:
    return (state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns)


@lru_cache(maxsize=4096)
def _digest_at_stat(path: Path, version: tuple[int, ...], scope: object) -> str:
    return sha256(path)


_DIGEST_SCOPE = ContextVar('native_digest_scope', default=None)


@contextmanager
def digest_scope():
    """Fresh outer admission; nested calls share its bounded stat-bound cache."""
    if _DIGEST_SCOPE.get() is not None:
        yield
        return
    token = _DIGEST_SCOPE.set(object())
    try:
        yield
    finally:
        _DIGEST_SCOPE.reset(token)


def cached_sha256(path: Path, *, scope: object = None) -> str:
    """Reuse a trusted local input within one scope while its stat is unchanged.

    Selection shares owned sources. Independent verifier admissions supply
    distinct tokens: same-size writes can share one filesystem timestamp.
    Explicit audits and publication still use fresh hashes.
    """
    if scope is None:
        scope = _DIGEST_SCOPE.get()
    return _digest_at_stat(path.absolute(), file_version(path.stat()), scope)


class ExecutionUnavailable(RuntimeError):
    """An execution capability is missing; it is never a passing observation."""


class PrivateQemuRunner(verifier.BinRadarQemuRunner):
    def get_qemu_stacktrace_command_for_binary(self, binary, input_file, patch_func_entry=0):
        command = super().get_qemu_stacktrace_command_for_binary(binary, input_file, patch_func_entry)
        command[0] = str(Path(command[0]).resolve())
        # Require the same preload whose bytes participate in concrete cache identity.
        library = paths.qasan_library(command[0])
        if not library.is_file() or not os.access(library, os.R_OK | os.X_OK):
            raise ExecutionUnavailable('qasan-library-unavailable')
        return command
