"""Host-owned native execution and QASAN helpers with an allowlisted environment."""

import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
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
    """Do not inherit credentials, HOME, preload hooks, or SDK discovery state."""
    allowed = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES",
               "LC_NUMERIC", "LC_TIME", "E9TOOL", "E9COMPILE",
               "C_INCLUDE_PATH", "LIBRARY_PATH")
    return {name: os.environ[name] for name in allowed if name in os.environ}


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
        environment.update(HOME=temporary, TMPDIR=temporary, LC_ALL="C")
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
            stdout = output.read(65537)
            stderr = errors.read(65537)
            if len(stdout) > 65536 or len(stderr) > 65536:
                raise RuntimeError("native diagnostic output exceeded 64 KiB")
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
    return (state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns, state.st_ctime_ns)


@lru_cache(maxsize=4096)
def _digest_at_stat(path: Path, version: tuple[int, ...], scope: object) -> str:
    return sha256(path)


def cached_sha256(path: Path, *, scope: object = None) -> str:
    """Reuse a trusted local input within one scope while its stat is unchanged.

    Selection shares owned sources. Independent verifier admissions supply
    distinct tokens: same-size writes can share one filesystem timestamp.
    Explicit audits and publication still use fresh hashes.
    """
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
