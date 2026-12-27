"""Actual QASAN observations of private original and fixed Single artifact copies.

The compatibility tracer writes control records to stderr, not stdout. Its guest
exit syscalls preserve the guest's low-byte exit status; a nonzero *normal* exit
is not an infrastructure failure. Observations authenticate the acknowledged
outcome and available branch capture, not target output or external effects.
"""
from __future__ import annotations

from collections import OrderedDict
from functools import lru_cache
from threading import Lock
from time import monotonic
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import elftools
import sbsv
from binradar import binradar_setup, paths
from binradar import binradar_verifier as verifier
from binradar.binradar_feedback_capture import concrete_result
from binradar.branch_runs import COMPACT_BRANCH_THRESHOLD
from binradar import qasan_execution

from .native_exec import (
    ExecutionUnavailable, PrivateQemuRunner, native_environment, run_native, safe_input_suffix, sha256,
)


@lru_cache(maxsize=4096)
def _digest_at_stat(path: Path, signature: tuple) -> str:
    return sha256(path)


def _file_digest(path: Path) -> str:
    state = path.stat()
    return _digest_at_stat(path.resolve(), (state.st_dev, state.st_ino, state.st_size,
                                          state.st_mtime_ns, state.st_ctime_ns))


def _copy(source: Path, destination: Path) -> str:
    """Keep target-writable files private; reuse the owned source's digest."""
    identity = _file_digest(source)
    shutil.copyfile(source, destination)
    shutil.copymode(source, destination)
    return identity


def _metadata(work: Path, artifact: str, original: str, location: int,
              timeout: float) -> tuple[str, list[str]]:
    """Extract identities from this exact binary/JSON pair under a finite cap.

    The ordinary extractor invokes objdump without a timeout. Keep it in an
    owned process with private sidecars and no inherited Python/provider
    configuration. Explicit package roots support source-checkout imports.
    """
    packages = [Path(module.__file__).resolve().parent
                for module in (binradar_setup, sbsv, elftools)]
    roots = list(dict.fromkeys(str(p.parent) for p in packages))
    code = (
        'import sys; from pathlib import Path; '
        f'sys.path[:0] = {roots!r}; '
        'from binradar.binradar_setup import extract_e9_runtime_metadata; '
        f'm = extract_e9_runtime_metadata(Path({artifact!r}), '
        f'Path({(artifact + ".json")!r}), Path({original!r}), {location!r}); '
        'import json; Path(".observation-e9.json").write_text(json.dumps('
        '[m.exclude_ranges_str(), m.relocated_calls_str()]))'
    )
    run_native([sys.executable, '-I', '-c', code], work, timeout=timeout)
    ranges, calls = json.loads((work / '.observation-e9.json').read_text())
    return ranges, calls.split(',') if calls else []


class _FixedRunner(PrivateQemuRunner):
    """Extend exact E9 normalization to standalone .patched, without aliases."""

    def e9_metadata_for_binary(self, binary):
        if Path(binary).name == self.observed_artifact:
            return self.observed_metadata
        return '', []

    def concrete_fault_identity(self, fault_addr, binary=None):
        if binary is None or Path(binary).name != self.observed_artifact:
            return fault_addr, 'native'
        mapping = self.load_instruction_map(binary)
        if fault_addr in mapping:
            return mapping[fault_addr], 'relocated'
        ranges, _ = self.e9_metadata_for_binary(binary)
        native = self._instruction_native_ranges[os.path.abspath(binary)]
        if not verifier.addr_in_e9_ranges(fault_addr, ranges) and (
                fault_addr == 0 or any(start <= fault_addr < end for start, end in native)):
            return fault_addr, 'native'
        return fault_addr, 'unavailable'


_METADATA_LOCK = Lock()
_METADATA_CACHE = OrderedDict()


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise ExecutionUnavailable('observation-deadline-exceeded')
    return remaining


def _prepared_metadata(workdir: Path, artifact: str, original: str, settings: tuple,
                       identities: tuple, deadline: float | None):
    # Deadlines bound waiting/building, never the reusable artifact identity.
    acquired = (_METADATA_LOCK.acquire() if deadline is None
                else _METADATA_LOCK.acquire(timeout=_remaining(deadline)))
    if not acquired:
        raise ExecutionUnavailable('observation-deadline-exceeded')
    try:
        cache_key = (workdir, artifact, original, settings, identities)
        if cache_key in _METADATA_CACHE:
            _METADATA_CACHE.move_to_end(cache_key)
            return _METADATA_CACHE[cache_key]
        with tempfile.TemporaryDirectory(prefix='observation-metadata-') as temporary:
            work = Path(temporary)
            for name in (original, artifact, artifact + '.json'):
                _copy(workdir / name, work / name)
            options = dict(settings)
            runner = _FixedRunner.from_env(str(work), options)
            runner.observed_artifact = artifact
            timeout = runner.exec_timeout
            budget_limited = False
            if deadline is not None:
                remaining = _remaining(deadline)
                if remaining <= timeout:
                    timeout = remaining
                    budget_limited = True
            try:
                runner.observed_metadata = _metadata(work, artifact, original,
                    int(options['PATCH_LOC'], 16), timeout)
            except subprocess.TimeoutExpired as exc:
                if budget_limited:
                    raise ExecutionUnavailable('observation-deadline-exceeded') from exc
                raise
            key = str(work / artifact)
            mapping = runner.load_instruction_map(key)
            result = (runner.observed_metadata, mapping,
                      runner._instruction_native_ranges.get(key, []),
                      runner._instruction_entrypoints.get(key, 0))
        _METADATA_CACHE[cache_key] = result
        if len(_METADATA_CACHE) > 64:
            _METADATA_CACHE.popitem(last=False)
        return result
    finally:
        _METADATA_LOCK.release()


def _capture(runner, artifact: str, input_name: str, environment: dict,
             work: Path, deadline: float | None = None) -> tuple[object, bytes]:
    """Own the process session and diagnostics; require a guest acknowledgment."""
    command = runner.get_qemu_stacktrace_command_for_binary(artifact, input_name)
    with (tempfile.TemporaryFile(dir=work) as errors,
          tempfile.TemporaryFile(dir=work) as patch,
          tempfile.TemporaryFile(dir=work) as rle):
        os.ftruncate(rle.fileno(), verifier.PATCH_RLE_MAP_BYTES)
        settings = dict(environment, PATCH_FD=str(patch.fileno()),
                        PATCH_RLE_FD=str(rle.fileno()))
        if deadline is not None:
            _remaining(deadline)
        with qasan_execution.spawn(command, limits=runner.limits, cwd=work, env=settings,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=errors, pass_fds=(patch.fileno(), rle.fileno())) as run:
            try:
                timeout = runner.exec_timeout
                budget_limited = False
                if deadline is not None:
                    remaining = _remaining(deadline)
                    if remaining <= timeout:
                        timeout = remaining
                        budget_limited = True
                status = run.process.wait(timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                raise ExecutionUnavailable(
                    'observation-deadline-exceeded' if budget_limited else 'timeout'
                ) from exc
        if run.failure:
            raise ExecutionUnavailable(run.failure)
        errors.seek(0)
        controls = {}
        prefixes = (b'[patch-info]', b'[main-image]', b'[exit]', b'[qemu-exit]',
                    b'[patch-cov]', b'[patch-func]', b'[fault-addr]')
        for line in iter(lambda: errors.readline(65536), b''):
            if b'libqasan.so' in line and b'cannot be preloaded' in line:
                raise ExecutionUnavailable('qasan-preload-unavailable')
            if line.startswith(prefixes):
                key = line.split(b' ', 1)[0]
                if key == b'[main-image]' and key in controls:
                    controls[key] = controls[key][:65536] + line
                else:
                    controls[key] = line
        patch.seek(0)
        text = patch.read()
        try:
            rle_entries = verifier.read_patch_rle_file(rle)
        except ValueError as exc:
            raise ExecutionUnavailable('branch-capture-mismatch') from exc
        if rle_entries is not None:
            text += verifier.format_patch_rle_rows(rle_entries)
        diagnostics = b''.join(controls.values()).decode('utf-8', errors='replace')
        # A host signal is not an acknowledged guest outcome. QEMU emits
        # guest crashes as control rows then exits normally; every guest exit
        # status, including 125, requires an authenticated end acknowledgment.
        if status < 0:
            raise ExecutionUnavailable(f'wrapper-terminated-by-signal: {-status}')
        probe = verifier.BinRadarProbeResult.from_log(diagnostics)
        if probe is not None and probe.exit_info == 'timeout':
            raise ExecutionUnavailable('timeout')
        if (probe is None or probe.exit_info not in ('ok', 'crash')
                or probe.concrete_oracle != verifier.CONCRETE_ORACLE):
            raise ExecutionUnavailable('qasan-outcome-unavailable')
        runner._normalize_probe(probe, str(work / artifact))
        if probe.exit_info == 'crash' and probe.concrete_fault_addr is None:
            raise ExecutionUnavailable('qasan-crash-identity-unavailable')
        return probe, text


def _branches(text: bytes, patch_id: int, hits: int) -> list[int] | dict | None:
    if not text:
        return [] if hits == 0 else None
    try:
        parsed = verifier.BinRadarPatchResult.runs_from_log(
            text.decode('utf-8', errors='strict'),
            strict=True,
            expected_patch_id=patch_id,
            allowed_branches=(0, 1),
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise ExecutionUnavailable('branch-capture-mismatch') from exc
    if parsed is None:
        return [] if hits == 0 else None
    found_id, runs, total_hits = parsed
    if found_id != patch_id or total_hits != hits:
        raise ExecutionUnavailable('branch-capture-mismatch')
    if hits <= COMPACT_BRANCH_THRESHOLD:
        return [br for br, count in runs for _ in range(count)]
    return {'rle': [[br, count] for br, count in runs]}


def observe(workdir: Path, environment: dict, input_path: Path, *, artifact: str,
            directory: Path, patch_id: int = 0, deadline: float | None = None) -> dict:
    """Observe an immutable original or fixed artifact in a private working copy.

    ``environment`` supplies BINARY, TEST_CMD, PATCH_LOC and optional host-only
    BINRADAR_QEMU_EXEC_TIMEOUT (default 60s) and BINRADAR_QEMU_MEMORY_MB
    (default 6144 MiB). Only basename arguments are accepted for artifacts;
    .brcached is intentionally unsupported. Fixed
    artifacts require their own e9tool .json; extraction validates a bound
    instruction map once per trial artifact and shares it across workers.

    ``branches=None`` means the artifact has no complete branch channel; it is
    not fabricated branch preservation. Infrastructure, missing acknowledgment,
    and timeout remain unavailable. An optional absolute monotonic ``deadline``
    bounds metadata lock/build waits and guest execution across workers; cleanup
    may outlast it. It never changes the metadata cache identity. Local source
    digests are reused; private copies are not rehashed after execution.
    """
    try:
        if deadline is not None:
            _remaining(deadline)
        settings = {name: environment[name] for name in (
            'BINARY', 'TEST_CMD', 'PATCH_LOC', 'BINRADAR_QEMU_EXEC_TIMEOUT',
            qasan_execution.MEMORY_KEY)
            if name in environment}
        binary = settings.get('BINARY')
        if (not isinstance(binary, str) or not re.fullmatch(r'[A-Za-z0-9_.+-]+', binary)
                or binary in ('.', '..')):
            raise ExecutionUnavailable('invalid-binary-basename')
        if not isinstance(artifact, str) or artifact not in (
                binary + '.orig', binary + '.patched', binary + '.brpatched'):
            raise ExecutionUnavailable('invalid-observation-artifact')
        if type(patch_id) is not int or not 0 <= patch_id <= 0x7fffffff:
            raise ExecutionUnavailable('invalid-patch-id')
        if artifact.endswith('.orig') and patch_id != 0:
            raise ExecutionUnavailable('original-requires-patch-id-zero')
        location = settings.get('PATCH_LOC')
        if not isinstance(location, str) or not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', location):
            raise ExecutionUnavailable('invalid-patch-location')
        if not int(location, 16):
            raise ExecutionUnavailable('invalid-patch-location')
        if not isinstance(settings.get('TEST_CMD'), str):
            raise ExecutionUnavailable('invalid-test-command')
        workdir = Path(workdir).resolve(strict=True)
        input_path = Path(input_path)
        directory = Path(directory).resolve()
        if directory == workdir or directory.is_relative_to(workdir):
            raise ExecutionUnavailable('scratch-directory-overlaps-source')
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(prefix='observation-', dir=directory) as temporary:
            work = Path(temporary)
            # Explicit allowlist: no experiment outputs, cache, credentials,
            # source symlinks, or unrelated artifacts enter the owned worker.
            original = binary + '.orig'
            originals = {original: _copy(workdir / original, work / original)}
            if artifact != original:
                originals[artifact] = _copy(workdir / artifact, work / artifact)

            poc = environment.get('POC_INPUT')
            # Selection passes only runner settings, but stages the authenticated
            # representative basename in the preparation's `poc` file.
            if poc is None and (workdir / 'input/poc').is_dir() and (workdir / 'poc').is_file():
                poc = (workdir / 'poc').read_text().strip()
            suffix = safe_input_suffix(poc) or safe_input_suffix(input_path.name)
            input_name = f'.observation-input{suffix}'
            input_hash = _copy(input_path, work / input_name)
            runner = _FixedRunner.from_env(str(work), settings)
            runner.observed_artifact = artifact if artifact != original else None
            runner.observed_metadata = ('', [])
            if artifact != original:
                identities = tuple(_file_digest(workdir / name)
                                   for name in (original, artifact, artifact + '.json'))
                metadata, mapping, ranges, entry = _prepared_metadata(
                    workdir, artifact, original, tuple(sorted(settings.items())), identities, deadline)
                runner.observed_metadata = metadata
                key = str(work / artifact)
                runner._instruction_maps[key] = mapping
                runner._instruction_native_ranges[key] = ranges
                runner._instruction_entrypoints[key] = entry
            # CWE-823 initializes its output before the patch selector and
            # proc maps. Supply an owned capability even when no snapshots are
            # requested; never inherit TAOSC_OUTPUT or write into the source.
            output_path = work / '.observation-output'
            descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
            native = native_environment()
            native.update(HOME=str(work), TMPDIR=str(work), LC_ALL='C',
                          AFL_PATH=str(paths.qasan_library_dir()),
                          AFL_USE_QASAN='1', PATCH_ID=str(patch_id),
                          TAOSC_OUTPUT=str(output_path))
            ranges, _ = runner.e9_metadata_for_binary(str(work / artifact))
            if ranges:
                native['AFL_QEMU_INST_RANGES'] = ranges
            if deadline is not None:
                runner.exec_timeout = min(runner.exec_timeout, _remaining(deadline))
            probe, text = _capture(runner, artifact, input_name, native, work, deadline)
            if probe.patch_loc != int(location, 16) or type(probe.patch_hit_cnt) is not int or probe.patch_hit_cnt < 0:
                raise ExecutionUnavailable('probe-site-or-hit-mismatch')
            branches = _branches(text, patch_id, probe.patch_hit_cnt) if artifact != original else None
            return {'artifact_sha256': originals[artifact], 'input_sha256': input_hash,
                    'outcome': concrete_result(probe), 'patch_hits': probe.patch_hit_cnt,
                    'probe': probe.serialize(), 'branches': branches}
    except ExecutionUnavailable:
        raise
    except (OSError, ValueError, TypeError, KeyError, RuntimeError,
            subprocess.SubprocessError) as exc:
        raise ExecutionUnavailable(f'observation-unavailable: {type(exc).__name__}: {exc}') from exc
