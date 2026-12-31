"""QASAN execution shared by GPE SYSTEM collection and independent FINAL.

Only immutable instruction metadata is shared. Each probe owns its guest input,
control/branch channels and optional BRGC capture, never an earlier outcome.
"""
from __future__ import annotations

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import time

from . import binradar_verifier as verifier, paths, qasan_execution
from .native_exec import PrivateQemuRunner, cached_sha256, native_environment
from .observation_plan import artifact_observation_environment


def engine_binding(run: dict) -> dict:
    """Follow the producer's pinned peers. Bind local peers for historical streams."""
    execution = run.get('execution') or {}
    peers = {}
    for name, path in (('engine', Path(paths.QASAN_QEMU_BIN)), ('runtime', paths.qasan_library())):
        if name in execution:
            peers[name] = execution[name]['sha256']
        else:
            peers[name] = cached_sha256(path.resolve()) if path.is_file() else None
    return peers


class GpeQasan(PrivateQemuRunner):
    def __init__(self, generation, source: Path, artifact: Path):
        manifest = generation.manifest
        run = manifest['run']
        identity = run['identity']
        e9 = manifest['e9']
        if e9.get('num_traps'):
            raise ValueError('QASAN does not support the E9 B0 loader')
        self.artifact = artifact
        self._requires_shadow = generation.binding is not None and generation.binding.provider == 3
        super().__init__(str(source), identity['binary'], shlex.join(identity['invocation']),
                         hex(manifest['site']['address']), limits=qasan_execution.Limits(),
                         e9_metadata={'brgpatched': (e9['exclude_ranges'],
                                                     list(filter(None, e9['relocated_calls'].split(','))))})
        peers = manifest.get('qasan_system') or engine_binding(run)
        for name, path in (('engine', Path(paths.QASAN_QEMU_BIN)), ('runtime', paths.qasan_library())):
            if not path.is_file() or cached_sha256(path.resolve()) != peers[name]:
                raise ValueError(f'QASAN {name} missing or changed since admission')
        self.load_instruction_map(str(artifact))
        hashes = self._instruction_hashes[os.path.abspath(artifact)]
        if hashes != (manifest['files'][artifact.name], identity['original_sha256']):
            raise ValueError('QASAN instruction map differs from frozen artifact or original')
        original = Path(self.original_binary())
        self._observation = artifact_observation_environment(
            artifact, original=original, expected_binding=manifest['observation'],
            known_digests={artifact.name: hashes[0], original.name: hashes[1]})

    def probe(self, staged: Path, work: Path, timeout: float, memory_mb: int, *,
              selection=None, capture=None, deadline=None):
        """No selection means the original, not neutral instrumentation (ID 0)."""
        binary = self.original_binary() if selection is None else str(self.artifact)
        command = self.get_qemu_stacktrace_command_for_binary(binary, str(staged))
        env = native_environment()
        env.update(HOME=str(work), TMPDIR=str(work), LC_ALL='C', AFL_USE_QASAN='1',
                   AFL_PATH=str(paths.qasan_library_dir()), PATCH_ID='0')
        if self._requires_shadow:
            env['BINRADAR_GPE_QASAN'] = '1'
        with tempfile.TemporaryFile(dir=work) as errors, tempfile.TemporaryFile(dir=work) as branches:
            fds = []
            if selection is not None:
                env.update(self._observation, PATCH_ID=str(selection.id),
                           TAOSC_PRED=selection.descriptor.hex(), PATCH_FD=str(branches.fileno()),
                           AFL_QEMU_INST_RANGES=self.e9_metadata['brgpatched'][0])
                fds.append(branches.fileno())
                if capture is not None:
                    env['PATCH_CACHED_FD'] = str(capture.fileno())
                    fds.append(capture.fileno())
            with qasan_execution.spawn(command, limits=qasan_execution.Limits(memory_mb),
                    cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=errors, pass_fds=tuple(fds)) as run:
                end = time.monotonic() + timeout
                while True:
                    now = time.monotonic()
                    cutoff = deadline() if callable(deadline) else deadline
                    stop = end if cutoff is None else min(end, cutoff)
                    if now >= stop:
                        failure = 'execution-deadline' if stop < end else 'timeout'
                        break
                    try:
                        wait = min(.05, stop - now) if callable(deadline) else stop - now
                        status = run.process.wait(timeout=wait)
                    except subprocess.TimeoutExpired:
                        continue
                    failure = run.failure or (f'wrapper-terminated-by-signal:{-status}' if status < 0 else None)
                    break
            branches.seek(0)
            text = branches.read()
            if failure:
                return None, text, failure
            errors.seek(0)
            return self._result(binary, errors, text)

    def _result(self, binary, errors, text):
        controls = {}
        ready = False
        prefixes = (b'[patch-info]', b'[main-image]', b'[exit]', b'[qemu-exit]',
                    b'[patch-cov]', b'[patch-func]', b'[fault-addr]')
        for line in iter(lambda: errors.readline(65536), b''):
            if b'libqasan.so' in line and b'cannot be preloaded' in line:
                return None, text, 'qasan-preload-unavailable'
            if line.startswith((b'[gpe-error]', b'[gpe-capture-error]')):
                return None, text, 'gpe-runtime-error'
            if self._requires_shadow and line.startswith(b'[qasan-runtime]'):
                if ready or line != b'[qasan-runtime] [ready 1]\n':
                    return None, text, 'qasan-runtime-ambiguous'
                ready = True
            if line.startswith(prefixes):
                key = line.split(b' ', 1)[0]
                if key == b'[main-image]' and key in controls:
                    return None, text, 'qasan-ambiguous-main-image'
                controls[key] = line
        if self._requires_shadow and not ready:
            return None, text, 'qasan-runtime-not-initialized'
        probe = verifier.BinRadarProbeResult.from_log(b''.join(controls.values()).decode(errors='replace'))
        if probe is not None and probe.exit_info == 'timeout':
            return probe, text, 'timeout'
        if (probe is None or probe.exit_info not in ('ok', 'crash')
                or probe.concrete_oracle != verifier.CONCRETE_ORACLE
                or probe.patch_loc != int(self.patch_loc, 16) or b'[patch-cov]' not in controls):
            return None, text, 'qasan-outcome-unavailable'
        self._normalize_probe(probe, binary)
        if probe.exit_info == 'crash' and probe.concrete_fault_addr is None:
            return probe, text, 'qasan-crash-identity-unavailable'
        return probe, text, None
