"""Opt-in BRGC generation and resident replay; ordinary workdirs are unchanged."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import signal
import socket
import sys
import tempfile
import threading
import time
from typing import cast

from . import binradar_config as config, binradar_runtime as runtime, binradar_setup as setup
from . import binradar_utils, binradar_verifier as verifier, observation_plan, paths
from .binradar_replay import GenerationAdmissionClosed, ReplayServer, extend_inventory_digest
from .gpe_capture import encode_binding
from .gpe_generation import Generation, _output_lock, _source, load_generation
from .native_exec import cached_sha256, native_environment, run_native, safe_input_suffix
from .process_supervisor import Job, Supervisor


def _remaining(deadline_monotonic: float | None, cap: float | None = None) -> float | None:
    if deadline_monotonic is None:
        return cap
    remaining = deadline_monotonic - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('resident replay deadline reached')
    return min(remaining, cap) if cap is not None else remaining


@contextmanager
def _absolute_deadline(service: ReplayServer, deadline_monotonic: float | None):
    """Bound resident control work too, without shortening the generation budget."""
    if deadline_monotonic is None:
        yield
        return

    def expire():
        tracer = service.tracer
        if tracer is not None and tracer.process is not None:
            binradar_utils.kill_process_group(tracer.process.pid, grace=0,
                                              first_signal=signal.SIGKILL)
        service.request_shutdown()

    timer = threading.Timer(_remaining(deadline_monotonic), expire)
    timer.daemon = True
    timer.start()
    try:
        yield
        _remaining(deadline_monotonic)
    finally:
        timer.cancel()
        timer.join()


@dataclass(frozen=True, slots=True)
class ResidentInventory:
    resident_id: str
    execution_sha256: str
    mutation_ids: tuple[int, ...]
    retained: frozenset[int]

    @property
    def inventory_revision(self) -> int:
        return len(self.mutation_ids)


class GPEReplayClient:
    """A trusted host client pinned to one explicitly supplied resident endpoint."""

    def __init__(self, endpoint: Path, generation: Generation, *, timeout: float = 120,
                 resident_id: str | None = None,
                 deadline_monotonic: float | Callable[[], float | None] | None = None):
        if generation.binding is None:
            raise ValueError('GPE replay requires a BRGC generation')
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('invalid resident request timeout')
        self.endpoint = Path(endpoint).resolve(strict=True)
        self.generation = generation
        self.timeout = timeout
        self.deadline_monotonic = deadline_monotonic
        self.resident_id = resident_id
        self._inventory: ResidentInventory | None = None
        self._inventory_digest = hashlib.sha256()
        self.inventory_closed = False
        self._binding = encode_binding(generation.binding).hex()

    def _remaining_timeout(self, request_end=None):
        deadline = self.deadline_monotonic() if callable(self.deadline_monotonic) else self.deadline_monotonic
        if deadline is not None and not math.isfinite(deadline):
            raise ValueError('invalid resident replay deadline')
        now = time.monotonic()
        remaining = min(self.timeout, deadline - now if deadline is not None else self.timeout,
                        request_end - now if request_end is not None else self.timeout)
        if remaining <= 0:
            raise TimeoutError('resident replay deadline reached')
        return remaining

    def _request(self, request: dict) -> list[dict]:
        request_end = time.monotonic() + self.timeout
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(self._remaining_timeout(request_end))
            connection.connect(str(self.endpoint))
            connection.settimeout(self._remaining_timeout(request_end))
            connection.sendall(json.dumps(request, separators=(',', ':')).encode() + b'\n')
            rows = []
            pending = bytearray()
            scanned = 0
            while True:
                remaining = self._remaining_timeout(request_end)
                connection.settimeout(min(remaining, .05) if callable(self.deadline_monotonic) else remaining)
                try:
                    chunk = connection.recv(65536)
                except socket.timeout:
                    if callable(self.deadline_monotonic):
                        continue
                    raise
                if not chunk:
                    if pending:
                        raise ValueError('incomplete resident response row')
                    break
                pending.extend(chunk)
                start = 0
                while (end := pending.find(b'\n', max(start, scanned))) >= 0:
                    row = json.loads(pending[start:end])
                    if not isinstance(row, dict):
                        raise ValueError('resident response is not an object')
                    if 'error' in row:
                        raise ValueError(f'resident refused request: {row["error"]}')
                    rows.append(row)
                    start = end + 1
                if start:
                    del pending[:start]
                scanned = len(pending)
            return rows

    def status(self, *, ready_only: bool = False, compact: bool = False) -> dict:
        """Refresh status; compact polls leave admitted IDs in inventory()."""
        status = self._status(ready_only=ready_only)
        if compact:
            status.pop('mutation_ids', None)
            return status
        if 'after_revision' in status:
            status.pop('after_revision')
            status.pop('inventory_sha256')
            status['mutation_ids'] = list(self._inventory.mutation_ids)
        return status

    def _status(self, *, ready_only: bool = False) -> dict:
        previous = self._inventory
        request = {'op': 'status'}
        if previous is not None:
            request['after_revision'] = previous.inventory_revision
        if ready_only:
            request['ready_only'] = True
        rows = self._request(request)
        if len(rows) != 1:
            raise ValueError('resident status must have one row')
        status = rows[0]
        expected = {'generation_id': self.generation.generation_id,
                    'gpe_version': 1, 'brgc_version': 1, 'selector_version': 1,
                    'gpe_binding': self._binding}
        if any(status.get(key) != value for key, value in expected.items()):
            raise ValueError('resident belongs to another generation or GPE ABI')
        resident_id = status.get('resident_id')
        if not isinstance(resident_id, str) or not resident_id:
            raise ValueError('resident identity is unavailable')
        if self.resident_id is not None and resident_id != self.resident_id:
            raise ValueError('resident snapshot changed')
        self.resident_id = resident_id
        closed = status.get('state') in ('ready', 'evaluating')
        if ready_only and status.get('state') != 'ready':
            if previous is not None and status.get('execution_sha256') != previous.execution_sha256:
                raise ValueError('resident execution or retained inventory changed')
            return status
        if not closed and not status.get('replay_available'):
            if previous is not None:
                raise ValueError('resident inventory changed or is no longer available')
            return status
        ids = status.get('mutation_ids')
        execution = status.get('execution_sha256')
        revision = status.get('inventory_revision')
        after = request.get('after_revision', 0)
        if (not isinstance(ids, list) or type(revision) is not int
                or type(status.get('retained_mutations')) is not int
                or revision != status['retained_mutations'] or revision != after + len(ids)
                or not isinstance(execution, str) or not execution):
            raise ValueError('resident inventory or execution identity is incomplete')
        if previous is not None and (execution != previous.execution_sha256
                or revision < previous.inventory_revision
                or (self.inventory_closed and revision != previous.inventory_revision)):
            raise ValueError('resident execution or retained inventory changed')
        if previous is not None:
            if type(status.get('after_revision')) is not int or status['after_revision'] != after:
                raise ValueError('resident inventory changed: wrong delta boundary')
        elif 'after_revision' in status:
            raise ValueError('resident returned an unsolicited inventory delta')
        last = previous.mutation_ids[-1] if previous and previous.mutation_ids else 1
        for mutation in ids:
            if type(mutation) is not int or not last < mutation <= 0xffffffff:
                raise ValueError('resident retained inventory changed: invalid mutation order')
            last = mutation
        digest = self._inventory_digest.copy()
        extend_inventory_digest(digest, ids)
        if 'after_revision' in request and status.get('inventory_sha256') != digest.hexdigest():
            raise ValueError('resident retained inventory changed')
        if previous is None or ids:
            prefix = previous.mutation_ids if previous else ()
            retained = previous.retained.union(ids) if previous else frozenset(ids)
            self._inventory = ResidentInventory(resident_id, execution, prefix + tuple(ids), retained)
            self._inventory_digest = digest
        self.inventory_closed = closed
        return status

    def inventory(self, *, refresh: bool = False) -> ResidentInventory:
        """Pin a committed prefix; refresh explicitly to admit later retentions."""
        if refresh or self._inventory is None:
            state = self._status().get('state')
            if self._inventory is None:
                raise ValueError(f'resident state {state} cannot evaluate')
        return self._inventory

    def evaluate(self, patches: list[dict], *, mutation_ids: list[int] | None = None) -> list[dict]:
        from .binradar_replay import parse_patches
        from .general_patch import compile_patch
        proposals = parse_patches(patches)
        descriptors = {patch.id: compile_patch(patch.predicate, self.generation.plan)
                       for patch in proposals}
        inventory = self.inventory()
        request = {'op': 'evaluate', 'patches': patches,
                   'execution_sha256': inventory.execution_sha256,
                   'inventory_revision': inventory.inventory_revision}
        selected_ids = inventory.retained
        if mutation_ids is not None:
            request['mutation_ids'] = mutation_ids
            if any(type(value) is not int or value not in inventory.retained for value in mutation_ids):
                raise ValueError('evaluation needs distinct retained mutations')
            selected_ids = frozenset(mutation_ids)
            if len(selected_ids) != len(mutation_ids):
                raise ValueError('evaluation needs distinct retained mutations')
        if not selected_ids:
            raise ValueError('evaluation needs distinct retained mutations; zero cases give zero coverage')
        rows = self._request(request)
        if not rows or rows[-1].get('done') is not True:
            raise ValueError('resident evaluation has no completed terminal')
        expected_count = len(proposals) * len(selected_ids)
        expected_binding = self._binding
        representatives = {}
        observed = set()
        unavailable = ignored = 0
        for row in rows[:-1]:
            identity = row.get('patch'), row.get('mutation')
            if (any(type(value) is not int for value in identity)
                    or identity[0] not in descriptors or identity[1] not in selected_ids
                    or identity in observed):
                raise ValueError('resident returned an unexpected or duplicate case')
            observed.add(identity)
            outcome, source, capture = row.get('outcome'), row.get('source'), row.get('capture')
            if 'prefix_fired' in row and (row['prefix_fired'] is not True or source != 'executed'
                    or outcome not in ('unavailable', 'ignored') or row.get('reason') not in (
                        'timeout', 'incomplete-observation', 'cancelled', 'unsupported-external-state',
                        'predicate-trap')):
                raise ValueError('invalid resident prefix activity')
            if outcome in ('unavailable', 'ignored'):
                cached_trap = (outcome == 'unavailable' and row.get('reason') == 'predicate-trap'
                               and source == 'cache')
                if (source != 'executed' and not cached_trap) or capture is not None:
                    raise ValueError('unavailable resident case cannot carry reusable evidence')
                reasons = (('unsupported-external-state', 'timeout') if outcome == 'ignored' else
                           ('unknown-mutation', 'invalid-descriptor', 'cancelled',
                            'incomplete-observation', 'predicate-trap'))
                if row.get('reason') not in reasons:
                    raise ValueError('resident gap has an invalid reason')
                unavailable += outcome == 'unavailable'
                ignored += outcome == 'ignored'
                continue
            if (outcome not in ('normal', 'target-crash', 'other-crash') or row.get('reason') is not None
                    or source not in ('cache', 'executed') or not isinstance(capture, dict)):
                raise ValueError('resident case has no authenticated execution result')
            if (capture.get('gpe_binding') != expected_binding
                    or capture.get('mutation') != identity[1]):
                raise ValueError('resident capture belongs to another execution')
            text = capture.get('descriptor')
            if not isinstance(text, str):
                raise ValueError('resident capture has no representative descriptor')
            if text not in representatives:
                raw = bytes.fromhex(text)
                if raw.hex() != text:
                    raise ValueError('resident descriptor must be canonical hex')
                runtime._validate_gpe_descriptor(raw, self.generation.plan)
                representatives[text] = raw
            raw = representatives[text]
            selected_id, reuse = capture.get('patch_id'), capture.get('reuse')
            if (type(selected_id) is not int or selected_id not in (0, 1)
                    or (selected_id == 0 and raw != b'GPE\x01\x00')
                    or reuse not in ('fresh', 'exact-descriptor', 'full-vector-equivalent')
                    or (source == 'executed') != (reuse == 'fresh')
                    or (reuse in ('fresh', 'exact-descriptor') and raw != descriptors[identity[0]])):
                raise ValueError('resident representative selection is inconsistent')
        terminal = rows[-1]
        if (terminal.get('inventory_revision') != inventory.inventory_revision
                or len(observed) != expected_count or terminal.get('cases') != expected_count
                or terminal.get('patches') != len(proposals) or terminal.get('mutations') != len(selected_ids)
                or terminal.get('unavailable') != unavailable or terminal.get('ignored') != ignored
                or terminal.get('coverage') != ('partial' if unavailable or ignored else 'complete')):
            raise ValueError('resident terminal disagrees with complete case inventory')
        return rows


class _GenerationRunner(verifier.BinRadarQemuRunner):
    generation: Generation
    def e9_metadata_for_binary(self, binary_path):
        if Path(binary_path) == self.generation.artifact:
            metadata = self.generation.manifest['e9']
            return metadata['exclude_ranges'], metadata['relocated_calls'].split(',')
        return '', []


def _qasan_environment(generation: Generation) -> dict[str, str]:
    if generation.binding is None or generation.binding.provider != 3:
        return {}
    peers = (generation.manifest or {}).get('qasan_system') or {}
    library = paths.qasan_library().resolve()
    if not library.is_file() or cached_sha256(library) != peers.get('runtime'):
        raise ValueError('QASAN runtime missing or changed since admission')
    if any(c.isspace() or c in ',:' for c in str(library)):
        raise ValueError('QASAN runtime path cannot be represented in guest LD_PRELOAD')
    # QEMU owns the guest loader environment. Never preload libqasan into
    # the host Python/tracer process, and never silently use another library.
    return {'BINRADAR_GPE_QASAN': '1',
            'BINRADAR_GPE_QASAN_LIBRARY_SHA256': peers['runtime'],
            'QEMU_SET_ENV': f'LD_PRELOAD={library}'}


def _copy_testcase(source: Path, destination: Path, expected: str) -> None:
    digest = hashlib.sha256()
    with source.open('rb') as original, destination.open('xb') as copied:
        for chunk in iter(lambda: original.read(65536), b''):
            digest.update(chunk)
            copied.write(chunk)
    if digest.hexdigest() != expected:
        raise ValueError('replay testcase changed while copying its admitted input')


def _environment(generation: Generation, source: Path, concrete_run: Path,
                 output: Path, scratch: Path, *, timeout: float, child_timeout: int,
                 entrypoint: int | None,
                 deadline_monotonic: float | None = None,
                 execution_policy: dict | None = None) -> tuple[dict, Path, str, Path]:
    _remaining(deadline_monotonic)
    manifest = generation.manifest
    if generation.binding is None or manifest is None:
        raise ValueError('resident replay requires a BRGC generation; rebuild native-only generations')
    from .gpe_generation import generation_frozen_view
    view = generation_frozen_view(generation.artifact.parent, manifest)
    if view is not None and (source.resolve(strict=True) != view.source
                             or concrete_run.resolve(strict=True) != view.run):
        raise ValueError('resident source or physical concrete run differs from frozen_view')
    qasan_environment = _qasan_environment(generation)
    if generation.plan.denied_mask:
        from .gpe_mapping import admit_mapping_peer
        admit_mapping_peer(generation, Path(paths.TRACER_BIN), 'tracer')
    traps = manifest['e9'].get('num_traps')
    if traps is None:
        traps = setup.parse_e9patch_config(generation.artifact)['num_traps']
    if traps:
        raise ValueError('this artifact requires E9 B0 loader seccomp, unsupported by the tracer')
    _remaining(deadline_monotonic)
    original, location = _source(source, manifest['run']['identity'])
    identity = manifest['run']['identity']
    invocation = shlex.join(identity['invocation'])
    runner = cast(_GenerationRunner, _GenerationRunner.from_env(str(source), {
        'BINARY': identity['binary'], 'PATCH_LOC': hex(location), 'TEST_CMD': invocation,
    }))
    runner.generation = generation
    _remaining(deadline_monotonic)
    mapping = runner.load_instruction_map(str(generation.artifact))
    _remaining(deadline_monotonic)
    native_ranges, original_entry = runner._original_executable_metadata()
    _remaining(deadline_monotonic)
    if entrypoint is None:
        probe = verifier.BinRadarProbeResult.from_sbsv(str(concrete_run / 'probe-results.sbsv'))
        if probe is None or probe.patch_loc != location:
            raise ValueError('concrete probe has no matching function boundary')
        entrypoint = probe.patch_func_entry
    if (type(entrypoint) is not int or not entrypoint
            or not any(start <= entrypoint < end for start, end in native_ranges)):
        raise ValueError('resident entrypoint must be an original executable instruction')
    observation = observation_plan.artifact_observation_environment(
        generation.artifact, original=original, expected_binding=manifest['observation'],
        known_digests={generation.artifact.name: manifest['files'][generation.artifact.name],
                       original.name: identity['original_sha256']})
    probe_pc = manifest['providers'].get('scalar_probe_pc', 0)
    if probe_pc:
        if observation_plan._probe_pc(generation.artifact) != probe_pc:
            raise ValueError('GPE scalar probe differs from the bound artifact')
        observation['BINRADAR_GPE_PROBE_PC'] = hex(probe_pc)
    # The artifact, invocation and representative bytes remain fixed, while
    # guest-created files and the input's open-file offset belong to this run.
    _remaining(deadline_monotonic)
    binary = scratch / generation.artifact.name
    shutil.copy2(generation.artifact, binary)
    testcase = scratch / Path(identity['poc']['path']).name
    if testcase == binary:
        testcase = scratch / ('.gpe-input' + safe_input_suffix(identity['poc']['path']))
    _copy_testcase(source / identity['poc']['path'], testcase, identity['poc']['sha256'])
    models = output / 'plt_info.txt'
    model_command = paths.find_models_command(str(original), str(models), isolated=True)
    run_native(model_command, scratch, timeout=_remaining(deadline_monotonic, 300))
    remaining = _remaining(deadline_monotonic, timeout or None)
    native_timeout = max(1, int(remaining)) if remaining is not None else 0
    phase = config.PhaseEnvironmentConfig(
        timeout=native_timeout, forkserver_child_timeout=child_timeout,
        reverse_directed=False, active_patch_count=0, cache_enabled=True,
        e9_exclude_ranges=manifest['e9']['exclude_ranges'],
        e9_relocated_calls=manifest['e9']['relocated_calls'],
        e9_relocated_instructions=','.join(f'{raw:x}:{pc:x}' for raw, pc in sorted(
            mapping.items(), key=lambda pair: binradar_utils.e9_relative_address(pair[0]))),
        e9_original_entrypoint=hex(original_entry),
        observation_environment=tuple(observation.items()),
    )
    base = {
        'NO_EXTERNAL_SOLVER': '1', 'BINRADAR_ENTRYPOINT': hex(entrypoint),
        'PLT_INFO_FILE': str(models),
        'BINRADAR_REPLAY_SERVER': '1', 'BINRADAR_GENERATE_BINRADAR': '1',
        'BINRADAR_FORKSERVER_BASELINE_TIMEOUT': str(min(900, native_timeout) if native_timeout else 900),
        'SYMBOLIC_INJECT_INPUT_MODE': 'FROM_FILE', 'SYMBOLIC_TESTCASE_NAME': str(testcase),
        'HOME': str(scratch), 'TMPDIR': str(scratch), 'LC_ALL': 'C',
    }
    if os.environ.get('BINRADAR_REPLAY_STRICT_AUDIT') == '1':
        base['BINRADAR_REPLAY_STRICT_AUDIT'] = '1'
    environment = config.build_phase_environment(
        'binradar', str(output), base, phase, inherited_environment=native_environment())
    from ._gpe_system_worker import runtime_policy
    effective = runtime_policy(manifest, execution_policy)['effective']
    environment.update({
        'BINRADAR_GPE_ENABLE': '1', 'BINRADAR_GPE_BINDING': encode_binding(generation.binding).hex(),
        'BINRADAR_GPE_GENERATION_ID': generation.generation_id,
        'BINRADAR_PATCH_CACHE_ENABLE': '1',
        'BINRADAR_REPLAY_CHILD_TIMEOUT': str(effective['replay_child_timeout']),
        'BINRADAR_REPLAY_NO_OBSERVATION_LIMIT': str(effective['replay_no_observation_limit']),
        'QEMU_RAND_SEED': effective['qemu_rand_seed'],
        'BINRADAR_PATCH_MANIFEST': str(generation.artifact.parent / manifest['runtime_manifest']),
        'BRCACHE_STACK_SIZE': str(generation.plan.stack_size),
        'BINRADAR_REPLAY_SERVER': '1', 'BINRADAR_REPLAY_DIR': str(output / 'replay'),
        'BINRADAR_FEEDBACK_DIR': str(output / 'binradar-feedback'),
    })
    environment.pop('BINRADAR_GPE_QASAN', None)
    environment.pop('BINRADAR_GPE_QASAN_LIBRARY_SHA256', None)
    environment.update(qasan_environment)
    if generation.plan.denied_mask:
        environment['BINRADAR_GPE_MAPPING_PROVIDER'] = 'guest-v1'
    (output / 'binradar-feedback').mkdir()
    return environment, binary, invocation, testcase


def _layout(scratch: Path, output: Path, binary: Path, testcase: Path,
            environment: dict, *, mount_namespace: bool, capture_max_bytes: int):
    environment['BRCACHE_MAX_BYTES'] = str(capture_max_bytes)
    environment['BINRADAR_GPE_MOUNT_NAMESPACE'] = '1' if mount_namespace else '0'
    workdir = str(scratch)
    if mount_namespace:
        if threading.active_count() != 1:
            raise RuntimeError('mount namespace requires a single-threaded replay worker')
        from ._mount_namespace import enter
        guest = {'BINARY': binary.name, 'POC_INPUT': testcase.name}
        controls = tuple(Path(value) for value in environment.values()
                         if isinstance(value, str) and value.startswith('/'))
        workdir = enter(str(scratch), str(output), guest,
                        control_paths=(*controls, Path(paths.TRACER_BIN)))
        binary, testcase = Path(workdir) / binary.name, Path(workdir) / testcase.name
        environment.update(HOME=workdir, TMPDIR=workdir, SYMBOLIC_TESTCASE_NAME=str(testcase))
    environment['PWD'] = workdir
    return workdir, binary, testcase


@dataclass
class Resident:
    service: ReplayServer
    tracer: runtime.TracerExecutor
    inventory: dict
    stop_reason: str

    def serve(self) -> None:
        self.service.serve(self.tracer, self.inventory['mutation_ids'], self.stop_reason,
                           self.inventory['remaining_plans'])


@dataclass
class _WorkerResident:
    supervisor: Supervisor
    job: Job
    inventory: dict
    stop_reason: str

    def serve(self) -> None:
        if self.supervisor.wait(self.job):
            raise RuntimeError('namespace replay worker failed')


@contextmanager
def _namespace_resident(generation, source, concrete_run, output, *, timeout,
                        child_timeout, attempts, entrypoint, overwrite,
                        capture_max_bytes, deadline_monotonic, execution_policy=None):
    """A subreaper owns the worker even if its calling process dies after READY."""
    with tempfile.TemporaryDirectory(prefix='binradar-resident-') as temporary:
        ready = Path(temporary) / 'ready.json'
        errors = Path(temporary) / 'stderr'
        command = [sys.executable, '-m', 'binradar.gpe_replay', '--generation',
                   str(generation.artifact.parent), '--source', str(source), '--concrete-run',
                   str(concrete_run), '--output', str(output), '--timeout', str(timeout),
                   '--child-timeout', str(child_timeout), '--attempts', str(attempts),
                   '--capture-max-bytes', str(capture_max_bytes), '--mount-namespace',
                   '--namespace-worker', '--ready-file', str(ready)]
        if execution_policy is not None:
            policy_path = Path(temporary) / 'execution-policy.json'
            policy_path.write_text(json.dumps(execution_policy))
            command += ['--execution-policy', str(policy_path)]
        if entrypoint is not None:
            command += ['--entrypoint', hex(entrypoint)]
        if overwrite:
            command.append('--overwrite')
        if deadline_monotonic is not None:
            command += ['--deadline-monotonic', str(deadline_monotonic)]
        # Do not enter Supervisor: the caller retains its signal dispositions.
        # The guardian's lifetime channel survives READY and EOF triggers bounded
        # descendant cleanup, including native children in independent sessions.
        supervisor = Supervisor(graceful_timeout=0.25)
        try:
            _remaining(deadline_monotonic)
            job = supervisor.start(command, name='namespace replay worker',
                                   stdout=Path(os.devnull), stderr=errors)
            while True:
                remaining = _remaining(deadline_monotonic)
                status = job.poll()
                if status is not None:
                    with errors.open('rb') as stream:
                        detail = stream.read(8192).decode('utf-8', errors='replace')
                    raise RuntimeError(f'namespace replay worker unavailable (exit {status}): {detail}')
                if ready.exists():
                    result = json.loads(ready.read_bytes())
                    break
                # Only the absolute caller bound limits setup/FINISH. The
                # generation timeout starts inside the worker, after setup.
                time.sleep(min(0.02, remaining) if remaining is not None else 0.02)
            inventory = json.loads((output / 'gpe-run.json').read_bytes())
            yield _WorkerResident(supervisor, job, inventory, result['stop_reason'])
        finally:
            supervisor.close()


@contextmanager
def resident(generation: Generation, source: Path, concrete_run: Path, output: Path, *,
             timeout: float = 7200, child_timeout: int | None = None, attempts: int = 0,
             entrypoint: int | None = None, overwrite: bool = False,
             mount_namespace: bool | None = None, capture_max_bytes: int | None = None,
             deadline_monotonic: float | None = None, _namespace_worker: bool = False,
             execution_policy: dict | None = None):
    """Own one generation and its retained parent through shutdown.

    ``attempts=0`` uses the existing finite queue/deadline. An explicit original
    function ``entrypoint`` can replace a saved producer probe for local fixtures.
    Zero retained cases remain zero coverage, not a successful evaluation.
    """
    source, concrete_run = source.resolve(strict=True), concrete_run.resolve(strict=True)
    output = output.resolve()
    from ._gpe_system_worker import runtime_policy
    policy = runtime_policy(generation.manifest or {}, execution_policy)
    effective = policy['effective']
    if child_timeout is None:
        child_timeout = effective['child_timeout']
    if mount_namespace is None:
        mount_namespace = effective['mount_namespace']
    if capture_max_bytes is None:
        capture_max_bytes = effective['capture_max_bytes']
    if type(mount_namespace) is not bool or type(capture_max_bytes) is not int or not 1 <= capture_max_bytes <= 67108864:
        raise ValueError('invalid resident mount namespace or capture byte policy')
    if deadline_monotonic is not None:
        if not math.isfinite(deadline_monotonic):
            raise TimeoutError('resident replay deadline reached')
        _remaining(deadline_monotonic)
    if (not math.isfinite(timeout) or timeout < 0
            or type(child_timeout) is not int or not 0 < child_timeout <= (1 << 31) - 1
            or type(attempts) is not int or attempts < 0):
        raise ValueError('invalid resident time or attempt budget')
    if any(output.is_relative_to(path) or path.is_relative_to(output)
           for path in (source, concrete_run, generation.artifact.parent)):
        raise ValueError('resident output overlaps an immutable input tree')
    if mount_namespace and not _namespace_worker:
        with _namespace_resident(generation, source, concrete_run, output, timeout=timeout,
                                 child_timeout=child_timeout, attempts=attempts,
                                 entrypoint=entrypoint, overwrite=overwrite,
                                 capture_max_bytes=capture_max_bytes,
                                 deadline_monotonic=deadline_monotonic,
                                 execution_policy=policy) as worker:
            yield worker
        return
    with _output_lock(output):
        _remaining(deadline_monotonic)
        if output.exists():
            if not overwrite or not output.is_dir():
                raise ValueError('resident output exists; choose a new output or use --overwrite')
            shutil.rmtree(output)
        output.mkdir()
        service = ReplayServer(str(output), 'GPE/1', generation.plan.stack_size,
                               gpe_generation=generation)
        with tempfile.TemporaryDirectory(prefix=f'.{output.name}.runtime-',
                                         dir=output.parent if mount_namespace else output) as temporary:
            environment, binary, invocation, testcase = _environment(
                generation, source, concrete_run, output, Path(temporary), timeout=timeout,
                child_timeout=child_timeout, entrypoint=entrypoint,
                deadline_monotonic=deadline_monotonic, execution_policy=policy)
            _remaining(deadline_monotonic)
            workdir, binary, testcase = _layout(
                Path(temporary), output, binary, testcase, environment,
                mount_namespace=mount_namespace, capture_max_bytes=capture_max_bytes)
            phase_timeout = _remaining(deadline_monotonic, timeout or None)
            with runtime.PhaseSession('binradar', phase_timeout) as session, \
                    _absolute_deadline(service, deadline_monotonic):
                if deadline_monotonic is not None:
                    session.deadline = runtime.Deadline(min(
                        session.deadline.expires_at, deadline_monotonic))
                try:
                    service.start()
                    service.update_generation(state='generating')
                    _remaining(deadline_monotonic)
                    session.shared_memory(environment, include_patch_key=True)
                    _remaining(deadline_monotonic)
                    tracer = session.start_tracer(
                        mode='binradar', env=environment, workdir=workdir, rundir=str(output),
                        binary=str(binary), test_cmd=invocation, testcase=str(testcase),
                        replay_mode=True, gpe_generation=generation)
                    service.attach_tracer(tracer)
                    stop_reason = 'deadline'
                    while not session.deadline.expired():
                        if service.shutdown_requested.is_set():
                            raise InterruptedError('GPE resident shutdown during generation')
                        # Collection closure leaves the committed replay prefix alive.
                        if tracer.iter and service.generation_stop_requested.is_set():
                            stop_reason = 'collection-stopped'
                            break
                        try:
                            summary = service.run_generation_attempt(tracer)
                        except GenerationAdmissionClosed:
                            if tracer.iter and service.generation_stop_requested.is_set():
                                stop_reason = 'collection-stopped'
                            elif not session.deadline.expired():
                                raise
                            break
                        except TimeoutError:
                            if not session.deadline.expired():
                                raise
                            break
                        if summary.stop_reason == runtime.StopReason.BASELINE_UNAVAILABLE:
                            raise RuntimeError('GPE generation has no usable committed baseline')
                        if not summary.success:
                            reason = runtime.protocol_enum_name(summary.stop_reason)
                            raise RuntimeError(f'GPE generation failed at attempt {summary.attempt}: {reason}')
                        if summary.stop_reason != runtime.StopReason.CONTINUE:
                            stop_reason = runtime.protocol_enum_name(summary.stop_reason)
                            break
                        if attempts and summary.attempt >= attempts:
                            stop_reason = 'attempt-budget'
                            break
                    if tracer.iter == 0:
                        raise RuntimeError('GPE deadline reached before a committed baseline')
                    _remaining(deadline_monotonic)
                    inventory = service.finish_generation(tracer)
                    _remaining(deadline_monotonic)
                    service.update_generation(generation_stop=stop_reason)
                    (output / 'gpe-run.json').write_text(json.dumps({
                        'schema_version': 1, 'generation_id': generation.generation_id,
                        'resident_id': service.resident_id, 'execution_sha256': service.execution_sha256,
                        'model_sha256': service.model_sha256,
                        'strict_audit': environment.get('BINRADAR_REPLAY_STRICT_AUDIT') == '1',
                        'child_timeout': int(environment['BINRADAR_FORKSERVER_CHILD_TIMEOUT']),
                        'replay_child_timeout': int(environment['BINRADAR_REPLAY_CHILD_TIMEOUT']),
                        'replay_no_observation_limit': int(environment['BINRADAR_REPLAY_NO_OBSERVATION_LIMIT']),
                        'qemu_rand_seed': environment['QEMU_RAND_SEED'],
                        'mount_namespace': mount_namespace, 'capture_max_bytes': capture_max_bytes,
                        'mapping_provider': environment.get('BINRADAR_GPE_MAPPING_PROVIDER'),
                        **({'guest_layout': {'binary': str(binary), 'input': str(testcase),
                                              'cwd': workdir, 'pwd': environment['PWD']}}
                           if mount_namespace else {}),
                        'generation_stop': stop_reason, **inventory, 'verified': False,
                    }, sort_keys=True, indent=2) + '\n')
                    yield Resident(service, tracer, inventory, stop_reason)
                    service.shutdown_tracer(tracer)
                finally:
                    service.close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generation', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True, help='immutable init workdir')
    parser.add_argument('--concrete-run', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--timeout', type=float, default=7200)
    parser.add_argument('--child-timeout', type=int, default=None)
    parser.add_argument('--execution-policy', type=Path)
    parser.add_argument('--attempts', type=int, default=0)
    parser.add_argument('--entrypoint', type=lambda value: int(value, 16))
    parser.add_argument('--mount-namespace', action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument('--capture-max-bytes', type=int, default=None)
    parser.add_argument('--deadline-monotonic', type=float, default=None)
    parser.add_argument('--namespace-worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--ready-file', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--overwrite', action='store_true')
    args = parser.parse_args(argv)
    generation = load_generation(args.generation, args.concrete_run)
    from .gpe_policy import load_execution_policy
    policy = load_execution_policy(args.execution_policy) if args.execution_policy else None
    def interrupted(signum, frame):
        if args.namespace_worker:
            # Native executors use independent process groups. Kill those owned
            # groups before unwinding listener threads, not just the wrapper.
            for _, pgid in runtime.PROCESS_REGISTRY.snapshot():
                binradar_utils.kill_process_group(pgid, grace=0, first_signal=signal.SIGKILL)
        raise KeyboardInterrupt
    previous = signal.signal(signal.SIGTERM, interrupted)
    previous_interrupt = signal.signal(signal.SIGINT, interrupted)
    try:
        with resident(generation, args.source, args.concrete_run, args.output,
                      timeout=args.timeout, child_timeout=args.child_timeout,
                      attempts=args.attempts, entrypoint=args.entrypoint, overwrite=args.overwrite,
                      mount_namespace=args.mount_namespace, capture_max_bytes=args.capture_max_bytes,
                      deadline_monotonic=args.deadline_monotonic,
                      _namespace_worker=args.namespace_worker, execution_policy=policy) as run:
            if args.ready_file is not None:
                ready = args.ready_file.with_suffix('.tmp')
                ready.write_text(json.dumps({'stop_reason': run.stop_reason}) + '\n')
                ready.replace(args.ready_file)
            run.serve()
    finally:
        signal.signal(signal.SIGTERM, previous)
        signal.signal(signal.SIGINT, previous_interrupt)


if __name__ == '__main__':
    main()
