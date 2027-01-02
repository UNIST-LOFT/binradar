"""Opt-in GPE evidence reuse and trusted case execution, not candidate search.

Recorded evidence is trusted host input, not a guest/model assertion. Its binding
names the generation, exact case and oracle; BRGC authenticates its frozen facts
against the independent branch channel. No capture restores a function snapshot.
"""
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from dataclasses import InitVar, dataclass, field, replace
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from . import gpe_capture as codec
from .general_patch import compile_patch
from .native_exec import cached_sha256, file_version, native_environment, safe_input_suffix, sha256
from . import qasan_execution
from .branch_runs import BranchRuns
from ._gpe_system_worker import NamespaceUnavailable, NamespaceWorkers, runtime_policy, spawn as system_spawn

# v2 separates the fixed UTF-8 guest locale from earlier ASCII execution contexts.
SEMANTICS = 'gpe-evidence-v2/gpe1/brgc1/ordered-vector1'
NATIVE_POLICY = 'native-linux-x86-64-single-thread-v1'
NEUTRAL = b'GPE\x01\x00'
_EVENT = re.compile(rb'\[patch\] \[id ([0-9]+)\] \[br ([012])\] \[v ([0-9]+)\]\n')


def _identity(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class Selection:
    descriptor: bytes
    id: int = 1
    iteration: int = 0
    statement: str | None = field(default=None, compare=False)

    def __post_init__(self):
        if (not isinstance(self.descriptor, bytes) or type(self.id) is not int
                or not 0 <= self.id < 2**32 or self.id == 123456
                or type(self.iteration) is not int or not 0 <= self.iteration < 2**32):
            raise ValueError('invalid GPE selection')
        if self.id == 0 and self.descriptor != NEUTRAL:
            raise ValueError('ID 0 requires the neutral descriptor')


@dataclass(frozen=True, slots=True)
class Oracle:
    """A frozen host oracle, independent of the expression and local patch ID.

    Native normal exits (including nonzero exits) and signals are distinct
    completed observations. Resident classifications are those of the bound
    tracer session; they make no native/QASAN parity claim.
    """
    kind: str = 'normal'
    value: int | None = 0
    reference: str = 'native-exit-status-v1'
    version: int = 1

    def __post_init__(self):
        if self.version != 1 or not isinstance(self.reference, str) or not self.reference:
            raise ValueError('invalid oracle identity')
        integer = isinstance(self.value, int) and not isinstance(self.value, bool)
        if self.kind == 'normal':
            valid = integer and 0 <= self.value <= 255
        elif self.kind == 'signal':
            valid = integer and 0 < self.value < 128
        elif self.kind == 'qasan-normal':
            valid = self.value is None and self.reference == 'qasan-main-v2'
        else:
            valid = self.kind in ('resident-normal', 'resident-target-crash',
                                  'resident-other-crash') and self.value is None
        if not valid:
            raise ValueError('invalid oracle expectation')

    @property
    def identity(self) -> str:
        return _identity([self.version, self.kind, self.value, self.reference])


def system_oracle(generation, native_oracle: Oracle) -> Oracle:
    """A SYSTEM case keeps the same engine for neutral and every divergent run."""
    if 'qasan_system' in generation.manifest:
        return Oracle('qasan-normal', None, 'qasan-main-v2')
    return native_oracle


@dataclass(frozen=True, slots=True)
class Outcome:
    kind: str
    value: int | None = None

    def matches(self, oracle: Oracle) -> bool:
        return self.kind == oracle.kind and self.value == oracle.value


@dataclass(frozen=True, slots=True)
class Case:
    """Use Evaluator.system_case/function_case to freeze trusted case inputs."""
    context: str
    identity: str
    kind: str
    oracle: Oracle
    timeout: float
    memory_mb: int
    input_path: Path | None = None
    input_sha256: str | None = None
    suffix: str = ''
    endpoint: Path | None = None
    resident_id: str | None = None
    execution_sha256: str | None = None
    mutation_id: int | None = None


@dataclass(frozen=True, slots=True)
class BranchLog:
    selection: Selection
    branches: tuple[int, ...] | BranchRuns
    complete: bool
    zero_hits: bool = False

    def __post_init__(self):
        if not isinstance(self.branches, BranchRuns) and (
                not isinstance(self.branches, tuple)
                or any(type(b) is not int or b not in (0, 1, 2) for b in self.branches)):
            raise ValueError('invalid independent branch vector')
        if self.zero_hits and (self.branches or not self.complete):
            raise ValueError('zero-hit evidence must be independently complete')


class BranchChannelError(ValueError):
    """An unusable vector can still retain independently observed traps."""
    def __init__(self, selection: Selection, branches):
        self.log = BranchLog(selection, branches if isinstance(branches, BranchRuns) else tuple(branches), False)
        super().__init__('invalid or foreign independent branch event')


_RUN_EVENT = re.compile(rb'\[patch-rle\] \[id ([0-9]+)\] \[br ([012])\] \[v ([0-9]+)\] \[n ([1-9][0-9]{0,18})\]\n')


def read_branches(data: bytes, selection: Selection, *, complete: bool,
                  zero_hits: bool = False) -> BranchLog:
    """Read ordered text flushes then the shared RLE tail without expanding hits."""
    from io import BytesIO
    import sys
    runs = []
    hits = 0
    invalid = False
    expected_id = str(selection.id).encode()
    expected_iteration = str(selection.iteration).encode()
    for line in BytesIO(data):
        if line.startswith((b'[gpe-error]', b'[gpe-capture-error]')):
            invalid = True
            continue
        match = _EVENT.fullmatch(line)
        count = 1
        if match is None:
            match = _RUN_EVENT.fullmatch(line)
            if match is not None:
                count = int(match[4])
        if (match is None or match[1] != expected_id or match[3] != expected_iteration
                or hits + count > sys.maxsize):
            raise BranchChannelError(selection, BranchRuns(runs) if runs else ())
        branch = int(match[2])
        hits += count
        if runs and runs[-1][0] == branch:
            runs[-1] = (branch, runs[-1][1] + count)
        else:
            runs.append((branch, count))
    branches = BranchRuns(runs) if runs else ()
    if invalid or (zero_hits and (branches or not complete)):
        raise BranchChannelError(selection, branches)
    return BranchLog(selection, branches, complete, zero_hits)


@dataclass(frozen=True, slots=True)
class Recording:
    context: str
    case_identity: str
    oracle_identity: str
    actual: Selection
    capture: bytes | None
    branch_log: BranchLog | None
    completed: bool
    outcome: Outcome | None
    gap: str | None = None
    fingerprint: str = field(init=False)
    _trusted_fingerprint: InitVar[str | None] = None

    def __post_init__(self, _trusted_fingerprint):
        # Persistent host-owned stores bind this at publication. Foreign input
        # and dataclasses.replace use the default path and recompute it.
        if _trusted_fingerprint is not None:
            if (not isinstance(_trusted_fingerprint, str)
                    or re.fullmatch(r'[0-9a-f]{64}', _trusted_fingerprint) is None):
                raise ValueError('invalid stored recording fingerprint')
            object.__setattr__(self, 'fingerprint', _trusted_fingerprint)
            return
        log = self.branch_log
        object.__setattr__(self, 'fingerprint', _identity([
            self.context, self.case_identity, self.oracle_identity,
            self.actual.descriptor.hex(), self.actual.id, self.actual.iteration,
            None if self.capture is None else hashlib.sha256(self.capture).hexdigest(),
            None if log is None else [log.selection.descriptor.hex(), log.selection.id,
                                     log.selection.iteration, ({"rle": log.branches.encode()} if isinstance(log.branches, BranchRuns) else log.branches),
                                     log.complete, log.zero_hits],
            self.completed, None if self.outcome is None else [self.outcome.kind, self.outcome.value],
            self.gap]))


@dataclass(frozen=True, slots=True)
class Evaluation:
    verdict: str  # pass, fail, rejected, unavailable
    source: str  # reuse, executed, unavailable
    reason: str | None = None
    outcome: Outcome | None = None
    representative: Selection | None = None
    first_divergence: int | None = None  # zero-based, never evaluate the suffix
    recording: Recording | None = None
    resident_capture: dict | None = None
    prefix_fired: bool = False


@dataclass(frozen=True, slots=True)
class _Authenticated:
    frames: tuple
    branches: tuple[int, ...] | BranchRuns
    projection_bytes: int


class _EvidenceCache:
    """One LRU for all retained evidence, with conservative byte charges.

    Charges bound payload storage, not process RSS. Shared objects may be charged
    more than once; keys and container/object overhead are charged as well. No
    admission traverses a decoded frame, syntax tree, or branch vector.
    """
    def __init__(self, limit: int):
        if type(limit) is not int or limit < 0:
            raise ValueError('cache_bytes must be a nonnegative integer')
        self.limit = limit
        self.bytes = 0
        self._entries = OrderedDict()

    def get(self, key):
        entry = self._entries.get(key)
        if entry is None:
            return None
        self._entries.move_to_end(key)
        return entry[0]

    def put(self, key, value, size: int):
        # Reject before eviction: one oversize recording must not flush useful
        # small evidence. Include the shallow tuple key without copying it.
        size += 512 + sum(4 * len(part) for part in key if isinstance(part, (str, bytes)))
        if size > self.limit:
            return
        previous = self._entries.pop(key, None)
        if previous is not None:
            self.bytes -= previous[1]
        while self.bytes + size > self.limit:
            _, (_, charge) = self._entries.popitem(last=False)
            self.bytes -= charge
        self._entries[key] = (value, size)
        self.bytes += size


def _selection_bytes(selection: Selection) -> int:
    return 256 + len(selection.descriptor) + 4 * len(selection.statement or '')


def _branch_bytes(branches: tuple[int, ...] | BranchRuns) -> int:
    return branches.storage_bytes if isinstance(branches, BranchRuns) else 8 * len(branches)


def _recording_bytes(record: Recording | None) -> int:
    if record is None:
        return 0
    log = record.branch_log
    return (2048 + _selection_bytes(record.actual)
            + (len(record.capture) if record.capture is not None else 0)
            + (256 + _selection_bytes(log.selection) + _branch_bytes(log.branches) if log else 0)
            + 4 * len(record.gap or '')
            + (128 + 4 * len(record.outcome.kind) if record.outcome else 0))


def _evaluation_bytes(result: Evaluation) -> int:
    return (512 + _recording_bytes(result.recording) + 4 * len(result.reason or '')
            + (_selection_bytes(result.representative) if result.representative else 0))


class Evaluator:
    """One admitted generation, explicit cases and representatives; no corpus scan.

    ``generation`` must come from load_generation. Admission hashes the artifact
    once using the existing stat-bound digest cache. Candidate selection never
    hashes Python sources or the artifact. SYSTEM fallback executes the admitted
    immutable artifact directly, staging only the input in a private working
    directory. Inputs are path/digest bindings, not resident payloads.
    Keep the generation unchanged while using this evaluator.
    ``cache_bytes`` bounds conservatively charged evidence storage, including
    decoded captures and results; zero disables retention. Oversize entries are
    used for the current request without evicting smaller cached evidence.
    """
    def __init__(self, generation, *, directory: Path | None = None,
                 cache_bytes: int = 64 * 1024 * 1024,
                 execution_deadline: float | Callable[[], float | None] | None = None,
                 execution_policy: dict | None = None):
        deadline = execution_deadline() if callable(execution_deadline) else execution_deadline
        if deadline is not None and not math.isfinite(deadline):
            raise ValueError('execution deadline must be finite')
        self.execution_deadline = execution_deadline
        self._cache = _EvidenceCache(cache_bytes)
        self.generation = generation
        self.execution_policy = runtime_policy(generation.manifest or {}, execution_policy)
        self._namespace_workers = NamespaceWorkers()
        self.binding = generation.binding
        manifest = generation.manifest
        if self.binding is None or manifest is None or manifest.get('brgc_version') != 1:
            raise ValueError('GPE BRGC generation required; legacy generations are native-only')
        if (self.binding.plan != generation.plan or self.binding.destination != generation.destination
                or manifest.get('selector_version') != 1):
            raise ValueError('generation plan/action/selector mismatch')
        self.artifact = Path(generation.artifact).resolve(strict=True)
        self.artifact_sha256 = manifest['files'][self.artifact.name]
        if cached_sha256(self.artifact) != self.artifact_sha256:
            raise ValueError('GPE artifact changed')
        self._artifact_version = file_version(self.artifact.stat())
        self._invocation = tuple(manifest['run']['identity']['invocation'])
        if any(not isinstance(arg, str) for arg in self._invocation):
            raise ValueError('invalid frozen invocation')
        self._policy = manifest['policy']
        self._residents = {}
        self._qasan = None
        self.context = _identity([SEMANTICS, generation.generation_id, self.artifact_sha256,
                                  codec.encode_binding(self.binding).hex(),
                                  codec.encode_plan(generation.plan).hex(), self._policy,
                                  self._invocation])
        if execution_policy is not None or manifest.get("execution_policy"):
            from .gpe_policy import execution_identity
            self.context = _identity([self.context, execution_identity(self.execution_policy)])
        self.directory = Path(directory).resolve() if directory is not None else None
        plan = generation.plan
        # Scalar objects are conservatively charged as distinct full-width
        # integers. Projection keeps canonical packed sparse bytes, charged at
        # authentication rather than a fictitious 256-object expansion.
        self._frame_bytes = (1024 + plan.stack_size + 192 * plan.memory_count
                             + 48 * (16 + 2 * len(plan.operands)
                                     + 2 * plan.observation_count
                                     + plan.freed_mask.bit_count() + len(plan.ranges)))

    def close(self):
        self._namespace_workers.close()
        if self._qasan is not None:
            self._qasan.close()

    def selection(self, statement: str, *, id: int = 1) -> Selection:
        selection = Selection(compile_patch(statement, self.generation.plan), id, 0, statement)
        self._program(selection)
        return selection

    def _program(self, selection: Selection):
        descriptor = selection.descriptor
        key = ('program', descriptor)
        program = self._cache.get(key)
        if program is None:
            program = codec.decode_program(descriptor, self.generation.plan)
            # Every node needs at least one descriptor byte; bound node/tuple
            # overhead without walking the tree just built by the decoder.
            self._cache.put(key, program, 512 + 256 * len(descriptor))
        return program

    @staticmethod
    def _limits(timeout: float, memory_mb: int):
        if not math.isfinite(timeout) or timeout <= 0 or type(memory_mb) is not int or memory_mb <= 0:
            raise ValueError('case requires finite positive execution limits')

    def system_case(self, input_path: Path, *, oracle: Oracle = Oracle(),
                    timeout: float | None = None, memory_mb: int | None = None,
                    admitted_sha256: str | None = None) -> Case:
        """Bind a case; a trusted committed reader may supply its admitted digest."""
        policy = self.execution_policy["effective"]
        timeout = policy["case_timeout"] if timeout is None else timeout
        memory_mb = policy["memory_mb"] if memory_mb is None else memory_mb
        self._limits(timeout, memory_mb)
        timeout = float(timeout)
        if oracle.kind not in ('normal', 'signal', 'qasan-normal'):
            raise ValueError('SYSTEM cases require a native or QASAN outcome oracle')
        if oracle.kind == 'qasan-normal' and 'qasan_system' not in self.generation.manifest:
            raise ValueError('QASAN SYSTEM execution requires a bound generation')
        path = Path(input_path).resolve(strict=True)
        if admitted_sha256 is not None and (not isinstance(admitted_sha256, str)
                or re.fullmatch(r'[0-9a-f]{64}', admitted_sha256) is None):
            raise ValueError('invalid admitted input digest')
        # Independent inputs can be rewritten within one filesystem timestamp.
        # A committed reader already hashed its row; staging still checks bytes.
        digest = sha256(path) if admitted_sha256 is None else admitted_sha256
        representative = self.generation.manifest['run']['identity'].get('poc', {}).get('path')
        suffix = safe_input_suffix(representative or input_path)
        identity = _identity([self.context, 'SYSTEM', digest, suffix,
                              oracle.identity, timeout, memory_mb])
        return Case(self.context, identity, 'SYSTEM', oracle, timeout, memory_mb,
                    input_path=path, input_sha256=digest, suffix=suffix)

    def _resident(self, endpoint: Path, timeout: float, *, refresh: bool = False):
        from .gpe_replay import GPEReplayClient
        key = endpoint, timeout
        if refresh:
            self._residents.pop(key, None)
        if key not in self._residents:
            client = GPEReplayClient(endpoint, self.generation, timeout=timeout,
                                     deadline_monotonic=self.execution_deadline)
            client.inventory()
            self._residents[key] = client
        return self._residents[key]

    def function_case(self, endpoint: Path, mutation_id: int, *, oracle: Oracle,
                      timeout: float = 120, refresh: bool = False) -> Case:
        """Pin a function case; refresh once after a known same-endpoint restart."""
        self._limits(timeout, 6144)
        timeout = float(timeout)
        if not oracle.kind.startswith('resident-'):
            raise ValueError('FUNCTION cases require the resident session oracle')
        if type(mutation_id) is not int or not 0 < mutation_id < 2**32:
            raise ValueError('invalid resident mutation ID')
        endpoint = Path(endpoint).resolve(strict=True)
        client = self._resident(endpoint, timeout, refresh=refresh)
        inventory = client.inventory()
        if (not client.inventory_closed and inventory.mutation_ids
                and mutation_id > inventory.mutation_ids[-1]):
            inventory = client.inventory(refresh=True)
        if mutation_id not in inventory.retained:
            raise ValueError('resident does not retain this committed function case')
        resident_id, execution = inventory.resident_id, inventory.execution_sha256
        identity = _identity([self.context, 'FUNCTION', resident_id, execution, mutation_id,
                              oracle.identity, timeout])
        return Case(self.context, identity, 'FUNCTION', oracle, timeout, 6144,
                    endpoint=endpoint, resident_id=resident_id,
                    execution_sha256=execution, mutation_id=mutation_id)

    def _bound(self, case: Case, recording: Recording | None = None):
        if case.context != self.context:
            raise ValueError('case belongs to another generation/plan/artifact/action')
        if recording is not None and (recording.context != self.context
                or recording.case_identity != case.identity
                or recording.oracle_identity != case.oracle.identity):
            raise ValueError('recording belongs to another generation/case/oracle')

    def recording(self, case: Case, actual: Selection, *, capture: bytes | None,
                  branch_log: BranchLog | None, completed: bool,
                  outcome: Outcome | None, gap: str | None = None) -> Recording:
        self._bound(case)
        self._program(actual)
        return Recording(self.context, case.identity, case.oracle.identity, actual,
                         capture, branch_log, completed, outcome, gap)

    def _authenticated_bytes(self, value: _Authenticated) -> int:
        return (256 + len(value.frames) * self._frame_bytes + _branch_bytes(value.branches)
                + value.projection_bytes)

    def _authenticate(self, record: Recording, *, retain=True) -> _Authenticated:
        key = ('authenticated', self.context, record.case_identity, record.oracle_identity,
               record.actual.descriptor, record.fingerprint)
        value = self._cache.get(key) if retain else None
        if value is not None:
            if isinstance(value, str):
                raise ValueError(value)
            return value
        try:
            log = record.branch_log
            if log is None:
                raise ValueError('missing-independent-branch-channel')
            if log.selection != record.actual:
                raise ValueError('independent-selection-mismatch')
            if not log.complete:
                raise ValueError('incomplete-independent-branch-channel')
            if record.capture is None:
                raise ValueError('missing-capture')
            capture = codec.read_capture(record.capture, self.binding,
                                         selected_id=record.actual.id,
                                         iteration=record.actual.iteration)
            if not capture.complete:
                raise ValueError('incomplete-capture')
            if not log.branches and not log.zero_hits:
                raise ValueError('missing-independent-zero-hit-evidence')
            if (len(capture.records) != len(log.branches)
                    or any(frame.branch != branch
                           for frame, branch in zip(capture.records, log.branches))):
                raise ValueError('capture-independent-vector-mismatch')
            actual = self._program(record.actual)
            # Authenticate the ENTIRE representative before visiting any candidate.
            projection_bytes = 0
            for frame, branch in zip(capture.records, log.branches):
                if codec.evaluate_program(actual, frame) != branch:
                    raise ValueError('actual-descriptor-vector-mismatch')
                if frame.projection is not None:
                    projection_bytes += frame.projection.storage_bytes
            result = _Authenticated(capture.records, log.branches, projection_bytes)
        except ValueError as exc:
            reason = str(exc)
            if retain:
                self._cache.put(key, reason, 256 + 4 * len(reason))
            raise
        if retain:
            self._cache.put(key, result, self._authenticated_bytes(result))
        return result

    def compare_neutral(self, case: Case, candidate: Selection, evidence_id: str, load) -> Evaluation:
        """Compare a trusted immutable pool revision without rereading its BLOB.

        The evidence ID binds the recording fingerprint. Charge the raw recording
        and decoded frames together; the caller caches candidate results separately.
        """
        self._bound(case)
        program = self._program(candidate)
        key = ('neutral', self.context, case.identity, case.oracle.identity, evidence_id)
        saved = self._cache.get(key)
        if saved is None:
            record = load(evidence_id)
            if record is None:
                return Evaluation('unavailable', 'unavailable', 'missing-neutral-evidence')
            self._bound(case, record)
            if record.actual.descriptor != NEUTRAL:
                raise ValueError('expected a neutral observation')
            try:
                authenticated = self._authenticate(record, retain=False)
            except ValueError as exc:
                return Evaluation('unavailable', 'unavailable', str(exc),
                                  representative=record.actual, recording=record)
            self._cache.put(key, (record, authenticated),
                            _recording_bytes(record) + self._authenticated_bytes(authenticated))
        else:
            record, authenticated = saved
        return self._compare_vector(case, candidate, program, record, authenticated)

    def compare(self, case: Case, candidate: Selection, record: Recording) -> Evaluation:
        """Offline only: equal complete vectors reuse; divergence is never replay."""
        self._bound(case, record)
        program = self._program(candidate)
        log = record.branch_log
        # A genuine observed trap is independent of capture/outcome availability.
        if (candidate.descriptor == record.actual.descriptor and log is not None
                and log.selection == record.actual and 2 in log.branches):
            return Evaluation('rejected', 'reuse', 'authenticated-semantic-trap',
                              representative=record.actual, recording=record)
        key = ('comparison', self.context, case.identity, case.oracle.identity,
               record.actual.descriptor, record.fingerprint, candidate.descriptor)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        try:
            authenticated = self._authenticate(record)
        except ValueError as exc:
            result = Evaluation('unavailable', 'unavailable', str(exc),
                                representative=record.actual, recording=record)
        else:
            result = self._compare_vector(case, candidate, program, record, authenticated)
        self._cache.put(key, result, _evaluation_bytes(result))
        return result

    @staticmethod
    def _compare_vector(case, candidate, program, record, authenticated):
        try:
            result = None
            # Authentication already evaluated this exact descriptor at every
            # hit. Do not evaluate the actual program a second time.
            frames = (() if candidate.descriptor == record.actual.descriptor else
                      zip(authenticated.frames, authenticated.branches))
            for index, (frame, branch) in enumerate(frames):
                predicted = codec.evaluate_program(program, frame)
                if predicted == 2:
                    result = Evaluation('rejected', 'reuse', 'authenticated-semantic-trap',
                                        representative=record.actual, first_divergence=(
                                            index if predicted != branch else None), recording=record)
                    break
                if predicted != branch:
                    result = Evaluation('unavailable', 'unavailable', 'branch-divergence',
                                        representative=record.actual, first_divergence=index,
                                        recording=record)
                    break
            if result is None:
                if not record.completed or record.outcome is None:
                    result = Evaluation('unavailable', 'unavailable', record.gap or 'incomplete-outcome',
                                        representative=record.actual, recording=record)
                else:
                    result = Evaluation('pass' if record.outcome.matches(case.oracle) else 'fail',
                                        'reuse', outcome=record.outcome,
                                        representative=record.actual, recording=record)
        except ValueError as exc:
            result = Evaluation('unavailable', 'unavailable', str(exc),
                                representative=record.actual, recording=record)
        return result

    def _direct_result(self, case: Case, candidate: Selection, record: Recording) -> Evaluation:
        """A scalar cap cannot erase this exact execution's independent outcome.

        This exception is execution-local: compare() still requires a complete
        scalar capture before predicting any counterfactual descriptor.
        """
        result = self.compare(case, candidate, record)
        log = record.branch_log
        if (result.verdict != 'unavailable' or result.reason != 'incomplete-capture'
                or record.gap is not None or not record.completed or record.outcome is None
                or log is None or not log.complete or log.selection != candidate
                or record.actual != candidate or len(record.capture or b'') < 256
                or (not log.branches and not log.zero_hits)):
            return result
        try:
            captured = codec.read_capture(record.capture, self.binding,
                                          selected_id=candidate.id, iteration=candidate.iteration)
            if len(captured.records) > len(log.branches):
                raise ValueError('capture-independent-vector-mismatch')
            program = self._program(candidate)
            for frame, branch in zip(captured.records, log.branches):
                if frame.branch != branch:
                    raise ValueError('capture-independent-vector-mismatch')
                if codec.evaluate_program(program, frame) != branch:
                    raise ValueError('actual-descriptor-vector-mismatch')
        except ValueError as exc:
            return replace(result, reason=str(exc))
        return Evaluation('pass' if record.outcome.matches(case.oracle) else 'fail',
                          'executed', reason='scalar-capture-truncated', outcome=record.outcome,
                          representative=candidate, recording=record)

    def evaluate(self, case: Case, candidate: Selection, *, evidence: Recording | None = None,
                 execute: bool = True, capture: bool = True) -> Evaluation:
        """Compare evidence, then execute; fixed QASAN trials may omit reusable scalars.

        Decision-only execution still requires independent branches and the exact
        QASAN outcome. Its recording is never eligible for full-vector reuse.
        """
        self._bound(case, evidence)
        self._program(candidate)
        if not capture and (case.kind != 'SYSTEM' or case.oracle.kind != 'qasan-normal'
                            or candidate.descriptor == NEUTRAL):
            raise ValueError('decision-only execution requires a nonneutral QASAN SYSTEM candidate')
        if evidence is not None:
            result = self.compare(case, candidate, evidence)
            if result.verdict != 'unavailable' or not execute:
                return result
        elif not execute:
            return Evaluation('unavailable', 'unavailable', 'missing-evidence')
        # The resident owns its capture authentication/cache. A terminal row is
        # not an offline vector: ask that same bound session again rather than
        # manufacturing a local outcome-reuse entry from diagnostics.
        if case.kind == 'FUNCTION':
            return self.evaluate_functions([case], candidate)[0]
        key = ('execution', self.context, case.identity, case.oracle.identity,
               candidate.descriptor, candidate.iteration)
        if not capture:
            key += ('decision-only',)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        result = (self._execute_system(case, candidate) if capture else
                  self._execute_system(case, candidate, capture=False))
        # A transient execution gap must remain retryable. Successful outcomes
        # and independently known rejections can reuse their result directly,
        # without authenticating/evaluating the actual vector again.
        if result.verdict != 'unavailable':
            cached = replace(result, source='reuse')
            self._cache.put(key, cached, _evaluation_bytes(cached))
        return result

    def _execute_system(self, case: Case, candidate: Selection, *, capture: bool = True) -> Evaluation:
        def execution_deadline():
            source = self.execution_deadline
            return source() if callable(source) else source

        def expired():
            deadline = execution_deadline()
            return deadline is not None and time.monotonic() >= deadline

        if expired():
            return Evaluation('unavailable', 'unavailable', 'execution-deadline')
        if self._policy != NATIVE_POLICY:
            return Evaluation('unavailable', 'unavailable', 'unsupported-native-execution-policy')
        if candidate.iteration != 0:
            return Evaluation('unavailable', 'unavailable', 'native-static-selection-requires-iteration-zero')
        try:
            if self.directory is not None:
                self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            with tempfile.TemporaryDirectory(prefix='gpe-case-', dir=self.directory) as temporary:
                work = Path(temporary)
                if file_version(self.artifact.stat()) != self._artifact_version:
                    return Evaluation('unavailable', 'unavailable', 'artifact-changed-after-admission')
                input_name = '.gpe-input' + case.suffix
                staged = work / input_name
                digest = hashlib.sha256()
                with case.input_path.open('rb') as source, staged.open('wb') as output:
                    while chunk := source.read(65536):
                        if expired():
                            return Evaluation('unavailable', 'unavailable', 'execution-deadline')
                        digest.update(chunk)
                        output.write(chunk)
                if digest.hexdigest() != case.input_sha256:
                    return Evaluation('unavailable', 'unavailable', 'input-changed-after-admission')
                if case.oracle.kind == 'qasan-normal':
                    return (self._execute_qasan(case, candidate, work, staged) if capture else
                            self._execute_qasan(case, candidate, work, staged, capture=False))
                command = [str(self.artifact), *(arg.replace('@@', input_name) for arg in self._invocation)]
                env = native_environment()
                env.update(HOME=str(work), TMPDIR=str(work),
                           PATCH_ID=str(candidate.id), TAOSC_PRED=candidate.descriptor.hex(),
                           BRCACHE_MAX_BYTES=str(self.execution_policy["effective"]["capture_max_bytes"]))
                from . import binradar_verifier as verifier
                with (tempfile.TemporaryFile(dir=work) as branches,
                      tempfile.TemporaryFile(dir=work) as capture,
                      tempfile.TemporaryFile(dir=work) as errors,
                      tempfile.TemporaryFile(dir=work) as rle):
                    os.ftruncate(rle.fileno(), verifier.PATCH_RLE_MAP_BYTES)
                    env.update(PATCH_FD=str(branches.fileno()), PATCH_CACHED_FD=str(capture.fileno()),
                               PATCH_RLE_FD=str(rle.fileno()))
                    completed, outcome, gap = False, None, None
                    if expired():
                        return Evaluation('unavailable', 'unavailable', 'execution-deadline')
                    with system_spawn(command, env=env, work=work, binary=self.artifact, staged=staged,
                            enabled=self.execution_policy["effective"]["mount_namespace"],
                            workers=self._namespace_workers, deadline=self.execution_deadline,
                            memory_mb=case.memory_mb, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=errors, pass_fds=(branches.fileno(), capture.fileno(), rle.fileno())) as run:
                        case_deadline = time.monotonic() + case.timeout
                        while True:
                            now, deadline = time.monotonic(), execution_deadline()
                            stop = case_deadline if deadline is None else min(case_deadline, deadline)
                            if now >= stop:
                                gap = ('execution-deadline' if deadline is not None and deadline <= now
                                       else 'timeout')
                                break
                            try:
                                # A shared deadline can shrink at producer cutoff.
                                # Poll only that mutable source; fixed deadlines
                                # still use one ordinary bounded native wait.
                                delay = stop - now
                                if callable(self.execution_deadline):
                                    delay = min(delay, .05)
                                status = run.process.wait(timeout=delay)
                            except subprocess.TimeoutExpired:
                                continue
                            if run.failure:
                                gap = run.failure
                            else:
                                # A successful bounded wait establishes completion.
                                # Host scheduling, cleanup or capture decoding may
                                # cross the deadline without erasing that outcome.
                                completed = True
                                outcome = Outcome('normal', status) if status >= 0 else Outcome('signal', -status)
                            break
                    from .gpe_qasan import ordered_branches
                    text = ordered_branches(branches, rle)
                    capture.seek(0)
                    raw = capture.read()
                    try:
                        log = read_branches(text, candidate, complete=completed,
                                            zero_hits=completed and not text)
                    except BranchChannelError as exc:
                        log, gap = exc.log, gap or str(exc)
                    errors.seek(0)
                    from .gpe_qasan import diagnostic_lines
                    for line in diagnostic_lines(errors):
                        if line.startswith((b'[gpe-error]', b'[gpe-capture-error]')):
                            log = BranchLog(candidate, log.branches, False)
                            guest_gap = ('mount-namespace-unavailable' if line.startswith(
                                b'[gpe-error] mount-namespace-unavailable') else 'gpe-runtime-capture-failure')
                            gap = gap or guest_gap
                    record = self.recording(case, candidate, capture=raw, branch_log=log,
                                            completed=completed, outcome=outcome, gap=gap)
                    result = self._direct_result(case, candidate, record)
                    reason = (gap or result.reason) if result.verdict == 'unavailable' else result.reason
                    return Evaluation(result.verdict, 'executed', reason, outcome,
                                      result.representative, result.first_divergence, record)
        except NamespaceUnavailable:
            return Evaluation('unavailable', 'unavailable', 'mount-namespace-unavailable')
        except TimeoutError:
            return Evaluation('unavailable', 'unavailable', 'execution-deadline')
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            return Evaluation('unavailable', 'unavailable', f'native-execution-unavailable: {exc}')

    def _execute_qasan(self, case, candidate, work, staged, *, capture=True):
        from contextlib import nullcontext
        from .gpe_qasan import GpeQasan
        if self._qasan is None:
            try:
                from .gpe_generation import generation_frozen_view
                view = generation_frozen_view(self.generation.artifact.parent,
                                              self.generation.manifest, verify_inputs=False)
                source = view.source if view is not None else Path(self.generation.manifest['qasan_system']['source'])
                self._qasan = GpeQasan(self.generation, source, self.artifact,
                                       execution_policy=self.execution_policy)
            except ValueError as exc:
                return Evaluation('unavailable', 'unavailable', f'qasan-execution-unavailable: {exc}')
        try:
            with (tempfile.TemporaryFile(dir=work) if capture else nullcontext()) as channel:
                probe, text, gap = self._qasan.probe(
                    staged, work, case.timeout, case.memory_mb, selection=candidate,
                    capture=channel, deadline=self.execution_deadline)
                raw = None
                if channel is not None:
                    channel.seek(0)
                    raw = channel.read()
        except NamespaceUnavailable:
            return Evaluation('unavailable', 'unavailable', 'mount-namespace-unavailable')
        except TimeoutError:
            return Evaluation('unavailable', 'unavailable', 'execution-deadline')
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            return Evaluation('unavailable', 'unavailable', f'qasan-execution-unavailable: {exc}')
        completed = gap is None
        outcome = None
        if completed:
            outcome = (Outcome('qasan-normal') if probe.exit_info == 'ok' else
                       Outcome('qasan-crash', probe.concrete_fault_addr))
        try:
            log = read_branches(text, candidate, complete=completed)
            if completed:
                if len(log.branches) != probe.patch_hit_cnt:
                    gap = 'qasan-branch-count-mismatch'
                    log = BranchLog(candidate, log.branches, False)
                elif probe.patch_hit_cnt == 0:
                    log = BranchLog(candidate, log.branches, True, zero_hits=True)
        except BranchChannelError as exc:
            log, gap = exc.log, gap or str(exc)
        record = self.recording(case, candidate, capture=raw, branch_log=log,
                                completed=completed, outcome=outcome, gap=gap)
        if capture:
            result = self._direct_result(case, candidate, record)
        elif 2 in log.branches:
            # An actual trap remains a veto even after timeout/channel failure.
            result = Evaluation('rejected', 'executed', 'authenticated-semantic-trap',
                                representative=candidate)
        elif gap is not None or not log.complete or not completed or outcome is None:
            result = Evaluation('unavailable', 'executed', gap or 'incomplete-outcome',
                                representative=candidate)
        else:
            # Exact-selector execution is not a scalar recording or vector alias.
            result = Evaluation('pass' if outcome.matches(case.oracle) else 'fail',
                                'executed', representative=candidate)
        reason = (gap or result.reason) if result.verdict == 'unavailable' else result.reason
        return replace(result, source='executed', reason=reason, outcome=outcome, recording=record)

    def evaluate_functions(self, cases: list[Case], candidate: Selection) -> list[Evaluation]:
        """Replay a candidate in bounded batches, returning results in caller order."""
        if not cases:
            raise ValueError('empty function scope gives zero coverage')
        groups = {}
        for index, case in enumerate(cases):
            self._bound(case)
            if case.kind != 'FUNCTION':
                raise ValueError('function replay requires FUNCTION cases')
            key = case.endpoint, case.timeout, case.resident_id, case.execution_sha256
            groups.setdefault(key, {}).setdefault(case.mutation_id, []).append(index)
        if candidate.statement is None:
            return [Evaluation('unavailable', 'unavailable', 'resident-statement-unavailable')] * len(cases)
        if compile_patch(candidate.statement, self.generation.plan) != candidate.descriptor:
            raise ValueError('candidate statement/descriptor mismatch')
        # Request labels do not change the actual selector in capture metadata.
        patches = [{'id': candidate.id or 1, 'predicate': candidate.statement}]
        results = [Evaluation('unavailable', 'unavailable', 'matching-resident-unavailable')] * len(cases)
        for (endpoint, timeout, resident, execution), positions in groups.items():
            if endpoint is None or not resident:
                continue
            try:
                client = self._resident(endpoint, timeout)
                inventory = client.inventory()
                if (resident, execution) != (inventory.resident_id, inventory.execution_sha256):
                    raise ValueError('resident execution mismatch')
                mutations = list(positions)
                for start in range(0, len(mutations), 256):
                    rows = client.evaluate(patches, mutation_ids=mutations[start:start + 256])
                    for row in rows[:-1]:
                        for index in positions[row['mutation']]:
                            results[index] = self._function_result(cases[index], row)
            except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
                # Re-admit a future case after peer replacement or connection
                # loss. Existing cases keep their original session identities.
                self._residents.pop((endpoint, timeout), None)
                # Only terminal-confirmed batches contribute results.
                gap = Evaluation('unavailable', 'unavailable', f'matching-resident-unavailable: {exc}')
                for indices in positions.values():
                    for index in indices:
                        if results[index].source == 'unavailable':
                            results[index] = gap
        return results

    @staticmethod
    def _function_result(case: Case, row: dict) -> Evaluation:
        source = 'reuse' if row['source'] == 'cache' else 'executed'
        name = row['outcome']
        if name not in ('normal', 'target-crash', 'other-crash'):
            trapped = row.get('reason') == 'predicate-trap'
            return Evaluation('rejected' if trapped else 'unavailable', source,
                              'authenticated-semantic-trap' if trapped else row.get('reason') or name,
                              resident_capture=row.get('capture'), prefix_fired=row.get('prefix_fired', False))
        outcome = Outcome('resident-' + name)
        return Evaluation('pass' if outcome.matches(case.oracle) else 'fail', source,
                          outcome=outcome, resident_capture=row['capture'])
