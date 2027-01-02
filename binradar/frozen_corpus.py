"""Read-only, time-selected SYSTEM inventories over original concrete runs.

A view closes input supply, not its producer's evidence or the consumer's work.
Only metadata from the excluded suffix is read at admission. Payload access is
separate, and the optional temporal holdout must be requested after publication.
"""
from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import time

from . import concrete_stream as concrete
from .concrete_stream import ConcreteError
from .native_exec import cached_sha256

FORMAT = 'gpe-frozen-view-v1'
TIME_BASIS = 'minimizer-result-ms-v1'
_SUCCESS = ('done', 'wall-time-reached')
_CACHE: OrderedDict[Path, tuple[list[int], list[int], 'FrozenView']] = OrderedDict()


def parse_cutoff(value: str) -> int:
    """Convert decimal seconds exactly once, without binary float rounding."""
    try:
        seconds = Decimal(value)
        if not seconds.is_finite() or seconds < 0:
            raise ValueError
        numerator, denominator = seconds.as_integer_ratio()
        milliseconds, remainder = divmod(numerator * 1000, denominator)
        if remainder:
            raise ValueError
        return milliseconds
    except (InvalidOperation, ValueError, TypeError, OverflowError) as error:
        raise ValueError('freeze-at must be nonnegative seconds exact to milliseconds') from error


def _digest(value) -> str:
    return hashlib.sha256(concrete._canonical(value)).hexdigest()


def _version(path: Path) -> list[int]:
    return concrete._file_version(path)


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_bytes())
    except (OSError, ValueError) as error:
        raise ConcreteError(f'invalid frozen metadata {path}: {error}') from error
    if not isinstance(data, dict):
        raise ConcreteError(f'invalid frozen metadata: {path}')
    return data


@contextmanager
def _inactive(run: Path, source: Path | None = None):
    """Inspect existing writer locks without creating files in source trees."""
    from contextlib import ExitStack
    paths = [run / '.concrete-writer.lock']
    if source is not None:
        paths.append(source.with_name(source.name + '.source.lock'))
    with ExitStack() as stack:
        for path in paths:
            try:
                lock = stack.enter_context(path.open('rb'))
            except FileNotFoundError:
                continue
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ConcreteError('active concrete writer: use live consumption instead') from error
        yield


def _oracle(row: dict) -> dict:
    return {key: value for key, value in row['original'].items() if key != 'time'}


def _input_digest(rows) -> str:
    digest = hashlib.sha256(b'[')
    for index, row in enumerate(rows):
        if index:
            digest.update(b',')
        digest.update(concrete._canonical({'id': ['int', row['id']], 'sha256': row['sha256'],
                                          'original': _oracle(row)}))
    digest.update(b']')
    return digest.hexdigest()


def _planning_ids(rows) -> tuple[str, ...]:
    seen = set()
    result = []
    for row in rows:
        if row['sha256'] not in seen:
            seen.add(row['sha256'])
            result.append(f"corpus:{row['id']}")
    return tuple(result)


def _parent_semantics(parent: dict) -> dict:
    identity = parent['identity']
    identity = {**identity, 'poc': {'sha256': identity['poc']['sha256']}}
    boundary = parent['boundary']
    execution = parent['run_binding'].get('execution')
    if isinstance(execution, dict):
        execution = dict(execution)
        for peer in ('engine', 'runtime'):
            if isinstance(execution.get(peer), dict):
                execution[peer] = {key: value for key, value in execution[peer].items() if key != 'path'}
        if isinstance(execution.get('settings'), dict):
            execution['settings'] = {key: value for key, value in execution['settings'].items()
                                     if key not in ('engine_path', 'runtime_path')}
    value = {'identity': identity, 'execution': execution,
             'run_id': boundary.get('run_id'),
             'boundary': {key: boundary.get(key) for key in
                          ('offset', 'prefix_sha256', 'sequence', 'terminal_reason')},
             'init': {record['path']: record['sha256'] for record in parent['source_files']}}
    if 'collection' in parent:
        value['collection'] = parent['collection']
    return value


def _view_id(data: dict) -> str:
    value = {'format': FORMAT, 'time_basis': TIME_BASIS,
             'parent': _parent_semantics(data['parent']),
             'selection': data['selection'], 'input_digest': data['input_digest']}
    if 'planning_membership' in data:
        value['planning_membership'] = data['planning_membership']
    return _digest(value)


def _deadline(deadline_monotonic: float | None) -> None:
    if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
        raise TimeoutError('verification-deadline')


def _manifest_rows(run: Path, identity: dict, boundary: dict, digest, deadline_monotonic):
    """Exhaust to authenticate the pinned log, without probing payload paths."""
    committed = boundary['kind'] != 'completed-source'
    admission = concrete._Admission(run, int(identity['patch_location'], 16),
                                    committed=committed, metadata_only=True, retain_rows=False)
    offset = 0
    path = run / 'minimizer.sbsv'
    with path.open('rb') as stream:
        version = _version(path)
        remaining = boundary['offset']
        while remaining:
            _deadline(deadline_monotonic)
            raw = stream.readline(remaining)
            if not raw or not raw.endswith(b'\n'):
                raise ConcreteError('incomplete frozen manifest at pinned boundary')
            remaining -= len(raw)
            digest.update(raw)
            offset += len(raw)
            if offset == len(raw):
                if raw != concrete.HEADER:
                    raise ConcreteError('concrete run is not an original-only baseline v1')
                continue
            try:
                row = admission.line(raw.decode('utf-8'), check_inputs=False)
            except UnicodeError as error:
                raise ConcreteError('invalid concrete manifest encoding') from error
            if row is None:
                continue
            if committed and row['id'] == 0 and row['sha256'] != identity['poc']['sha256']:
                raise ConcreteError('representative PoC must be the first committed concrete input')
            yield row, offset, version
        if _version(path) != version:
            raise ConcreteError('concrete manifest changed during frozen admission')
    if boundary.get('prefix_sha256') is not None and digest.hexdigest() != boundary['prefix_sha256']:
        raise ConcreteError('frozen parent log prefix digest changed')
    if committed and len(admission.by_id) != boundary['sequence']:
        raise ConcreteError('gap or conflict in frozen committed sequence')
    terminal = admission.terminal
    reason = boundary.get('terminal_reason')
    if (reason in _SUCCESS and terminal != reason or terminal is not None and terminal != reason):
        raise ConcreteError('frozen terminal marker disagrees with parent boundary')
    if not committed and terminal not in _SUCCESS:
        raise ConcreteError('legacy concrete run lacks a completed minimizer marker')
    _deadline(deadline_monotonic)


def check_collection(run: Path, identity: dict, boundary: dict, *, deadline_monotonic: float | None = None) -> None:
    """Verify a newly collected committed manifest and its mandatory first PoC."""
    _deadline(deadline_monotonic)
    for row, _, _ in _manifest_rows(run, identity, boundary, hashlib.sha256(), deadline_monotonic):
        if row['id'] == 0:
            _check_payload(row, deadline_monotonic=deadline_monotonic)
    if not boundary['sequence']:
        raise ConcreteError('missing-representative: no authenticated representative PoC')


def _scan(run: Path, identity: dict, boundary: dict, cutoff_ms: int | None,
          *, deadline_monotonic: float | None = None, include_tail: bool = False):
    """Retain suffix observations only for explicit temporal verification."""
    selected, tail, seen = [], [], {}
    digest = hashlib.sha256()
    excluded = regressions = invalid_times = 0
    selected_boundary = representative = target = previous_time = None
    cut_closed = False
    for row, offset, version in _manifest_rows(run, identity, boundary, digest, deadline_monotonic):
        outcome = row['original']['exit'], row['original']['fault-addr']
        if row['sha256'] in seen and seen[row['sha256']] != outcome:
            raise ConcreteError('conflicting concrete outcomes for identical input')
        seen[row['sha256']] = outcome
        is_representative = row['sha256'] == identity['poc']['sha256']
        if is_representative:
            if outcome[0] != 'crash' or target is not None and target != outcome[1]:
                raise ConcreteError('representative lacks a consistent original fault')
            target = outcome[1]
        timestamp = row['original'].get('time')
        valid_time = type(timestamp) is int and timestamp >= 0
        if not valid_time:
            invalid_times += 1
            if cutoff_ms is not None and not cut_closed:
                raise ConcreteError('unavailable-result-timing: timed prefix requires result milliseconds')
        else:
            if previous_time is not None and timestamp < previous_time:
                regressions += 1
            previous_time = timestamp
        if cutoff_ms is not None and valid_time and timestamp > cutoff_ms:
            cut_closed = True
        if cut_closed:
            excluded += 1
            if include_tail:
                tail.append(row)
        else:
            selected.append(row)
            if is_representative and representative is None:
                representative = row
            selected_boundary = {'offset': offset, 'prefix_sha256': digest.hexdigest()}
    reason = boundary.get('terminal_reason')
    if target is None:
        raise ConcreteError('missing-representative: source lacks authenticated representative crash')
    if representative is None:
        raise ConcreteError('representative-outside-cut')
    counts = dict.fromkeys(('target_crash', 'normal', 'other_crash'), 0)
    for row in selected:
        label = ('normal' if row['original']['exit'] == 'ok' else
                 'target_crash' if row['original']['fault-addr'] == target else 'other_crash')
        counts[label] += 1
    diagnostics = []
    if regressions:
        diagnostics.append({'code': 'clock-regression', 'count': regressions})
    if invalid_times:
        diagnostics.append({'code': 'unavailable-result-timing', 'count': invalid_times})
    if not counts['normal']:
        diagnostics.append({'code': 'no-normal-controls'})
    if reason not in _SUCCESS:
        diagnostics.append({'code': 'partial-parent', 'terminal_reason': reason})
    selection = {'cutoff_ms': cutoff_ms, 'offered_count': len(selected),
                 'representative_id': representative['id'],
                 'last_included_time_ms': selected[-1]['original'].get('time'),
                 'selected_boundary': selected_boundary, 'label_counts': counts,
                 'excluded_count': excluded, 'diagnostics': diagnostics}
    return selected, tail, selection, digest.hexdigest(), version


def _source_files(source: Path, identity: dict) -> list[dict]:
    # No environment values are copied into this receipt, only content identities.
    names = {'generate-concrete.env', 'patch-location', 'destinations',
             f"{identity['binary']}.orig", identity['poc']['path'],
             'args', 'weakness', 'patch-format', 'config.env', 'work/config.env',
             'out/br-gen-con/probe-results.sbsv'}
    if (source / 'frozen-corpus.json').is_file():
        names.add('frozen-corpus.json')
    # Keep inputs to allocator selection and model context, including absence
    # of alternate allocator pairs. Other tracer diagnostics are not inputs.
    from .binradar_taosc_predicates import ALLOCATOR_KINDS
    names.update(('trace/qasan.log', 'trace/static.calls'))
    names.update(f'trace/{kind}.{ext}' for kind in ALLOCATOR_KINDS for ext in ('calls', 'returns'))
    required = {'generate-concrete.env', 'patch-location', 'destinations',
                f"{identity['binary']}.orig", identity['poc']['path']}
    records = []
    for name in sorted(names):
        path = source / name
        if not path.is_file():
            if name in required:
                raise ConcreteError(f'frozen init is missing {name}')
            records.append({'path': name, 'sha256': None, 'input_version': None})
            continue
        version = _version(path)
        digest = cached_sha256(path)
        if _version(path) != version:
            raise ConcreteError(f'frozen init changed during admission: {name}')
        records.append({'path': name, 'sha256': digest, 'input_version': version})
    return records


def _check_payload(row: dict, *, deadline_monotonic: float | None = None) -> None:
    _deadline(deadline_monotonic)
    path = row['path']
    try:
        state = path.stat()
        if not stat.S_ISREG(state.st_mode):
            raise ConcreteError(f'concrete input is not a file: {path}')
        version = [state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns]
        if row.get('input_version') != version:
            if deadline_monotonic is None:
                digest = concrete._sha256(path)
            else:
                hasher = hashlib.sha256()
                with path.open('rb') as stream:
                    while True:
                        _deadline(deadline_monotonic)
                        block = stream.read(1024 * 1024)
                        if not block:
                            break
                        hasher.update(block)
                digest = hasher.hexdigest()
            if digest != row['sha256']:
                raise ConcreteError(f'concrete input identity changed: {path}')
            if _version(path) != version:
                raise ConcreteError(f'concrete input changed during admission: {path}')
            row['input_version'] = version
    except TimeoutError:
        raise
    except OSError as error:
        raise ConcreteError(f'concrete input is missing or unreadable: {path}: {error}') from error


def _boundary_identity(boundary: dict) -> dict:
    return {key: value for key, value in boundary.items() if key not in ('published_at', 'path')}


def collection_receipt(source: Path, *, run_binding: dict | None = None,
                       boundary: dict | None = None) -> dict | None:
    """Authenticate an optional production receipt without reading corpus bytes."""
    source = Path(source).resolve(strict=True)
    path = source / 'frozen-corpus.json'
    if not path.exists():
        return None
    record = _read_json(path)
    if run_binding is None or boundary is None:
        from .gpe_generation import _run_binding
        run_binding, boundary = _run_binding(source / 'out' / 'br-gen-con')
    saved = record.get('boundary')
    if (record.get('format') != 'gpe-frozen-corpus-v1'
            or record.get('run_id') != run_binding['run_id']
            or record.get('producer_identity') != run_binding['identity']
            or not isinstance(saved, dict)
            or _boundary_identity(saved) != _boundary_identity(boundary)
            or 'producer_execution' in record and record['producer_execution'] != run_binding.get('execution')):
        raise ConcreteError('collection receipt differs from current producer identity or boundary')
    settings = (run_binding.get('execution') or {}).get('settings') or {}
    effective = (record.get('execution_policy') or {}).get('effective') or {}
    for field, native in (('case_timeout', 'timeout'), ('memory_mb', 'memory_mb')):
        if native in settings and field in effective and settings[native] != effective[field]:
            raise ConcreteError(f'collection receipt execution setting differs: {field}')
    seed = (settings.get('environment') or {}).get('QEMU_RAND_SEED')
    if seed is not None and 'qemu_rand_seed' in effective and str(seed) != str(effective['qemu_rand_seed']):
        raise ConcreteError('collection receipt execution setting differs: qemu_rand_seed')
    return record


def _collection_complete(record: dict | None) -> bool:
    if record is None:
        return True
    cleanup = record.get('cleanup') or {}
    return (record.get('process_status', record.get('status')) == 'completed'
            and record.get('status') == 'completed'
            and record.get('corpus_status', 'complete') == 'complete'
            and record.get('usable', True) is True
            and cleanup.get('status') in ('complete', 'completed')
            and cleanup.get('owned_processes_reaped') is True)


@dataclass(slots=True)
class FrozenView:
    path: Path
    source: Path
    run: Path
    _rows: tuple[dict, ...] | None = field(repr=False)
    _data: dict = field(repr=False)
    _log_version: list[int] = field(repr=False)
    _inputs_checked: bool = field(default=False, repr=False)
    _source_binding: str = field(init=False, repr=False)
    _available_ids: tuple[str, ...] | None = field(default=None, repr=False)
    _collection_record: dict | None = field(default=None, repr=False)
    _metadata_versions: tuple | None = field(default=None, repr=False)

    def __post_init__(self):
        self._source_binding = _digest(_parent_semantics(self._data['parent']))

    @property
    def inventory_path(self) -> Path:
        return self.path.parent / self._data['inventory']['path']

    @property
    def rows(self) -> tuple[dict, ...]:
        if self._rows is None:
            self._rows = _load_rows(self)
        return self._rows

    @property
    def available_ids(self) -> tuple[str, ...]:
        if self._available_ids is None:
            self._available_ids = _planning_ids(self.rows)
        return self._available_ids

    @property
    def planning_membership(self) -> dict:
        saved = self._data.get('planning_membership')
        return saved if saved is not None else {'count': len(self.available_ids), 'sha256': _digest(self.available_ids)}

    @property
    def identity(self) -> dict:
        return self._data['parent']['identity']

    @property
    def boundary(self) -> dict:
        return self._data['parent']['boundary']

    @property
    def run_binding(self) -> dict:
        return self._data['parent']['run_binding']

    @property
    def representative_id(self) -> int:
        return self._data['selection']['representative_id']

    @property
    def complete(self) -> bool:
        record = self._collection_record if self._collection_record is not None else self._data['parent'].get('collection')
        return self.boundary.get('terminal_reason') in _SUCCESS and _collection_complete(record)

    @property
    def cutoff_ms(self) -> int | None:
        return self._data['selection']['cutoff_ms']

    @property
    def binding(self) -> dict:
        return {'format': FORMAT, 'view_id': self._data['view_id'],
                'input_digest': self._data['input_digest'], 'time_basis': TIME_BASIS,
                'cutoff_ms': self.cutoff_ms}

    @property
    def summary(self) -> dict:
        return {**self.binding, **self._data['selection'], 'input_mode': 'frozen',
                'source': str(self.source), 'concrete_run': str(self.run),
                'source_binding': self._source_binding,
                'subject': self._data.get('subject'), 'parent_complete': self.complete,
                'parent_terminal_reason': self.boundary.get('terminal_reason'),
                'source_cost': self._data.get('source_cost'),
                'admission_seconds': self._data.get('admission_seconds')}

    def reference(self, base: Path) -> dict:
        return {'path': os.path.relpath(self.path, Path(base).resolve()),
                'sha256': cached_sha256(self.path), 'view_id': self.binding['view_id'],
                'input_digest': self.binding['input_digest']}

    def validate_row(self, row: dict) -> None:
        """Check a selected payload immediately before use, hashing only drift."""
        _check_payload(row)

    def validate(self, *, audit: bool = False, verify_inputs: bool = True,
                 deadline_monotonic: float | None = None) -> None:
        _deadline(deadline_monotonic)
        with _inactive(self.run, self.source):
            versions = []
            for path in (self.run / 'original-identity.json', self.run / concrete.WATERMARK,
                         self.source / 'frozen-corpus.json'):
                try:
                    versions.append(_version(path))
                except FileNotFoundError:
                    versions.append(None)
            metadata_versions = tuple(versions)
            if audit or metadata_versions != self._metadata_versions:
                metadata = concrete.stream_metadata(self.run)
                if self.boundary['kind'] == 'completed-source':
                    if metadata is not None or concrete.execution_identity(self.run) != self.identity:
                        raise ConcreteError('frozen legacy producer identity changed')
                else:
                    if metadata is None or metadata[0] != self.identity:
                        raise ConcreteError('frozen producer identity changed')
                    if ({key: value for key, value in metadata[1].items() if key != 'published_at'} !=
                            {key: value for key, value in self.boundary.items() if key != 'published_at'}):
                        raise ConcreteError('frozen producer boundary changed')
                self._collection_record = collection_receipt(
                    self.source, run_binding=self.run_binding, boundary=self.boundary)
            version = _version(self.run / 'minimizer.sbsv')
            if audit or version != self._log_version:
                selected, _, selection, _, checked = _scan(
                    self.run, self.identity, self.boundary, self.cutoff_ms,
                    deadline_monotonic=deadline_monotonic)
                if selection != self._data['selection'] or _input_digest(selected) != self.binding['input_digest']:
                    raise ConcreteError('frozen selected membership changed')
                self._log_version = checked
            for record in self._data['parent']['source_files']:
                _deadline(deadline_monotonic)
                path = self.source / record['path']
                if record['sha256'] is None:
                    if path.exists():
                        raise ConcreteError(f'frozen init context changed: {record["path"]}')
                    continue
                try:
                    version = _version(path)
                    if audit or version != record['input_version']:
                        digest = concrete._sha256(path) if audit else cached_sha256(path)
                        if digest != record['sha256']:
                            raise ConcreteError(f'frozen init identity changed: {record["path"]}')
                    record['input_version'] = version
                except OSError as error:
                    raise ConcreteError(f'frozen init file unavailable: {record["path"]}') from error
            if verify_inputs or audit:
                for row in self.rows:
                    if audit:
                        row['input_version'] = None
                    _check_payload(row, deadline_monotonic=deadline_monotonic)
                self._inputs_checked = True
            self._metadata_versions = metadata_versions

    def snapshot(self) -> dict:
        return json.loads(concrete._canonical({
            'schema_version': 1, 'identity': self.identity, 'boundary': self.boundary,
            'rows': [{**row, 'path': row['path'].name} for row in self.rows],
            'frozen_view': self.binding}))

    def tail_rows(self, *, deadline_monotonic: float | None = None,
                  verify_inputs: bool = False) -> tuple[dict, ...]:
        """Authenticate tail metadata after publication, leaving payload gaps local.

        FINAL validates each expected digest while staging that case. Explicit
        audits may request payload validation here instead; ordinary verification
        must not read every payload twice or discard peers on one damaged file.
        """
        self.validate(verify_inputs=False, deadline_monotonic=deadline_monotonic)
        with _inactive(self.run, self.source):
            _, tail, selection, _, _ = _scan(
                self.run, self.identity, self.boundary, self.cutoff_ms,
                deadline_monotonic=deadline_monotonic, include_tail=True)
            if selection != self._data['selection']:
                raise ConcreteError('frozen selected membership changed')
            if verify_inputs:
                for row in tail:
                    _check_payload(row, deadline_monotonic=deadline_monotonic)
        return tuple(tail)


@contextmanager
def _source_admission_lock(source: Path):
    # This cooperative lock is adjacent to the immutable init, not inside it.
    # Recipes take it exclusively before replacing init or concrete outputs.
    with source.with_name(source.name + '.source.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ConcreteError('active concrete writer: use live consumption instead') from error
        yield


@contextmanager
def _reserve_source(source: Path, receipt: Path, run_binding: dict):
    """Keep interrupted admissions protected without pinning a rejected cut."""
    marker = source.with_name(source.name + '.frozen-pins.json')
    token = hashlib.sha256(os.fsencode(receipt)).hexdigest()
    pending = source.with_name(f'{source.name}.frozen-pins.{token}.pending')
    if not marker.exists():
        pending.touch()
    try:
        yield
    except (ValueError, FileNotFoundError, NotADirectoryError):
        # Only this matching request failed validation. Never release another
        # consumer's reservation or the permanent pin of a committed view.
        pending.unlink(missing_ok=True)
        raise
    # A stop before this point leaves the per-attempt reservation for resume.
    try:
        with marker.open('x') as stream:
            json.dump({'format': 'gpe-frozen-source-pin-v1', 'run_id': run_binding['run_id'],
                       'identity_sha256': _digest(run_binding['identity'])}, stream, sort_keys=True)
            stream.write('\n')
    except FileExistsError:
        pass  # A concurrent successful consumer already pinned the same source.
    pending.unlink(missing_ok=True)


def _collection_binding(record: dict) -> dict:
    return {key: record[key] for key in
            ('status', 'process_status', 'corpus_status', 'usable', 'cleanup') if key in record}


def create_view(source: Path, receipt: Path, *, cutoff_ms: int | None = None,
                subject: str | None = None, resume: bool = False) -> FrozenView:
    """Publish a finite supply; explicit resume finishes only the same request."""
    from .gpe_generation import _run_binding, _source
    started = time.monotonic()
    if cutoff_ms is not None and (type(cutoff_ms) is not int or cutoff_ms < 0):
        raise ValueError('cutoff_ms must be a nonnegative integer or None')
    source, receipt = Path(source).resolve(strict=True), Path(receipt).resolve()
    if receipt.is_relative_to(source):
        raise ConcreteError('frozen view output overlaps immutable source')
    run = source / 'out' / 'br-gen-con'
    if not run.is_dir():
        raise ConcreteError(f'missing frozen concrete source: {run}')
    run = run.resolve(strict=True)
    if receipt.is_relative_to(run):
        raise ConcreteError('frozen view output overlaps immutable concrete source')
    receipt.parent.mkdir(parents=True, exist_ok=True)
    inventory = receipt.with_name(receipt.stem + '.rows.json')
    intent = receipt.with_name(receipt.stem + '.admission.json')
    with (receipt.parent / ('.' + receipt.name + '.lock')).open('a') as lock, _source_admission_lock(source), _inactive(run):
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ConcreteError('frozen view has an active admission owner') from error
        if receipt.exists():
            if not resume:
                raise ConcreteError('frozen view already exists; use its pinned receipt or a new attempt')
            existing = load_view(receipt, verify_inputs=False)
            if (existing.source != source or existing.cutoff_ms != cutoff_ms
                    or subject is not None and existing._data.get('subject') not in (None, subject)):
                raise ConcreteError('resume cannot change the committed frozen view request')
            return existing
        if not resume and (inventory.exists() or intent.exists()):
            raise ConcreteError('frozen admission already exists; resume its exact request')
        run_binding, boundary = _run_binding(run)
        recorded = collection_receipt(source, run_binding=run_binding, boundary=boundary)
        request = {'format': 'gpe-frozen-admission-v1', 'source': os.path.relpath(source, receipt.parent),
                   'cutoff_ms': cutoff_ms, 'subject': subject, 'run': run_binding,
                   'boundary': _boundary_identity(boundary)}
        if intent.exists():
            if _read_json(intent) != request:
                raise ConcreteError('resume cannot change frozen admission source, boundary or cutoff')
        else:
            concrete._atomic_json(intent, request)
        with _reserve_source(source, receipt, run_binding):
            identity = run_binding['identity']
            detail = boundary.get('terminal_detail')
            if detail in ('missing-representative', 'unusable-representative'):
                raise ConcreteError(detail)
            if boundary['kind'] == 'completed-source':
                with (run / 'minimizer.sbsv').open('rb') as stream:
                    stream.seek(max(0, boundary['offset'] - 4096))
                    tail = stream.read().splitlines(keepends=True)
                terminal = concrete._TERMINAL.fullmatch(tail[-1].decode('utf-8')) if tail else None
                if terminal is None:
                    raise ConcreteError('legacy concrete run lacks a completed minimizer marker')
                boundary = {**boundary, 'terminal_reason': terminal.group(1) or terminal.group(2)}
            selected, _, selection, parent_digest, log_version = _scan(run, identity, boundary, cutoff_ms)
            _source(source, identity)
            boundary = {**boundary, 'prefix_sha256': parent_digest}
            # Membership authenticates the logged digest, not the current file.
            # Only a payload consumer (or an explicit audit) may certify a version.
            for row in selected:
                row['input_version'] = None
            parent = {'identity': identity, 'run_binding': run_binding, 'boundary': boundary,
                      'log_version': log_version, 'source_files': _source_files(source, identity)}
        if recorded is not None:
            parent['collection'] = _collection_binding(recorded)
        available_ids = _planning_ids(selected)
        inventory_data = {'format': 'gpe-frozen-inventory-v1',
                          'rows': [{**row, 'path': row['path'].name} for row in selected]}
        encoded = concrete._canonical(inventory_data) + b'\n'
        data = {'format': FORMAT, 'time_basis': TIME_BASIS, 'subject': subject,
                'source': os.path.relpath(source, receipt.parent),
                'concrete_run': os.path.relpath(run, receipt.parent),
                'parent': parent, 'selection': selection, 'input_digest': _input_digest(selected),
                'planning_membership': {'count': len(available_ids), 'sha256': _digest(available_ids)},
                'inventory': {'path': inventory.name, 'sha256': hashlib.sha256(encoded).hexdigest()}}
        if recorded is not None:
            data['source_cost'] = {key: recorded[key] for key in
                                   ('format', 'limits', 'durations', 'outcome', 'run_id') if key in recorded}
        data['view_id'] = _view_id(data)
        data['admission_seconds'] = time.monotonic() - started
        temporary = inventory.with_suffix(inventory.suffix + '.tmp')
        try:
            temporary.write_bytes(encoded)
            temporary.chmod(0o444)
            temporary.replace(inventory)
            concrete._atomic_json(receipt, data)
            intent.unlink(missing_ok=True)
        finally:
            temporary.unlink(missing_ok=True)
    view = FrozenView(receipt, source, run, tuple(selected), data, log_version,
                      _available_ids=available_ids, _collection_record=recorded)
    _remember(view)
    return view


def _remember(view: FrozenView) -> None:
    inventory = view.path.parent / view._data['inventory']['path']
    _CACHE[view.path] = (_version(view.path), _version(inventory), view)
    _CACHE.move_to_end(view.path)
    while len(_CACHE) > 8:
        _CACHE.popitem(last=False)


def _load_rows(view: FrozenView) -> tuple[dict, ...]:
    """Decode the checksummed selected inventory once, never its payload bytes."""
    try:
        version = _version(view.inventory_path)
        raw = view.inventory_path.read_bytes()
        if (hashlib.sha256(raw).hexdigest() != view._data['inventory']['sha256']
                or _version(view.inventory_path) != version):
            raise ConcreteError('frozen inventory digest changed')
        saved = json.loads(raw)
        if saved['format'] != 'gpe-frozen-inventory-v1' or not isinstance(saved['rows'], list):
            raise ConcreteError('invalid frozen inventory')
        rows, ids = saved['rows'], set()
        for row in rows:
            if (not isinstance(row, dict) or set(row) != {'id', 'path', 'sha256', 'original', 'input_version'}
                    or type(row['id']) is not int or row['id'] < 0 or row['id'] in ids
                    or not isinstance(row['path'], str) or row['path'] in ('', '.', '..')
                    or Path(row['path']).name != row['path']
                    or not concrete._DIGEST.fullmatch(str(row['sha256']))
                    or row['input_version'] is not None and (
                        not isinstance(row['input_version'], list) or len(row['input_version']) != 4
                        or any(type(value) is not int for value in row['input_version']))):
                raise ConcreteError('invalid frozen inventory row')
            concrete._validate_original_observation(row['original'], int(view.identity['patch_location'], 16))
            ids.add(row['id'])
            row['path'] = view.run / 'minimized' / row['path']
        if (len(rows) != view._data['selection']['offered_count']
                or _input_digest(rows) != view._data['input_digest'] or view.representative_id not in ids):
            raise ConcreteError('frozen inventory membership differs from receipt')
        representative = next(row for row in rows if row['id'] == view.representative_id)
        if representative['sha256'] != view.identity['poc']['sha256'] or representative['original']['exit'] != 'crash':
            raise ConcreteError('frozen inventory lost its authenticated representative')
        if 'planning_membership' in view._data:
            view._available_ids = _planning_ids(rows)
            if view._data['planning_membership'] != {'count': len(view._available_ids), 'sha256': _digest(view._available_ids)}:
                raise ConcreteError('frozen planning membership differs from inventory')
        return tuple(rows)
    except (OSError, KeyError, TypeError, ValueError) as error:
        if isinstance(error, ConcreteError):
            raise
        raise ConcreteError(f'invalid frozen inventory: {error}') from error


def load_view(receipt: Path | FrozenView, *, verify_inputs: bool = True, audit: bool = False) -> FrozenView:
    """Restore metadata lazily; payload consumers authenticate rows when needed.

    A path always checks the source, writer exclusion and saved metadata.
    Passing an admitted carrier with ``verify_inputs=False`` reuses that scoped
    admission without filesystem work; it is not a new admission or an audit.
    Build/publication boundaries must explicitly validate it. Payload consumers
    authenticate their staged bytes or use ``validate_row`` immediately before use.
    """
    if isinstance(receipt, FrozenView):
        if not verify_inputs and not audit:
            return receipt
        receipt = receipt.path
    path = Path(receipt).resolve(strict=True)
    saved = _CACHE.get(path)
    if saved is not None:
        receipt_version, inventory_version, view = saved
        if _version(path) == receipt_version and _version(view.inventory_path) == inventory_version:
            view.validate(audit=audit, verify_inputs=verify_inputs)
            return view
    data = _read_json(path)
    try:
        if (data['format'] != FORMAT or data['time_basis'] != TIME_BASIS
                or data['view_id'] != _view_id(data)):
            raise ConcreteError('invalid frozen view identity')
        source = (path.parent / data['source']).resolve(strict=True)
        run = (path.parent / data['concrete_run']).resolve(strict=True)
        if run != (source / 'out' / 'br-gen-con').resolve(strict=True):
            raise ConcreteError('frozen view physical source locator mismatch')
        inventory = data['inventory']
        if (not isinstance(inventory, dict) or not isinstance(inventory.get('path'), str)
                or not inventory['path'] or not concrete._DIGEST.fullmatch(str(inventory.get('sha256')))):
            raise ConcreteError('invalid frozen inventory reference')
        membership = data.get('planning_membership')
        if membership is not None and (not isinstance(membership, dict)
                or type(membership.get('count')) is not int or membership['count'] < 1
                or not concrete._DIGEST.fullmatch(str(membership.get('sha256')))):
            raise ConcreteError('invalid frozen planning membership')
        view = FrozenView(path, source, run, None, data, data['parent']['log_version'])
        view.validate(audit=audit, verify_inputs=verify_inputs)
    except (KeyError, TypeError, OSError, ValueError) as error:
        if isinstance(error, ConcreteError):
            raise
        raise ConcreteError(f'invalid frozen view: {error}') from error
    _remember(view)
    return view
