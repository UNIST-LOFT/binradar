"""Read-only GPE search diagnostics for Patches, separate from publication and FINAL."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import zlib
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

from experiment_patch_cache import EpochQuery


def _action(root, search, index, generation):
    # Rebase only the run-local tail. Never open an embedded source-host path.
    trial, = (t for t in search['trials'] if t['index'] == index)
    tail = Path(trial['output']).parts[-4:]
    if (type(index) is not int or trial['generation_id'] != generation or len(tail) != 4
            or tail[0] != 'runs' or tail[1] == '..' or tail[2:] != ('destination-search', str(index))):
        raise ValueError('Inconsistent destination binding')
    return root.joinpath(*tail), trial.get('allocated_elapsed')


def lookup(cache, synthesis, name, *, running, history):
    """Resolve only the displayed arm's result or its actively running attempt."""
    if not synthesis.get('saved_file') or synthesis.get('collection_error'):
        return {}
    path = Path(synthesis['saved_file'])
    saved = synthesis.get('saved_metadata') or {}
    paired = synthesis.get('attempt_mode') == 'paired' or path.name == 'paired-result.json'
    root = path.parent
    offset = 0
    generation = synthesis.get('generation_id')
    selected = synthesis.get('candidate_id') if synthesis.get('candidate_role') == 'selected' else None
    if running and synthesis.get('arm_status') == 'pending' and path.name == 'attempt.json':
        if root.name != synthesis.get('attempt_id') or paired and name == 'llm':
            return {}
        root = (root / 'paired/arms' if paired else root) / name
        generation = ''  # The live journal, not a committed result, owns the current action.
    elif synthesis.get('format') != 'gpe-subject-result-v1' or not generation:
        return {}
    elif paired and name == 'llm':
        # The paired second arm runs on the single sealed closing scope only.
        final = synthesis.get('final_epoch')
        if not final or not synthesis.get('reconciled') or synthesis.get('last_completed_epoch') != final:
            return {}
        scope = {'id': final, 'completed': True, 'number': 1}
        return {'count': 1, 'completed': 1, 'epochs': [scope], 'first_pick': scope if selected else None}
    else:
        if path.name == 'paired-result.json':
            root = root / 'arms' / name
        search = saved.get('destination_search')
        if search:
            try:
                root, offset = _action(root, search, search['result_index'], generation)
            except (KeyError, TypeError, ValueError):
                return {'error': 'Destination history unavailable'}
    frozen = synthesis.get('input_mode') == 'frozen'
    query = EpochQuery(generation, selected, frozen)
    data = cache.lookup((root, query, 'gpe-epochs', 'history' if history else ''), priority=history)
    if data is None or 'error' in data:
        return data
    operation = (saved.get('archive') or {}).get('id')
    if generation and (any(data.get(k) != synthesis.get(k) for k in ('final_epoch', 'last_completed_epoch'))
            or operation and operation != data.get('operation')
            or data.get('context') and synthesis.get('context') and data['context'] != synthesis['context']):
        return {'error': 'Epoch history does not match the saved result'}
    if not history and not data.get('first_pick') and not data.get('closing'):
        return data
    result = {**data, 'offset': offset if generation else data['offset']}
    if frozen:
        source = data.get('source') or {}
        expected = synthesis.get('frozen_inputs') or {}
        binding = source.get('binding') or {}
        context = synthesis.get('context') or data.get('context')
        matches = (expected.get('view_id') and expected.get('input_digest')
                   and (not context or source.get('context') == context)
                   and all(binding.get(k) == expected.get(k) for k in
                           ('view_id', 'input_digest', 'time_basis', 'cutoff_ms')))
        result['source_times'] = source['times'] if matches else {}
    return result


@contextmanager
def _database(path, files):
    # SQLite's normal WAL reader can create sidecars even with mode=ro. A
    # checkpointed file needs none; only join a live WAL with its index present.
    wal = path.with_name(path.name + '-wal')
    files.update((path, wal))
    options = '?mode=ro&immutable=1'
    if wal.is_file() and wal.stat().st_size:
        shm = path.with_name(path.name + '-shm')
        if not shm.is_file():
            files.add(shm)
            raise ValueError('Unsettled WAL')
        options = '?mode=ro'
    with closing(sqlite3.connect(path.absolute().as_uri() + options, uri=True, timeout=0.1)) as db:
        db.execute('BEGIN')
        yield db


def _checkpoints(db, selected, data):
    epochs, snapshots, operations = {}, [], {}
    for identity, parent, started, completed, detail, scope_id, pick, reports, digest in db.execute('''
            SELECT id,parent,started,completed,detail,json_extract(archive,'$.epoch_id'),
                   json_extract(archive,'$.incumbent'),
                   CASE WHEN json_type(archive,'$.reports')='integer' THEN json_extract(archive,'$.reports') END,
                   json_extract(archive,'$.scope_digest') FROM epochs ORDER BY rowid'''):
        if not isinstance(identity, str) or not identity or parent != next(reversed(epochs), None):
            raise ValueError('Broken epoch lineage')
        scope = json.loads(detail) or {}
        archive = {'epoch_id': scope_id, 'incumbent': pick, 'reports': reports, 'scope_digest': digest}
        if scope_id not in (None, identity):
            pick = None
        epochs[identity] = {'id': identity, 'number': len(epochs) + 1, 'completed': completed is not None,
                            'started': None if scope.get('recovered_seal') else started,
                            'system': scope.get('system'), 'function': scope.get('function'), 'pick': pick}
        if completed is not None:
            snapshots.append((completed, identity, archive))
            if selected and pick == selected:
                epochs[identity]['first_at'] = completed
    # Epoch archives retain the FIRST completed checkpoint; work retains later
    # search and reconciliation slices. Do not replay retroactive archive ranks.
    for kind, identity, reason, finished, scope_id, pick, reports, digest in db.execute('''
            SELECT kind,json_extract(payload,'$.epoch_id'),json_extract(result,'$.reason'),finished,
                   json_extract(result,'$.archive.epoch_id'),json_extract(result,'$.archive.incumbent'),
                   CASE WHEN json_type(result,'$.archive.reports')='integer'
                        THEN json_extract(result,'$.archive.reports') END,
                   json_extract(result,'$.archive.scope_digest')
            FROM work WHERE kind IN ('search','reconcile') AND finished IS NOT NULL ORDER BY rowid'''):
        if identity not in epochs:
            continue
        if scope_id in (None, identity) and identity == data.get('current_epoch'):
            operations[kind] = reason, finished
        if scope_id != identity:
            continue
        archive = {'epoch_id': scope_id, 'incumbent': pick, 'reports': reports, 'scope_digest': digest}
        epoch = epochs[identity]
        epoch.update(pick=pick, reason=reason)
        snapshots.append((finished, identity, archive))
        if selected and pick == selected:
            epoch['first_at'] = min(finished, epoch.get('first_at', finished))
    if any(entry['pick'] is not None and not isinstance(entry['pick'], str) for entry in epochs.values()):
        raise ValueError('Invalid incumbent identity')
    _progress(data, epochs, snapshots, operations, selected)
    return list(epochs.values())


def _progress(data, epochs, snapshots, operations, selected):
    """Use small coordinator snapshots only, never assessment blobs or admissions."""
    first = min((e['first_at'] for e in epochs.values() if 'first_at' in e), default=None)
    baseline = total = replacement = None
    previous = {}
    consistent = True
    for elapsed, identity, archive in sorted(snapshots, key=lambda item: item[0]):
        if archive.get('epoch_id') != identity:
            continue
        pick, reports = archive.get('incumbent'), archive.get('reports')
        prior, scope = previous.get(identity, (None, None))
        current_scope = archive.get('scope_digest')
        if prior and pick and prior != pick and (not scope or not current_scope or scope == current_scope):
            replacement = elapsed
        previous[identity] = pick, current_scope
        if selected and pick == selected and elapsed == first:
            baseline = reports if type(reports) is int and reports >= 0 else None
        if type(reports) is int and reports >= 0:
            if total is not None and reports < total:
                consistent = False
            total = reports
        else:
            total = None
    checkpoint = data.get('archive_checkpoint') or {}
    # This may include completed reports from an in-flight operation. Charged
    # reservations live in 'evaluations', never in this cumulative report count.
    reports = checkpoint.get('reports')
    if checkpoint.get('epoch_id') == data.get('current_epoch'):
        if type(reports) is int and reports >= 0:
            consistent &= total is None or reports >= total
            total = reports
        else:
            total = None
    if selected:
        data['additional_host_reports_after_first_pick'] = (
            total - baseline if consistent and baseline is not None and total is not None and total >= baseline else None)
        data['last_incumbent_replacement'] = replacement
    current = data.get('current_epoch')
    search_reason, finished = operations.get('search', (None, None))
    data['last_search_operation_reason'] = search_reason
    state = data.get('search_state') or {}
    if state.get('epoch_id') == current and state.get('reason'):
        search_reason = state['reason']
    pending = data.get('pending_operation') or {}
    reconciled, _ = operations.get('reconcile', (None, None))
    recorded = data.get('reconcile_result') or {}
    if not reconciled and recorded.get('epoch_id') == current:
        reconciled = recorded.get('reason')
    active = data.get('lifecycle') != 'completed'
    if active and pending.get('kind') == 'search' and pending.get('epoch_id', current) == current:
        status = 'live'
    elif active and pending.get('kind') == 'reconcile' and pending.get('epoch_id', current) == current:
        status = 'reconciling'
    elif search_reason:
        status = 'paused' if active else 'stopped'
        # The last slice alone does not tell us why no further work ran.
        # Report a deadline only when the journal shows it was reached.
        if not active and search_reason in ('coordinator-operation-boundary', 'search admission deadline reached',
                                            'model-operation-deadline', 'proposal-preparation-paused',
                                            'interrupted-on-resume'):
            deadline = data.get('search_deadline')
            if deadline is not None and finished is not None and finished >= deadline:
                search_reason = 'search-deadline-reached'
            else:
                search_reason = None
    elif reconciled:
        status = 'reconciled' if reconciled == 'final-pool-reconciled' else 'gap'
    elif active and checkpoint.get('state') == 'running' and checkpoint.get('epoch_id') == current:
        status = 'live'
    else:
        status = 'gap'
    data.update(search_stop_status=status, search_stop_reason=None if status == 'live' else search_reason,
                reconciliation_reason=reconciled)
    # Internal state is not an export of the coordinator journal.
    for key in ('archive_checkpoint', 'search_state', 'pending_operation', 'reconcile_result'):
        data.pop(key, None)


def _witness(db, report, reason):
    trap = report.get('trap_witness') or {}
    if trap.get('case_id') is not None:
        return trap['case_id']
    key = report['payload']
    blob = db.execute('SELECT value FROM assessment_payloads WHERE id=?', (key,)).fetchone()
    if not blob:
        return None
    raw = zlib.decompress(blob[0])
    if hashlib.sha256(raw).hexdigest() != key:
        return None
    for row in json.loads(raw)['rows']:
        if reason == 'predicate-trap' and row['trapped']:
            return row['id']
        if row['scope'] == 'other-crash':
            continue
        if (reason == 'normal_repair_fired' and row['scope'] == 'normal' and row['fired']
                or reason == 'target_crash' and row['outcome'] == 'target'
                or reason == 'other_crash' and row['outcome'] == 'other-crash'
                or reason == 'repair_not_observed' and row['scope'] == 'target' and not row['fired']
                and not row['trapped'] and row['hits'] is not None and (row['hits'] > 0 or row['outcome'] == 'normal')):
            return row['id']
    return None


def _recheck(db, previous, epoch):
    # A changed incumbent is not a rejection. Only the SAME candidate's
    # subsequent host assessment can supply a veto or a counterexample.
    for identity, value in db.execute('''SELECT id,value FROM reports
            WHERE epoch_id=? AND candidate_id=? AND mode='host' ORDER BY position''',
            (epoch['id'], previous['pick'])):
        report = json.loads(zlib.decompress(value))
        if (report['evaluation_id'] != identity or report['epoch_id'] != epoch['id']
                or report['candidate']['id'] != previous['pick'] or report['mode'] != 'host'):
            raise ValueError('Inconsistent recheck identity')
        qualification = report['qualification']
        reason = qualification.get('reason')
        if report['rejected'] is True:
            status, reason = 'Rejected', 'predicate-trap'
        elif qualification.get('rejections', 0) > 0 and reason:
            # Fixed-template qualification is not an admission veto for other origins.
            status = 'Fixed rejected' if previous.get('origin') == 'fixed' else 'Counterexample'
        else:
            continue
        return {'status': status, 'reason': reason, 'case': _witness(db, report, reason)}
    return {'status': 'Retained' if previous['pick'] == epoch.get('pick') else 'Rechecked'}


def _enrich(db, epochs):
    pending = {}
    for number, epoch in enumerate(epochs, 1):
        if pending:
            # A different winner need not have displaced a rechecked candidate:
            # the first reassessment may arrive several scopes later.
            for (identity,) in db.execute("SELECT DISTINCT candidate_id FROM reports WHERE epoch_id=? AND mode='host'",
                                          (epoch['id'],)):
                previous = pending.pop(identity, None)
                if previous:
                    recheck = _recheck(db, previous, epoch)
                    previous['recheck'] = {**recheck, 'number': number}
        pick = epoch.get('pick')
        if not pick:
            continue
        row = db.execute('''SELECT c.value,group_concat(DISTINCT h.origin)
            FROM candidates c JOIN reports r ON r.candidate_id=c.id
            JOIN host_admissions h ON h.evaluation_id=r.id AND h.candidate_id=c.id
            WHERE c.id=? AND r.epoch_id=? AND r.mode='host' GROUP BY c.id''', (pick, epoch['id'])).fetchone()
        if row:
            candidate = json.loads(row[0])
            if candidate['id'] == pick:
                epoch.update(statement=candidate['statement'], origin=row[1])
        pending[pick] = epoch


def _source_times(run, data, files):
    """Earliest possible original supply, not a replay of the live scheduler."""
    with _database(run / 'pool/pool.sqlite3', files) as db:
        row = db.execute('SELECT identity_json FROM pool_info WHERE id=1 AND invalid_reason IS NULL').fetchone()
        if not row:
            return None
        identity = json.loads(row[0])
        binding = identity['frozen_inputs']
        if (identity['generation_id'] != data['generation_id']
                or binding['time_basis'] != 'minimizer-result-ms-v1'):
            return None
        # Membership is cumulative. Overview needs only the first pick's
        # exact SYSTEM members; detail decodes the closing members once.
        epochs = data.get('epochs') or (data['first_pick'],)
        originals = '''WITH originals AS MATERIALIZED (
            SELECT c.case_id, CASE WHEN json_type(c.original_json,'$.producer_row.original.time')='integer'
                THEN json_extract(c.original_json,'$.producer_row.original.time') END AS ms
            FROM epoch_members m JOIN cases c ON c.case_id=m.case_id
            WHERE m.epoch_id=?1 AND c.domain='SYSTEM')'''
        aggregate = ('''SELECT ?1,count(*),count(ms),min(ms),max(ms) FROM originals''' if len(epochs) == 1 else
                     '''SELECT m.epoch_id,count(*),count(o.ms),min(o.ms),max(o.ms)
                        FROM epoch_members m JOIN originals o ON o.case_id=m.case_id GROUP BY m.epoch_id''')
        rows = db.execute(originals + aggregate, (epochs[-1]['id'],))
        expected = {epoch['id']: epoch['system'] for epoch in epochs}
        cut = binding.get('cutoff_ms')
        times = {key: end for key, count, timed, start, end in rows
                 if count and expected.get(key) == count == timed and start >= 0 and (cut is None or end <= cut)}
        return {'binding': binding, 'context': identity['context'], 'times': times}


def read_epochs(root, query: EpochQuery, detail):
    """Project first-pick timing without loading search reports on overview."""
    files = set()
    generation = query.generation
    live = not generation
    offset = 0
    try:
        with ExitStack() as stack:
            db = stack.enter_context(_database(root / 'coordinator.sqlite3', files))
            if live:
                row = db.execute("SELECT value FROM state WHERE key='destination_search'").fetchone()
                if row and (search := json.loads(row[0])) and search.get('trials'):
                    trial = search['trials'][-1]
                    generation = trial['generation_id']
                    root, offset = _action(root, search, trial['index'], generation)
                    db = stack.enter_context(_database(root / 'coordinator.sqlite3', files))
            data = _summary(db, generation, live=live)
            epochs = _checkpoints(db, query.selected, data)
            if epochs:
                data['closing'] = epochs[-1]
                data['first_pick'] = min((e for e in epochs if 'first_at' in e),
                                         key=lambda epoch: epoch['first_at'], default=None)
            if detail:
                data['epochs'] = epochs
        data['offset'] = offset
        if detail or query.frozen and data.get('first_pick'):
            _history(root, data, files, frozen=query.frozen)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError):
        data = {'error': 'Epoch journal unavailable or inconsistent'}
    return data, tuple(files)


def _summary(db, generation, *, live):
    state = {key: json.loads(value) for key, value in db.execute('''SELECT key,
        CASE key WHEN 'archive_checkpoint' THEN json_object(
            'id',json_extract(value,'$.id'),'epoch_id',json_extract(value,'$.epoch_id'),'reports',
            CASE WHEN json_type(value,'$.reports')='integer' THEN json_extract(value,'$.reports') END,
            'state',json_extract(value,'$.state'))
        WHEN 'reconcile_result' THEN json_object(
            'epoch_id',json_extract(value,'$.epoch_id'),'reason',json_extract(value,'$.reason'))
        ELSE value END FROM state
        WHERE key IN ('generation_id','layout','lifecycle','current_epoch','final_epoch','last_completed_epoch',
                      'archive_checkpoint','search_state','pending_operation','reconcile_result',
                      'reconciliation_reserve','effective_limits','paired_seconds','hard_end')''')}
    # Mirror Journal._boundary('search'): the measured reserve can shorten the
    # requested search window, and paired execution pauses the first-arm clock.
    limits = state.pop('effective_limits', None) or {}
    if not limits and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='metadata'").fetchone():
        saved = db.execute("SELECT value FROM metadata WHERE key='limits'").fetchone()
        if saved:
            limits = json.loads(saved[0])
    reserve = state.pop('reconciliation_reserve', None) or {}
    pause = state.pop('paired_seconds', 0)
    end = state.pop('hard_end', None)
    deadlines = [value + pause for value in (limits.get('search'), reserve.get('search')) if value is not None]
    if end is not None:
        deadlines.append(end)
    state['search_deadline'] = min(deadlines, default=None)
    if (generation and state.get('generation_id') != generation or not live and state.get('lifecycle') != 'completed'):
        raise ValueError('Different coordinator result')
    count, completed = db.execute('SELECT count(*),count(completed) FROM epochs').fetchone()
    latest = db.execute('SELECT id FROM epochs ORDER BY rowid DESC LIMIT 1').fetchone()
    done = db.execute('SELECT id FROM epochs WHERE completed IS NOT NULL ORDER BY rowid DESC LIMIT 1').fetchone()
    if ((latest and latest[0]) != state.get('current_epoch')
            or (done and done[0]) != state.get('last_completed_epoch')
            or state.get('final_epoch') and state['final_epoch'] != state.get('current_epoch')):
        raise ValueError('Inconsistent epoch boundary')
    operation = (state.get('archive_checkpoint') or {}).get('id')
    return {**state, 'live': live, 'count': count, 'completed': completed, 'operation': operation}


def _history(root, data, files, *, frozen):
    if not data['count']:
        return
    try:
        layout = Path(data['layout'])
        if len(layout.parts) != 2 or layout.parts[0] != 'runs' or '..' in layout.parts:
            raise ValueError('Invalid coordinator layout')
        if frozen:
            try:
                data['source'] = _source_times(root / layout, data, files)
            except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError):
                data['source'] = None  # A timing gap cannot erase the search archive.
        if not any(epoch['pick'] for epoch in data.get('epochs', ())):
            return
        with _database(root / layout / 'search/archive.sqlite3', files) as db:
            metadata = dict(db.execute("SELECT key,value FROM metadata WHERE key IN ('generation_id','context')"))
            if metadata['generation_id'] != data['generation_id']:
                raise ValueError('Different search generation')
            data['context'] = metadata['context']
            _enrich(db, data['epochs'])
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError, zlib.error):
        data['archive_error'] = 'Search details unavailable or inconsistent; showing recorded checkpoints.'
