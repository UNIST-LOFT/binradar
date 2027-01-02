"""Finite saved-input views over inert bytes; no native programs are executed."""
import fcntl
import hashlib
import json
from pathlib import Path
import re
import shutil
import time

import pytest

from binradar import binradar_setup as setup
from binradar import concrete_stream as concrete
from binradar import frozen_corpus as frozen
from test_concrete_stream import POC, _case


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def source(tmp_path, *, times=(125, 900, 900, 1201), ids=None, legacy=False,
           terminal='done', representative=0, timing=None, outcomes=None):
    init = tmp_path / 'source'
    run = init / 'out' / 'br-gen-con'
    (run / 'minimized').mkdir(parents=True)
    (init / 'fixture.orig').write_bytes(b'original')
    (init / 'poc').write_bytes(POC)
    (init / 'patch-location').write_text('401a82\n')
    (init / 'destinations').write_text('0\n401b00\n')
    setup.save_env({'BINARY': 'fixture', 'PATCH_LOC': '0x401a82', 'POC_INPUT': 'poc',
                    'POC_DIR': 'inputs', 'TEST_CMD': '@@'}, init / 'generate-concrete.env')
    identity = {'schema_version': 1, 'kind': 'original-only-minimizer', 'binary': 'fixture',
                'original_sha256': _sha(b'original'), 'invocation': ['@@'],
                'patch_location': '0x401a82', 'poc': {'path': 'poc', 'sha256': _sha(POC)}}
    (run / 'original-identity.json').write_text(json.dumps(identity))
    (run / 'minimizer.sbsv').write_bytes(concrete.HEADER)
    writer = None if legacy else concrete.ConcreteWriter(run, identity, started_at=1000)
    rows = []
    for index, (case_id, timestamp) in enumerate(zip(ids or range(len(times)), times)):
        payload = POC if index == representative else f'normal-{case_id}'.encode()
        path = run / 'minimized' / f'{case_id}_input'
        path.write_bytes(payload)
        outcome = outcomes[index] if outcomes else ('target' if index == representative else 'normal')
        line = _case(case_id, payload, exit_info='ok' if outcome == 'normal' else 'crash')
        if outcome == 'other':
            line = line.replace(b'401c30', b'401c40')
        line = line.replace(b'[time 1]', f'[time {timestamp}]'.encode())
        if timing is not None and index == 0:
            line = line.replace(f'[time {timestamp}]'.encode(), timing)
        diagnostics = b'[testcase] [try] [id 999] [time 0]\n[testcase] [skip] [reason no-hit]\n'
        with (run / 'minimizer.sbsv').open('ab') as stream:
            stream.write(diagnostics + line)
        if writer:
            writer.append(diagnostics + line)
            writer.commit(_sha(payload))
        rows.append((case_id, payload, line))
    marker = (b'[minimizer] [done]\n' if terminal == 'done' else
              b'[minimizer] [stopped] [reason wall-time-reached]\n' if terminal == 'wall-time-reached' else b'')
    if marker:
        with (run / 'minimizer.sbsv').open('ab') as stream:
            stream.write(marker)
        if writer:
            writer.append(marker)
    if writer:
        writer.close(terminal) if terminal else writer.publish()
    return init, run, rows


def view(tmp_path, init, cutoff=900, name='consumer'):
    return frozen.create_view(init, tmp_path / name / 'frozen-view.json', cutoff_ms=cutoff,
                              subject='cohort/fixture')


@pytest.mark.parametrize('value,expected', [('0', 0), ('0.900', 900), ('1800', 1800000),
    ('0.001', 1), ('1e3', 1000000), ('123456789012345678901234567890.001', 123456789012345678901234567890001)])
def test_cutoff_conversion_is_exact(value, expected):
    assert frozen.parse_cutoff(value) == expected


@pytest.mark.parametrize('value', ['-1', 'NaN', 'Infinity', '0.0001', 'garbage'])
def test_cutoff_conversion_rejects_unrepresentable_values(value):
    with pytest.raises(ValueError, match='milliseconds'):
        frozen.parse_cutoff(value)


@pytest.mark.parametrize('cutoff,ids', [(125, [0]), (900, [0, 1, 2]),
                                        (1201, [0, 1, 2, 3]), (99999, [0, 1, 2, 3]),
                                        (None, [0, 1, 2, 3])])
def test_manifest_prefix_ties_all_and_beyond_last(tmp_path, cutoff, ids):
    init, run, _ = source(tmp_path)
    saved = view(tmp_path, init, cutoff)
    assert [row['id'] for row in saved.rows] == ids
    assert saved.representative_id == 0 and saved.complete
    assert saved.summary['excluded_count'] == 4 - len(ids)
    assert saved.summary['label_counts'] == {'target_crash': 1, 'normal': len(ids) - 1, 'other_crash': 0}
    # Independent log walk checks the selected byte boundary, not just row count.
    raw = (run / 'minimizer.sbsv').read_bytes()
    boundaries = [match.end() for match in re.finditer(rb'\[testcase\] \[original-result\][^\n]*\n', raw)]
    boundary = saved.summary['selected_boundary']
    assert boundary == {'offset': boundaries[len(ids) - 1],
                        'prefix_sha256': _sha(raw[:boundaries[len(ids) - 1]])}
    walked = [(int(re.search(rb'\[id (\d+)\]', line).group(1)),
               re.search(rb'\[input-sha256 ([0-9a-f]+)\]', line).group(1).decode(),
               re.search(rb'\[exit (\w+)\]', line).group(1).decode())
              for line in raw[:boundary['offset']].splitlines() if line.startswith(b'[testcase] [original-result]')]
    assert walked == [(row['id'], row['sha256'], row['original']['exit']) for row in saved.rows]


@pytest.mark.parametrize('cutoff', [0, 124])
def test_cut_before_representative_never_widens(tmp_path, cutoff):
    init, _, _ = source(tmp_path)
    with pytest.raises(concrete.ConcreteError, match='representative-outside-cut'):
        view(tmp_path, init, cutoff)
    assert not (tmp_path / 'consumer' / 'frozen-view.json').exists()
    assert not list(tmp_path.glob('source.frozen-pins.*'))


def test_zero_timestamp_poc_only_is_legal(tmp_path):
    init, _, _ = source(tmp_path, times=(0, 1))
    saved = view(tmp_path, init, 0)
    assert [row['id'] for row in saved.rows] == [0]
    assert saved.summary['last_included_time_ms'] == 0
    assert {'code': 'no-normal-controls'} in saved.summary['diagnostics']


def test_clock_regression_cannot_reopen_closed_cut(tmp_path):
    init, _, _ = source(tmp_path, times=(125, 900, 900, 1201, 850))
    saved = view(tmp_path, init)
    assert [row['id'] for row in saved.rows] == [0, 1, 2]
    assert [row['id'] for row in saved.tail_rows()] == [3, 4]
    assert {'code': 'clock-regression', 'count': 1} in saved.summary['diagnostics']


@pytest.mark.parametrize('timing', [b'', b'[time unknown]', b'[time -1]'])
def test_full_source_needs_no_timing_certification_but_cut_does(tmp_path, timing):
    init, _, _ = source(tmp_path, timing=timing)
    with pytest.raises(concrete.ConcreteError, match='unavailable-result-timing'):
        view(tmp_path, init)
    saved = view(tmp_path, init, None, name='full')
    assert len(saved.rows) == 4


def test_legacy_ids_and_manifest_order_are_preserved(tmp_path):
    init, _, _ = source(tmp_path, legacy=True, ids=(9, 2, 41, 7), representative=1)
    saved = view(tmp_path, init)
    assert [row['id'] for row in saved.rows] == [9, 2, 41]
    assert saved.representative_id == 2
    assert saved.run_binding['run_id']


@pytest.mark.parametrize('terminal', ['failed', 'cancelled', None])
def test_partial_watermarked_prefix_is_not_completed(tmp_path, terminal):
    init, run, _ = source(tmp_path, terminal=terminal)
    # A torn/unpublished suffix, including nonexistent files, stays unread.
    with (run / 'minimizer.sbsv').open('ab') as stream:
        stream.write(_case(4, b'unpublished') + b'[testcase] [original-result] torn')
    saved = view(tmp_path, init)
    assert saved.summary['parent_terminal_reason'] == terminal
    assert not saved.complete and len(saved.rows) == 3
    assert len(saved.tail_rows()) == 1


def test_interrupted_legacy_is_not_a_source(tmp_path):
    init, _, _ = source(tmp_path, legacy=True, terminal=None)
    with pytest.raises(ValueError, match='completed minimizer marker'):
        view(tmp_path, init)


@pytest.mark.parametrize('owner', ['producer', 'source'])
def test_active_writer_is_not_followed_or_signalled(tmp_path, owner):
    init, run, _ = source(tmp_path)
    lock = run / '.concrete-writer.lock' if owner == 'producer' else init.with_name(init.name + '.source.lock')
    with lock.open('a') as writer:
        fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(concrete.ConcreteError, match='active concrete writer'):
            view(tmp_path, init)
    assert view(tmp_path, init).complete


def test_suffix_payloads_are_not_even_statted_before_explicit_tail(tmp_path, monkeypatch):
    init, run, _ = source(tmp_path)
    suffix = run / 'minimized' / '3_input'
    original_stat, original_open = Path.stat, Path.open
    def no_tail_stat(path, *args, **kwargs):
        if path == suffix:
            raise AssertionError('excluded payload stat during synthesis')
        return original_stat(path, *args, **kwargs)
    def no_tail_open(path, *args, **kwargs):
        if path == suffix:
            raise AssertionError('excluded payload read during synthesis')
        return original_open(path, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(Path, 'stat', no_tail_stat)
        patch.setattr(Path, 'open', no_tail_open)
        saved = view(tmp_path, init)
        frozen._CACHE.clear()
        restored = frozen.load_view(saved.path)
        for _ in range(5):
            restored.validate(verify_inputs=False)
        assert len(restored.rows) == 3
    assert [row['id'] for row in restored.tail_rows()] == [3]


def test_unchanged_reload_does_not_rehash_payloads_or_rescan_log(tmp_path, monkeypatch):
    init, run, _ = source(tmp_path)
    saved = view(tmp_path, init)
    # Admission intentionally leaves payload versions unverified. A consumer
    # certifies each version once; repeated checks need neither payload nor log IO.
    saved.validate()
    original_open = Path.open
    def no_payload(path, *args, **kwargs):
        if path == run / 'minimizer.sbsv' or path.parent == run / 'minimized':
            raise AssertionError('unchanged source was reread')
        return original_open(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', no_payload)
    restored = frozen.load_view(saved.path)
    for _ in range(8):
        assert frozen.load_view(saved.path) is restored
        restored.validate(verify_inputs=False)


@pytest.mark.parametrize('change', ['input', 'missing', 'prefix', 'identity', 'boundary', 'inventory', 'init'])
def test_changed_evidence_never_shrinks_scope(tmp_path, change):
    init, run, _ = source(tmp_path)
    saved = view(tmp_path, init)
    if change == 'input':
        saved.rows[1]['path'].write_bytes(b'changed')
    elif change == 'missing':
        saved.rows[1]['path'].unlink()
    elif change == 'prefix':
        import os
        path = run / 'minimizer.sbsv'
        previous = path.stat()
        path.write_bytes(path.read_bytes().replace(b'[time 900]', b'[time 901]', 1))
        os.utime(path, ns=(previous.st_atime_ns, previous.st_mtime_ns + 1_000_000))
    elif change == 'identity':
        path = run / 'original-identity.json'
        data = json.loads(path.read_bytes())
        data['poc']['sha256'] = 'f' * 64
        path.write_text(json.dumps(data))
    elif change == 'boundary':
        path = run / concrete.WATERMARK
        data = json.loads(path.read_bytes())
        data['run_id'] = 'new-run'
        path.write_text(json.dumps(data))
    elif change == 'inventory':
        path = saved.path.with_name('frozen-view.rows.json')
        path.chmod(0o644)
        path.write_bytes(b'{}')
    elif change == 'init':
        (init / 'destinations').write_text('1\n')
    frozen._CACHE.clear()
    with pytest.raises(concrete.ConcreteError):
        frozen.load_view(saved.path)


def test_version_change_rehashes_only_that_payload(tmp_path, monkeypatch):
    init, _, _ = source(tmp_path)
    saved = view(tmp_path, init)
    path = saved.rows[1]['path']
    saved.validate_row(saved.rows[1])
    import os
    state = path.stat()
    os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns + 1_000_000_000))
    hashes = []
    original = concrete._sha256
    monkeypatch.setattr(concrete, '_sha256', lambda path: hashes.append(path) or original(path))
    saved.validate_row(saved.rows[1])
    saved.validate_row(saved.rows[1])
    assert hashes == [path]


def test_source_bytes_stay_unchanged_across_two_independent_views(tmp_path):
    init, _, _ = source(tmp_path)
    before = {str(path.relative_to(init)): path.read_bytes() for path in init.rglob('*') if path.is_file()}
    first = view(tmp_path, init, 125, name='first')
    second = view(tmp_path, init, 900, name='second')
    assert first.summary['source_binding'] == second.summary['source_binding']
    assert first.binding['view_id'] != second.binding['view_id']
    assert first.binding['input_digest'] != second.binding['input_digest']
    assert before == {str(path.relative_to(init)): path.read_bytes() for path in init.rglob('*') if path.is_file()}
    assert not any(path.name.endswith('.orig') for path in (tmp_path / 'first').rglob('*'))


def test_native_locator_paths_do_not_change_semantic_input_equality(tmp_path):
    init, run, _ = source(tmp_path)
    watermark = run / concrete.WATERMARK
    boundary = json.loads(watermark.read_bytes())
    boundary['execution'] = {'engine': {'path': '/old/engine', 'sha256': 'a' * 64},
        'runtime': {'path': '/old/runtime', 'sha256': 'b' * 64},
        'settings': {'engine_path': '/old/engine', 'runtime_path': '/old/runtime', 'timeout': 60}}
    watermark.write_text(json.dumps(boundary))
    first = view(tmp_path, init, name='first')
    boundary['execution']['engine']['path'] = '/new/engine'
    boundary['execution']['runtime']['path'] = '/new/runtime'
    boundary['execution']['settings'].update(engine_path='/new/engine', runtime_path='/new/runtime')
    watermark.write_text(json.dumps(boundary))
    second = view(tmp_path, init, name='second')
    assert first.binding == second.binding
    assert first.summary['source_binding'] == second.summary['source_binding']
    assert first.run_binding != second.run_binding  # Physical execution remains separately bound.


def test_equal_membership_different_requested_cut_is_not_same_view(tmp_path):
    init, _, _ = source(tmp_path)
    first = view(tmp_path, init, 900, name='first')
    second = view(tmp_path, init, 901, name='second')
    assert first.binding['input_digest'] == second.binding['input_digest']
    assert first.binding['view_id'] != second.binding['view_id']


@pytest.mark.parametrize('legacy', [False, True])
def test_archive_relocation_keeps_semantic_identity_and_selected_scope(tmp_path, legacy):
    original = tmp_path / 'original'
    original.mkdir()
    init, _, _ = source(original, legacy=legacy)
    saved = view(original, init)
    relocated = tmp_path / 'relocated'
    shutil.copytree(original, relocated)
    restored = frozen.load_view(relocated / 'consumer' / 'frozen-view.json')
    assert restored.binding == saved.binding
    assert restored.summary['source_binding'] == saved.summary['source_binding']
    assert [row['id'] for row in restored.rows] == [0, 1, 2]
    assert restored.source == relocated / 'source'


def test_empty_tail_and_expired_tail_budget_are_explicit(tmp_path):
    init, _, _ = source(tmp_path)
    saved = view(tmp_path, init, None)
    assert saved.tail_rows() == ()
    with pytest.raises(TimeoutError, match='verification-deadline'):
        saved.tail_rows(deadline_monotonic=time.monotonic() - 1)


def test_view_receipt_cannot_replace_saved_source_or_view(tmp_path):
    init, _, _ = source(tmp_path)
    with pytest.raises(concrete.ConcreteError, match='overlaps'):
        frozen.create_view(init, init / 'frozen-view.json')
    saved = view(tmp_path, init)
    with pytest.raises(concrete.ConcreteError, match='already exists'):
        view(tmp_path, init)
    assert frozen.load_view(saved.path).binding == saved.binding


@pytest.mark.parametrize('legacy', [False, True])
def test_duplicate_case_ids_are_not_readmitted(tmp_path, legacy):
    init, _, _ = source(tmp_path, times=(125, 900), ids=(0, 0), legacy=legacy)
    with pytest.raises(concrete.ConcreteError, match='duplicate'):
        view(tmp_path, init)


def test_original_other_crashes_keep_diagnostic_labels_in_tail(tmp_path):
    init, _, _ = source(tmp_path, outcomes=('target', 'normal', 'target', 'other'))
    saved = view(tmp_path, init)
    assert saved.summary['label_counts'] == {'target_crash': 2, 'normal': 1, 'other_crash': 0}
    tail = saved.tail_rows()
    assert tail[0]['id'] == 3 and tail[0]['original']['exit'] == 'crash'
    assert tail[0]['original']['fault-addr'] == 0x401c40


def test_selected_input_mutation_after_cached_load_fails_before_use(tmp_path):
    init, _, _ = source(tmp_path)
    saved = view(tmp_path, init)
    saved.rows[1]['path'].write_bytes(b'changed')
    with pytest.raises(concrete.ConcreteError, match='identity changed'):
        saved.validate_row(saved.rows[1])


def test_snapshot_cannot_mutate_original_oracle_binding(tmp_path):
    init, _, _ = source(tmp_path)
    saved = view(tmp_path, init)
    cursor = saved.snapshot()
    cursor['identity']['invocation'].append('changed')
    cursor['rows'][0]['original']['exit'] = 'ok'
    assert saved.identity['invocation'] == ['@@']
    assert saved.rows[0]['original']['exit'] == 'crash'


def _production_receipt(init, run, *, status='completed', cleanup=True):
    from binradar.gpe_generation import _run_binding
    binding, boundary = _run_binding(run)
    record = {'format': 'gpe-frozen-corpus-v1', 'status': status,
        'process_status': 'completed' if status == 'completed' else 'failed',
        'corpus_status': 'complete', 'usable': True, 'run_id': binding['run_id'],
        'producer_identity': binding['identity'], 'producer_execution': binding['execution'],
        'boundary': boundary, 'cleanup': {'status': 'complete' if cleanup else 'failed',
                                         'owned_processes_reaped': cleanup},
        'limits': {'collect_timeout_requested': 7200}, 'durations': {'elapsed_seconds': 3}}
    (init / 'frozen-corpus.json').write_text(json.dumps(record))
    return record


@pytest.mark.parametrize('field', ['run_id', 'producer_identity', 'boundary', 'producer_execution'])
def test_present_collection_receipt_must_match_current_producer(tmp_path, field):
    init, run, _ = source(tmp_path)
    record = _production_receipt(init, run)
    record[field] = 'foreign' if field == 'run_id' else {'foreign': True}
    (init / 'frozen-corpus.json').write_text(json.dumps(record))
    with pytest.raises(concrete.ConcreteError, match='collection receipt differs'):
        view(tmp_path, init)
    assert not (tmp_path / 'consumer/frozen-view.json').exists()


@pytest.mark.parametrize('status,cleanup', [('failed', True), ('completed', False)])
def test_success_terminal_does_not_erase_failed_collection_owner(tmp_path, status, cleanup):
    init, run, _ = source(tmp_path)
    _production_receipt(init, run, status=status, cleanup=cleanup)
    saved = view(tmp_path, init)
    assert saved.boundary['terminal_reason'] == 'done'
    assert not saved.complete and not saved.summary['parent_complete']
    frozen._CACHE.clear()
    assert not frozen.load_view(saved.path).complete


@pytest.mark.parametrize('phase', ['intent', 'inventory', 'receipt'])
def test_interrupted_admission_resumes_same_request_without_overwriting_committed_view(tmp_path, monkeypatch, phase):
    init, _, _ = source(tmp_path)
    receipt = tmp_path / 'consumer/frozen-view.json'
    atomic, scan = concrete._atomic_json, frozen._scan
    with monkeypatch.context() as patch:
        if phase == 'intent':
            patch.setattr(frozen, '_scan', lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
        else:
            def interrupted(path, data):
                if path == receipt:
                    if phase == 'receipt':
                        atomic(path, data)
                    raise KeyboardInterrupt
                atomic(path, data)
            patch.setattr(concrete, '_atomic_json', interrupted)
        with pytest.raises(KeyboardInterrupt):
            frozen.create_view(init, receipt, cutoff_ms=900, subject='fixture')
    marker = init.with_name(init.name + '.frozen-pins.json')
    pending = list(tmp_path.glob('source.frozen-pins.*.pending'))
    assert marker.exists() or len(pending) == 1
    with pytest.raises(concrete.ConcreteError, match='representative-outside-cut'):
        view(tmp_path, init, 0, name='rejected-peer')
    assert all(path.exists() for path in pending)
    committed = receipt.read_bytes() if phase == 'receipt' else None
    if committed:
        monkeypatch.setattr(frozen, '_scan', lambda *a, **k: pytest.fail('committed view reselected'))
    resumed = frozen.create_view(init, receipt, cutoff_ms=900, subject='fixture', resume=True)
    assert [row['id'] for row in resumed.rows] == [0, 1, 2]
    assert marker.is_file() and not list(tmp_path.glob('source.frozen-pins.*.pending'))
    if committed:
        assert receipt.read_bytes() == committed
    with pytest.raises(concrete.ConcreteError, match='cannot change'):
        frozen.create_view(init, receipt, cutoff_ms=901, subject='fixture', resume=True)


def test_pending_admission_cannot_change_parent_or_requested_cut(tmp_path, monkeypatch):
    init, run, _ = source(tmp_path)
    receipt = tmp_path / 'consumer/frozen-view.json'
    with monkeypatch.context() as patch:
        patch.setattr(frozen, '_scan', lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
        with pytest.raises(KeyboardInterrupt):
            frozen.create_view(init, receipt, cutoff_ms=900)
    with pytest.raises(concrete.ConcreteError, match='cannot change'):
        frozen.create_view(init, receipt, cutoff_ms=901, resume=True)
    watermark = run / concrete.WATERMARK
    boundary = json.loads(watermark.read_bytes())
    boundary['run_id'] = 'replaced-source'
    watermark.write_text(json.dumps(boundary))
    with pytest.raises(concrete.ConcreteError, match='cannot change'):
        frozen.create_view(init, receipt, cutoff_ms=900, resume=True)
    assert not receipt.exists()


@pytest.mark.parametrize('control', ['malloc.calls', 'malloc.returns', 'static.calls', 'qasan.log'])
def test_frozen_source_tracks_consumed_traces_not_incidental_diagnostics(tmp_path, control):
    init, _, _ = source(tmp_path)
    trace = init / 'trace'
    trace.mkdir()
    (trace / control).write_text('bound input')
    diagnostic = trace / 'verbose.log'
    diagnostic.write_text('initial')
    saved = view(tmp_path, init)
    diagnostic.write_text('more diagnostics')
    assert view(tmp_path, init, name='second').binding == saved.binding
    saved.validate(verify_inputs=False)
    (trace / control).write_text('changed input bytes')
    with pytest.raises(concrete.ConcreteError, match='init identity changed'):
        saved.validate(verify_inputs=False)


def test_metadata_only_reload_defers_inventory_decode_and_summary_hash(tmp_path, monkeypatch):
    init, _, _ = source(tmp_path)
    saved = view(tmp_path, init)
    frozen._CACHE.clear()
    original = Path.open
    with monkeypatch.context() as patch:
        def no_inventory(path, *args, **kwargs):
            if path == saved.inventory_path:
                pytest.fail('metadata-only stage decoded selected inventory')
            return original(path, *args, **kwargs)
        patch.setattr(Path, 'open', no_inventory)
        restored = frozen.load_view(saved.path, verify_inputs=False)
        assert restored._rows is None
        assert restored.planning_membership == saved.planning_membership
        patch.setattr(frozen, '_digest', lambda *args: pytest.fail('summary recomputed source identity'))
        for _ in range(10):
            assert restored.summary['source_binding'] == saved.summary['source_binding']
    assert [row['id'] for row in restored.rows] == [0, 1, 2]


def test_small_cut_retains_no_excluded_row_dictionaries(tmp_path, monkeypatch):
    init, run, _ = source(tmp_path, times=tuple(range(1000)))
    admissions = []
    original_init = concrete._Admission.__init__
    def capture(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        admissions.append(self)
    monkeypatch.setattr(concrete._Admission, '__init__', capture)
    saved = view(tmp_path, init, 0)
    assert len(saved.rows) == 1 and saved.summary['excluded_count'] == 999
    assert len(admissions) == 1
    assert len(admissions[0].by_id) == 1000 and all(row is None for row in admissions[0].by_id.values())


def test_tail_metadata_does_not_prehash_or_drop_damaged_payloads(tmp_path, monkeypatch):
    init, run, _ = source(tmp_path)
    saved = view(tmp_path, init, 125)
    missing = run / 'minimized/3_input'
    missing.unlink()
    monkeypatch.setattr(frozen, '_check_payload', lambda *a, **k: pytest.fail('tail prehashed payload'))
    assert [row['id'] for row in saved.tail_rows()] == [1, 2, 3]


@pytest.mark.parametrize('legacy', [False, True])
def test_create_and_resume_never_probe_selected_payloads(tmp_path, monkeypatch, legacy):
    init, run, _ = source(tmp_path, legacy=legacy)
    opened, stated = Path.open, Path.stat
    def no_payload_open(path, *args, **kwargs):
        assert path.parent != run / 'minimized', 'admission read selected bytes'
        return opened(path, *args, **kwargs)
    def no_payload_stat(path, *args, **kwargs):
        assert path.parent != run / 'minimized', 'admission inspected selected bytes'
        return stated(path, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(Path, 'open', no_payload_open)
        patch.setattr(Path, 'stat', no_payload_stat)
        saved = view(tmp_path, init)
        assert all(row['input_version'] is None for row in saved.rows)
        frozen._CACHE.clear()
        restored = frozen.create_view(init, saved.path, cutoff_ms=900,
                                      subject='cohort/fixture', resume=True)
        assert all(row['input_version'] is None for row in restored.rows)
    assert restored.binding == saved.binding


@pytest.mark.parametrize('legacy', [False, True])
@pytest.mark.parametrize('consumer', ['row', 'load', 'audit'])
def test_unseen_selected_corruption_cannot_gain_a_verified_version(tmp_path, legacy, consumer):
    init, run, _ = source(tmp_path, legacy=legacy)
    damaged = run / 'minimized/1_input'
    damaged.write_bytes(b'damaged before admission')
    saved = view(tmp_path, init)
    assert saved.rows[1]['input_version'] is None
    frozen._CACHE.clear()
    restored = frozen.load_view(saved.path, verify_inputs=False)
    row = restored.rows[1]
    assert row['input_version'] is None
    with pytest.raises(concrete.ConcreteError, match='identity changed'):
        if consumer == 'row':
            restored.validate_row(row)
        else:
            frozen.load_view(restored, verify_inputs=consumer == 'load', audit=consumer == 'audit')
    assert row['input_version'] is None


def test_admitted_carrier_reuse_has_no_filesystem_or_lock_io(tmp_path, monkeypatch):
    init, _, _ = source(tmp_path)
    saved = view(tmp_path, init)
    def forbidden(*args, **kwargs):
        pytest.fail('scoped carrier reuse performed filesystem IO')
    monkeypatch.setattr(Path, 'stat', forbidden)
    monkeypatch.setattr(Path, 'open', forbidden)
    monkeypatch.setattr(fcntl, 'flock', forbidden)
    for _ in range(10):
        assert frozen.load_view(saved, verify_inputs=False) is saved


@pytest.mark.parametrize('owner', ['producer', 'source'])
def test_explicit_cached_load_still_excludes_active_writers(tmp_path, owner):
    init, run, _ = source(tmp_path)
    saved = view(tmp_path, init)
    frozen.load_view(saved.path, verify_inputs=False)
    lock = run / '.concrete-writer.lock' if owner == 'producer' else init.with_name(init.name + '.source.lock')
    with lock.open('a') as writer:
        fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(concrete.ConcreteError, match='active concrete writer'):
            frozen.load_view(saved.path, verify_inputs=False)


def test_cached_metadata_only_load_reparses_only_changed_metadata(tmp_path, monkeypatch):
    init, run, _ = source(tmp_path)
    saved = view(tmp_path, init)
    frozen.load_view(saved.path, verify_inputs=False)
    opened = Path.open
    protected = {run / 'original-identity.json', run / concrete.WATERMARK}
    def no_metadata_open(path, *args, **kwargs):
        assert path not in protected, 'unchanged producer metadata reparsed'
        return opened(path, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(Path, 'open', no_metadata_open)
        for _ in range(5):
            assert frozen.load_view(saved.path, verify_inputs=False) is saved
    identity = run / 'original-identity.json'
    data = json.loads(identity.read_bytes())
    data['binary'] = 'foreign'
    identity.write_text(json.dumps(data))
    with pytest.raises(concrete.ConcreteError):
        frozen.load_view(saved.path, verify_inputs=False)


def test_explicit_verify_inputs_rechecks_after_cached_success(tmp_path):
    init, _, _ = source(tmp_path)
    saved = view(tmp_path, init)
    frozen.load_view(saved.path)
    saved.rows[1]['path'].write_bytes(b'changed after successful verification')
    with pytest.raises(concrete.ConcreteError, match='identity changed'):
        frozen.load_view(saved.path)


def test_audit_ignores_authenticated_stat_versions(tmp_path):
    import os
    init, _, _ = source(tmp_path)
    saved = view(tmp_path, init)
    frozen.load_view(saved.path)
    path = saved.rows[1]['path']
    state = path.stat()
    path.write_bytes(b'x' * state.st_size)
    os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns))
    with pytest.raises(concrete.ConcreteError, match='identity changed'):
        frozen.load_view(saved.path, verify_inputs=False, audit=True)
