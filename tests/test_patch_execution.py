"""Observation boundaries; fakes here exercise contracts, never establish repair QA."""
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from binradar import binradar_verifier as verifier
from binradar import patch_execution as observation
from binradar.native_exec import ExecutionUnavailable, sha256


@pytest.fixture
def subject(tmp_path):
    source = tmp_path / 'source'
    source.mkdir()
    for name in ('fixture.orig', 'fixture.patched', 'fixture.brpatched'):
        (source / name).write_bytes(name.encode())
        (source / name).chmod(0o755)
        if not name.endswith('.orig'):
            (source / (name + '.json')).write_text('{}')
    input_file = tmp_path / 'input'
    input_file.write_bytes(b'input')
    settings = {'BINARY': 'fixture', 'TEST_CMD': '@@', 'PATCH_LOC': '0x10',
                'BINRADAR_QEMU_EXEC_TIMEOUT': '0.25'}
    return source, input_file, settings, tmp_path / 'scratch'


def _probe(exit_info='ok', hits=1):
    return verifier.BinRadarProbeResult(
        0x10, 0, [], exit_info, hits, 0, 0x10 if exit_info == 'crash' else 0, [],
        concrete_oracle=verifier.CONCRETE_ORACLE,
        concrete_fault_valid=exit_info == 'crash',
        concrete_fault_source='native' if exit_info == 'crash' else 'unavailable')


def test_original_never_requires_cached_dataset_or_fixed_metadata(subject, monkeypatch):
    source, input_file, settings, scratch = subject
    # These producer values must not even be parsed during an original run.
    settings.update(BRPATCHED_E9_RELOCATED_CALL_JUMPS='not-addresses',
                    BRCACHED_E9_EXCLUDE_RANGES='stale', OPENAI_API_KEY='not-forwarded')
    monkeypatch.setenv('OPENAI_API_KEY', 'not-forwarded')
    monkeypatch.setenv('LC_ALL', 'C')
    prefix = source.parent / 'guix'
    library_dir = prefix / 'lib/afl'
    library_dir.mkdir(parents=True)
    (library_dir / 'libqasan.so').touch()
    monkeypatch.setattr(observation.paths, 'QASAN_QEMU_BIN', str(prefix / 'bin/afl-qemu-trace'))
    seen = []
    def capture(runner, artifact, input_name, environment, work, deadline=None):
        assert artifact == 'fixture.orig' and environment['PATCH_ID'] == '0'
        assert runner.e9_metadata_for_binary(str(work / artifact)) == ('', [])
        assert 'OPENAI_API_KEY' not in environment
        assert environment['LC_ALL'] == 'C.UTF-8'
        assert environment['AFL_PATH'] == str(library_dir)
        assert 'AFL_QEMU_INST_RANGES' not in environment
        assert sorted(path.name for path in work.iterdir()) == [
            '.observation-input', '.observation-output', 'fixture.orig']
        assert runner.exec_timeout == 0.25
        assert (work / '.observation-input').read_bytes() == b'input'
        seen.append(work)
        return _probe(), b''
    monkeypatch.setattr(observation, '_capture', capture)
    monkeypatch.setattr(observation, '_metadata', lambda *a: pytest.fail('original has no E9 map'))
    result = observation.observe(source, settings, input_file, artifact='fixture.orig', directory=scratch)
    assert result['artifact_sha256'] == sha256(source / 'fixture.orig')
    assert result['input_sha256'] == sha256(input_file)
    assert result['outcome']['outcome'] == 'normal'
    assert set(result) == {'artifact_sha256', 'input_sha256', 'outcome',
                           'probe', 'patch_hits', 'branches'}
    assert result['probe'].startswith('[version 4] ')
    assert result['patch_hits'] == 1 and result['branches'] is None
    assert not seen[0].exists()
    assert sorted(source.iterdir()) == sorted(source.glob('fixture.*'))
    assert input_file.read_bytes() == b'input'


@pytest.mark.parametrize('artifact', ['fixture.orig', 'fixture.patched', 'fixture.brpatched'])
def test_cwe823_output_is_private_host_owned_and_removed(subject, monkeypatch, artifact):
    source, input_file, settings, scratch = subject
    ambient = source / 'must-not-write'
    settings['TAOSC_OUTPUT'] = str(ambient)
    monkeypatch.setenv('TAOSC_OUTPUT', str(ambient))
    outputs = []
    def capture(runner, selected, input_name, environment, work, deadline=None):
        output = Path(environment['TAOSC_OUTPUT'])
        assert output.parent == work and output.is_file() and not output.is_symlink()
        assert output.stat().st_mode & 0o777 == 0o600
        assert output.read_bytes() == b''
        output.write_bytes(b'private CWE823 snapshot')
        outputs.append(output)
        return _probe(hits=0), b''
    monkeypatch.setattr(observation, '_capture', capture)
    monkeypatch.setattr(observation, '_metadata', lambda *a: ('', []))
    monkeypatch.setattr(observation._FixedRunner, 'load_instruction_map', lambda *a: {})
    result = observation.observe(source, settings, input_file, artifact=artifact, directory=scratch)
    assert result['outcome']['outcome'] == 'normal'
    assert outputs and not outputs[0].exists()
    assert not ambient.exists() and list(scratch.iterdir()) == []


@pytest.mark.parametrize('artifact', ['fixture.patched', 'fixture.brpatched'])
def test_fixed_artifact_uses_own_metadata_and_active_patch_id(subject, monkeypatch, artifact):
    source, input_file, settings, scratch = subject
    seen = []
    def metadata(work, selected, original, location, timeout):
        assert selected == artifact and original == 'fixture.orig'
        assert (work / (selected + '.json')).read_text() == '{}'
        assert not (work / 'fixture.brcached').exists()
        seen.append((selected, location, timeout))
        return '0x1000-0x2000', ['0x1100:0x10:0x15']
    def load(runner, binary):
        assert Path(binary).name == artifact
        return {}
    def capture(runner, selected, input_name, environment, work, deadline=None):
        assert selected == artifact
        assert environment['PATCH_ID'] == '1'
        assert environment['AFL_QEMU_INST_RANGES'] == '0x1000-0x2000'
        assert runner.e9_metadata_for_binary(str(work / selected))[1] == ['0x1100:0x10:0x15']
        assert runner.e9_metadata_for_binary(str(work / 'fixture.orig')) == ('', [])
        return _probe(), b'[patch] [id 1] [br 1] [v 0]\n'
    monkeypatch.setattr(observation, '_metadata', metadata)
    monkeypatch.setattr(observation._FixedRunner, 'load_instruction_map', load)
    monkeypatch.setattr(observation, '_capture', capture)
    result = observation.observe(source, settings, input_file, artifact=artifact,
                                 directory=scratch, patch_id=1)
    assert result['artifact_sha256'] == sha256(source / artifact)
    assert result['branches'] == [1]
    assert seen == [(artifact, 0x10, 0.25)]


def test_fixed_metadata_is_extracted_once_for_repeated_cases(subject, monkeypatch):
    source, input_file, settings, scratch = subject
    calls, timeouts = [], []
    monkeypatch.setattr(observation, 'monotonic', lambda: 10.0)
    monkeypatch.setattr(observation, '_metadata', lambda *args: (calls.append(args[1]) or ('', [])))
    monkeypatch.setattr(observation._FixedRunner, 'load_instruction_map', lambda *args: {})

    def capture(runner, *args):
        timeouts.append(runner.exec_timeout)
        return _probe(), b'[patch] [id 1] [br 1]\n'

    monkeypatch.setattr(observation, '_capture', capture)
    for deadline in (10.125, 10.2, None):
        result = observation.observe(source, settings, input_file, artifact='fixture.brpatched',
                                     directory=scratch, patch_id=1, deadline=deadline)
        assert result['branches'] == [1]
    assert calls == ['fixture.brpatched']
    assert timeouts == pytest.approx([0.125, 0.2, 0.25])


@pytest.mark.parametrize('exhausted', [False, True])
def test_metadata_time_reduces_remaining_guest_budget(subject, monkeypatch, exhausted):
    source, input_file, settings, scratch = subject
    clock, captures = [10.0], []
    monkeypatch.setattr(observation, 'monotonic', lambda: clock[0])

    def metadata(work, artifact, original, location, timeout):
        assert timeout == pytest.approx(0.125)
        clock[0] += 0.125 if exhausted else 0.05
        return '', []

    def capture(runner, *args):
        captures.append(runner.exec_timeout)
        return _probe(), b'[patch] [id 1] [br 1]\n'

    monkeypatch.setattr(observation, '_metadata', metadata)
    monkeypatch.setattr(observation._FixedRunner, 'load_instruction_map', lambda *args: {})
    monkeypatch.setattr(observation, '_capture', capture)
    if exhausted:
        with pytest.raises(ExecutionUnavailable, match='observation-deadline-exceeded'):
            observation.observe(source, settings, input_file, artifact='fixture.brpatched',
                                directory=scratch, patch_id=1, deadline=10.125)
        assert not captures
    else:
        result = observation.observe(source, settings, input_file, artifact='fixture.brpatched',
                                     directory=scratch, patch_id=1, deadline=10.125)
        assert result['branches'] == [1] and captures == pytest.approx([0.075])
    assert list(scratch.iterdir()) == []


def test_expired_observation_budget_never_starts_work(subject, monkeypatch):
    source, input_file, settings, scratch = subject
    monkeypatch.setattr(observation, 'monotonic', lambda: 10.0)
    monkeypatch.setattr(observation, '_metadata', lambda *args: pytest.fail('expired metadata launch'))
    monkeypatch.setattr(observation, '_capture', lambda *args: pytest.fail('expired guest launch'))
    with pytest.raises(ExecutionUnavailable, match='observation-deadline-exceeded'):
        observation.observe(source, settings, input_file, artifact='fixture.brpatched',
                            directory=scratch, patch_id=1, deadline=10.0)
    assert not scratch.exists()


def test_metadata_lock_wait_respects_observation_deadline(subject, monkeypatch):
    from threading import Lock, Timer
    from time import monotonic

    source, input_file, settings, scratch = subject
    lock = Lock()
    lock.acquire()
    monkeypatch.setattr(observation, '_METADATA_LOCK', lock)
    monkeypatch.setattr(observation, '_metadata', lambda *args: pytest.fail('expired metadata launch'))
    monkeypatch.setattr(observation, '_capture', lambda *args: pytest.fail('expired guest launch'))
    # A regression must fail rather than deadlocking the test process.
    release = Timer(1, lock.release)
    release.start()
    try:
        with pytest.raises(ExecutionUnavailable, match='observation-deadline-exceeded'):
            observation.observe(source, settings, input_file, artifact='fixture.brpatched',
                                directory=scratch, patch_id=1, deadline=monotonic() + 0.05)
    finally:
        release.cancel()
        release.join()
        if lock.locked():
            lock.release()
    assert list(scratch.iterdir()) == []


def test_metadata_subprocess_uses_fractional_remaining_budget(subject, monkeypatch):
    import sys
    from time import monotonic

    source, input_file, settings, scratch = subject
    native = observation.run_native

    def slow_metadata(command, work, *, timeout):
        return native([sys.executable, '-c', 'import time; time.sleep(2)'], work, timeout=timeout)

    monkeypatch.setattr(observation, 'run_native', slow_metadata)
    monkeypatch.setattr(observation, '_capture', lambda *args: pytest.fail('expired guest launch'))
    started = monotonic()
    with pytest.raises(ExecutionUnavailable, match='observation-deadline-exceeded'):
        observation.observe(source, settings, input_file, artifact='fixture.brpatched',
                            directory=scratch, patch_id=1, deadline=started + 0.05)
    assert monotonic() - started < 0.8
    assert list(scratch.iterdir()) == []


@pytest.mark.parametrize('workers', [1, 4])
def test_shared_deadline_reaps_sleeping_observation_processes(subject, monkeypatch, workers):
    from concurrent.futures import ThreadPoolExecutor
    import sys
    from time import monotonic

    source, input_file, settings, scratch = subject
    settings['BINRADAR_QEMU_EXEC_TIMEOUT'] = '2'
    pids = source.parent / 'pids'
    code = ('import os, sys, time; '
            'open(sys.argv[1], "a").write(str(os.getpid()) + "\\n"); '
            f'sys.stderr.write({_control().decode()!r}); sys.stderr.flush(); time.sleep(60)')
    monkeypatch.setattr(observation._FixedRunner, 'get_qemu_stacktrace_command_for_binary',
                        lambda *args: [sys.executable, '-c', code, str(pids)])
    started = monotonic()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(observation.observe, source, settings, input_file,
                               artifact='fixture.orig', directory=scratch,
                               deadline=started + 0.3) for _ in range(workers)]
        for future in futures:
            with pytest.raises(ExecutionUnavailable, match='observation-deadline-exceeded'):
                future.result(timeout=3)
    assert monotonic() - started < 1.5
    started_pids = [int(pid) for pid in pids.read_text().splitlines()]
    assert 1 <= len(started_pids) <= workers
    for pid in started_pids:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    assert list(scratch.iterdir()) == []


def test_per_case_timeout_not_reclassified_if_cleanup_crosses_deadline(subject, monkeypatch):
    source, input_file, settings, scratch = subject
    settings['BINRADAR_QEMU_EXEC_TIMEOUT'] = '0.25'
    clock = [10.0]
    monkeypatch.setattr(observation, 'monotonic', lambda: clock[0])

    class SlowCleanupProcess:
        pid = 999999

        def wait(self, timeout=None):
            if timeout is not None:
                assert timeout == pytest.approx(0.25)
                raise subprocess.TimeoutExpired(['fake'], timeout)
            # Reaping/cleanup crosses the shared deadline after a per-case timeout.
            clock[0] = 12.0
            return -9

    monkeypatch.setattr(observation.subprocess, 'Popen', lambda *args, **kwargs: SlowCleanupProcess())
    monkeypatch.setattr(observation.os, 'killpg', lambda *args: None)
    with pytest.raises(ExecutionUnavailable, match=r'^timeout$'):
        observation.observe(source, settings, input_file, artifact='fixture.orig',
                            directory=scratch, deadline=11.0)
    assert list(scratch.iterdir()) == []


@pytest.mark.parametrize('artifact', ['../fixture.orig', '/fixture.orig', 'fixture.brcached', 'other.orig'])
def test_artifact_boundary_rejects_paths_and_cached_aliases(subject, artifact):
    source, input_file, settings, scratch = subject
    with pytest.raises(ExecutionUnavailable, match='invalid-observation-artifact'):
        observation.observe(source, settings, input_file, artifact=artifact, directory=scratch)
    assert not scratch.exists()


@pytest.mark.parametrize('patch_id', [True, -1, 2**31, '1'])
def test_patch_id_boundary_rejects_coercion_and_overflow(subject, patch_id):
    source, input_file, settings, scratch = subject
    with pytest.raises(ExecutionUnavailable, match='invalid-patch-id'):
        observation.observe(source, settings, input_file, artifact='fixture.brpatched',
                            directory=scratch, patch_id=patch_id)


@pytest.mark.parametrize('timeout', ['nan', 'inf', '0', '-1'])
def test_timeout_boundary_is_finite_and_positive(subject, timeout):
    source, input_file, settings, scratch = subject
    settings['BINRADAR_QEMU_EXEC_TIMEOUT'] = timeout
    with pytest.raises(ExecutionUnavailable, match='finite positive'):
        observation.observe(source, settings, input_file, artifact='fixture.orig', directory=scratch)


def test_scratch_cannot_modify_source_tree(subject):
    source, input_file, settings, _ = subject
    with pytest.raises(ExecutionUnavailable, match='overlaps-source'):
        observation.observe(source, settings, input_file, artifact='fixture.orig', directory=source / 'scratch')
    assert not (source / 'scratch').exists()


@pytest.mark.parametrize('name', ['fixture.orig', 'fixture.brpatched.json', 'input'])
def test_local_symlink_sources_supply_private_copies(subject, monkeypatch, name):
    source, input_file, settings, scratch = subject
    path = input_file if name == 'input' else source / name
    contents = path.read_bytes()
    other = path.with_name(path.name + '.real')
    path.rename(other)
    path.symlink_to(other)
    monkeypatch.setattr(observation, '_capture', lambda *args: (_probe(hits=0), b''))
    monkeypatch.setattr(observation, '_metadata', lambda *args: ('', []))
    monkeypatch.setattr(observation._FixedRunner, 'load_instruction_map', lambda *args: {})
    result = observation.observe(source, settings, input_file,
        artifact='fixture.orig' if name != 'fixture.brpatched.json' else 'fixture.brpatched',
        directory=scratch, patch_id=0)
    assert result['outcome']['outcome'] == 'normal'
    assert other.read_bytes() == contents


@pytest.mark.parametrize('changed', ['fixture.orig', '.observation-input'])
def test_private_target_writes_cannot_authenticate_initial_bytes(subject, monkeypatch, changed):
    source, input_file, settings, scratch = subject
    def capture(runner, artifact, input_name, environment, work, deadline=None):
        (work / changed).write_bytes(b'changed')
        return _probe(), b''
    monkeypatch.setattr(observation, '_capture', capture)
    result = observation.observe(source, settings, input_file, artifact='fixture.orig', directory=scratch)
    assert result['artifact_sha256'] == sha256(source / 'fixture.orig')
    assert result['input_sha256'] == sha256(input_file)
    assert (source / 'fixture.orig').read_bytes() == b'fixture.orig'
    assert input_file.read_bytes() == b'input'


@pytest.mark.parametrize('text,hits,expected', [
    (b'', 0, []), (b'', 1, None),
    (b'[patch] [id 1] [br 0]\n[patch] [id 1] [br 1]\n', 2, [0, 1]),
])
def test_absent_branch_capture_is_unknown_not_fake_empty(text, hits, expected):
    assert observation._branches(text, 1, hits) == expected


@pytest.mark.parametrize('text,hits', [
    (b'[patch] [id 2] [br 1]\n', 1),
    (b'[patch] [id 1] [br 1]\n[patch] [id 2] [br 0]\n', 2),
    (b'[patch] [id 1] [br 2]\n', 1),
    (b'[patch] [id 1] [br 1]\n', 2),
    (b'not a branch row\n', 1),
])
def test_malformed_or_other_patch_branch_channel_is_unavailable(text, hits):
    with pytest.raises(ExecutionUnavailable, match='branch-capture-mismatch'):
        observation._branches(text, 1, hits)


def _control(exit_info='ok', fault_addr=0x10):
    kind = 'end' if exit_info == 'ok' else 'crash'
    fault = (f'[fault-addr] [idx 0] [addr 0x{fault_addr:x}] [symbol main]\n'
             if exit_info == 'crash' and fault_addr is not None else '')
    return (f'[patch-info] [set true] [location 0x10]\n'
            f'[qemu-exit] [kind {kind}] [detail guest]\n'
            f'[exit] [result {exit_info}]\n'
            f'{fault}'
            '[patch-cov] [location 0x10] [covered true] [hits 1]\n').encode()


def _process(monkeypatch, *, stderr, status=7, timeout=False):
    seen = {}
    class Process:
        pid = 987654321
        def __init__(self, command, **options):
            seen.update(command=command, **options)
            options['stderr'].write(stderr)
        def wait(self, timeout=None):
            if timeout is not None and timeout_failure:
                raise observation.subprocess.TimeoutExpired(seen['command'], timeout)
            return status
    timeout_failure = timeout
    monkeypatch.setattr(observation.subprocess, 'Popen', Process)
    monkeypatch.setattr(observation.os, 'killpg', lambda *a: None)
    return seen


def _runner():
    return SimpleNamespace(
        exec_timeout=0.25, limits=observation.qasan_execution.Limits(),
        get_qemu_stacktrace_command_for_binary=lambda binary, input_file: ['qemu', binary, input_file],
        _normalize_probe=lambda probe, binary: None)


@pytest.mark.parametrize('origin', ['settings', 'selection', 'filename'])
def test_observe_preserves_input_extension(subject, monkeypatch, origin):
    source, input_file, settings, scratch = subject
    if origin == 'settings':
        settings['POC_INPUT'] = 'input/poc/1.pdf'
    elif origin == 'selection':
        (source / 'input/poc').mkdir(parents=True)
        (source / 'poc').write_text('1.pdf\n')
    input_file = input_file.rename(input_file.with_suffix('.pdf' if origin == 'filename' else '.dat'))
    seen = _process(monkeypatch, stderr=_control())

    def command(runner, binary, name):
        assert (Path(runner.dir) / name).read_bytes() == b'input'
        return ['qemu', binary, name]

    monkeypatch.setattr(observation._FixedRunner, 'get_qemu_stacktrace_command_for_binary', command)
    result = observation.observe(source, settings, input_file, artifact='fixture.orig', directory=scratch)
    assert seen['command'][-3:] == ['qemu', 'fixture.orig', '.observation-input.pdf']
    assert result['input_sha256'] == sha256(input_file)
    assert not seen['cwd'].exists()


@pytest.mark.parametrize('status', [0, 7, 86, 125, 255])
def test_acknowledged_normal_exit_is_usable_regardless_of_status(tmp_path, monkeypatch, status):
    seen = _process(monkeypatch, stderr=_control(), status=status)
    probe, text = observation._capture(_runner(), 'fixture.orig', '.observation-input', {}, tmp_path)
    assert probe.exit_info == 'ok'
    assert seen['command'][-3:] == ['qemu', 'fixture.orig', '.observation-input']
    assert seen['stdout'] == observation.subprocess.DEVNULL
    assert seen['stdin'] == observation.subprocess.DEVNULL
    assert seen['start_new_session'] is True
    assert text == b''


def test_guest_crash_is_outcome_not_infrastructure(tmp_path, monkeypatch):
    _process(monkeypatch, stderr=_control('crash'), status=0)
    probe, _ = observation._capture(_runner(), 'fixture.orig', '.observation-input', {}, tmp_path)
    assert concrete_outcome(probe) == 'crash'


def test_crash_without_main_image_provenance_is_unavailable(tmp_path, monkeypatch):
    _process(monkeypatch, stderr=_control('crash', fault_addr=None), status=0)
    with pytest.raises(ExecutionUnavailable, match='qasan-crash-identity-unavailable'):
        observation._capture(_runner(), 'fixture.orig', '.observation-input', {}, tmp_path)


@pytest.mark.parametrize('artifact', ['fixture.patched', 'fixture.brpatched'])
@pytest.mark.parametrize('raw_pc,identity,expected', [
    (0x1200, None, None),             # E9 runtime PC without an instruction mapping
    (0x1100, 0x10, 0x10),           # exact mapped relocation
    (0x20, None, 0x20),             # evidenced native text outside E9
    (0x3000, None, None),           # outside the original executable image
])
def test_capture_requires_exact_normalized_fault_identity(
        tmp_path, monkeypatch, artifact, raw_pc, identity, expected):
    _process(monkeypatch, stderr=_control('crash', raw_pc), status=0)
    runner = observation._FixedRunner(str(tmp_path), 'fixture', '@@', '0x10')
    runner.observed_artifact = artifact
    runner.observed_metadata = ('0x1000-0x2000', [])
    runner._instruction_native_ranges[str(tmp_path / artifact)] = [(0x10, 0x100)]
    monkeypatch.setattr(runner, 'load_instruction_map',
                        lambda binary: {raw_pc: identity} if identity is not None else {})
    monkeypatch.setattr(runner, 'get_qemu_stacktrace_command_for_binary',
                        lambda binary, input_file: ['qemu', binary, input_file])
    if expected is None:
        with pytest.raises(ExecutionUnavailable, match='qasan-crash-identity-unavailable'):
            observation._capture(runner, artifact, '.observation-input', {}, tmp_path)
    else:
        probe, _ = observation._capture(runner, artifact, '.observation-input', {}, tmp_path)
        outcome = observation.concrete_result(probe)
        assert outcome['outcome'] == 'crash' and outcome['fault_valid'] is True
        assert outcome['fault_addr'] == expected


def concrete_outcome(probe):
    return observation.concrete_result(probe)['outcome']


@pytest.mark.parametrize('stderr,status,reason', [
    (b'libqasan.so cannot be preloaded\n' + _control(), 0, 'qasan-preload'),
    (b'', 0, 'qasan-outcome'),
    (b'[patch-info] [set true] [location 0x10]\n[exit] [result ok]\n', 0, 'qasan-outcome'),
    (_control(), -9, 'wrapper-terminated'),
])
def test_wrapper_failure_never_becomes_guest_normal(tmp_path, monkeypatch, stderr, status, reason):
    _process(monkeypatch, stderr=stderr, status=status)
    with pytest.raises(ExecutionUnavailable, match=reason):
        observation._capture(_runner(), 'fixture.orig', '.observation-input', {}, tmp_path)


@pytest.mark.parametrize('channel', ['stderr', 'PATCH_FD'])
def test_oversized_candidate_diagnostics_never_supply_partial_evidence(tmp_path, channel):
    import sys

    runner = _runner()
    runner.exec_timeout = 5
    runner.get_qemu_stacktrace_command_for_binary = lambda *_: [
        sys.executable, '-c',
        'import os, sys; fd = 2 if sys.argv[1] == "stderr" else int(os.environ["PATCH_FD"]); '
        'os.write(fd, b"x" * (1024 * 1024 + 1))', channel]
    with pytest.raises(ExecutionUnavailable, match='^qasan-outcome-unavailable$'):
        observation._capture(runner, 'fixture.brpatched', '.observation-input', {}, tmp_path)


def test_verbose_diagnostics_do_not_discard_control_rows(tmp_path, monkeypatch):
    _process(monkeypatch, stderr=_control() + b'ordinary diagnostic\n' * 100000, status=0)
    probe, _ = observation._capture(_runner(), 'fixture.orig', '.observation-input', {}, tmp_path)
    assert probe.exit_info == 'ok' and probe.patch_hit_cnt == 1


def test_partial_normal_control_rows_do_not_override_timeout(tmp_path, monkeypatch):
    _process(monkeypatch, stderr=_control(), timeout=True)
    with pytest.raises(ExecutionUnavailable, match='timeout'):
        observation._capture(_runner(), 'fixture.orig', '.observation-input', {}, tmp_path)


def test_standalone_faults_use_their_exact_instruction_map(monkeypatch):
    runner = observation._FixedRunner('/private', 'fixture', '@@', '0x10')
    runner.observed_artifact = 'fixture.patched'
    runner.observed_metadata = ('0x1000-0x2000', [])
    runner._instruction_native_ranges['/private/fixture.patched'] = [(0x10, 0x100)]
    monkeypatch.setattr(runner, 'load_instruction_map', lambda binary: {0x1100: 0x10})
    assert runner.concrete_fault_identity(0x1100, '/private/fixture.patched') == (0x10, 'relocated')
    assert runner.concrete_fault_identity(0x1200, '/private/fixture.patched') == (0x1200, 'unavailable')
    assert runner.concrete_fault_identity(0x10, '/private/fixture.patched') == (0x10, 'native')
    assert runner.concrete_fault_identity(0x1100, '/private/fixture.orig') == (0x1100, 'native')


def test_real_qasan_sparse_file_write_reaches_site(tmp_path):
    """A harmless sparse write must not acquire a worker-only file-size cap."""
    import resource
    from elftools.elf.elffile import ELFFile
    from binradar import paths

    gcc = shutil.which('gcc')
    qemu = Path(paths.QASAN_QEMU_BIN)
    if gcc is None or not qemu.is_file() or not paths.qasan_library(qemu).is_file():
        pytest.skip('sparse-file observation requires gcc, QASAN and libqasan')
    limit = resource.getrlimit(resource.RLIMIT_FSIZE)[0]
    if limit != resource.RLIM_INFINITY and limit < (2 << 30) + 1:
        pytest.skip('outer runtime already restricts sparse file size')
    source = tmp_path / 'sparse.c'
    source.write_text(r'''
#include <stdio.h>
#include <sys/types.h>
int main(void) {
    FILE *file = tmpfile();
    if (!file) return 90;
    if (fseeko(file, (off_t)2 << 30, SEEK_SET) != 0) return 91;
    if (fputc('x', file) == EOF || fflush(file) != 0) return 92;
    __asm__ volatile(".globl fixture_sparse_done\nfixture_sparse_done:\n");
    fclose(file);
    return 0;
}
''')
    work = tmp_path / 'source'
    work.mkdir()
    binary = work / 'fixture.orig'
    subprocess.run([gcc, '-O0', '-g0', '-no-pie', str(source), '-o', str(binary)],
                   check=True, capture_output=True, timeout=10)
    with binary.open('rb') as stream:
        location = ELFFile(stream).get_section_by_name('.symtab').get_symbol_by_name(
            'fixture_sparse_done')[0]['st_value']
    input_file = tmp_path / 'input'
    input_file.write_bytes(b'harmless')
    settings = {'BINARY': 'fixture', 'TEST_CMD': '@@', 'PATCH_LOC': f'0x{location:x}',
                'BINRADAR_QEMU_EXEC_TIMEOUT': '5'}
    result = observation.observe(work, settings, input_file, artifact='fixture.orig',
                                 directory=tmp_path / 'scratch')
    assert result['outcome']['outcome'] == 'normal'
    assert result['patch_hits'] == 1


DIVISION_FIXTURE = r'''
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc != 2) return 90;
    FILE *input = fopen(argv[1], "rb");
    if (!input) return 91;
    int divisor = fgetc(input) - '0';
    fclose(input);
    int quotient = 7, remainder = 0;
    __asm__ volatile(".globl fixture_divide\nfixture_divide:\n\tidivl %%ecx\n"
                     : "+a"(quotient), "+d"(remainder) : "c"(divisor) : "cc");
    return 7;
}
'''


MEMORY_FIXTURE = r'''
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc != 2) return 90;
    FILE *input = fopen(argv[1], "rb");
    if (!input) return 91;
    int use_stack = fgetc(input) - '0';
    fclose(input);
    int value = 7, result;
    int *pointer = use_stack ? &value : 0;
    __asm__ volatile(".globl fixture_load\nfixture_load:\n\tmovl (%1), %0\n"
                     : "=r"(result) : "r"(pointer) : "memory");
    return 7;
}
'''


@pytest.mark.parametrize('fixture,family', [
    (DIVISION_FIXTURE, '369'),
    (MEMORY_FIXTURE, '823'),
])
def test_real_qasan_original_selectable_and_fixed_outcomes(tmp_path, fixture, family):
    """Real upstream init/guard/QASAN on newly compiled harmless fixtures only.

    Requires the current installed taosc-init/taosc-guard toolchain,
    QASAN plus sibling preload, gcc and explicit E9TOOL/E9COMPILE. No dataset,
    cached artifact, benchmark workdir, copied probe, or fabricated trace is used.
    """
    from binradar import paths
    for name in ('gcc', 'taosc-init', 'taosc-guard'):
        if shutil.which(name) is None:
            pytest.skip(f'real Single observation requires {name}')
    for name in ('E9TOOL', 'E9COMPILE'):
        if not os.environ.get(name) or shutil.which(os.environ[name]) is None:
            pytest.skip(f'real Single observation requires explicit {name}')
    qemu = Path(paths.QASAN_QEMU_BIN)
    if not qemu.is_file() or not paths.qasan_library(qemu).is_file():
        pytest.skip('real Single observation requires QASAN and libqasan')
    source = tmp_path / 'fixture.c'
    source.write_text(fixture)
    program = tmp_path / 'fixture'
    subprocess.run(['gcc', '-O0', '-g', '-no-pie', str(source), '-o', str(program)],
                   check=True, capture_output=True, timeout=30)
    poc = tmp_path / 'poc'
    poc.mkdir()
    malicious = poc / 'division-by-zero'
    malicious.write_bytes(b'0')
    normal = tmp_path / 'normal'
    normal.write_bytes(b'1')
    work = tmp_path / 'prepared'
    subprocess.run(['taosc-init', '5', str(work), str(poc), str(program), '@@'],
                   check=True, capture_output=True, timeout=30)
    location = int((work / 'trace/crash.address').read_text().strip(), 16)
    assert int((work / 'patch-location').read_text().strip(), 16) == location
    assert (work / 'patch-format').read_text().strip() == f'Single CWE-{family}'
    destinations = {int(value, 16) for value in (work / 'destinations').read_text().split()}
    assert destinations
    settings = {'BINARY': 'fixture', 'TEST_CMD': '@@', 'PATCH_LOC': f'0x{location:x}',
                'BINRADAR_QEMU_EXEC_TIMEOUT': '5'}
    scratch = tmp_path / 'observations'
    original_bytes = (work / 'fixture.orig').read_bytes()
    crash = observation.observe(work, settings, malicious, artifact='fixture.orig', directory=scratch)
    benign = observation.observe(work, settings, normal, artifact='fixture.orig', directory=scratch)
    assert crash['outcome']['outcome'] == 'crash' and crash['outcome']['fault_addr'] == location
    assert benign['outcome']['outcome'] == 'normal'
    assert crash['patch_hits'] == benign['patch_hits'] == 1
    assert crash['branches'] is benign['branches'] is None
    subprocess.run(['taosc-guard', '5', str(work)],
                   check=True, capture_output=True, timeout=30)
    assert int((work / 'patch-destination').read_text().strip(), 16) in destinations
    # Native upstream supplies E9 metadata only for .brpatched.
    for artifact in ('fixture.brpatched',):
        neutral = observation.observe(work, settings, malicious, artifact=artifact,
                                      directory=scratch, patch_id=0)
        repaired = observation.observe(work, settings, malicious, artifact=artifact,
                                       directory=scratch, patch_id=1)
        unchanged = observation.observe(work, settings, normal, artifact=artifact,
                                        directory=scratch, patch_id=1)
        assert neutral['outcome']['outcome'] == 'crash'
        assert neutral['outcome']['fault_addr'] == crash['outcome']['fault_addr']
        assert repaired['outcome']['outcome'] == 'normal'
        assert unchanged['outcome']['outcome'] == 'normal'
        assert neutral['patch_hits'] == repaired['patch_hits'] == unchanged['patch_hits'] == 1
        assert neutral['branches'] == unchanged['branches'] == [0]
        assert repaired['branches'] == [1]
        assert repaired['artifact_sha256'] == sha256(work / artifact)
    assert (work / 'fixture.orig').read_bytes() == original_bytes
    assert malicious.read_bytes() == b'0' and normal.read_bytes() == b'1'
    assert list(scratch.iterdir()) == []


def test_patch_rle_codec_and_compact_branches(tmp_path):
    from binradar import binradar_verifier as bv
    from binradar import patch_selection

    # Uninitialized buffer (all zeros) signals legacy binary without RLE.
    zero_buf = bytes(bv.PATCH_RLE_HEADER.size + bv.PATCH_RLE_ENTRY.size)
    assert bv.read_patch_rle(zero_buf) is None

    # Valid multi-run payload round-trips cleanly via file helper.
    raw = (
        bv.PATCH_RLE_HEADER.pack(bv.PATCH_RLE_MAGIC, bv.PATCH_RLE_VERSION, 2, 4, 0, 0)
        + bv.PATCH_RLE_ENTRY.pack(1, 0, 0, 0, 56417564)
        + bv.PATCH_RLE_ENTRY.pack(1, 0, 1, 0, 1)
    )
    rle_path = tmp_path / 'rle.bin'
    rle_path.write_bytes(raw + b'\x00' * 128)
    with rle_path.open('rb') as stream:
        entries = bv.read_patch_rle_file(stream)
    assert entries == [(1, 0, 0, 56417564), (1, 1, 0, 1)]
    text = bv.format_patch_rle_rows(entries)
    assert text == b'[patch-rle] [id 1] [br 0] [v 0] [n 56417564]\n[patch-rle] [id 1] [br 1] [v 0] [n 1]\n'

    # Fail closed on overflow, bad magic/version, nonzero reserved, zero count, or truncation.
    for bad in (
        bv.PATCH_RLE_HEADER.pack(bv.PATCH_RLE_MAGIC, bv.PATCH_RLE_VERSION, 1, 4, 1, 0) + bv.PATCH_RLE_ENTRY.pack(1, 0, 0, 0, 1),
        bv.PATCH_RLE_HEADER.pack(0x12345678, bv.PATCH_RLE_VERSION, 0, 4, 0, 0),
        bv.PATCH_RLE_HEADER.pack(bv.PATCH_RLE_MAGIC, 2, 0, 4, 0, 0),
        bv.PATCH_RLE_HEADER.pack(bv.PATCH_RLE_MAGIC, bv.PATCH_RLE_VERSION, 5, 4, 0, 0),
        bv.PATCH_RLE_HEADER.pack(bv.PATCH_RLE_MAGIC, bv.PATCH_RLE_VERSION, 1, 4, 0, 0) + bv.PATCH_RLE_ENTRY.pack(1, 0, 0, 1, 1),
        bv.PATCH_RLE_HEADER.pack(bv.PATCH_RLE_MAGIC, bv.PATCH_RLE_VERSION, 1, 4, 0, 0) + bv.PATCH_RLE_ENTRY.pack(1, 0, 0, 0, 0),
        bv.PATCH_RLE_HEADER.pack(bv.PATCH_RLE_MAGIC, bv.PATCH_RLE_VERSION, 1, 4, 0, 0),
    ):
        with pytest.raises(ValueError):
            bv.read_patch_rle(bad)

    # Small counts expand to list[int]; large counts stay compact canonical RLE.
    small = observation._branches(b'[patch-rle] [id 1] [br 0] [v 0] [n 2]\n[patch] [id 1] [br 1] [v 0]\n', 1, 3)
    assert small == [0, 0, 1]
    large = observation._branches(text, 1, 56417565)
    assert large == {'rle': [[0, 56417564], [1, 1]]}

    # Patch selection accepts valid RLE and rejects malformed RLE identically to lists.
    assert patch_selection._check_branch_evidence(large, 56417565) == (True, True)
    assert patch_selection._check_branch_evidence({'rle': [[0, 56417565]]}, 56417565) == (True, False)
    assert patch_selection._candidate_verdict(
        'target', True, {'outcome': 'normal', 'fault_addr': 0, 'patch_hits': 56417565, 'branches': large},
        0x405c13, None) == ('repaired', None)
    assert patch_selection._candidate_verdict(
        'normal', True, {'outcome': 'normal', 'fault_addr': 0, 'patch_hits': 56417565,
                         'branches': {'rle': [[0, 56417565]]}},
        0x405c13, None) == ('preserved', None)
    assert patch_selection._candidate_verdict(
        'normal', True, {'outcome': 'normal', 'fault_addr': 0, 'patch_hits': 56417565, 'branches': large},
        0x405c13, None) == ('rejected', 'normal_repair_fired')
    assert patch_selection._single_guard_never_fired({
        'observations': [{'status': 'rejected', 'scope': 'target', 'reason': 'target_crash',
                          'candidate': {'patch_hits': 56417565, 'branches': {'rle': [[0, 56417565]]}}}]
    }) is True
    for bad_rle in (
        {'rle': [[0, 0]]},
        {'rle': [[2, 5]]},
        {'rle': [[0, 4]]},
        {'rle': [[0, 5]], 'extra': 1},
        {'rle': [[True, 5]]},
    ):
        assert patch_selection._check_branch_evidence(bad_rle, 5)[0] is False

