"""Host QASAN evidence admission only; no guest or vulnerability execution."""
import hashlib
from contextlib import contextmanager
from io import BytesIO
from types import SimpleNamespace

import pytest

from binradar import gpe_qasan as qasan
from binradar.gpe_evaluation import NEUTRAL, Selection


def controls(*, outcome='ok', fault=None, hits=1):
    data = (b'[patch-info] [set true] [location 1000]\n'
            + f'[patch-cov] [location 1000] [covered {str(hits > 0).lower()}] [hits {hits}]\n'.encode()
            + f'[qemu-exit] [kind {"crash" if outcome == "crash" else "end"}] [detail fixture]\n'.encode()
            + f'[exit] [result {outcome}]\n'.encode())
    if fault is not None:
        data += f'[fault-addr] [idx 0] [addr {fault:x}] [symbol fixture]\n'.encode()
    return data


@pytest.mark.parametrize('fault,canonical,source,gap', [
    (0x1000, 0x1000, 'native', None),
    (0x9000, 0x1000, 'relocated', None),
    (0x9001, 0x9001, 'unavailable', 'qasan-crash-identity-unavailable'),
    (None, None, 'unavailable', 'qasan-crash-identity-unavailable'),
])
def test_qasan_unmapped_fault_is_gap_not_other_crash(fault, canonical, source, gap):
    runner = object.__new__(qasan.GpeQasan)
    runner._requires_shadow = False
    runner.patch_loc = '0x1000'
    runner.concrete_fault_identity = lambda fault_addr, binary=None: (canonical, source)
    probe, branches, reason = runner._result('fixture.brgpatched',
        BytesIO(controls(outcome='crash', fault=fault)), b'independent branches')
    assert reason == gap and branches == b'independent branches'
    assert probe.concrete_fault_addr == (canonical if gap is None else None)
    assert probe.concrete_fault_source == source


@pytest.mark.parametrize('damage,reason', [
    ('coverage', 'qasan-outcome-unavailable'),
    ('acknowledgement', 'qasan-outcome-unavailable'),
    ('duplicate-image', 'qasan-ambiguous-main-image'),
    ('runtime', 'gpe-runtime-error'),
    ('preload', 'qasan-preload-unavailable'),
])
def test_qasan_missing_or_failed_channels_never_pass(damage, reason):
    runner = object.__new__(qasan.GpeQasan)
    runner._requires_shadow = False
    runner.patch_loc = '0x1000'
    raw = controls()
    if damage in ('coverage', 'acknowledgement'):
        prefix = b'[patch-cov]' if damage == 'coverage' else b'[qemu-exit]'
        raw = b''.join(line for line in raw.splitlines(keepends=True) if not line.startswith(prefix))
    elif damage == 'duplicate-image':
        raw += b'[main-image] [load-bias 0]\n' * 2
    elif damage == 'runtime':
        raw += b'[gpe-capture-error] full\n'
    else:
        raw += b'ERROR: libqasan.so cannot be preloaded\n'
    probe, _, gap = runner._result('fixture.orig', BytesIO(raw), b'')
    assert probe is None and gap == reason


@pytest.mark.parametrize('marker,expected', [
    (b'', 'qasan-runtime-not-initialized'),
    (b'[qasan-runtime] [ready 0]\n', 'qasan-runtime-ambiguous'),
    (b'[qasan-runtime] [ready 1]\n' * 2, 'qasan-runtime-ambiguous'),
    (b'[qasan-runtime] [ready 1]\n', None),
])
def test_shadow_zero_hit_requires_initialized_runtime(marker, expected):
    runner = object.__new__(qasan.GpeQasan)
    runner._requires_shadow = True
    runner.patch_loc = '0x1000'
    runner._normalize_probe = lambda probe, binary: None
    probe, _, gap = runner._result('fixture.orig', BytesIO(marker + controls(hits=0)), b'')
    assert gap == expected
    assert (probe is not None) == (expected is None)


def test_qasan_binding_prefers_producer_peers_and_pins_legacy_peers(tmp_path, monkeypatch):
    engine, runtime = (tmp_path / name for name in ('engine', 'runtime'))
    engine.write_bytes(b'controlled engine identity')
    runtime.write_bytes(b'controlled runtime identity')
    monkeypatch.setattr(qasan.paths, 'QASAN_QEMU_BIN', str(engine))
    monkeypatch.setattr(qasan.paths, 'qasan_library', lambda: runtime)
    assert qasan.engine_binding({'execution': {
        'engine': {'sha256': 'a' * 64}, 'runtime': {'sha256': 'b' * 64}}}) == {
            'engine': 'a' * 64, 'runtime': 'b' * 64}
    assert qasan.engine_binding({}) == {
        'engine': hashlib.sha256(engine.read_bytes()).hexdigest(),
        'runtime': hashlib.sha256(runtime.read_bytes()).hexdigest()}
    runtime.unlink()
    assert qasan.engine_binding({})['runtime'] is None


def test_qasan_instrumented_neutral_uses_capture_and_bounded_wait(tmp_path, monkeypatch):
    import os

    runner = object.__new__(qasan.GpeQasan)
    runner._requires_shadow = True
    runner.artifact = tmp_path / 'fixture.brgpatched'
    runner.patch_loc = '0x1000'
    runner._observation = {}
    runner.e9_metadata = {'brgpatched': ('0x9000-0xa000', [])}
    runner.get_qemu_stacktrace_command_for_binary = lambda binary, input_file, patch_func_entry=0: [binary, input_file]
    runner.original_binary = lambda: str(tmp_path / 'fixture.orig')
    runner._normalize_probe = lambda probe, binary: None
    staged = tmp_path / 'input'
    staged.write_bytes(b'benign')
    clock = SimpleNamespace(now=1., cutoff=1.2)
    waits, seen, reaped = [], [], []
    monkeypatch.setattr(qasan, 'time', SimpleNamespace(monotonic=lambda: clock.now))

    class Process:
        def wait(self, *, timeout):
            waits.append(timeout)
            clock.now += timeout
            raise qasan.subprocess.TimeoutExpired('controlled peer', timeout)

    @contextmanager
    def spawn(command, **kwargs):
        seen.append(command)
        env = kwargs['env']
        assert env['PATCH_ID'] == '0' and env['TAOSC_PRED'] == NEUTRAL.hex()
        assert env['BINRADAR_GPE_QASAN'] == '1'
        assert env['AFL_QEMU_INST_RANGES'] == '0x9000-0xa000'
        branch_fd, capture_fd = kwargs['pass_fds']
        os.write(branch_fd, b'[patch] [id 0] [br 0] [v 0]\n')
        os.write(capture_fd, b'partial capture')
        try:
            yield SimpleNamespace(process=Process(), failure=None)
        finally:
            reaped.append(True)

    monkeypatch.setattr(qasan.qasan_execution, 'spawn', spawn)
    with (tmp_path / 'capture').open('w+b') as capture:
        result, branches, gap = runner.probe(staged, tmp_path, 5., 32,
            selection=Selection(NEUTRAL, id=0), capture=capture, deadline=lambda: clock.cutoff)
        capture.seek(0)
        assert capture.read() == b'partial capture'
    assert result is None and gap == 'execution-deadline'
    assert branches == b'[patch] [id 0] [br 0] [v 0]\n'
    assert seen == [[str(runner.artifact), str(staged)]]
    assert reaped == [True] and sum(waits) == pytest.approx(.2)
