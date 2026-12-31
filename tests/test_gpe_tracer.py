"""Benign frozen native/guest/Python GPE conformance, never benchmark replay."""
from dataclasses import replace
import os
from pathlib import Path
import shutil
import struct
import subprocess

import pytest

from binradar.general_patch import Operand, Plan, compile_patch, render_plan
from binradar.gpe_capture import (
    Binding, Frame, decode_program, encode_binding, encode_capture, encode_manifest,
    evaluate_program, frame_layout, plan_digest, read_capture, encode_plan,
)
from binradar.observation_plan import prepare_observation_plan

ROOT = Path(__file__).resolve().parents[1]
NEUTRAL = b'GPE\1\0'


def statement(expression):
    return f'if ({expression}) goto error_handling;'


def binding(plan):
    return Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, '0' * 64)


@pytest.fixture(scope='module')
def native_gpe():
    if not shutil.which('make') or not shutil.which('cc'):
        pytest.skip('native GPE harness requires make and cc')
    result = subprocess.run(['make', '-C', str(ROOT / 'tracer/tests/osprey'), 'gpe-capture'],
                            capture_output=True, text=True, timeout=40)
    assert result.returncode == 0, result.stderr
    return ROOT / 'tracer/tests/osprey/work/gpe_capture'


def invoke(native, tmp_path, bound, descriptor, capture, branches, *, selected=1,
           iteration=7, candidate=None, manifest=None, environment=None):
    manifest_path = tmp_path / 'gpe-runtime.brgm'
    manifest_path.write_bytes(encode_manifest(bound) if manifest is None else manifest)
    capture_path = tmp_path / 'capture.brgc'
    capture_path.write_bytes(capture)
    replay = tmp_path / 'resident'
    replay.mkdir(exist_ok=True)
    observation = {} if not bound.plan.observation_count else {
        'BINRADAR_BROBS_COUNT': str(bound.plan.observation_count),
        'BINRADAR_BROBS_CRC32': '0', 'BINRADAR_BROBS_PC': '1000',
        'BINRADAR_BROBS_SHA256': bound.observation_sha256,
    }
    env = {**os.environ, 'BINRADAR_GPE_ENABLE': '1',
           'BINRADAR_GPE_BINDING': encode_binding(bound).hex(),
           'BINRADAR_REPLAY_DIR': str(replay), **observation, **(environment or {})}
    args = [str(native), str(manifest_path), str(capture_path), descriptor.hex(),
            str(selected), str(iteration), branches or '-']
    if candidate is not None:
        args.append(candidate.hex())
    return subprocess.run(args, env=env, capture_output=True, text=True, timeout=5)


def frame(plan, **kwargs):
    return Frame(plan, id=1, iteration=7, regs=(0,) * 16, **kwargs)


def test_native_gpe_handshakes_reject_mixed_peers(native_gpe):
    result = subprocess.run([str(native_gpe)], capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('expression,values,expected', [
    ('rax == 0 || 1 / (rax - 1) == 1', (3, 1, 0), (0, 2, 1)),
    ('true || 1 / 0 == 1', (0, 1, 2), (1, 1, 1)),
    ('false && 1 / 0 == 1', (0, 1, 2), (0, 0, 0)),
    ('i64(rax) >> 64 == -1', (0, (1 << 64) - 1, 1 << 63), (0, 1, 1)),
    ('checked_add(rax, 1) == 0', (0, (1 << 64) - 1, 1), (0, 2, 0)),
    ('checked_sub(rax, 1) == 0', (0, 1, 2), (2, 1, 0)),
    ('mul_overflow(rax, 2)', (0, (1 << 63) - 1, 1 << 63), (0, 0, 1)),
    ('checked_add(i64(rax), 1) == 0', ((1 << 63) - 1, (1 << 64) - 1), (2, 1)),
    ('i64(rax) / -2 == -1', (3, (1 << 64) - 3), (1, 0)),
    ('i64(rax) % 2 == -1', ((1 << 64) - 3, 3), (1, 0)),
    ('rax << 64 == 0', (0, 1, (1 << 64) - 1), (1, 1, 1)),
    ('sext(rax, 8) < 0', (127, 128, 256), (0, 1, 0)),
    ('-9223372036854775808 % -1 == 0', (0,), (2,)),
])
def test_native_ordered_scalar_vector(native_gpe, tmp_path, expression, values, expected):
    plan = Plan()
    bound = binding(plan)
    descriptor = compile_patch(statement(expression), plan)
    program = decode_program(descriptor, plan)
    frames = tuple(replace(frame(plan), regs=(value,) + (0,) * 15, branch=branch)
                   for value, branch in zip(values, expected))
    assert tuple(evaluate_program(program, item) for item in frames) == expected
    capture = encode_capture(bound, frames)
    result = invoke(native_gpe, tmp_path, bound, descriptor, capture,
                    ''.join(map(str, expected)))
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ''.join(map(str, expected))


def test_native_full_4096_byte_binary_descriptor(native_gpe, tmp_path):
    def tree(leaves):
        if leaves == 1:
            return b'\0'
        return b'\x26' + tree(leaves // 2) + tree(leaves - leaves // 2)
    descriptor = b'GPE\1\x15' + tree(2046)
    assert len(descriptor) == 4096
    plan = Plan()
    bound = binding(plan)
    frozen = frame(plan, branch=1)
    assert evaluate_program(decode_program(descriptor, plan), frozen) == 1
    result = invoke(native_gpe, tmp_path, bound, descriptor,
                    encode_capture(bound, (frozen,)), '1')
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == '1'


def test_native_sparse_projection_preserves_raw_reverse_slots(native_gpe, tmp_path):
    plan = Plan(projection=True)
    bound = binding(plan)
    descriptor = compile_patch(statement('any(c, c.begin == 0 || 1 / 0 == 1)'), plan)
    low = [(0, 0)] * 256
    low[0] = (1, 2)
    high = [(0, 0)] * 256
    high[255] = (1, 2)
    frames = (frame(plan, projection=tuple(low), branch=1),
              frame(plan, projection=tuple(high), branch=2))
    program = decode_program(descriptor, plan)
    assert [evaluate_program(program, item) for item in frames] == [1, 2]
    result = invoke(native_gpe, tmp_path, bound, descriptor, encode_capture(bound, frames), '12')
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == '12'


def test_native_lifetime_fact_order_and_neutral_collection(native_gpe, tmp_path):
    plan = Plan(memory_count=2, freed_mask=3, ranges=(('rdi', 'rdx'),))
    bound = binding(plan)
    descriptor = compile_patch(statement('freed(mem[0]) || freed(mem[1]) || freed_range(rdi, rdx)'), plan)
    frames = tuple(frame(plan, mem=((100, 1, 1), (200, 1, 2)), life=facts, branch=branch)
                   for facts, branch in [((0, 0, 0), 0), ((0, 2, 1), 2), ((1, 2, 2), 1)])
    program = decode_program(descriptor, plan)
    assert [evaluate_program(program, item) for item in frames] == [0, 2, 1]
    result = invoke(native_gpe, tmp_path, bound, descriptor, encode_capture(bound, frames), '021')
    assert result.returncode == 0, result.stderr
    neutral = tuple(replace(item, id=0, branch=0) for item in frames)
    direct = compile_patch(statement('freed(mem[0])'), plan)
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, encode_capture(bound, neutral), '000',
                    selected=0, candidate=direct)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ['000', 'execute']
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, encode_capture(bound, neutral), '000',
                    selected=0, candidate=descriptor)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ['000', 'trap']


@pytest.mark.parametrize('count', [None, '0', '3', '-1', '', 'nan'])
def test_native_zero_observation_plan_checks_supplied_count(native_gpe, tmp_path, monkeypatch, count):
    monkeypatch.delenv('BINRADAR_BROBS_COUNT', raising=False)
    bound = binding(Plan())
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL,
                    encode_capture(bound, (frame(bound.plan),)), '0',
                    environment={} if count is None else {'BINRADAR_BROBS_COUNT': count})
    assert result.returncode == (0 if count in (None, '0') else 1), result.stderr


@pytest.mark.parametrize('expression,damage,match,decodes', [
    ('rax != rax', None, 1, 64),
    ('true', None, 0, 1),
    ('rax == 0 || 1 / (rax - 1) == 0', None, 0, 1),
    ('1 / rax == 0', None, 2, 64),
    ('1 / rax == 0', 'reserved', 0, 64),
    ('1 / rax == 0', 'branch', 0, 64),
    ('1 / rax == 0', 'truncated', 0, 64),
])
def test_resident_comparison_decodes_once_and_defers_traps(
        native_gpe, tmp_path, expression, damage, match, decodes):
    plan = Plan(projection=True)
    bound = binding(plan)
    frames = tuple(replace(frame(plan, projection=((0, 0),) * 256),
                           id=0, regs=(value,) + (0,) * 15) for value in range(64))
    capture = encode_capture(bound, frames)
    changed = bytearray(capture)
    last = 256 + 63 * (24 + bound.frame_size)
    if damage == 'reserved':
        struct.pack_into('<I', changed, last + 20, 1)
    elif damage == 'branch':
        struct.pack_into('<I', changed, last + 12, 1)
    elif damage == 'truncated':
        changed.pop()
    comparison = tmp_path / 'comparison.brgc'
    comparison.write_bytes(changed)
    candidate = compile_patch(statement(expression), plan)
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, capture, '0' * 64,
                    selected=0, candidate=candidate,
                    environment={'GPE_TEST_COMPARE_CAPTURE': str(comparison)})
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-1] == f'match={match} decodes={decodes}'


def test_native_complete_vector_only_resident_fallback(native_gpe, tmp_path):
    plan = Plan()
    bound = binding(plan)
    frames = tuple(replace(frame(plan), id=0, regs=(value,) + (0,) * 15) for value in (3, 1, 0))
    capture = encode_capture(bound, frames)
    equal = compile_patch(statement('rax != rax'), plan)
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, capture, '000', selected=0, candidate=equal)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ['000', 'cache', 'full-vector-equivalent']
    # Divergence at hit two: the trap at hit three is never interpreted as
    # authenticated candidate execution and must not prevent real fallback.
    divergent = compile_patch(statement('rax == 1 || (rax == 0 && 1 / rax == 0)'), plan)
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, capture, '000', selected=0, candidate=divergent)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ['000', 'execute']


@pytest.mark.parametrize('damage', ['truncated', 'stale-binding', 'stale-plan', 'wrong-branch',
                                    'wrong-iteration', 'legacy-peer', 'dead-input',
                                    'inactive-dead-input', 'sparse-order'])
def test_native_gpe_rejects_incomplete_foreign_or_invalid(native_gpe, tmp_path, damage):
    plan = Plan(projection=True) if damage == 'sparse-order' else Plan()
    bound = binding(plan)
    descriptor = compile_patch(statement('false'), plan)
    projection = tuple((i + 1, i + 2) if i in (0, 255) else (0, 0) for i in range(256)) if plan.projection else None
    capture = encode_capture(bound, (frame(plan, projection=projection),))
    manifest = encode_manifest(bound)
    environment = {}
    if damage == 'truncated':
        capture = capture[:-1]
    elif damage == 'stale-binding':
        capture = capture[:192] + b'a' * 64 + capture[256:]
    elif damage == 'stale-plan':
        manifest = bytearray(manifest)
        struct.pack_into('<I', manifest, 272 + 8, 1)  # plan changed, old binding
    elif damage == 'wrong-branch':
        capture = bytearray(capture)
        struct.pack_into('<I', capture, 256 + 12, 1)
    elif damage == 'wrong-iteration':
        capture = bytearray(capture)
        struct.pack_into('<I', capture, 256 + 8, 8)
    elif damage == 'legacy-peer':
        environment['BINRADAR_GPE_ENABLE'] = '0'
    elif damage == 'dead-input':
        descriptor = b'GPE\1\x27\x01\x10\x06\x00'  # true || valid(undeclared obs[0])
    elif damage == 'inactive-dead-input':
        bad = b'GPE\1\x27\x01\x10\x06\x00'
        body = encode_binding(bound) + encode_plan(plan) + struct.pack('<II', 9, len(bad)) + bad
        manifest = struct.pack('<4sIII', b'BRGM', 1, 16 + len(body), 1) + body
    elif damage == 'sparse-order':
        capture = bytearray(capture)
        start = 256 + 24 + bound.frame_size
        capture[start:start + 20], capture[start + 20:start + 40] = capture[start + 20:start + 40], capture[start:start + 20]
    result = invoke(native_gpe, tmp_path, bound, descriptor, capture, '0',
                    manifest=manifest, environment=environment)
    assert result.returncode == 1


def test_native_executed_trap_survives_later_capture_gap(native_gpe, tmp_path):
    plan = Plan()
    bound = binding(plan)
    descriptor = compile_patch(statement('1 / rax == 0'), plan)
    frames = (frame(plan, branch=2), replace(frame(plan), regs=(3,) + (0,) * 15, branch=1))
    capture = encode_capture(bound, frames)[:-1]
    result = invoke(native_gpe, tmp_path, bound, descriptor, capture, '21',
                    environment={'GPE_TEST_EXECUTED_PREFIX': '1'})
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'trap'


@pytest.mark.parametrize('tail,expected', [
    (b'[patch] [id 1] [br 2] [v 7]\n', 'trap'),
    (b'[patch] [id 1] [br 1] [v 7]\n', 'fired'),
    (b'[patch] [id 1] [br 1] [v 8]\n', 'gap'),
    (b'[patch] [id 1] [br 1] [v 7]\n[patch] [id 1] [br 2] [v 7]\n', 'trap'),
    (b'[patch] [id 1] [br 2] [v 8]\n', 'gap'),
    (b'[patch] [id 0] [br 2] [v 7]\n', 'gap'),
    (b'[patch] [id 1] [br 2] [v 7]\0extra\n', 'gap'),
])
def test_actual_trap_after_capture_stopped(native_gpe, tmp_path, tail, expected):
    from binradar.gpe_evaluation import BranchChannelError, Selection, read_branches
    plan = Plan()
    descriptor = compile_patch(statement('1 / rax == 0'), plan)
    channel = b'[gpe-capture-error] incomplete capture\n' + tail
    result = invoke(native_gpe, tmp_path, binding(plan), descriptor,
                    encode_capture(binding(plan), (), complete=False), '', environment={
                        'GPE_TEST_EXECUTED_PREFIX': '1', 'GPE_TEST_BRANCH_CHANNEL': channel.hex()})
    assert result.stdout.strip() == expected
    with pytest.raises(BranchChannelError) as failure:
        read_branches(channel, Selection(descriptor, iteration=7), complete=True)
    assert not failure.value.log.complete
    assert (2 in failure.value.log.branches) == (expected == 'trap')


def test_native_explicit_zero_hit_vector(native_gpe, tmp_path):
    bound = binding(Plan())
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, encode_capture(bound, ()), '', selected=0)
    assert result.returncode == 0, result.stderr
    assert result.stdout == '\n'


@pytest.mark.parametrize('descriptor', [
    b'GPE\1\x20\x02\x80\x00\x02\x00',  # nonminimal unsigned immediate
    b'GPE\1\x20\x02' + b'\xff' * 9 + b'\x02\x02\x00',  # uint64 overflow
    b'GPE\1\x1f', b'GPE\1\x00\x00', b'GPE\1\x02\x00',
    b'GPE\1\x20\x03\x00\x02\x00',  # signed/unsigned wire mismatch
    b'GPE\1\x20\x28\x01\x01\x02\x00',  # Boolean arithmetic
    b'GPE\1\x27\x01\x10\x04\x00',  # valid(register), even when skipped
    b'GPE\1\x27\x01\x0b\x00',  # unavailable memory capability
    b'GPE\1\x27\x01\x20\x07\x00\x08\x02\x00',  # undeclared stack
    b'GPE\1\x20\x0d\x02\x00',  # unbound clamp
    b'GPE\1\x38\x38\x01',  # nested or unavailable projection
    b'GPE\1\x15' + b'\x00' * 4092,  # descriptor above 4096-byte bound
])
def test_native_rejects_invalid_binary_descriptors(native_gpe, tmp_path, descriptor):
    plan = Plan()
    bound = binding(plan)
    with pytest.raises(ValueError):
        decode_program(descriptor, plan)
    result = invoke(native_gpe, tmp_path, bound, descriptor,
                    encode_capture(bound, (frame(plan),)), '0')
    assert result.returncode == 1


@pytest.mark.parametrize('depth,accepted', [(256, True), (257, False)])
def test_native_descriptor_depth_boundary(native_gpe, tmp_path, depth, accepted):
    plan = Plan()
    bound = binding(plan)
    descriptor = b'GPE\1' + b'\x15' * (depth - 1) + b'\0'
    result = invoke(native_gpe, tmp_path, bound, descriptor,
                    encode_capture(bound, (frame(plan, branch=1),)), '1')
    assert result.returncode == (0 if accepted else 1), result.stderr


@pytest.mark.parametrize('damage', [
    'operand-status', 'operand-payload', 'observation-status', 'observation-padding',
    'unavailable-life', 'life-padding', 'heap-mask', 'denied-mask', 'memory-access',
    'record-reserved', 'record-length', 'frame-padding', 'missing-binding',
    'legacy-brch', 'legacy-gph', 'zero-marker',
])
def test_native_rejects_invalid_frozen_frames(native_gpe, tmp_path, damage):
    plan = Plan(operands=(Operand('reg', 1),), observation_count=1,
                memory_count=1, heap_mask=1, denied_mask=1, freed_mask=1)
    bound = binding(plan)
    frozen = frame(plan, mem=((100, 1, 1),), operands=(0,), status=(0,),
                   observations=(0,), observation_status=(0,), heap=0, denied=0, life=(0,))
    capture = bytearray(encode_capture(bound, (frozen,)))
    layout = frame_layout(plan)
    start = 256 + 24
    if damage == 'operand-status':
        capture[start + layout['status']] = 5
    elif damage == 'operand-payload':
        capture[start + layout['status']] = 1
        capture[start + layout['operands']] = 1
    elif damage == 'observation-status':
        capture[start + layout['obs']] = 5
    elif damage == 'observation-padding':
        capture[start + layout['obs'] + 1] = 1
    elif damage == 'unavailable-life':
        capture[start + layout['life']] = 3
    elif damage == 'life-padding':
        capture[start + layout['life']] = 4
    elif damage in ('heap-mask', 'denied-mask'):
        capture[start + layout['heap' if damage == 'heap-mask' else 'denied']] = 2
    elif damage == 'memory-access':
        struct.pack_into('<Q', capture, start + layout['mem'] + 16, 4)
    elif damage == 'record-reserved':
        struct.pack_into('<I', capture, 256 + 20, 1)
    elif damage == 'record-length':
        struct.pack_into('<I', capture, 256, 24 + bound.frame_size - 1)
    elif damage == 'frame-padding':
        capture[-1] = 1
    elif damage == 'missing-binding':
        capture = capture[256:]
    elif damage in ('legacy-brch', 'legacy-gph'):
        capture[:4] = b'BRCH' if damage == 'legacy-brch' else b'GPH\1'
    elif damage == 'zero-marker':
        capture = capture[:256] + bytes(4)
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, capture, '0')
    assert result.returncode == 1


def test_native_plan_bound_operand_stack_and_memory_inputs(native_gpe, tmp_path):
    plan = Plan(stack_size=9, memory_count=1, heap_mask=1, denied_mask=1,
                operands=(Operand('reg', 1, shift=8), Operand('mem', 2),
                          Operand('imm', 4, value=7)))
    bound = binding(plan)
    descriptor = compile_patch(statement(
        'op[0] == 170 && op[1] == 4660 && op[2] == 7 && stack(8,1) == 128 '
        '&& mem[0].addr == 100 && mem[0].size == 2 && mem[0].access == READ '
        '&& heap_oob(mem[0]) && !access_denied(mem[0])'), plan)
    valid = replace(frame(plan, mem=((100, 2, 1),), operands=(170, 4660, 7),
                          status=(0, 0, 0), stack=b'\0' * 8 + b'\x80',
                          heap=1, denied=0, branch=1), regs=(0xaa00,) + (0,) * 15)
    frames = (valid, replace(valid, heap=0, branch=0),
              replace(valid, operands=(170, 0, 7), status=(0, 1, 0), branch=2))
    program = decode_program(descriptor, plan)
    assert tuple(evaluate_program(program, item) for item in frames) == (1, 0, 2)
    result = invoke(native_gpe, tmp_path, bound, descriptor, encode_capture(bound, frames), '102')
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == '102'


def test_native_signed_unavailable_observations_are_ordered(native_gpe, tmp_path):
    plan = Plan(observation_count=1, signed_observations=1)
    bound = binding(plan)
    unavailable = frame(plan, observations=(0,), observation_status=(2,))
    negative = frame(plan, observations=((1 << 64) - 1,), observation_status=(0,), branch=1)
    guarded = compile_patch(statement('valid(obs[0]) && obs[0] < 0'), plan)
    result = invoke(native_gpe, tmp_path, bound, guarded,
                    encode_capture(bound, (unavailable, negative)), '01')
    assert result.returncode == 0, result.stderr
    visited = compile_patch(statement('obs[0] < 0 && valid(obs[0])'), plan)
    result = invoke(native_gpe, tmp_path, bound, visited,
                    encode_capture(bound, (replace(unavailable, branch=2), negative)), '21')
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('channel', [
    b'[gpe-error] invalid candidate\n', b'[gpe-capture-error] write failed\n',
    b'\n', b'[patch] [id 1] [br 0] [v 7]\0junk\n',
    b'[patch] [id 1] [br 0] [v 7] [extra 1]\n',
    b'[patch] [id 1] [br 0] [v 8]\n', b'[patch] [id 0] [br 0] [v 7]\n',
])
def test_native_invalid_branch_channel_never_authenticates_empty_or_prefix(native_gpe, tmp_path, channel):
    plan = Plan()
    bound = binding(plan)
    capture = encode_capture(bound, () if channel.startswith(b'[gpe-') or channel == b'\n'
                             else (frame(plan),))
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, capture, '',
                    environment={'GPE_TEST_BRANCH_CHANNEL': channel.hex()})
    assert result.returncode == 1


def test_native_real_branch_prefix_trap_survives_capture_error_diagnostic(native_gpe, tmp_path):
    plan = Plan()
    bound = binding(plan)
    descriptor = compile_patch(statement('1 / rax == 0'), plan)
    frozen = frame(plan, branch=2)
    channel = b'[patch] [id 1] [br 2] [v 7]\n[gpe-capture-error] writer failed\n'
    result = invoke(native_gpe, tmp_path, bound, descriptor,
                    encode_capture(bound, (frozen,), complete=False), '2', environment={
                        'GPE_TEST_EXECUTED_PREFIX': '1', 'GPE_TEST_BRANCH_CHANNEL': channel.hex()})
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'trap'


def test_native_uint32_iteration_and_missing_empty_capture(native_gpe, tmp_path):
    plan = Plan()
    bound = binding(plan)
    frozen = replace(frame(plan), iteration=(1 << 32) - 1)
    text = b'[patch] [id 1] [br 0] [v 4294967295]\n'
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, encode_capture(bound, (frozen,)),
                    '0', iteration=frozen.iteration,
                    environment={'GPE_TEST_BRANCH_CHANNEL': text.hex()})
    assert result.returncode == 0, result.stderr
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, encode_capture(bound, ()), '',
                    selected=0, environment={'GPE_TEST_MISSING_CAPTURE': '1'})
    assert result.returncode == 1
    result = invoke(native_gpe, tmp_path, bound, NEUTRAL, encode_capture(bound, ()), '',
                    selected=0, candidate=compile_patch(statement('true'), plan))
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ['', 'cache', 'full-vector-equivalent']


@pytest.mark.parametrize('misses,timeout_after_fire', [(0, False), (10, False), (0, True)])
def test_actual_gpe_resident_eligible_replay_and_equivalence(tmp_path, misses, timeout_after_fire):
    from binradar import binradar_runtime, paths
    from binradar.binradar_replay import ReplayServer
    from binradar.gpe_evaluation import Evaluator, NATIVE_POLICY, Oracle
    from binradar.gpe_generation import Generation
    from binradar.gpe_replay import GPEReplayClient
    import hashlib

    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip('rebuilt native tracer required')
    if not shutil.which('cc') or not shutil.which('nm'):
        pytest.skip('benign resident fixture requires cc and nm')
    plan = Plan()
    bound = replace(binding(plan), destination=0x2000 if timeout_after_fire else 0)
    (tmp_path / 'br_general_plan.inc').write_text(render_plan(statement('false'), plan))
    prepare_observation_plan(tmp_path, tmp_path / 'fixture.orig', 0x1000)
    source = tmp_path / 'resident.c'
    source.write_text('''
#include "br_general_patch.c"
volatile uint64_t observed_value;
#if MISSES
volatile uint64_t sources[24];
#endif
__attribute__((noinline)) void replay_entry(void) {
    struct STATE s = {.rip=0x1000};
    s.rax = observed_value;
#if MISSES
    for (unsigned i = 0; i < 24; ++i) (void)sources[i];
    /* Baseline plus MISSES mutations complete before reaching dest. */
    if (gpe_selector->iteration > MISSES + 1)
#endif
        if (dest(&s)) {
            /* Only the nonzero recovery action returns after logging br=1. */
            for (;;) __asm__ volatile("pause");
        }
    __asm__ volatile("ud2"); /* intentional benign artifact-baseline oracle */
}
int main(int argc, char **argv, char **envp) {
    init(argc, (const char *const *)argv, envp);
    const char *provider = getenv("BINRADAR_GPE_MAPPING_PROVIDER");
    if (!provider || strcmp(provider, "guest-v1") || getenv("BINRADAR_PATCH_MANIFEST"))
        return 92;
    replay_entry();
    return 0;
}
''')
    guest = tmp_path / 'resident'
    result = subprocess.run(['cc', '-std=gnu11', '-O0', '-no-pie', '-fno-builtin',
        '-DGPE_BRGC', '-DGPE_SELECTABLE', f'-DMISSES={misses}', f'-DTAOSC_DEST={bound.destination}',
        '-I' + str(tmp_path),
        '-I' + str(ROOT / 'resources/patches'), '-I' + str(ROOT / 'utils/e9patch/examples'),
        str(source), '-o', str(guest)], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    symbols = subprocess.run(['nm', str(guest)], capture_output=True, text=True,
                             check=True, timeout=5).stdout
    entry = next(row.split()[0] for row in symbols.splitlines()
                 if row.split()[-1] == 'replay_entry')
    manifest = tmp_path / 'gpe-runtime.brgm'
    manifest.write_bytes(encode_manifest(bound))
    generation_id = hashlib.sha256(guest.read_bytes()).hexdigest()
    generation_manifest = {
        'brgc_version': 1, 'selector_version': 1, 'policy': NATIVE_POLICY,
        'run': {'identity': {'invocation': []}}, 'files': {guest.name: generation_id},
    }
    generation = Generation(generation_id, guest, plan, bound.destination, bound, generation_manifest)
    feedback = tmp_path / 'feedback'
    feedback.mkdir()
    env = {
        'PATH': os.defpath, 'NO_EXTERNAL_SOLVER': '1', 'BINRADAR_OSPREY_ENABLE': '0',
        'BINRADAR_FORKSERVER_ENABLE': '1', 'BINRADAR_ENTRYPOINT': entry,
        'BINRADAR_FORKSERVER_CHILD_TIMEOUT': '2', 'BINRADAR_REPLAY_CHILD_TIMEOUT': '2',
        'BINRADAR_TRACE_FILE': 'none', 'BINRADAR_TRACER_LOG_FILE': str(tmp_path / 'tracer.log'),
        'SYMBOLIC_INJECT_INPUT_MODE': 'FROM_FILE', 'SYMBOLIC_TESTCASE_NAME': '/dev/null',
        'PATCH_ID': '123456', 'BINRADAR_PATCH_CNT': '0', 'BINRADAR_PATCH_CACHE_ENABLE': '1',
        'BINRADAR_PATCH_MANIFEST': str(manifest), 'BINRADAR_GPE_ENABLE': '1',
        'BINRADAR_GPE_BINDING': encode_binding(bound).hex(),
        'BINRADAR_GPE_GENERATION_ID': generation_id,
        'BINRADAR_GPE_MAPPING_PROVIDER': 'guest-v1',
        'BINRADAR_EVIDENCE_FILE': str(tmp_path / 'binradar.br'),
        'BINRADAR_FEEDBACK_DIR': str(feedback), 'BINRADAR_REPLAY_SERVER': '1',
        'BINRADAR_REPLAY_DIR': str(tmp_path / 'replay'), 'BRCACHE_STACK_SIZE': '0',
    }
    with binradar_runtime.PhaseSession('binradar', 20) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(mode='binradar', env=env, workdir=str(tmp_path),
            rundir=str(tmp_path), binary=str(guest), test_cmd='', testcase='/dev/null',
            replay_mode=True, gpe_generation=generation)
        baseline = executor.run()
        assert baseline.success and not baseline.terminal
        for _ in range(misses):
            missed = executor.run()
            assert missed.attempt_result == binradar_runtime.AttemptResult.NO_OBSERVATION
            assert not missed.terminal and missed.retained_mutations == 0
        for _ in range(8):
            summary = executor.run()
            if summary.retained_mutations >= (2 if misses else 1) or summary.terminal:
                break
        revision, ids = executor.retained_inventory()
        assert not summary.terminal and revision == len(ids)
        ready = {'mutation_ids': ids, 'remaining_plans': summary.remaining_plans}
        generation_attempt = executor.iter
        assert ready['mutation_ids']
        if misses:
            assert len(ready['mutation_ids']) >= 2 and ready['mutation_ids'][0] > misses + 1
        mutation = ready['mutation_ids'][0]
        if timeout_after_fire:
            service = ReplayServer(str(tmp_path / 'service'), 'GPE/1', gpe_generation=generation)
            service.start()
            try:
                service.attach_tracer(executor)
                with service._lock:
                    service._mutation_ids = list(ready['mutation_ids'])
                    service.update_generation(state='generating', generation_stop=None,
                        remaining_plans=ready['remaining_plans'], retained_mutations=len(ready['mutation_ids']))
                evaluator = Evaluator(generation)
                case = evaluator.function_case(Path(service.path), mutation,
                    oracle=Oracle('resident-normal', None), timeout=5)
                for _ in range(2):
                    result = evaluator.evaluate(case, evaluator.selection(statement('true')))
                    assert result.verdict == 'unavailable' and result.reason == 'timeout'
                    assert result.prefix_fired and result.resident_capture is result.outcome is None
                neutral = evaluator.evaluate(case, evaluator.selection(statement('false'), id=0))
                assert not neutral.prefix_fired and neutral.verdict == 'fail'
                assert executor.iter == generation_attempt
                following = service.run_generation_attempt(executor)
                assert following.attempt == generation_attempt + 1
                assert following.remaining_plans == summary.remaining_plans - 1
                assert service.finish_generation(executor)['mutation_ids'][:revision] == ids
            finally:
                service.close()
            executor.shutdown_replay()
            return
        for expression, source_name, expected in (
            ('false', 'cache', binradar_runtime.ReplayOutcome.TARGET_CRASH),
            ('true', 'executed', binradar_runtime.ReplayOutcome.NORMAL),
            ('1 == 1', 'cache', binradar_runtime.ReplayOutcome.NORMAL),
        ):
            raw = compile_patch(statement(expression), plan)
            observed = executor.request_replay_case(mutation, raw, 3)
            assert observed.source == source_name and observed.outcome == expected
            assert observed.capture is not None
            assert observed.capture['gpe_binding'] == encode_binding(bound).hex()
            assert '.brgc' in observed.capture['path']
        service = ReplayServer(str(tmp_path / 'service'), 'GPE/1', gpe_generation=generation)
        service.start()
        try:
            service.attach_tracer(executor)
            with service._lock:
                service._mutation_ids = list(ready['mutation_ids'])
                service.update_generation(state='generating', generation_stop=None,
                    remaining_plans=ready['remaining_plans'],
                    retained_mutations=len(ready['mutation_ids']))
            endpoint = Path(service.path)
            client = GPEReplayClient(endpoint, generation, timeout=5)
            status = client.status()
            assert status['resident_id'] == service.resident_id
            assert status['execution_sha256'] == service.execution_sha256
            assert mutation in status['mutation_ids']
            foreign = GPEReplayClient(endpoint, generation, timeout=5, resident_id='another-parent')
            with pytest.raises(ValueError, match='snapshot changed'):
                foreign.status()
            rows = client.evaluate([{'id': 41, 'predicate': statement('false')}],
                                   mutation_ids=[mutation])
            assert rows[0]['source'] == 'cache' and rows[0]['outcome'] == 'target-crash'
            assert rows[0]['capture']['patch_id'] == 0
            assert rows[0]['capture']['descriptor'] == NEUTRAL.hex()
            for label in (42, 43):
                alias = client.evaluate([{'id': label, 'predicate': statement('rax != rax')}],
                                        mutation_ids=[mutation])[0]
                assert alias['outcome'] == 'target-crash' and alias['source'] == 'cache'
                assert alias['capture']['descriptor'] == NEUTRAL.hex()
                assert alias['capture']['reuse'] == 'full-vector-equivalent'
            evaluator = Evaluator(generation)
            case = evaluator.function_case(endpoint, mutation,
                oracle=Oracle('resident-normal', None), timeout=5)
            neutral = evaluator.evaluate(case, evaluator.selection(statement('false'), id=0))
            assert neutral.verdict == 'fail' and neutral.source == 'reuse'
            assert neutral.resident_capture['patch_id'] == 0
            assert neutral.resident_capture['descriptor'] == NEUTRAL.hex()
            equivalent = evaluator.evaluate(case, evaluator.selection(statement('2 > 1'), id=72))
            assert equivalent.verdict == 'pass' and equivalent.source == 'reuse'
            assert equivalent.resident_capture['patch_id'] == 1
            assert equivalent.resident_capture['descriptor'] == compile_patch(statement('true'), plan).hex()
            # The proposal traps on the authentic neutral prefix, before any
            # divergence; there is no candidate outcome/capture to reuse.
            trapped = evaluator.evaluate(case, evaluator.selection(statement('1 / 0 == 0'), id=73))
            assert trapped.verdict == 'rejected' and trapped.source == 'reuse'
            assert trapped.reason == 'authenticated-semantic-trap'
            assert trapped.resident_capture is None
            again = evaluator.evaluate(case, evaluator.selection(statement('1 / 0 == 0'), id=83))
            assert again == trapped
            other = evaluator.function_case(endpoint, mutation,
                oracle=Oracle('resident-target-crash', None), timeout=5)
            outcomes = evaluator.evaluate_functions([case, other], evaluator.selection(statement('2 > 1')))
            assert [result.verdict for result in outcomes] == ['pass', 'fail']
            assert all(result.source == 'reuse' for result in outcomes)
            if misses:
                second = evaluator.function_case(endpoint, ready['mutation_ids'][1],
                    oracle=Oracle('resident-target-crash', None), timeout=5)
                batch = evaluator.evaluate_functions([second, case], evaluator.selection(statement('false')))
                assert [result.verdict for result in batch] == ['pass', 'fail']
                assert [result.resident_capture['mutation'] for result in batch] == [second.mutation_id, mutation]
            stale_case = replace(case, resident_id='another-parent')
            unavailable = evaluator.evaluate(stale_case, evaluator.selection(statement('true'), id=74))
            assert unavailable.verdict == 'unavailable'
            assert 'resident' in unavailable.reason
            assert executor.iter == generation_attempt
            following = service.run_generation_attempt(executor)
            assert following.attempt == generation_attempt + 1
            assert following.remaining_plans == summary.remaining_plans - 1
            assert service.finish_generation(executor)['mutation_ids'][:revision] == ids
        finally:
            service.close()
        missing = evaluator.evaluate(case, evaluator.selection(statement('true'), id=75))
        assert missing.verdict == 'unavailable' and 'resident' in missing.reason
        executor.shutdown_replay()
        assert executor.process.wait(timeout=5) == 0


def test_actual_guest_native_python_branches_and_only_one_transfers(native_gpe, tmp_path):
    if not shutil.which('cc'):
        pytest.skip('guest C fixture requires cc')
    plan = Plan()
    expression = 'rax == 0 || 1 / (rax - 1) == 1'
    descriptor = compile_patch(statement(expression), plan)
    (tmp_path / 'br_general_plan.inc').write_text(render_plan(statement(expression), plan))
    prepare_observation_plan(tmp_path, tmp_path / 'fixture.orig', 0x1000)
    source = tmp_path / 'guest.c'
    source.write_text('''#define TAOSC_DEST 0
#include "br_general_patch.c"
int main(int argc, char **argv, char **envp) {
    struct STATE s = {.rip=0x1000};
    init(argc, (const char *const *)argv, envp);
    s.rax=3; if (dest(&s)) return 90;
    s.rax=1; if (dest(&s)) return 91;
    s.rax=0; dest(&s);
    return 92;
}
''')
    guest = tmp_path / 'guest'
    built = subprocess.run(['cc', '-std=gnu11', '-O2', '-DGPE_BRGC',
        '-I' + str(tmp_path), '-I' + str(ROOT / 'resources/patches'),
        '-I' + str(ROOT / 'utils/e9patch/examples'), str(source), '-o', str(guest)],
        capture_output=True, text=True, timeout=20)
    assert built.returncode == 0, built.stderr
    with (tmp_path / 'guest.brgc').open('w+b') as captured, (tmp_path / 'branches').open('w+b') as text:
        result = subprocess.run([str(guest)], env={'PATH': os.defpath, 'PATCH_ID': '1',
            'TAOSC_PRED': descriptor.hex(), 'PATCH_CACHED_FD': str(captured.fileno()),
            'PATCH_FD': str(text.fileno())}, pass_fds=(captured.fileno(), text.fileno()),
            capture_output=True, timeout=5)
        assert result.returncode == 128, result.stderr
        captured.seek(0)
        data = captured.read()
        text.seek(0)
        assert [int(line.split(b'[br ')[1].split(b']')[0]) for line in text if b'[br ' in line] == [0, 2, 1]
    bound = binding(plan)
    frozen = read_capture(data, bound, selected_id=1, iteration=0)
    assert frozen.complete and frozen.branches == (0, 2, 1)
    program = decode_program(descriptor, plan)
    assert tuple(evaluate_program(program, item) for item in frozen.records) == (0, 2, 1)
    native = invoke(native_gpe, tmp_path, bound, descriptor, data, '021', iteration=0)
    assert native.returncode == 0, native.stderr
    assert native.stdout.strip() == '021'
