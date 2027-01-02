"""Synthetic BRGC/BRGM parity and frozen-input edge cases only."""
from dataclasses import replace
import os
from pathlib import Path
import struct
import subprocess

import pytest

from binradar.general_patch import Operand, Plan, compile_patch, render_plan
from binradar.gpe_capture import (Binding, Frame, decode_binding, decode_manifest,
                                  decode_plan, decode_program, encode_binding,
                                  encode_capture, encode_manifest, encode_plan,
                                  evaluate_program, frame_layout, plan_digest,
                                  read_capture)
from binradar.observation_plan import prepare_observation_plan

ROOT = Path(__file__).resolve().parents[1]


def statement(expression):
    return f'if ({expression}) goto error_handling;'


def binding(plan):
    return Binding(plan, 0x1000, 0x1120, plan_digest(plan), '0' * 64, 'a' * 64)


def scalar_frame(plan=Plan(), **values):
    return Frame(plan, regs=(0,) * 16, heap=0, denied=0, **values)


def evaluate(expression, frame):
    return evaluate_program(decode_program(compile_patch(statement(expression), frame.plan),
                                           frame.plan), frame)


@pytest.mark.parametrize('plan', [Plan(), Plan(stack_size=13),
    Plan(memory_count=2, operands=(Operand('reg', 1, 0, 8), Operand('mem', 8, 1),
                                   Operand('imm', 4, value=123)),
         observation_count=64, signed_observations=(1 << 64) - 1,
         freed_mask=3, heap_mask=3, denied_mask=2, projection=True,
         ranges=(('rdi', 'rdx'), ('mem[0].addr', 'mem[1].size'),
                 ('stack(0,8)', '0x20')), stack_size=16)])
def test_canonical_binding_plan_and_manifest(plan):
    wire = encode_plan(plan)
    assert len(wire) == 2200
    decoded = decode_plan(wire)
    assert decoded == plan
    assert encode_plan(decoded) == wire
    bound = binding(decoded)
    assert len(encode_binding(bound)) == 256
    assert decode_binding(encode_binding(bound), decoded) == bound
    candidates = {1: compile_patch(statement('true'), decoded),
                  17: compile_patch(statement('false'), decoded)}
    manifest = decode_manifest(encode_manifest(bound, candidates))
    assert manifest['binding'] == bound
    assert dict(manifest['candidates']) == candidates
    with pytest.raises(TypeError):
        manifest['candidates'][2] = candidates[1]


@pytest.mark.parametrize('offset', [20, 24, 152, 2199])
def test_plan_rejects_padding_and_unused_fields(offset):
    wire = bytearray(encode_plan(Plan()))
    wire[offset] = 1
    with pytest.raises(ValueError):
        decode_plan(bytes(wire))


def test_manifest_rejects_duplicate_ids_trailing_and_bad_lengths():
    bound = binding(Plan())
    descriptor = compile_patch(statement('true'), bound.plan)
    wire = encode_manifest(bound, {1: descriptor})
    entry = wire[2472:]
    duplicate = bytearray(wire + entry)
    struct.pack_into('<II', duplicate, 8, len(duplicate), 2)
    malformed = [wire[:-1], wire + b'\0', bytes(duplicate)]
    wrong_id = bytearray(wire)
    struct.pack_into('<I', wrong_id, 2472, 0)
    malformed.append(bytes(wrong_id))
    for value in malformed:
        with pytest.raises(ValueError):
            decode_manifest(value)


@pytest.mark.parametrize(('expression', 'expected'), [
    ('false && 1 / 0 == 0', 0), ('true || 1 / 0 == 0', 1),
    ('1 / 0 == 0', 2), ('0 % 0 == 0', 2),
    ('-9223372036854775808 % -1 == 0', 2),
    ('-7 / 3 == -2 && -7 % 3 == -1', 1),
    ('0xffffffffffffffff + 1 == 0', 1),
    ('checked_add(0xffffffffffffffff,1) == 0', 2),
    ('checked_sub(0,1) == 0', 2),
    ('checked_mul(-9223372036854775808,-1) == 0', 2),
    ('add_overflow(9223372036854775807,i64(1))', 1),
    ('sub_overflow(0,1) && mul_overflow(0xffffffffffffffff,2)', 1),
    ('i64(0xfffffffffffffff8) >> 2 == -2', 1),
    ('i64(0xfffffffffffffff8) >> 64 == -1', 1),
    ('0xffffffffffffffff << 64 == 0', 1),
    ('sext(128,8) == -128 && (~0 & 255) == 255', 1),
])
def test_ordered_arithmetic_and_traps(expression, expected):
    assert evaluate(expression, scalar_frame()) == expected


def test_scalar_statuses_are_not_missing_data_or_usable_zeroes():
    plan = Plan(observation_count=1, operands=(Operand('reg', 8),))
    frame = scalar_frame(plan, operands=(0,), status=(3,),
                         observations=(0,), observation_status=(2,))
    assert evaluate('invalid(op[0]) && !valid(obs[0])', frame) == 1
    assert evaluate('valid(obs[0]) && obs[0] == 0', frame) == 0
    assert evaluate('obs[0] == 0 && valid(obs[0])', frame) == 2
    with pytest.raises(ValueError):
        evaluate('invalid(obs[0])', replace(frame, observation_status=()))
    with pytest.raises(ValueError):
        evaluate('op[0] == 0', replace(frame, status=(255,)))
    with pytest.raises(ValueError):
        evaluate('stack(0,8) == 0', scalar_frame(Plan(stack_size=8)))


def test_sparse_projection_visits_raw_255_before_zero_including_empty_slots():
    plan = Plan(projection=True)
    projection = [(0, 0)] * 256
    projection[0] = (100, 200)
    projection[255] = (300, 400)
    frame = scalar_frame(plan, projection=tuple(projection))
    # At 255 the left clause wins before the otherwise visited division trap.
    assert evaluate('any(c, c.begin == 300 || 1 / 0 == 0)', frame) == 1
    assert evaluate('none(c, c.begin == 300 || 1 / 0 == 0)', frame) == 0
    projection[255] = (0, 0)
    assert evaluate('any(c, c.begin == 300 || 1 / 0 == 0)',
                    replace(frame, projection=tuple(projection))) == 2
    assert evaluate('any(c, c.begin == 0 && c.end == 0)', frame) == 1
    # Both leaves must match one slot, not separate projected objects.
    assert evaluate('any(c, fits(c,150,1) && fits(c,350,1))', frame) == 0
    with pytest.raises(ValueError):
        evaluate('none(c, false)', replace(frame, projection=None))


def test_packed_projection_preserves_all_logical_slots_and_first_gap_trap():
    plan = Plan(projection=True)
    slots = [(0, 0)] * 256
    slots[255], slots[7], slots[0] = (10, 20), (30, 40), (50, 60)
    original = scalar_frame(plan, projection=tuple(slots))
    frozen = read_capture(encode_capture(binding(plan), [original]), binding(plan)).records[0]
    assert frozen == original
    assert len({frozen, original}) == 1
    assert original.projection in {frozen.projection}
    assert tuple(frozen.projection) == tuple(slots)
    assert tuple(reversed(frozen.projection)) == tuple(reversed(slots))
    assert frozen.projection[7] == (30, 40) and frozen.projection[-1] == (10, 20)
    assert frozen.projection.storage_bytes < 256
    # An implicit empty slot at 254 is visited before occupied slot 7.
    expression = 'any(c, c.begin == 30 || (c.begin == 0 && 1 / 0 == 0))'
    assert evaluate(expression, frozen) == evaluate(expression, original) == 2
    assert evaluate('any(c, fits(c,35,1))', frozen) == 1
    assert evaluate('none(c, fits(c,35,1) && fits(c,55,1))', frozen) == 1


def test_missing_memory_facts_are_not_negative_answers():
    plan = Plan(memory_count=1, heap_mask=1, denied_mask=1)
    frame = Frame(plan, mem=((100, 4, 1),))
    with pytest.raises(ValueError):
        evaluate('heap_oob(mem[0])', frame)
    with pytest.raises(ValueError):
        evaluate('access_denied(mem[0])', frame)
    assert evaluate('!heap_oob(mem[0]) && access_denied(mem[0])',
                    replace(frame, heap=0, denied=1)) == 1


def test_lifetime_plan_order_deferred_traps_and_gaps():
    plan = Plan(memory_count=2, freed_mask=2,
                ranges=(('rdi', '0'), ('rsi', 'rdx')))
    frame = scalar_frame(plan, mem=((0, 8, 1), (100, 8, 1)), life=(1, 0, 2))
    assert evaluate('freed(mem[1])', frame) == 1
    assert evaluate('freed_range(rdi,0)', frame) == 0
    assert evaluate('true || freed_range(rsi,rdx)', frame) == 1
    assert evaluate('freed_range(rsi,rdx)', frame) == 2
    with pytest.raises(ValueError):
        evaluate('freed(mem[1])', replace(frame, life=()))
    with pytest.raises(ValueError):
        evaluate('freed(mem[1])', replace(frame, life=(3, 0, 0)))
    with pytest.raises(ValueError):
        decode_program(compile_patch(statement('freed_range(rsi,rdx)'), plan),
                       Plan(memory_count=2, freed_mask=2))


def test_capture_neutral_repetition_zero_and_truncated_vectors():
    plan = Plan(stack_size=3, observation_count=1, projection=True,
                memory_count=1, freed_mask=1)
    bound = binding(plan)
    projection = [(0, 0)] * 256
    projection[0], projection[255] = (100, 200), (300, 400)
    frame = scalar_frame(plan, id=0, iteration=9, branch=0,
                         mem=((100, 4, 1),), observations=(0,),
                         observation_status=(3,), life=(2,), stack=b'abc',
                         projection=tuple(projection))
    wire = encode_capture(bound, [frame, frame])
    capture = read_capture(wire, bound, selected_id=0, iteration=9)
    assert capture.complete and capture.branches == (0, 0)
    assert capture.records == (frame, frame)
    assert capture.records[0].life == (2,)
    assert read_capture(encode_capture(bound, []), bound).complete
    assert read_capture(encode_capture(bound, []), bound).branches == ()
    assert not read_capture(b'', bound).complete
    assert not read_capture(wire[:-1], bound).complete
    assert not read_capture(encode_capture(bound, [frame], complete=False), bound).complete
    with pytest.raises(ValueError):
        read_capture(wire, bound, selected_id=1)
    with pytest.raises(ValueError):
        read_capture(wire, replace(bound, execution_sha256='b' * 64))
    for foreign in (b'GPH\1', b'BRCH'):
        with pytest.raises(ValueError):
            read_capture(foreign + wire[4:], bound)
    layout = frame_layout(plan)
    broken = bytearray(wire)
    broken[256 + 24 + layout['life']] = 3
    with pytest.raises(ValueError):
        read_capture(bytes(broken), bound)
    broken = bytearray(wire)
    struct.pack_into('<I', broken, 256 + 24 + bound.frame_size + 20, 0)
    with pytest.raises(ValueError):
        read_capture(bytes(broken), bound)


def test_truncated_capture_rejects_known_malformed_or_foreign_tail_header():
    bound = binding(Plan())
    wire = encode_capture(bound, [scalar_frame(id=1)])
    assert not read_capture(wire[:-1], bound, selected_id=1).complete
    with pytest.raises(ValueError, match='selector mismatch'):
        read_capture(wire[:-1], bound, selected_id=2)
    malformed = bytearray(wire[:-1])
    struct.pack_into('<I', malformed, 256 + 12, 3)
    with pytest.raises(ValueError, match='invalid capture record'):
        read_capture(bytes(malformed), bound, selected_id=1)


def test_capture_large_nonzero_stack_preserves_payload_and_rejects_unused_padding():
    plan = Plan(stack_size=1024 * 1024, observation_count=3)
    bound = binding(plan)
    frame = scalar_frame(plan, stack=b'\xff' * plan.stack_size,
                         observations=(1, 0x0123456789abcdef, (1 << 64) - 1),
                         observation_status=(0, 0, 0))
    second = replace(frame, stack=b'\x80' * plan.stack_size, observations=(4, 5, 6))
    wire = encode_capture(bound, [frame, second])
    frozen = read_capture(wire, bound)
    assert frozen.complete and frozen.records == (frame, second)
    assert type(frozen.records[0].stack) is bytes
    assert evaluate('stack(1048568,8) == 0xffffffffffffffff', frozen.records[0]) == 1
    assert evaluate('stack(1048568,8) == 0x8080808080808080', frozen.records[1]) == 1

    layout = frame_layout(plan)
    padding = ((layout['mem'], layout['operands']),
               (layout['operands'], layout['obs']),
               (layout['obs'] + 3, layout['obs'] + 8),
               (layout['status'], layout['heap']),
               (layout['life'], layout['stack']),
               (layout['stack'] + plan.stack_size, layout['size']))
    for frame_start in (256 + 24, 256 + 24 + 24 + layout['size']):
        for begin, end in padding:
            for offset in {begin, end - 1}:
                broken = bytearray(wire)
                broken[frame_start + offset] = 1
                with pytest.raises(ValueError, match='nonzero frame padding'):
                    read_capture(bytes(broken), bound)


@pytest.mark.parametrize('count', [1, 6, 7, 8, 15, 62])
def test_two_extra_observations_charge_exact_frame_delta_without_raw_stack(count):
    original = Plan(observation_count=count)
    supplemented = replace(original, observation_count=count + 2)
    old_frame = scalar_frame(original, observations=(0,) * count,
                             observation_status=(0,) * count)
    frame = scalar_frame(supplemented, observations=(0,) * count + (50, 40),
                         observation_status=(0,) * (count + 2))
    before = encode_capture(binding(original), [old_frame, old_frame])
    after = encode_capture(binding(supplemented), [frame, frame])
    extra = ((count + 9) // 8 - (count + 7) // 8) * 8 + 16
    assert len(after) - len(before) == 2 * extra
    assert frame_layout(supplemented)['size'] - frame_layout(original)['size'] == extra
    recorded = read_capture(after, binding(supplemented))
    assert recorded.complete and all(hit.stack == b'' for hit in recorded.records)
    guard = f'valid(obs[{count}]) && valid(obs[{count + 1}]) && obs[{count}] > obs[{count + 1}] / 8'
    assert evaluate(guard, recorded.records[0]) == 1
    unavailable = replace(frame, observation_status=(0,) * count + (1, 0),
                          observations=(0,) * count + (0, 40))
    assert evaluate(guard, unavailable) == 0
    with pytest.raises(ValueError):
        read_capture(after, binding(original))


def test_capture_rejects_stale_plan_with_identical_frame_size():
    first = Plan(ranges=(('rdi', '1'),))
    second = Plan(ranges=(('rsi', '1'),))
    assert frame_layout(first) == frame_layout(second)
    frame = scalar_frame(first, life=(0,))
    with pytest.raises(ValueError, match='plan digest mismatch'):
        read_capture(encode_capture(binding(first), [frame]), binding(second))
    assert Plan(ranges=(('rdi', '0001'),)) == first
    assert plan_digest(Plan(ranges=(('rdi', '0x1'),))) == plan_digest(first)


def test_all_66_lifetime_facts_keep_plan_positions_and_zero_padding():
    plan = Plan(memory_count=2, freed_mask=3,
                ranges=tuple(('rdi', str(index)) for index in range(64)))
    facts = tuple(index % 3 for index in range(66))
    frame = scalar_frame(plan, mem=((0, 0, 0), (0, 0, 0)), life=facts)
    bound = binding(plan)
    wire = encode_capture(bound, [frame])
    frozen = read_capture(wire, bound).records[0]
    assert frozen.life == facts
    assert evaluate('freed_range(rdi,61)', frozen) == facts[63]
    assert evaluate('freed_range(rdi,62)', frozen) == facts[64]
    assert evaluate('freed_range(rdi,63)', frozen) == facts[65]
    broken = bytearray(wire)
    broken[256 + 24 + frame_layout(plan)['life'] + 16] |= 0x10
    with pytest.raises(ValueError, match='lifetime padding'):
        read_capture(bytes(broken), bound)


@pytest.mark.parametrize('tree', [
    '0201', '150200', '2004000300', '200400028000',
    '20040002' + '80' * 9 + '02', '2701100600', '27011700',
    '2701181204050201', '383901', '200d0200', '1526', '15' * 256 + '01',
    # A wire uint is never a source literal that may silently become signed.
    '201204000200', '201204000201', '14000200',
])
def test_malformed_and_exact_wire_numeric_types(tree):
    with pytest.raises(ValueError):
        decode_program(b'GPE\1' + bytes.fromhex(tree), Plan())


def test_full_4096_byte_descriptor_boundary():
    def conjunction(count):
        if count == 1:
            return b'\1'
        left = count // 2
        return b'\x26' + conjunction(left) + conjunction(count - left)
    descriptor = b'GPE\1\x15' + conjunction(2046)
    assert len(descriptor) == 4096
    assert evaluate_program(decode_program(descriptor, Plan()), scalar_frame()) == 0
    with pytest.raises(ValueError):
        decode_program(descriptor + b'\0', Plan())


@pytest.fixture(scope='module')
def brgc_guest(tmp_path_factory):
    work = tmp_path_factory.mktemp('brgc-synthetic')
    plan = Plan(stack_size=16, memory_count=1, operands=(Operand('reg', 1),),
                heap_mask=1, freed_mask=1, projection=True,
                ranges=(('rdi', 'rdx'), ('rdi', '0xffffffffffffffff')))
    (work / 'br_general_plan.inc').write_text(render_plan(statement('false'), plan))
    prepare_observation_plan(work, work / 'synthetic.orig', 0x1000)
    source = work / 'guest.c'
    source.write_text('''#define TAOSC_DEST 0x1120
#define GPE_BRGC
#define GPE_SELECTABLE
#include "br_general_patch.c"
int main(int argc, char **argv, char **envp) {
    uint64_t words[2] = {17, 23}, pc = 0x4444;
    struct STATE state = {.rip=0x1000,.rax=255,.rdi=0x2001,.rdx=4,
                          .rsp=(uintptr_t)words};
    init(argc, (const char *const *)argv, envp);
    cwe805_alloc_entry(0x3000,0,32,0,(uintptr_t)&pc);
    cwe805_alloc_leave(0,pc,0x2000,(uintptr_t)&pc+8);
    gpe_release(0x2001,3);
    int hits = argc > 1 ? argv[1][0] - '0' : 2;
    const char *mode = argc > 2 ? argv[2] : "";
    if (!strcmp(mode, "null-stack")) state.rsp = 0;
    if (!strcmp(mode, "closed-capture")) close(gpe_fd);
    for (int i=0;i<hits;++i) {
        if (i && !strcmp(mode, "lost-provider")) gpe_lost();
        const void *edge = !strcmp(mode, "bad-memory") ? dest(&state) :
                          dest_mem(&state,(void *)0x2001,4,0x81);
        printf("%d\\n", edge != NULL);
    }
    return !strcmp(mode, "exit125") ? 125 : 0;
}
''')
    binary = work / 'guest'
    flags = ['-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
             '-Wno-unused-function', '-Wno-unused-parameter',
             '-Wno-implicit-fallthrough', '-Wno-missing-field-initializers']
    result = subprocess.run(['cc', *flags, '-I' + str(work),
                             '-I' + str(ROOT / 'utils/e9patch/examples'),
                             '-I' + str(ROOT / 'resources/patches'),
                             str(source), '-o', str(binary)], capture_output=True,
                            check=False, timeout=20)
    assert result.returncode == 0, result.stderr
    return binary, plan


@pytest.mark.parametrize(('expression', 'branch'), [
    ('false', 0), ('true', 1), ('1 / 0 == 0', 2),
    ('freed(mem[0]) && heap_oob(mem[0])', 0),
    ('freed_range(rdi,rdx)', 1), ('freed_range(rdi,0xffffffffffffffff)', 2),
    ('any(c, fits(c,rdi,4))', 1),
])
def test_guest_actual_brgc_matches_python_and_only_one_transfers(brgc_guest, tmp_path,
                                                               expression, branch):
    binary, plan = brgc_guest
    descriptor = compile_patch(statement(expression), plan)
    capture_path, branch_path = tmp_path / 'capture', tmp_path / 'branches'
    with capture_path.open('wb') as captured, branch_path.open('wb') as logged:
        env = {'PATH': os.defpath, 'PATCH_ID': '7', 'TAOSC_PRED': descriptor.hex(),
               'PATCH_FD': str(logged.fileno()), 'PATCH_CACHED_FD': str(captured.fileno())}
        result = subprocess.run([str(binary)], env=env,
                                pass_fds=(captured.fileno(), logged.fileno()),
                                capture_output=True, check=False, timeout=8)
    assert result.returncode == 0, result.stderr
    expected_binding = replace(binding(plan), provider=1, alignment=1,
                               lifetime_capacity=65536, execution_sha256='0' * 64)
    capture = read_capture(capture_path.read_bytes(), expected_binding, 7, 0)
    assert capture.complete and capture.branches == (branch, branch)
    assert result.stdout.splitlines() == [str(int(branch == 1)).encode()] * 2
    assert [evaluate_program(decode_program(descriptor, plan), f)
            for f in capture.records] == [branch, branch]
    assert branch_path.read_text().count(f'[br {branch}]') == 2


@pytest.mark.parametrize(('hits', 'budget', 'complete', 'count', 'mode'), [
    (0, None, True, 0, ''), (2, None, True, 2, ''), (2, '1', False, 0, ''),
    (2, None, False, 1, 'lost-provider'),
])
def test_guest_neutral_zero_repeated_and_truncation_preserve_branch_log(
        brgc_guest, tmp_path, hits, budget, complete, count, mode):
    binary, plan = brgc_guest
    capture_path, branch_path = tmp_path / 'capture', tmp_path / 'branches'
    with capture_path.open('wb') as captured, branch_path.open('wb') as logged:
        env = {'PATH': os.defpath, 'PATCH_ID': '0', 'PATCH_FD': str(logged.fileno()),
               'PATCH_CACHED_FD': str(captured.fileno())}
        if budget:
            env['BRCACHE_MAX_BYTES'] = budget
        result = subprocess.run([str(binary), str(hits), mode], env=env,
                                pass_fds=(captured.fileno(), logged.fileno()),
                                capture_output=True, check=False, timeout=8)
    assert result.returncode == 0, result.stderr
    expected_binding = replace(binding(plan), provider=1, alignment=1,
                               lifetime_capacity=65536, execution_sha256='0' * 64)
    capture = read_capture(capture_path.read_bytes(), expected_binding, 0, 0)
    assert capture.complete == complete
    assert len(capture.records) == count
    assert branch_path.read_text().count('[br 0]') == hits
    for frame in capture.records:
        assert frame.operands == (255,)
        assert frame.life == (1, 1, 2)
        assert frame.stack == struct.pack('<QQ', 17, 23)
        assert frame.projection is not None and (0x2000, 0x2020) in frame.projection


def test_non_ok_stack_remains_incomplete_not_fabricated_usable(brgc_guest, tmp_path):
    binary, plan = brgc_guest
    descriptor = compile_patch(statement('invalid(stack(0,8))'), plan)
    capture_path, branch_path = tmp_path / 'capture', tmp_path / 'branches'
    with capture_path.open('wb') as captured, branch_path.open('wb') as logged:
        env = {'PATH': os.defpath, 'PATCH_ID': '9', 'TAOSC_PRED': descriptor.hex(),
               'PATCH_FD': str(logged.fileno()), 'PATCH_CACHED_FD': str(captured.fileno())}
        result = subprocess.run([str(binary), '2', 'null-stack'], env=env,
                                pass_fds=(captured.fileno(), logged.fileno()),
                                capture_output=True, check=False, timeout=8)
    assert result.returncode == 0, result.stderr
    expected_binding = replace(binding(plan), provider=1, alignment=1,
                               lifetime_capacity=65536, execution_sha256='0' * 64)
    capture = read_capture(capture_path.read_bytes(), expected_binding, 9, 0)
    assert not capture.complete and capture.records == ()
    assert result.stdout.splitlines() == [b'1', b'1']
    assert branch_path.read_text().count('[br 1]') == 2


@pytest.mark.parametrize(('descriptor', 'mode', 'hits', 'branches', 'error'), [
    ('475045010100', '', 0, (), 'invalid GPE/1 descriptor'),
    ('4750450101', 'bad-memory', 2, (), 'site operand mismatch'),
    ('475045011700', 'lost-provider', 2, (1,), 'required input unavailable'),
])
def test_guest_plugin_errors_invalidate_zero_hit_and_valid_prefixes(
        brgc_guest, tmp_path, descriptor, mode, hits, branches, error):
    binary, plan = brgc_guest
    capture_path, branch_path = tmp_path / 'capture', tmp_path / 'branches'
    with capture_path.open('wb') as captured, branch_path.open('wb') as logged:
        result = subprocess.run([str(binary), str(hits), mode],
                env={'PATH': os.defpath, 'PATCH_ID': '7', 'TAOSC_PRED': descriptor,
                     'PATCH_FD': str(logged.fileno()), 'PATCH_CACHED_FD': str(captured.fileno())},
                pass_fds=(captured.fileno(), logged.fileno()), capture_output=True,
                check=False, timeout=8)
    assert result.returncode == 125
    expected_binding = replace(binding(plan), provider=1, alignment=1,
                               lifetime_capacity=65536, execution_sha256='0' * 64)
    capture = read_capture(capture_path.read_bytes(), expected_binding, 7, 0)
    assert not capture.complete and capture.branches == branches
    log = branch_path.read_text()
    assert f'[gpe-error] {error}\n' in log
    assert sum(line.startswith('[patch]') for line in log.splitlines()) == len(branches)


def test_guest_zero_hit_exit125_is_not_a_plugin_error(brgc_guest, tmp_path):
    binary, plan = brgc_guest
    capture_path = tmp_path / 'capture'
    with capture_path.open('wb') as captured:
        result = subprocess.run([str(binary), '0', 'exit125'],
                env={'PATH': os.defpath, 'PATCH_ID': '0',
                     'PATCH_CACHED_FD': str(captured.fileno())},
                pass_fds=(captured.fileno(),), capture_output=True, check=False, timeout=8)
    assert result.returncode == 125 and b'[gpe-error]' not in result.stderr
    expected_binding = replace(binding(plan), provider=1, alignment=1,
                               lifetime_capacity=65536, execution_sha256='0' * 64)
    capture = read_capture(capture_path.read_bytes(), expected_binding, 0, 0)
    assert capture.complete and capture.branches == ()


def test_guest_broken_capture_channel_keeps_decisions_and_reports_gap(brgc_guest, tmp_path):
    binary, plan = brgc_guest
    capture_path, branch_path = tmp_path / 'capture', tmp_path / 'branches'
    with capture_path.open('wb') as captured, branch_path.open('wb') as logged:
        result = subprocess.run([str(binary), '2', 'closed-capture'],
                env={'PATH': os.defpath, 'PATCH_ID': '7', 'TAOSC_PRED': '4750450101',
                     'PATCH_FD': str(logged.fileno()), 'PATCH_CACHED_FD': str(captured.fileno())},
                pass_fds=(captured.fileno(), logged.fileno()), capture_output=True,
                check=False, timeout=8)
    assert result.returncode == 0 and result.stdout.splitlines() == [b'1', b'1']
    # No bytes can be appended on a broken channel; its apparent empty prefix
    # is invalidated independently, not by changing the computed branch.
    assert len(capture_path.read_bytes()) == 256
    log = branch_path.read_text()
    assert '[gpe-capture-error] incomplete capture\n' in log
    assert log.count('[br 1]') == 2
