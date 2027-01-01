"""Compile the independent plugin with real plans; no setup/selector cutover."""

import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from binradar import paths
from binradar.general_patch import Operand, Plan, compile_patch, render_plan
from binradar.observation_plan import prepare_observation_plan

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / 'resources/patches/br_general_patch.c'
FLAGS = ['-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
         '-Wno-unused-parameter', '-Wno-implicit-fallthrough', '-Wno-missing-field-initializers',
         '-I' + str(ROOT / 'utils/e9patch/examples')]
MIXED = Plan(stack_size=16, memory_count=2, observation_count=14, signed_observations=3,
             operands=(Operand('reg', 1, 0, 8), Operand('mem', 1), Operand('imm', 4, value=65537)),
             heap_mask=3, denied_mask=3, freed_mask=3, projection=True,
             ranges=(('rsi', 'rdx'), ('rdi', 'rdx'), ('rdi', '1'), ('rdi', '0'),
                     ('rdi', '0xffffffffffffffff'), ('stack(0, 8)', 'op[0]'),
                     ('mem[0].addr', 'mem[1].size'), *(('rsi', str(i)) for i in range(57))))


def statement(expr):
    return f'if ({expr}) goto error_handling;'


def build(command, cwd):
    result = subprocess.run(command, cwd=cwd, capture_output=True, check=False, timeout=20)
    assert result.returncode == 0, (command, result.stdout, result.stderr)
    return result


def run(binary, *args, env=None, fds=()):
    return subprocess.run([str(binary), *args], env={'PATH': os.defpath, **(env or {})},
                          pass_fds=fds, capture_output=True, check=False, timeout=8)


def test_lifetime_range_index(tmp_path):
    binary = tmp_path / 'lifetime'
    build(['cc', *FLAGS, str(ROOT / 'tests/test_br_lifetime.c'), '-o', binary], tmp_path)
    result = run(binary)
    assert result.returncode == 0, result.stderr


@pytest.fixture(scope='module')
def native(tmp_path_factory):
    work = tmp_path_factory.mktemp('gpe-native')
    (work / 'br_general_plan.inc').write_text(render_plan(statement('freed(mem[0])'), MIXED))
    binary = work / 'general'
    build(['cc', *FLAGS, '-I' + str(work), '-I' + str(ROOT / 'tests/fixtures/brobs'),
           str(ROOT / 'tests/test_br_general_patch.c'), '-o', binary], work)
    return binary


def test_lifecycle_order_permissions_and_replay(native):
    result = run(native)
    assert result.returncode == 0, (result.stdout, result.stderr)


@pytest.mark.parametrize('history', [
    'unknown-free', 'unknown-moved-realloc', 'unknown-zero-realloc',
    'state3-free', 'state3-moved-realloc', 'state3-zero-realloc',
    'quarantine-unknown', 'quarantine-state3',
    'duplicate-free', 'duplicate-quarantine',
    'global-frame-loss', 'global-history-loss', 'global-capacity-loss',
])
def test_provider_loss_isolation(native, history):
    # Each history starts in a fresh process; provider failures stay sticky.
    result = run(native, '--history', history)
    assert result.returncode == 0, (history, result.stdout, result.stderr)


def test_guest_and_replay_use_direct_boolean_polarity(native):
    cases = {
        'true': 1, 'false': 0, 'false && rax / 0 == 0': 0, 'true || rax / 0 == 0': 1,
        '1 / 0 == 1': 2, '0 % 0 == 0': 2,
        '-9223372036854775808 / -1 == 0': 2, '-9223372036854775808 % -1 == 0': 2,
        '-7 / 3 == -2 && -7 % 3 == -1': 1, 'rcx / 2 == 9223372036854775807': 1,
        'rcx + 1 == 0 && 0 - 1 == rcx && rcx * rcx == 1': 1,
        'rcx > 0 && i64(rcx) < 0 && i64(rcx) <= -1 && u64(-1) >= rcx': 1,
        'checked_add(rcx, 1) == 0': 2, 'checked_sub(0, 1) == 0': 2,
        'checked_mul(rcx, 4) == 1': 2, 'add_overflow(rcx,1) && sub_overflow(0,1)': 1,
        'mul_overflow(rcx,2) || checked_mul(rcx,2) > 0': 1,
        'add_overflow(9223372036854775807,i64(1))': 1,
        'sub_overflow(-9223372036854775808,1)': 1,
        'mul_overflow(-9223372036854775808,-1)': 1,
        'checked_mul(-2,3) == -6 && checked_sub(-1,1) == -2 && checked_add(-2,2) == 0': 1,
        'checked_add(9223372036854775807,i64(1)) < 0': 2,
        '(rcx >> 63) == 1 && (rcx >> 64) == 0 && (rcx << 64) == 0': 1,
        'i64(rbx) >> 2 == -2 && i64(rbx) >> rcx == -1 && i64(rbx) >> 0 == -8': 1,
        '(~rcx | 3) == (2 ^ 1) && (rax & 255) == 255': 1,
        'op[0] == 128 && sext(op[0],8) == -128 && sext(rcx,64) == -1': 1,
        'op[1] == 23 && valid(op[1]) && op[2] == 65537': 1,
        'mem[0].addr == rdi && mem[1].size == 2 && (mem[1].access & WRITE) != 0': 1,
        'heap_oob(mem[0]) || access_denied(mem[1])': 0,
        'heap_oob(mem[1]) && !access_denied(mem[0])': 1,
        'valid(stack(8,8)) && stack(12,4) == 0x12345678': 1,
        'obs[0] == -1 && obs[1] == 7 && obs[7] == 32': 1,
        'valid(obs[3]) && obs[3] != 0': 0, 'obs[3] != 0 && valid(obs[3])': 2,
        'invalid(obs[3]) || obs[3] == 0': 1,
        'any(c, fits(c,rdi,32))': 1, 'none(c, fits(c,rdi,33))': 1,
        'any(c, fits(c,rdi,1) && fits(c,rsi,1))': 0,
        'any(c, c.begin == 0 && c.end == 0)': 1,
        'none(c, fits(c, rdi, 1) && checked_mul(4, rcx) < c.end - c.begin)': 2,
        'freed(mem[1]) || freed_range(rsi,56)': 0,
        'freed_range(stack(0,8), op[0]) || freed_range(mem[0].addr,mem[1].size)': 0,
        'freed_range(rdi,0xffffffffffffffff)': 2,
        'true || freed_range(rdi,0xffffffffffffffff)': 1,
        '!' * 255 + 'true': 0,
    }
    descriptors = [compile_patch(statement(expr), MIXED).hex() for expr in cases]
    result = run(native, *descriptors)
    assert result.returncode == 0, (result.stdout, result.stderr)
    actual = result.stdout.decode().splitlines()
    assert len(actual) == len(cases)
    for (expr, expected), branch in zip(cases.items(), actual):
        assert branch == str(expected), expr


def test_binary_admission_rejects_malformed_and_dead_operands(native):
    bad = ['00', '47504502' + '01', '47504501', '475045010100', '47504501ff', '475045010']
    bad += ['47504501' + tree for tree in (
        '0201', '150200', '2004000300', '200400028000', '20040002' + '80'*9 + '02',
        '27011702', '270110060e', '260010070908', '26001804050202',
        '2701181204050201', '383901', '200d0200', '1526', '15'*256+'01', '01'*4093,
    )]
    result = run(native, *bad)
    assert result.returncode == 0, result.stderr
    assert result.stdout.decode().splitlines() == ['invalid'] * len(bad)


@pytest.mark.parametrize('mode', ['scalar', 'probe', 'ring', 'selectable', 'access'])
def test_standalone_small_plans(tmp_path, mode):
    if mode in ('scalar', 'selectable'):
        plan, expr = Plan(), 'i64(rax) < 0'
        init, action = '', 'dest(&s)'
    elif mode == 'probe':
        plan = Plan(memory_count=1, operands=(Operand('mem', 1),))
        expr = 'invalid(op[0]) || op[0] == 0'
        init, action = '', 'dest_mem(&s, NULL, 1, 0x81)'
    elif mode == 'access':
        plan = Plan(memory_count=2)
        expr = 'mem[0].access == WRITE && mem[1].access == (READ | WRITE)'
        init = ''
        action = 'dest_mem2(&s, (void *)256, 4, 0x82, (void *)512, 8, argc > 1 ? 0x84 : 0x83)'
    else:
        plan, expr = Plan(memory_count=1, heap_mask=1, projection=True), 'heap_oob(mem[0])'
        init = 'mark(1); set_size(8,0); set_base(256); if (dest_mem(&s,(void *)256,8,1)) return 10;'
        action = 'dest_mem(&s,(void *)257,8,1)'
    (tmp_path / 'br_general_plan.inc').write_text(render_plan(statement(expr), plan))
    prepare_observation_plan(tmp_path, tmp_path / 'fixture.orig', 0x1000)
    src = tmp_path / 'test.c'
    src.write_text(f'''#define TAOSC_DEST 0
#include "br_general_patch.c"
int main(int argc, char **argv, char **envp) {{
    struct STATE s = {{.rax=-1,.rip=0x1000}};
    init(argc, (const char *const *)argv, envp);
    {init}
    {action};
    return 17;
}}
''')
    binary = tmp_path / 'test'
    flags = (['-DGPE_TRACE_RING', '-DBRPATCH_ALLOC_MALLOC'] if mode == 'ring' else
             ['-DGPE_SELECTABLE'] if mode == 'selectable' else [])
    build(['cc', *FLAGS, *flags, '-I' + str(tmp_path), '-I' + str(PLUGIN.parent),
           str(src), '-o', binary], tmp_path)
    cases = [({}, 17 if mode == 'selectable' else 128), ({'PATCH_ID': '0'}, 17),
             ({'PATCH_ID': 'invalid'}, 125), ({'PATCH_ID': '42'}, 125),
             ({'TAOSC_PRED': 'p0'}, 125), ({'PATCH_ID': '0', 'TAOSC_PRED': '4750450101'}, 125)]
    if mode == 'selectable':
        cases.extend([({'PATCH_ID': '1'}, 125),
                      ({'TAOSC_PRED': '4750450101'}, 125),
                      ({'PATCH_ID': '0', 'TAOSC_PRED': '4750450100'}, 17)])
    else:
        cases.append(({'TAOSC_PRED': compile_patch(statement('1 / 0 == 1'), plan).hex()}, 17))
    for expr, expected in [('false', 17), ('true', 128), ('1 / 0 == 1', 17)]:
        cases.append(({'PATCH_ID': '7', 'TAOSC_PRED': compile_patch(statement(expr), plan).hex()}, expected))
    for env, expected in cases:
        result = run(binary, env=env)
        assert result.returncode == expected, (env, result.stderr)
    if mode == 'access':
        result = run(binary, 'invalid-access')
        assert result.returncode == 125 and b'site operand mismatch' in result.stderr


@pytest.mark.parametrize(('movs', 'width', 'bits', 'repeated'), [
    (True, 8, 64, True), (False, 4, 32, True),
    (True, 1, 32, True), (False, 2, 64, False),
])
def test_string_callbacks_publish_exact_ranges(tmp_path, movs, width, bits, repeated):
    count = 2 if movs else 1
    plan = Plan(memory_count=count)
    (tmp_path / 'br_general_plan.inc').write_text(render_plan(statement('false'), plan))
    prepare_observation_plan(tmp_path, tmp_path / 'fixture.orig', 0x1000)
    source = tmp_path / 'string.c'
    source.write_text('''#define TAOSC_DEST 0
#include "br_general_patch.c"
int main(int argc, char **argv, char **envp) {
    struct STATE s = {.rip=0x1000};
    if (argc != 5) return 3;
    s.rdi = strtoull(argv[1],NULL,0);
    s.rsi = strtoull(argv[2],NULL,0);
    s.rcx = strtoull(argv[3],NULL,0);
    uint64_t flags = strtoull(argv[4],NULL,0);
    init(argc,(const char *const *)argv,envp);
    dest_string(&s,flags);
    return 17;
}
''')
    binary = tmp_path / 'string'
    build(['cc', *FLAGS, '-DGPE_SELECTABLE', f'-DGPE_STRING_MOVS={int(movs)}',
           f'-DGPE_STRING_WIDTH={width}', f'-DGPE_STRING_ADDRESS_BITS={bits}',
           f'-DGPE_STRING_REP={int(repeated)}', '-I' + str(tmp_path),
           '-I' + str(PLUGIN.parent), str(source), '-o', binary], tmp_path)

    def check(destination, source, iterations, flags, address, size, expected=128):
        clauses = [f'mem[{i}].addr == {address[i]} && mem[{i}].size == {size} '
                   f'&& mem[{i}].access == {1 if movs and i == 0 else 2}' for i in range(count)]
        descriptor = compile_patch(statement(' && '.join(clauses)), plan).hex()
        result = run(binary, str(destination), str(source), str(iterations), str(flags),
                     env={'PATCH_ID': '1', 'TAOSC_PRED': descriptor})
        assert result.returncode == expected, result.stderr
        return result

    elements = 3 if repeated else 1
    addresses = (0x1000, 0x2000) if movs else (0x2000,)
    check(0x2000, 0x1000, 3, 0, addresses, elements * width)
    back = (elements - 1) * width
    check(0x2000 + back, 0x1000 + back, 3, 1024, addresses, elements * width)
    if repeated:
        empty = ((1 << bits) - 1,) * count
        check(2**64 - 1, 2**64 - 1, 0, 1024, empty, 0)
        result = check(0, 0, 3, 1024, (0,) * count, 0, expected=125)
        assert b'string range wraps address space' in result.stderr
        result = check(2**bits - width, 2**bits - width, 3, 0, (0,) * count, 0, expected=125)
        assert b'required input unavailable' in result.stderr
        if bits == 64:
            result = check(0x2000, 0x1000, 2**64 - 1, 0, (0,) * count, 0, expected=125)
            assert b'required input unavailable' in result.stderr
    if bits == 32:
        # Address-size override uses ESI/EDI/ECX, not the high GPR halves.
        check(2**32 + 0x2000, 2**32 + 0x1000, 2**32 + 3, 0, addresses, 3 * width)
        edge = (2**32 - 1,) * count
        check(2**32 - 1, 2**32 - 1, 1, 0, edge, width)


@pytest.fixture(scope='module', params=['scalar', 'facts'])
def brgc_abi(request, tmp_path_factory):
    work = tmp_path_factory.mktemp('gpe-brgc-abi')
    plan = (Plan() if request.param == 'scalar' else
            Plan(memory_count=1, operands=(Operand('reg', 1),), freed_mask=1, stack_size=1))
    (work / 'br_general_plan.inc').write_text(render_plan(statement('false'), plan))
    prepare_observation_plan(work, work / 'synthetic.orig', 0x1000)
    source = work / 'abi.c'
    source.write_text('''#define TAOSC_DEST 0x1120
#define GPE_SELECTABLE
#define GPE_BRGC
#include "br_general_patch.c"
int main(int argc, char **argv, char **envp) {
    if (argc > 1 && !strcmp(argv[1], "replay")) {
        struct gpe_record rec;
        memset(&rec,0,sizeof(rec));
        rec.bytes = GPE_RECORD_BASE;
        rec.id = 1;
        if (gpe_compile(&gpe_selected, (const uint8_t *)"GPE\\1\\0", 5)) return 3;
        if (argc > 2) ((uint8_t *)&rec.frame)[strtoul(argv[2],NULL,10)] =
                          argc > 3 ? strtoul(argv[3],NULL,10) : 1;
        printf("%d\\n", gpe_replay(&gpe_selected,&gpe_binding,&rec,rec.bytes));
        return 0;
    }
    init(argc, (const char *const *)argv, envp);
    if (argc != 7) return 4;
    static struct { uint32_t id,iteration,length,capacity; uint8_t bytes[16]; } wire;
    wire.id = strtoul(argv[1],NULL,10);
    wire.iteration = strtoul(argv[2],NULL,10);
    wire.length = strtoul(argv[3],NULL,10);
    wire.capacity = strtoul(argv[4],NULL,10);
    for (unsigned i=0; argv[5][i]; i+=2) {
        unsigned byte;
        if (i >= 32 || sscanf(argv[5]+i,"%2x",&byte) != 1) return 5;
        wire.bytes[i/2] = byte;
    }
    gpe_selector = (const struct gpe_selector *)&wire;
    gpe_capacity = sizeof(wire.bytes);
    uint64_t word = 0;
    struct STATE state = {.rip=0x1000,.rsp=(uintptr_t)&word};
    const struct gpe_memory memory = {0,0,0};
#if GPE_NEEDS_PROBE
    if (argv[6][0] == '2') { brobs_channel_live = 0; state.rsp = 0; }
#endif
#if GPE_NEEDS_LIFETIME
    if (argv[6][0] == '2') gpe_lost();
#endif
    for (unsigned i=0; i<2; ++i) {
        const void *edge = gpe_dispatch(&state,&memory,gpe_plan.memory_count);
        printf("%d\\n", edge != NULL);
        if (argv[6][0] == '1') { ++wire.iteration; wire.bytes[4] = GP_FALSE; }
    }
    return 0;
}
''')
    binary = work / 'abi'
    build(['cc', *FLAGS, '-I' + str(work), '-I' + str(PLUGIN.parent),
           str(source), '-o', binary], work)
    return binary, plan


def test_brgc_guest_replay_rejects_unused_fields_and_padding(brgc_abi):
    from binradar.gpe_capture import frame_layout
    binary, plan = brgc_abi
    assert run(binary, 'replay').stdout == b'0\n'
    layout = frame_layout(plan)
    offsets = [(layout['size'] - 1, 1)]
    if not plan.memory_count:
        offsets.extend((layout[name], 1) for name in ('mem', 'operands', 'status', 'life'))
    else:
        # Two-bit lifetime fact padding is not another approved query.
        offsets.append((layout['life'], 4))
    for offset, value in offsets:
        result = run(binary, 'replay', str(offset), str(value))
        assert result.returncode == 0 and result.stdout == b'3\n', (offset, result.stderr)


@pytest.mark.parametrize(('identity', 'iteration', 'length', 'capacity', 'raw', 'expected'), [
    (7, 1, 5, 16, b'GPE\1\0', 0),
    (0, 1, 5, 16, b'GPE\1\0', 0),
    (7, 1, 5, 16, b'GPE\1\1', 1),
    (0xffffffff, 1, 5, 16, b'GPE\1\1', 1),
    (7, 1, 12, 16, bytes.fromhex('47504501202b020102000200'), 2),
    (7, 0, 99, 0, b'p0', None),
    (7, 1, 2, 16, b'p0', 'invalid'),
    (7, 1, 5, 16, b'GPH\1\0', 'invalid'),
    (7, 1, 5, 17, b'GPE\1\1', 'invalid'),
    (7, 1, 17, 16, b'GPE\1\1', 'invalid'),
    (7, 1, 5, 4, b'GPE\1\1', 'invalid'),
    (0, 1, 5, 16, b'GPE\1\1', 'invalid'),
    (7, 1, 8, 16, bytes.fromhex('4750450127010500'), 'invalid'),
])
def test_guest_binary_selector_bounds_types_and_publication(
        brgc_abi, tmp_path, identity, iteration, length, capacity, raw, expected):
    from binradar.gpe_capture import Binding, plan_digest, read_capture
    binary, plan = brgc_abi
    capture_path, branch_path = tmp_path / 'capture', tmp_path / 'branches'
    with capture_path.open('wb') as captured, branch_path.open('wb') as logged:
        result = run(binary, str(identity), str(iteration), str(length), str(capacity),
                     raw.hex(), '0', env={'PATCH_ID': '0', 'PATCH_FD': str(logged.fileno()),
                     'PATCH_CACHED_FD': str(captured.fileno())},
                     fds=(captured.fileno(), logged.fileno()))
    bound = Binding(plan, 0x1000, 0x1120, plan_digest(plan), '0'*64, '0'*64,
                    provider=int(bool(plan.freed_mask)), alignment=int(bool(plan.freed_mask)),
                    lifetime_capacity=65536 if plan.freed_mask else 0)
    capture = read_capture(capture_path.read_bytes(), bound)
    if expected == 'invalid':
        assert result.returncode == 125
        assert not capture.complete and capture.branches == ()
        assert '[gpe-error] invalid published selector\n' in branch_path.read_text()
    elif expected is None:
        assert result.returncode == 0 and result.stdout.splitlines() == [b'0', b'0']
        assert capture.complete and capture.branches == () and branch_path.read_text() == ''
    else:
        assert result.returncode == 0
        assert result.stdout.splitlines() == [str(int(expected == 1)).encode()] * 2
        assert capture.complete and capture.branches == (expected, expected)
        assert all(frame.id == identity and frame.iteration == iteration for frame in capture.records)


def test_guest_binary_selector_reloads_new_iteration(brgc_abi, tmp_path):
    binary, _ = brgc_abi
    with (tmp_path / 'branches').open('wb') as logged:
        result = run(binary, '7', '1', '5', '16', '4750450101', '1',
                     env={'PATCH_ID': '0', 'PATCH_FD': str(logged.fileno())}, fds=(logged.fileno(),))
    assert result.returncode == 0 and result.stdout.splitlines() == [b'1', b'0']
    assert (tmp_path / 'branches').read_text().splitlines() == [
        '[patch] [id 7] [br 1] [v 1]', '[patch] [id 7] [br 0] [v 2]']


def test_decision_only_skips_unvisited_plan_providers(brgc_abi):
    binary, plan = brgc_abi
    expression = 'true || freed(mem[0])' if plan.freed_mask else 'true'
    descriptor = compile_patch(statement(expression), plan)
    result = run(binary, '7', '1', str(len(descriptor)), '16', descriptor.hex(), '2',
                 env={'PATCH_ID': '0'})
    assert result.returncode == 0 and result.stdout.splitlines() == [b'1', b'1'], result.stderr


@pytest.fixture(scope='module', params=['byte', 'copy'])
def e9_binary(request, tmp_path_factory):
    if not all(shutil.which(os.environ.get(k, '')) for k in ('E9TOOL', 'E9COMPILE')):
        pytest.skip('real GPE rewrite requires explicit E9TOOL and E9COMPILE')
    work = tmp_path_factory.mktemp('gpe-e9')
    direct = request.param == 'byte'
    original = work / 'guest.orig'
    image = ['-no-pie', '-fno-pie'] if direct else ['-pie', '-fPIE']
    build(['cc', '-O0', '-fno-builtin', *image, ROOT / 'tests/fixtures/general_patch.c',
           '-o', original], work)
    symbols = {fields[2]: int(fields[0], 16) for row in build(['nm', str(original)], work).stdout.decode().splitlines()
               if len(fields := row.split()) == 3}
    if direct:
        site, target = 'use_byte', 'byte_error'
        plan, expr = Plan(memory_count=1, freed_mask=1), 'freed(mem[0])'
        action = 'dest_mem(state,&mem[0],mem[0].size,mem[0].access)'
    else:
        site, target = 'copy_site', 'copy_error'
        plan = Plan(ranges=(('rsi', 'rdx'), ('rdi', 'rdx')))
        expr = 'freed_range(rsi,rdx) || freed_range(rdi,rdx)'
        action = 'dest(state)'
    prepare_observation_plan(work, original, symbols[site])
    (work / 'br_general_plan.inc').write_text(render_plan(statement(expr), plan))
    build([paths.e9compile(), PLUGIN, '-I' + str(work), '-DGPE_FREE_ALIGNMENT=16',
           '-DTAOSC_DEST=' + hex(symbols[target])], work)
    assert b'R_X86_64_' not in build(['readelf', '-r', work / 'br_general_patch'], work).stdout
    artifact = work / 'guest.patched'
    cmd = [paths.e9tool(), '-100', '-O0']
    for name, hook in [('allocation_entry', 'cwe805_alloc_entry(addr,0,rdi,rsi,rsp)'),
                       ('allocation_return', 'cwe805_alloc_leave(0,addr,rax,rsp)'),
                       ('release', 'cwe805_alloc_entry(addr,3,rdi,rsi,rsp)'), (site, action)]:
        hook += '@br_general_patch'
        cmd += ['-M', 'addr=' + hex(symbols[name]), '-P', f'if {hook} goto' if name == site else hook]
    build([*cmd, '-o', artifact, original], work)
    return original, artifact, ('b',) if direct else ('s', 'd')


def test_real_gpe_activation_and_capture(e9_binary, tmp_path):
    _, artifact, modes = e9_binary
    header = struct.Struct('<4sI4Q4I64s64s')
    for mode in modes:
        for suffix, expected, branch in [('l', 7, 0), ('f', 42, 1)]:
            with (tmp_path / 'log').open('wb') as log, (tmp_path / 'hits').open('wb') as hits:
                result = run(artifact, mode+suffix, env={'PATCH_FD': str(log.fileno()),
                             'PATCH_CACHED_FD': str(hits.fileno())}, fds=(log.fileno(), hits.fileno()))
            assert result.returncode == expected, (mode, result.stderr)
            assert (tmp_path / 'log').read_text() == f'[patch] [id 1] [br {branch}] [v 0]\n'
            data = (tmp_path / 'hits').read_bytes()
            magic, frame_size, *_ = header.unpack_from(data)
            assert magic == b'GPH\x01'
            record = data[header.size:]
            assert len(record) == 24 + frame_size
            assert struct.unpack_from('<6I', record) == (len(record), 1, 0, branch, 0, 0)
            # The two copy queries are independent even if the first short-circuits.
            facts = record[24 + 16*8 + 24 + 8 + 1 + 2]
            assert facts == (branch << (2 if mode == 'd' else 0))


def test_real_reference_uaf_and_patched_qasan(e9_binary):
    original, artifact, modes = e9_binary
    engine = Path(paths.QASAN_QEMU_BIN)
    if not engine.is_file() or not paths.qasan_library(engine).is_file():
        pytest.skip('built QASAN QEMU and libqasan required')
    env = {'AFL_PATH': str(paths.qasan_library_dir(engine)), 'AFL_USE_QASAN': '1'}
    for mode in modes:
        reference = run(engine, '-singlestep', str(original), mode+'f', env=env)
        assert b'ERROR: QEMU-AddressSanitizer: heap-use-after-free' in reference.stderr, reference.stderr
        for suffix, expected in [('l', 7), ('f', 42)]:
            result = run(engine, '-singlestep', str(artifact), mode+suffix, env=env)
            assert result.returncode == expected, (mode, result.stderr)
            assert b'ERROR: QEMU-AddressSanitizer:' not in result.stderr
