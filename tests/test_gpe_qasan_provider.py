"""Freed-shadow provider checks use integer queries, never freed-memory accesses."""
from dataclasses import replace
import os
from pathlib import Path
import subprocess

import pytest

from binradar import gpe_generation as generation, paths
from binradar.general_patch import Plan, compile_patch, render_plan
from binradar.gpe_capture import Binding, decode_binding, decode_manifest, encode_binding, encode_manifest, plan_digest, read_capture
from binradar.gpe_site import Site
from binradar.observation_plan import prepare_observation_plan, zero_observation_binding

ROOT = Path(__file__).resolve().parents[1]


def test_qasan_lifetime_does_not_depend_on_main_plt_routes(tmp_path, monkeypatch):
    site = Site(b'\x8b\x07', (), 1, None, (), 'mov', memory_widths=(4,), memory_access=(1,))
    inputs = generation.Inputs(lifetime=True, lifetime_source='qasan')
    def unneeded(*args, **kwargs):
        raise AssertionError('QASAN lifetime must not require a main-image allocator route')
    monkeypatch.setattr(generation.observations, '_allocator_routes', unneeded)
    plan, spec, defines, providers = generation._instrument(
        tmp_path, tmp_path / 'unused', 0x1000, inputs.resolve(site, []), inputs,
        generation.observations.ObservationLayout())
    assert plan.freed_mask == 1 and plan.heap_mask == 0
    compile_patch('if (freed(mem[0])) goto error_handling;', plan)
    assert providers['lifetime'] == 'qasan-heap-freed-shadow-v1'
    assert providers['allocator'] is None
    assert len(spec.entries) == 1
    assert '-DGPE_LIFETIME_QASAN=1' in defines
    bound = generation._capture_binding(plan, 0x1000, 0, zero_observation_binding(), providers, 'a' * 64)
    assert bound.provider == 3
    assert not any((bound.alignment, bound.lifetime_capacity, bound.quarantine_bytes, bound.quarantine_slots))
    assert decode_binding(encode_binding(bound), plan) == bound
    assert decode_manifest(encode_manifest(bound))['binding'] == bound


@pytest.mark.parametrize('heap', ['plt', 'ring'])
@pytest.mark.parametrize('wrapper', [False, True])
def test_missing_heap_route_does_not_erase_qasan_lifetime(tmp_path, monkeypatch, heap, wrapper):
    site = (Site(b'\xe8\x00\x00\x00\x00', (), 0, 'memset', (('rdi', 'rdx'),), 'call')
            if wrapper else Site(b'\x8b\x07', (), 1, None, (), 'mov',
                                 memory_widths=(4,), memory_access=(1,)))
    inputs = generation.Inputs(lifetime=True, lifetime_source='qasan', heap=heap, projection=True)
    monkeypatch.setattr(generation.observations, '_allocator_routes', lambda *a, **kw: ([], []))
    monkeypatch.setattr(generation, 'libc_plt_symbols', lambda *a: {})
    monkeypatch.setattr(generation, 'parse_allocator_trace', lambda *a: None)
    plan, spec, defines, providers = generation._instrument(
        tmp_path, tmp_path / 'unused', 0x1000, inputs.resolve(site, []), inputs,
        generation.observations.ObservationLayout())
    assert plan.freed_mask == int(not wrapper) and plan.ranges == site.ranges
    assert not plan.heap_mask and not plan.projection
    assert providers['allocator'] is None
    assert providers['lifetime'] == 'qasan-heap-freed-shadow-v1'
    assert any(('trace ring' if heap == 'ring' else 'no supported main-libc PLT') in gap
               for gap in providers['capability_gaps'])
    assert len(spec.entries) == 1 and defines == ['-DGPE_LIFETIME_QASAN=1']
    expression = 'freed_range(rdi, rdx)' if wrapper else 'freed(mem[0])'
    assert compile_patch(f'if ({expression}) goto error_handling;', plan)
    for expression in ('heap_oob(mem[0])', 'none(c, true)'):
        with pytest.raises(ValueError):
            compile_patch(f'if ({expression}) goto error_handling;', plan)
    bound = generation._capture_binding(
        plan, 0x1000, 0, zero_observation_binding(), providers, 'a' * 64)
    assert bound.provider == 3
    assert not any((bound.alignment, bound.lifetime_capacity,
                    bound.quarantine_bytes, bound.quarantine_slots))
    assert decode_manifest(encode_manifest(bound))['binding'] == bound


@pytest.mark.parametrize('options', [
    {'lifetime_source': 'qasan'},
    {'lifetime': True, 'lifetime_source': 'unknown'},
    {'lifetime': True, 'lifetime_source': 'qasan', 'quarantine_bytes': 64},
])
def test_shadow_provider_rejects_contradictory_local_policy(options):
    with pytest.raises(ValueError):
        generation.Inputs(**options).resolve(Site(b'\x90', (), 0, None, (), 'nop'), [])


@pytest.mark.parametrize('field', ['alignment', 'lifetime_capacity', 'quarantine_bytes', 'quarantine_slots'])
def test_shadow_binding_cannot_claim_local_allocator_parameters(field):
    plan = Plan(memory_count=1, freed_mask=1)
    bound = Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, '0' * 64, provider=3)
    with pytest.raises(ValueError, match='engine-owned'):
        replace(bound, **{field: 1})
    with pytest.raises(ValueError, match='engine-owned'):
        replace(bound, plan=Plan(), plan_sha256=plan_digest(Plan()))


@pytest.mark.parametrize('heap,qasan', [('plt', True), ('ring', True), ('ring', False)])
def test_mixed_bounds_lifetime_compiles_without_local_ring_lifetime(tmp_path, heap, qasan):
    plan = Plan(memory_count=1, heap_mask=1, freed_mask=1, projection=True,
                ranges=(('rdi', 'rdx'),))
    (tmp_path / 'br_general_plan.inc').write_text(
        render_plan('if (freed(mem[0]) || freed_range(rdi, rdx)) goto error_handling;', plan))
    prepare_observation_plan(tmp_path, tmp_path / 'unused.orig', 0x1000)
    source = tmp_path / 'mixed.c'
    source.write_text('#include "br_general_patch.c"\n')
    defines = ['-DTAOSC_DEST=0x1120', '-DGPE_SELECTABLE', '-DGPE_BRGC']
    if qasan:
        defines.append('-DGPE_LIFETIME_QASAN=1')
    if heap == 'ring':
        defines.extend(('-DGPE_TRACE_RING', '-DBRPATCH_ALLOC_MALLOC'))
    result = subprocess.run(['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
        '-Wno-unused-function', '-Wno-unused-parameter', '-Wno-implicit-fallthrough',
        '-Wno-missing-field-initializers', *defines, '-I' + str(tmp_path),
        '-I' + str(ROOT / 'resources/patches'), '-I' + str(ROOT / 'utils/e9patch/examples'),
        '-c', str(source), '-o', str(tmp_path / 'mixed.o')],
        capture_output=True, check=False, timeout=20)
    if qasan:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0
        assert b'The allocation ring has no free events' in result.stderr


@pytest.fixture(scope='module')
def shadow_guest(tmp_path_factory):
    work = tmp_path_factory.mktemp('gpe-shadow-query')
    plan = Plan(memory_count=1, freed_mask=1)
    descriptor = compile_patch('if (freed(mem[0])) goto error_handling;', plan)
    (work / 'br_general_plan.inc').write_text(render_plan('if (false) goto error_handling;', plan))
    prepare_observation_plan(work, work / 'unused.orig', 0x1000)
    source = work / 'guest.c'
    source.write_text(r'''#define TAOSC_DEST 0x1120
#define GPE_SELECTABLE
#define GPE_BRGC
#define GPE_LIFETIME_QASAN 1
#include "br_general_patch.c"
static long request(uint64_t action, uint64_t a, uint64_t b, uint64_t c) {
    long result;
    register uint64_t fourth __asm__("r10") = c;
    __asm__ volatile("syscall" : "=a"(result)
        : "a"(0xa2a4ul), "D"(action), "S"(a), "d"(b), "r"(fourth)
        : "rcx", "r11", "memory");
    return result;
}
int main(int argc, char **argv, char **envp) {
    static unsigned char storage[64] __attribute__((aligned(16)));
    uint64_t base = (uintptr_t)storage;
    if (argc != 4) return 2;
    int mode = atoi(argv[1]);
    uint64_t offset = strtoul(argv[2], NULL, 0), length = strtoul(argv[3], NULL, 0);
    init(argc, (const char *const *)argv, envp);
    if (mode) {
        if (gpe_qasan_request(1, 0, 0) != 1) return 9;
        request(4, base, sizeof(storage), 0);
        request(2, base + 16, 32, 0xfd);
        if (mode == 2) request(4, base + 24, 8, 0);
        if (mode == 3) request(2, base + 16, 32, 0xfa);
        if (mode == 4) request(2, base + 16, 32, 0xf7);
    }
    struct STATE state = {.rip=0x1000};
    const void *edge = dest_mem(&state, (void *)(uintptr_t)(base + offset), length, 0x81);
    printf("%u\n", edge != NULL);
    return 0;
}
''')
    binary = work / 'guest'
    result = subprocess.run(['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
        '-Wno-unused-function', '-Wno-unused-parameter', '-Wno-implicit-fallthrough',
        '-Wno-missing-field-initializers', '-I' + str(work),
        '-I' + str(ROOT / 'resources/patches'), '-I' + str(ROOT / 'utils/e9patch/examples'),
        str(source), '-o', str(binary)], capture_output=True, check=False, timeout=20)
    assert result.returncode == 0, result.stderr
    bound = Binding(plan, 0x1000, 0x1120, plan_digest(plan), '0' * 64, '0' * 64, provider=3)
    return binary, descriptor, bound


def test_unsupported_native_engine_remains_unavailable_without_plt_fallback(shadow_guest):
    binary, descriptor, _ = shadow_guest
    env = {'PATH': os.defpath, 'PATCH_ID': '1', 'TAOSC_PRED': descriptor.hex()}
    result = subprocess.run([str(binary), '0', '16', '1'], env=env, capture_output=True, check=False, timeout=5)
    assert result.returncode == 125 and b'required input unavailable' in result.stderr
    # Empty access and a short-circuited dependency need no provider query.
    empty = subprocess.run([str(binary), '0', '16', '0'], env=env, capture_output=True, check=False, timeout=5)
    assert empty.returncode == 0 and empty.stdout == b'0\n'
    guarded = compile_patch('if (true || freed(mem[0])) goto error_handling;', Plan(memory_count=1, freed_mask=1))
    result = subprocess.run([str(binary), '0', '16', '1'],
        env={**env, 'TAOSC_PRED': guarded.hex()}, capture_output=True, check=False, timeout=5)
    assert result.returncode == 0 and result.stdout == b'1\n'


@pytest.mark.parametrize('engine', ['concrete', 'function'])
@pytest.mark.parametrize('mode,offset,length,branch', [
    (1, 15, 1, 0), (1, 15, 2, 1), (1, 47, 1, 1), (1, 48, 1, 0),
    (1, 8, 48, 1), (1, 20, 0, 0), (2, 24, 8, 0), (2, 23, 2, 1),
    (2, 31, 2, 1), (3, 16, 32, 0), (4, 16, 32, 0),
])
def test_engine_shadow_capture_matches_freed_only_facts(shadow_guest, tmp_path, engine,
                                                       mode, offset, length, branch):
    binary, descriptor, bound = shadow_guest
    library = paths.qasan_library()
    if engine == 'concrete':
        command = [str(paths.QASAN_QEMU_BIN), str(binary)]
        engine_env = {'AFL_USE_QASAN': '1', 'AFL_PATH': str(library.parent)}
    else:
        command = [str(ROOT / 'tracer/build/x86_64-linux-user/qemu-x86_64'), '-E',
                   'LD_PRELOAD=' + str(library), str(binary)]
        engine_env = {'BINRADAR_GPE_QASAN': '1'}
    capture_path, branch_path = tmp_path / 'capture', tmp_path / 'branches'
    with capture_path.open('wb') as captured, branch_path.open('wb') as logged:
        env = {**os.environ, **engine_env, 'PATCH_ID': '7', 'TAOSC_PRED': descriptor.hex(),
               'PATCH_FD': str(logged.fileno()), 'PATCH_CACHED_FD': str(captured.fileno())}
        result = subprocess.run([*command, str(mode), str(offset), str(length)], env=env,
            pass_fds=(captured.fileno(), logged.fileno()), capture_output=True, check=False, timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout == f'{branch}\n'.encode()
    capture = read_capture(capture_path.read_bytes(), bound, 7, 0)
    assert capture.complete and capture.branches == (branch,)
    assert capture.records[0].life == (branch,)
    assert f'[br {branch}]' in branch_path.read_text()
