"""Permission facts query mapped regions as integers; no invalid guest accesses."""
import os
from pathlib import Path
import subprocess

import pytest

from binradar import gpe_mapping as mapping, paths
from binradar.general_patch import Plan, compile_patch, render_plan
from binradar.gpe_capture import (
    Binding, decode_program, encode_binding, encode_manifest, evaluate_program, plan_digest, read_capture,
)
from binradar.gpe_generation import Generation, Inputs
from binradar.observation_plan import prepare_observation_plan

ROOT = Path(__file__).resolve().parents[1]


def _generation(tmp_path, *, provider=True, available=True):
    engine = tmp_path / 'engine'
    engine.write_bytes(b'bound local engine')
    plan = Plan(memory_count=1, denied_mask=1)
    providers = ({'permissions': mapping.CAPABILITY, 'permissions_binding': {
        'capability': mapping.CAPABILITY, 'peers': {'tracer': {
            'available': available, 'sha256': mapping.cached_sha256(engine)}}}} if provider else {})
    return Generation('a' * 64, tmp_path / 'artifact', plan, 0,
                      manifest={'providers': providers}), engine


@pytest.mark.parametrize('provider,available', [(False, True), (True, False)])
def test_old_and_mixed_permission_peers_remain_explicit_gaps(tmp_path, provider, available):
    generation, engine = _generation(tmp_path, provider=provider, available=available)
    with pytest.raises(ValueError, match='mapping provider unavailable'):
        mapping.admit_mapping_peer(generation, engine, 'tracer')
    scalar = Generation('b' * 64, tmp_path / 'scalar-artifact', Plan(), 0,
                        manifest={'providers': {}})
    mapping.admit_mapping_peer(scalar, tmp_path / 'missing-engine', 'tracer')


def test_permission_admission_pins_actual_engine_and_abi(tmp_path):
    generation, engine = _generation(tmp_path)
    mapping.admit_mapping_peer(generation, engine, 'tracer')
    with pytest.raises(ValueError, match='mapping provider unavailable'):
        mapping.admit_mapping_peer(generation, engine, 'qasan')
    engine.write_bytes(b'changed local engine')
    with pytest.raises(ValueError, match='mapping provider unavailable'):
        mapping.admit_mapping_peer(generation, engine, 'tracer')


def test_old_engine_cannot_claim_capability_by_successful_exit(tmp_path, monkeypatch):
    mapping._capability.cache_clear()
    monkeypatch.setattr(mapping.subprocess, 'run', lambda *args, **kwargs:
                        subprocess.CompletedProcess(args[0], 0, b'qemu version old\n', b''))
    assert not mapping._capability(str(tmp_path / 'old'), 'f' * 64)
    mapping._capability.cache_clear()


def test_execution_identity_rejects_scheduling_and_copies_input():
    policy = {'format': 'gpe-execution-policy-v1', 'case_timeout': 180,
              'memory_mb': 12288, 'mount_namespace': True,
              'capture_max_bytes': 67108864, 'lifetime_source': 'plt'}
    inputs = Inputs(registers_only=True, execution_policy=policy)
    policy['case_timeout'] = 1
    assert inputs.execution_policy['case_timeout'] == 180
    with pytest.raises(ValueError):
        Inputs(execution_policy={**policy, 'planner_timeout': 1800})


@pytest.fixture(scope='module')
def mapping_guest(tmp_path_factory):
    work = tmp_path_factory.mktemp('benign-mapping-query')
    plan = Plan(memory_count=1, denied_mask=1)
    descriptor = compile_patch('if (access_denied(mem[0])) goto error_handling;', plan)
    (work / 'br_general_plan.inc').write_text(render_plan('if (false) goto error_handling;', plan))
    prepare_observation_plan(work, work / 'unused.orig', 0x1000)
    source = work / 'guest.c'
    source.write_text(r'''#define TAOSC_DEST 0x1120
#define GPE_SELECTABLE
#define GPE_BRGC
#include "br_general_patch.c"
static long query(uint64_t op, uint64_t a, uint64_t n, uint64_t mode) {
    long result;
    register uint64_t access __asm__("r10") = mode;
    __asm__ volatile("syscall" : "=a"(result)
        : "a"(0xa2a6ul), "D"(op), "S"(a), "d"(n), "r"(access)
        : "rcx", "r11", "memory");
    return result;
}
static void hit(uint64_t address, uint64_t bytes, unsigned access) {
    struct STATE state = {.rip=0x1000};
    printf("%u", dest_mem(&state, (void *)(uintptr_t)address, bytes, access | 0x80) != NULL);
}
int main(int argc, char **argv, char **envp) {
    init(argc, (const char *const *)argv, envp);
    if (argc > 1 && argv[1][0] == 'e') {
        hit(UINT64_MAX, 0, 3);
        hit(UINT64_MAX, 1, 0);
        hit(UINT64_MAX, 1, 1);
        puts("");
        return 0;
    }
    if (argc > 1 && argv[1][0] == 'r') {
        uint64_t code = (uintptr_t)main;
        /* Integer metadata queries only; never access these rejected ranges. */
        printf("%ld%ld%ld%ld%ld\n", query(0, code, 1, 1),
            query(0, code | (UINT64_C(1) << 47), 1, 1),
            query(0, code | UINT64_C(0xffff800000000000), 1, 1),
            query(0, (UINT64_C(1) << 47) - 1, 2, 1),
            query(0, UINT64_MAX - 1, 2, 1));
        return 0;
    }
    if (argc > 1) {
        printf("%ld%ld%ld%ld%ld%ld\n", query(1, 0, 0, 0), query(2, 0, 0, 0),
            query(0, 0, 1, 4), query(0, UINT64_MAX, 0, 3),
            query(0, UINT64_MAX, 1, 0), query(0, UINT64_MAX, 1, 1));
        return 0;
    }
    size_t page = 4096;
    void *region = mmap(NULL, 4 * page, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) return 10;
    uint64_t base = (uintptr_t)region;
    if (mprotect((char *)region + page, page, PROT_READ)) return 11;
    hit(base + page - 1, 2, 1); /* adjacent compatible reads */
    hit(base + page - 1, 2, 3); /* all requested permissions */
    hit(base + page, page, 1);
    hit(base + page, page, 2);
    if (mprotect((char *)region + page, page, PROT_WRITE)) return 12;
    hit(base + page, page, 2); /* WRITE does not demand READ */
    hit(base + page, page, 1);
    if (mprotect((char *)region + page, page, PROT_READ | PROT_WRITE)) return 13;
    hit(base + page - 1, 2, 3); /* no stale permission answer */
    if (mprotect((char *)region + 2 * page, page, PROT_NONE)) return 14;
    hit(base + 2 * page, 1, 1);
    if (mprotect((char *)region + 2 * page, page, PROT_READ)) return 15;
    if (munmap((char *)region + page, page)) return 16;
    hit(base + page - 1, page + 2, 1); /* gap before later mapping */
    hit(base + page, 0, 3); /* empty never queries absent bytes */
    hit(UINT64_MAX, 0, 3);
    hit(UINT64_MAX, 1, 1); /* exclusive end is unrepresentable */
    hit(UINT64_MAX - 1, 1, 1); /* representable, unmapped */
    hit(base, 1, 0); /* no requested permission */
    hit(base, 1, 3);
    puts("");
    return 0;
}
''')
    binary = work / 'guest'
    command = ['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
               '-Wno-unused-function', '-Wno-unused-parameter', '-Wno-implicit-fallthrough',
               '-Wno-missing-field-initializers', '-I' + str(work),
               '-I' + str(ROOT / 'resources/patches'),
               '-I' + str(ROOT / 'utils/e9patch/examples'), str(source), '-o', str(binary)]
    result = subprocess.run(command, capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr
    return binary, descriptor, Binding(plan, 0x1000, 0x1120, plan_digest(plan), '0' * 64, '0' * 64)


EXPECTED = (0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 0)


def _run(mapping_guest, tmp_path, engine, *, descriptor=None, extra=None, argv=(), selected=7):
    binary, original, binding = mapping_guest
    command = ([str(binary)] if engine == 'native' else
               [str(paths.QASAN_QEMU_BIN if engine == 'qasan' else paths.TRACER_BIN), str(binary)])
    capture_path = tmp_path / 'capture.brgc'
    branches = tmp_path / 'branches.log'
    with capture_path.open('wb') as captured, branches.open('wb') as logged:
        env = {'PATH': os.defpath, 'PATCH_ID': str(selected), 'TAOSC_PRED': (descriptor or original).hex(),
               'PATCH_FD': str(logged.fileno()), 'PATCH_CACHED_FD': str(captured.fileno()),
               **({'BINRADAR_GPE_MAPPING_PROVIDER': 'guest-v1'} if engine != 'native' else {}),
               **(extra or {})}
        result = subprocess.run([*command, *argv], env=env, capture_output=True, timeout=10,
                                pass_fds=(captured.fileno(), logged.fileno()))
    return result, read_capture(capture_path.read_bytes(), binding, selected, 0), branches.read_text()


@pytest.mark.parametrize('engine', ['native', 'tracer', 'qasan'])
def test_current_permission_vectors_agree_with_runtime_and_frozen_replay(mapping_guest, tmp_path, engine):
    result, capture, _ = _run(mapping_guest, tmp_path, engine)
    assert result.returncode == 0, result.stderr
    assert result.stdout == (''.join(map(str, EXPECTED)) + '\n').encode()
    assert capture.complete and capture.branches == EXPECTED
    assert tuple(frame.denied for frame in capture.records) == EXPECTED
    program = decode_program(mapping_guest[1], mapping_guest[2].plan)
    assert tuple(evaluate_program(program, frame) for frame in capture.records) == EXPECTED


@pytest.mark.parametrize('engine', ['tracer', 'qasan'])
def test_neutral_mapping_capture_predicts_divergence_but_actual_execution_wins(mapping_guest, tmp_path, engine):
    neutral = compile_patch('if (false) goto error_handling;', mapping_guest[2].plan)
    result, capture, _ = _run(mapping_guest, tmp_path, engine, descriptor=neutral)
    assert result.returncode == 0 and capture.complete
    assert capture.branches == (0,) * len(EXPECTED)
    candidate = decode_program(mapping_guest[1], mapping_guest[2].plan)
    assert tuple(evaluate_program(candidate, frame) for frame in capture.records) == EXPECTED
    actual, executed, _ = _run(mapping_guest, tmp_path, engine)
    assert actual.returncode == 0 and executed.branches == EXPECTED


@pytest.mark.parametrize('provider', ['unsupported', 'guest-v1'])
def test_unknown_mapping_provider_is_unavailable_not_denied(mapping_guest, tmp_path, provider):
    result, capture, branches = _run(mapping_guest, tmp_path, 'native',
                                     extra={'BINRADAR_GPE_MAPPING_PROVIDER': provider})
    assert result.returncode == 125 and not capture.complete
    assert 'required input unavailable' in branches


@pytest.mark.parametrize('offset,complete', [(-1, False), (0, True), (1, True)])
def test_brgc_record_byte_budget_boundary(mapping_guest, tmp_path, offset, complete):
    record_bytes = 24 + mapping_guest[2].frame_size
    budget = len(EXPECTED) * record_bytes + offset
    result, capture, _ = _run(mapping_guest, tmp_path, 'native',
                              extra={'BRCACHE_MAX_BYTES': str(budget)})
    assert result.returncode == 0
    assert capture.complete is complete
    assert capture.branches == EXPECTED[:len(EXPECTED) if complete else -1]


def test_hit_exhaustion_never_certifies_neutral_prefix(mapping_guest, tmp_path):
    neutral = compile_patch('if (false) goto error_handling;', mapping_guest[2].plan)
    result, capture, _ = _run(mapping_guest, tmp_path, 'native', descriptor=neutral,
                              extra={'BRCACHE_MAX_HITS': '2'})
    assert result.returncode == 0
    assert capture.branches == (0, 0) and not capture.complete


@pytest.mark.parametrize('engine', ['tracer', 'qasan'])
def test_mapping_query_version_empty_overflow_and_unavailable(mapping_guest, tmp_path, engine):
    result, capture, _ = _run(mapping_guest, tmp_path, engine, argv=('query-only',))
    assert result.returncode == 0, result.stderr
    assert result.stdout == b'133001\n'
    assert capture.complete and capture.branches == ()


@pytest.mark.parametrize('engine', ['tracer', 'qasan'])
def test_mapping_query_rejects_ranges_outside_guest_address_space(mapping_guest, tmp_path, engine):
    result, capture, _ = _run(mapping_guest, tmp_path, engine, argv=('range-only',))
    assert result.returncode == 0, result.stderr
    assert result.stdout == b'01111\n'
    assert capture.complete and capture.branches == ()


def test_execution_identity_cannot_claim_a_different_lifetime_provider():
    policy = {'format': 'gpe-execution-policy-v1', 'case_timeout': 60,
              'memory_mb': 6144, 'mount_namespace': False,
              'capture_max_bytes': 8388608, 'lifetime_source': 'plt'}
    with pytest.raises(ValueError, match='lifetime source differs'):
        Inputs(lifetime=True, lifetime_source='qasan', execution_policy=policy)


def test_empty_and_wrapped_ranges_do_not_need_a_provider(mapping_guest, tmp_path):
    result, capture, _ = _run(mapping_guest, tmp_path, 'native', argv=('empty-and-wrapped',),
                              extra={'BINRADAR_GPE_MAPPING_PROVIDER': 'guest-v1'})
    assert result.returncode == 0, result.stderr
    assert result.stdout == b'001\n'
    assert capture.complete and capture.branches == (0, 0, 1)
    assert tuple(frame.denied for frame in capture.records) == (0, 0, 1)


def test_minimum_capture_budget_is_a_gap_not_a_complete_neutral_trace(mapping_guest, tmp_path):
    neutral = compile_patch('if (false) goto error_handling;', mapping_guest[2].plan)
    result, capture, _ = _run(mapping_guest, tmp_path, 'native', descriptor=neutral,
                              extra={'BRCACHE_MAX_BYTES': '1'})
    assert result.returncode == 0
    assert result.stdout == b'0' * len(EXPECTED) + b'\n'
    assert not capture.complete and capture.records == ()


@pytest.mark.parametrize('engine', ['tracer', 'qasan'])
def test_engine_mapping_vectors_authenticate_native_frozen_replay_and_divergence(
        mapping_guest, tmp_path, engine):
    harness = ROOT / 'tracer/tests/osprey/work/gpe_capture'
    if not harness.is_file():
        pytest.skip('build benign native harness: make -C tracer/tests/osprey gpe-capture')
    result, capture, _ = _run(mapping_guest, tmp_path, engine, selected=1)
    assert result.returncode == 0 and capture.complete, result.stderr
    _, descriptor, binding = mapping_guest
    manifest = tmp_path / 'runtime.brgm'
    manifest.write_bytes(encode_manifest(binding))
    replay_dir = tmp_path / 'replay'
    replay_dir.mkdir()
    branches = ''.join(map(str, EXPECTED))
    env = {'PATH': os.defpath, 'BINRADAR_GPE_ENABLE': '1',
           'BINRADAR_GPE_BINDING': encode_binding(binding).hex(),
           'BINRADAR_REPLAY_DIR': str(replay_dir)}
    native = subprocess.run([str(harness), str(manifest), str(tmp_path / 'capture.brgc'),
        descriptor.hex(), '1', '0', branches], env=env,
        capture_output=True, text=True, timeout=5)
    assert native.returncode == 0, native.stderr
    assert native.stdout.splitlines() == [branches]

    neutral = compile_patch('if (false) goto error_handling;', binding.plan)
    result, capture, _ = _run(mapping_guest, tmp_path, engine, descriptor=neutral, selected=0)
    assert result.returncode == 0 and capture.complete, result.stderr
    branches = '0' * len(EXPECTED)
    assert capture.branches == (0,) * len(EXPECTED)
    # Standalone captures have iteration zero and are not retained mutations.
    # Compare their real frozen frames without inventing a mutation identity.
    native = subprocess.run([str(harness), str(manifest), str(tmp_path / 'capture.brgc'),
        neutral.hex(), '0', '0', branches, descriptor.hex()],
        env={**env, 'GPE_TEST_COMPARE_CAPTURE': str(tmp_path / 'capture.brgc')},
        capture_output=True, text=True, timeout=5)
    assert native.returncode == 0, native.stderr
    lines = native.stdout.splitlines()
    assert lines[0] == branches
    assert lines[1].split()[0] == 'match=0'
