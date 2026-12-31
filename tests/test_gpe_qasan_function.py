"""Native QASAN control/query ABI only: no poisoned guest accesses."""
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from binradar import gpe_replay, paths
from binradar.binradar_replay import ReplayServer
from binradar.general_patch import Plan
from binradar.gpe_capture import Binding, plan_digest
from binradar.gpe_generation import Generation
from binradar.native_exec import native_environment


_GUEST = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static uintptr_t action(uintptr_t op, uintptr_t a, uintptr_t n, uintptr_t v)
{
    __asm__ volatile(".byte 0x0f,0x3a,0xf2" : "+a"(op)
                     : "D"(a), "S"(n), "d"(v) : "memory");
    return op;
}
static long query(uintptr_t op, uintptr_t a, uintptr_t n)
{
    return syscall(0xa2a5, op, a, n);
}
#define REQUIRE(x) do { if (!(x)) return __LINE__; } while (0)

int main(int argc, char **argv)
{
    const uintptr_t base = 0x10000000;
    REQUIRE(query(1, 0, 0) == 1);
    REQUIRE(query(0, UINTPTR_MAX, 0) == 0);
    REQUIRE(query(0, UINTPTR_MAX, 1) == 3);
    REQUIRE(query(0, UINTPTR_MAX, 2) == 2);
    REQUIRE(query(99, base, 8) == 3);
    if (argv[1][0] == 'd') {
        REQUIRE(query(0, base, 8) == 3);
        errno = 0;
        REQUIRE(syscall(0xa2a4, 5, base, 8, 0) == -1 && errno == ENOSYS);
        return 0;
    }
    REQUIRE(query(2, 0, 0) == 1);
    if (argv[1][0] == 'm' || argv[1][0] == 'w') {
        /* Engine enabled but preload absent or inconsistent with its binding. */
        REQUIRE(query(0, base, 1) == 3);
        return 0;
    }
    if (argv[1][0] == 'l') {
        volatile unsigned char *p = malloc(13);
        REQUIRE(p != NULL);
        uintptr_t saved = (uintptr_t)p;
        REQUIRE(query(0, saved, 13) == 0);
        REQUIRE(query(0, saved - 8, 8) == 0); /* redzone is not freed */
        p[0] = 27; p[12] = 39;
        REQUIRE(p[0] + p[12] == 66);
        action(0, saved, 13, 0);
        action(1, saved, 13, 0);
        free((void *)p);
        REQUIRE(query(0, saved, 13) == 1);
        REQUIRE(query(0, saved - 8, 8) == 0);
        return 0;
    }
    REQUIRE(query(0, base, 32) == 0);
    REQUIRE(query(0, (UINT64_C(1) << 47) - 1, 2) == 3);
    REQUIRE(action(5, UINTPTR_MAX, 0, 0) == 0);
    REQUIRE(action(6, base, base + 32, 0) == 0);
    REQUIRE(action(5, base, 32, 0) == 0);
    /* No ModRM: the next instruction starts with REX.W+B (49). */
    uintptr_t op = 5;
    register uintptr_t sentinel __asm__("r8");
    __asm__ volatile(".byte 0x0f,0x3a,0xf2; movabs $0x123456789abcdef0, %%r8"
                     : "+a"(op), "=r"(sentinel)
                     : "D"(base), "S"((uintptr_t)32), "d"((uintptr_t)0) : "memory");
    REQUIRE(op == 0 && sentinel == UINT64_C(0x123456789abcdef0));
    REQUIRE(syscall(0xa2a4, 2, base, 8, 0xfa) == 0);
    REQUIRE(action(5, base, 1, 0) == 1);
    REQUIRE(query(0, base, 8) == 0);
    REQUIRE(action(3, base + 8, 8, 0) == 0);
    REQUIRE(action(5, base + 8, 1, 0) == 1);
    REQUIRE(query(0, base + 8, 8) == 0);
    REQUIRE(action(4, base, 32, 0) == 0);
    /* Partial head: leading three bytes remain clear, tail is poisoned. */
    REQUIRE(action(2, base + 3, 5, 0xfa) == 0);
    REQUIRE(action(5, base, 3, 0) == 0);
    REQUIRE(action(5, base + 2, 2, 0) == 1);
    REQUIRE(query(0, base, 8) == 0);
    REQUIRE(action(4, base, 32, 0) == 0);
    REQUIRE(action(9, 0, 0, 0) == 0);
    REQUIRE(action(10, 1, 0, 0) == 1);
    REQUIRE(action(8, 0, 0, 0) == 0);
    REQUIRE(action(10, 0, 0, 0) == 0);
    /* Explicit requests work independently of automatic-disable state. */
    REQUIRE(action(9, 0, 0, 0) == 0);
    REQUIRE(action(0, base, 32, 0) == 0);
    REQUIRE(action(1, base, 32, 0) == 0);
    REQUIRE(action(8, 0, 0, 0) == 0);
    /* Disjoint and reused zero-size records must retain exact-base metadata. */
    REQUIRE(action(6, base + 64, base + 64, 0) == 0);
    REQUIRE(action(7, base + 64, 0, 0) == 0);
    REQUIRE(action(6, base + 64, base + 64, 0) == 0);
    REQUIRE(action(7, base + 64, 0, 0) == 0);
    REQUIRE(action(7, base, 0, 0) == 0);
    REQUIRE(action(2, base, 32, 0xfd) == 0);
    REQUIRE(query(0, base - 1, 2) == 1);
    REQUIRE(query(0, base + 31, 1) == 1);
    REQUIRE(query(0, base + 32, 1) == 0);
    REQUIRE(action(4, base, 32, 0) == 0);
    /* Parent and child inherit the exact snapshot but own later shadow. */
    pid_t child = fork();
    REQUIRE(child >= 0);
    if (!child) {
        if (action(2, base, 8, 0xfd) || query(0, base, 1) != 1) _exit(2);
        _exit(0);
    }
    int status;
    REQUIRE(waitpid(child, &status, 0) == child);
    REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    REQUIRE(query(0, base, 32) == 0);
    return 0;
}
'''


@pytest.fixture(scope='module')
def qasan_guest(tmp_path_factory):
    if not shutil.which('cc') or not os.access(paths.TRACER_BIN, os.X_OK):
        pytest.skip('requires cc and the rebuilt native tracer')
    work = tmp_path_factory.mktemp('qasan-function')
    source, guest = work / 'control.c', work / 'control'
    source.write_text(_GUEST)
    built = subprocess.run(['cc', '-O2', '-fno-builtin', '-no-pie', str(source), '-o', str(guest)],
                           capture_output=True, text=True, timeout=20)
    assert built.returncode == 0, built.stderr
    return guest


@pytest.mark.parametrize('mode', ['disabled', 'missing', 'wrong-digest', 'control', 'library'])
def test_native_qasan_control_and_queries(qasan_guest, tmp_path, mode):
    env = native_environment()
    env.update(NO_EXTERNAL_SOLVER='1', BINRADAR_FORKSERVER_ENABLE='0',
               BINRADAR_MEMCHECK_ENABLE='1', BINRADAR_MEMCHECK_POLICY='coverage-v9')
    args = [paths.TRACER_BIN]
    if mode != 'disabled':
        env['BINRADAR_GPE_QASAN'] = '1'
    if mode == 'wrong-digest':
        env['BINRADAR_GPE_QASAN_LIBRARY_SHA256'] = '0' * 64
    if mode in ('control', 'library', 'wrong-digest'):
        library = paths.qasan_library().resolve()
        if not library.is_file():
            pytest.skip('requires the matching libqasan.so')
        args += ['-E', f'LD_PRELOAD={library}']
    result = subprocess.run([*args, str(qasan_guest), mode], env=env, cwd=tmp_path,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert '[pending-finding]' not in result.stderr
    assert '[finding-stop]' not in result.stderr


def test_concrete_engine_without_runtime_has_no_freed_facts(qasan_guest, tmp_path):
    if not os.access(paths.QASAN_QEMU_BIN, os.X_OK):
        pytest.skip('requires rebuilt concrete engine')
    # A valid DSO can load without installing the sanitizer hooks. File presence
    # and absence of loader warnings must not authorize a clear shadow result.
    library = tmp_path / 'libqasan.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-x', 'c', '-', '-o', library],
                   input=b'int ordinary_library;\n', check=True, timeout=15)
    env = native_environment()
    env.update(AFL_PATH=str(tmp_path), BINRADAR_GPE_QASAN='1')
    result = subprocess.run([paths.QASAN_QEMU_BIN, '--asan', 'host', qasan_guest, 'missing'],
                            cwd=tmp_path, env=env, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert b'[exit] [result ok]' in result.stderr
    assert b'[qasan-runtime]' not in result.stderr


def _generation(tmp_path, provider=3):
    plan = Plan(memory_count=1, freed_mask=1)
    binding = Binding(plan, 0x1000, 0, plan_digest(plan), '0' * 64, 'a' * 64,
                      provider=provider)
    return Generation('b' * 64, tmp_path / 'unused.brgpatched', plan, 0, binding)


@pytest.mark.parametrize('state', ['missing', 'changed', 'unbound'])
def test_function_rejects_unavailable_bound_runtime(tmp_path, monkeypatch, state):
    library = tmp_path / 'libqasan.so'
    if state != 'missing':
        library.write_bytes(b'local runtime identity')
    monkeypatch.setattr(paths, 'qasan_library', lambda: library)
    generation = replace(_generation(tmp_path), manifest={
        'qasan_system': {} if state == 'unbound' else {'runtime': '0' * 64}})
    with pytest.raises(ValueError, match='runtime missing or changed'):
        gpe_replay._qasan_environment(generation)


def test_function_preload_is_guest_only_and_old_provider_stays_disabled(tmp_path, monkeypatch):
    library = tmp_path / 'libqasan.so'
    library.write_bytes(b'local runtime identity')
    digest = hashlib.sha256(library.read_bytes()).hexdigest()
    monkeypatch.setattr(paths, 'qasan_library', lambda: library)
    generation = replace(_generation(tmp_path), manifest={'qasan_system': {'runtime': digest}})
    env = gpe_replay._qasan_environment(generation)
    assert env == {'BINRADAR_GPE_QASAN': '1', 'BINRADAR_GPE_QASAN_LIBRARY_SHA256': digest,
                   'QEMU_SET_ENV': f'LD_PRELOAD={library}'}
    assert gpe_replay._qasan_environment(_generation(tmp_path, provider=0)) == {}


@pytest.mark.parametrize('changed', ['flag', 'library', 'preload', 'binary'])
def test_native_execution_identity_binds_qasan_policy(tmp_path, changed):
    generation = _generation(tmp_path)
    binary = tmp_path / 'native-tracer'
    binary.write_bytes(b'local native tracer v1')
    service = ReplayServer(str(tmp_path), 'GPE/1', gpe_generation=generation)
    env = {'BINRADAR_GPE_QASAN': '1', 'BINRADAR_GPE_QASAN_LIBRARY_SHA256': 'a' * 64,
           'QEMU_SET_ENV': 'LD_PRELOAD=/local/libqasan.so'}
    tracer = SimpleNamespace(gpe_generation=generation, gpe_mode=True, env=env,
                             command=[str(binary)])
    service.attach_tracer(tracer)
    before = service.execution_sha256
    if changed == 'flag':
        env.pop('BINRADAR_GPE_QASAN')
    elif changed == 'library':
        env['BINRADAR_GPE_QASAN_LIBRARY_SHA256'] = 'c' * 64
    elif changed == 'preload':
        env['QEMU_SET_ENV'] = 'LD_PRELOAD=/different/libqasan.so'
    else:
        binary.write_bytes(b'local native tracer version 2')
    service.attach_tracer(tracer)
    assert service.execution_sha256 != before


def test_disabled_profile_keeps_existing_execution_identity(tmp_path):
    import json
    generation = _generation(tmp_path, provider=0)
    binary = tmp_path / 'native-tracer'
    binary.write_bytes(b'local native tracer')
    service = ReplayServer(str(tmp_path), 'GPE/1', gpe_generation=generation)
    tracer = SimpleNamespace(gpe_generation=generation, gpe_mode=True,
        env={'BINRADAR_GPE_QASAN_LIBRARY_SHA256': 'c' * 64}, command=[str(binary)])
    service.attach_tracer(tracer)
    expected = {'generation_id': generation.generation_id,
                'tracer_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                'model_sha256': None, 'strict_audit': False, 'replay_timeout': None,
                'child_timeout': None, 'invocation': tracer.command,
                'resident_id': service.resident_id}
    assert service.execution_sha256 == hashlib.sha256(json.dumps(
        expected, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
