"""Harmless installed-tool fixtures exercise stage operations, not repair QA."""
import hashlib
import json
import os
import shutil
import subprocess
import sys

import pytest

from binradar.taosc_adapter import TaoscError, _e9_json, measure_stack, read_stack_size, stage


_HELPERS = r'''
set -euo pipefail
save_exit_code_qasan() {
  printf 'qasan:%s:%s\n' "$1" "$2" >> "$wd/events"
  case "${MODE:-}" in
    refresh-error) return 7;;
    refresh-timeout) sleep 60;;
  esac
  exit_code=${REFRESH_STATUS:-139}
  printf 'allocated by thread\n    #0 0x20 in __libqasan_malloc\n'
  printf '    #1 0x30 in fixture %s\n' "$binary"
  printf 'SUMMARY: QEMU-AddressSanitizer: %s\n' "${REFRESH_WEAKNESS:-heap-buffer-overflow}"
  printf 'QEMU-AddressSanitizer:DEADLYSIGNAL\n'
  if test "${REFRESH_FRAME:-0}" != 0; then
    printf '    #0 0x777 in __libqasan_memcpy /external/libqasan.so\n'
  fi
  printf '    #%s 0x%s in fixture %s\n' "${REFRESH_FRAME:-0}" "${REFRESH_FAULT:-10}" "$binary"
  if test "${REFRESH_FRAME:-0}" != 0; then
    printf '    #%s 0x%s in caller %s\n' "$((REFRESH_FRAME + 2))" "${REFRESH_CALLER:-40}" "$binary"
  fi
}
trace_crash_qasan() {
  sed -n '/^QEMU-AddressSanitizer:DEADLYSIGNAL$/,$p' |
    grep -F "$1" | grep -o '#[0-9]\+ 0x[0-9a-f]\+'
}
measure_stack_size() {
  if test -s "$wd/stack-size"; then return 0; fi
  printf 'measure:%s:%s\n' "$binary" "$patch_loc" >> "$wd/events"
  case "${MODE:-}" in
    stack-error) return 9;;
    stack-missing) return 0;;
    stack-timeout) sleep 60;;
    stack-partial-error) printf '32\n' > "$wd/stack-size"; return 9;;
    stack-partial-timeout) printf '32\n' > "$wd/stack-size"; sleep 60;;
    stack-trap-timeout)
      printf '32\n' > "$wd/stack-size"
      trap '' TERM
      setsid bash -c 'trap "" TERM; echo $$ > "$1/child.pid"; while :; do sleep 1; done' child "$wd" &
      wait;;
    stack-symlink) ln -s "$wd/args" "$wd/stack-size"; return;;
  esac
  printf '%s\n' "${STACK_SIZE-32}" > "$wd/stack-size"
}
'''
_ALLOCATOR_HELPERS = r'''
trace_alloc() {
  printf 'allocator:%s\n' "$binary" >> "$wd/events"
  # Prove that the adapter refreshed, rather than relabeling, init's log.
  grep -F "$binary" "$wd/trace/qasan.log" >/dev/null
  case "${MODE:-}" in
    allocator-error) return 8;;
    allocator-missing) return 0;;
    allocator-partial) echo '0 20' > "$wd/trace/malloc.calls"; return;;
    allocator-malformed) echo '64 20' > "$wd/trace/malloc.calls";;
    *) printf '0 20\n1 25\n' > "$wd/trace/malloc.calls";;
  esac
  echo 30 > "$wd/trace/malloc.returns"
}
'''
_E9_STREAM = r'''{"jsonrpc":"2.0","method":"binary","params":{"version":"1.0.1","filename":"fixture.orig","mode":"elf.exe"},"id":0}
{"jsonrpc":"2.0","method":"options","params":{"argv":["--tactic-B0"]},"id":1}
{"jsonrpc":"2.0","method":"reserve","params":{"address":1879048192,"protection":"r-x","bytes":[144]},"id":2}
{"jsonrpc":"2.0","method":"trampoline","params":{"name":"$tmp_0","template":["$instr","$DATA"]},"id":3}
{"jsonrpc":"2.0","method":"instruction","params":{"address":"0x10","length":1,"offset":16},"id":4}
{"jsonrpc":"2.0","method":"instruction","params":{"address":"0x11","length":2,"offset":17},"id":5}
{"jsonrpc":"2.0","method":"patch","params":{"trampoline":"$tmp_0","metadata":{"$DATA":[{"int32":0}]},"offset":16},"id":6}
{"jsonrpc":"2.0","method":"emit","params":{"filename":"a.out","format":"binary"},"id":7}
'''
_GUARD = r'''#!/bin/bash
set -euo pipefail
timeout=$1
wd=$2
prefix="$(dirname "$(dirname "$(realpath "$0")")")"
. "$prefix/libexec/taosc/helpers"
printf 'guard:%s:%s\n' "$#" "$timeout" >> "$wd/events"
test "$(< "$wd/destinations")" = "$(< "$wd/patch-destination")"
case "$(< "$wd/patch-format")" in
  'Single CWE-805')
    bin="$wd/fixture"
    binary="$bin.orig"
    . "$prefix/libexec/taosc/cwe805/helpers"
    trace_alloc;;
  Single*) ;;
  *) echo 'guard must never synthesize ERM' >&2; exit 12;;
esac
case "${MODE:-}" in
  missing) exit 0;;
  error) echo 'upstream failure' >&2; exit 7;;
  timeout) sleep 60;;
  trap-timeout)
    trap '' TERM
    setsid bash -c 'trap "" TERM; echo $$ > "$1/child.pid"; while :; do sleep 1; done' child "$wd" &
    wait;;
  diagnostic|verbose-error)
    head -c 100000 /dev/zero
    head -c 100000 /dev/zero >&2
    if test "$MODE" = verbose-error; then echo 'end of guard log' >&2; exit 7; fi;;
esac
printf fixed > "$wd/fixture.patched"
chmod +x "$wd/fixture.patched"
if test "${MODE:-}" = partial; then exit 1; fi
printf selectable > "$wd/fixture.brpatched"
chmod +x "$wd/fixture.brpatched"
printf '%s' "$E9_METADATA" > "$wd/fixture.brpatched.json"
case "${MODE:-}" in
  json) printf broken > "$wd/fixture.brpatched.json";;
  symlink) rm "$wd/fixture.brpatched.json"; ln -s "$wd/args" "$wd/fixture.brpatched.json";;
  mutate-original) printf altered > "$wd/fixture.orig";;
  wrong-selection) echo 99 > "$wd/patch-destination";;
  reject) exit 1;;
esac
'''


@pytest.fixture
def installed(tmp_path):
    prefix = tmp_path / 'installation'
    (prefix / 'bin').mkdir(parents=True)
    (prefix / 'libexec/taosc/cwe805').mkdir(parents=True)
    guard = prefix / 'bin/taosc-guard'
    guard.write_text(_GUARD)
    guard.chmod(0o755)
    (prefix / 'libexec/taosc/helpers').write_text(_HELPERS)
    (prefix / 'libexec/taosc/cwe805/helpers').write_text(_ALLOCATOR_HELPERS)
    work = tmp_path / 'private'
    (work / 'input/poc').mkdir(parents=True)
    (work / 'trace').mkdir()
    for name, text in {'args': 'fixture @@\n', 'poc': 'sample\n',
                       'weakness': 'CWE-805\n', 'patch-location': '10\n',
                       'destinations': '20\n30\n', 'patch-format': 'ERM generic\n',
                       'trace/crash.address': '10\n', 'trace/crash.calls': '40\n',
                       'trace/qasan.log': 'original external /external/fixture\n'}.items():
        (work / name).write_text(text)
    (work / 'input/poc/sample').write_bytes(b'harmless data')
    (work / 'fixture.orig').write_bytes(b'frozen executable fixture')
    (work / 'fixture.orig').chmod(0o755)
    environment = {'PATH': os.defpath, 'TAOSC_GUARD': str(guard), 'E9_METADATA': _E9_STREAM}
    return work, environment, prefix


def invoke(installed, format_text='Single CWE-617', timeout=3, **environment):
    work, settings, _ = installed
    return stage(work, format_text, '0x10', '0', timeout, {**settings, **environment})


@pytest.mark.parametrize(('text', 'expected'), [
    (b'0', 0), (b'0\n', 0), (b'32\n', 32), (b'0000032\n', 32),
    (b'0000000\n', 0), (b'1048576\n', 1048576),
])
def test_read_stack_size_accepts_explicit_decimal_measurements(tmp_path, text, expected):
    path = tmp_path / 'stack-size'
    path.write_bytes(text)
    assert read_stack_size(path) == expected


@pytest.mark.parametrize('text', [
    None, b'', b' \n', b'-1', b'+1', b'0x20', b'1.0', b'1048577', b'00000000',
    b'32\n64', b'not known', '３２\n'.encode(), '\u00a032\n'.encode(), b'32\x00',
])
def test_read_stack_size_never_defaults_missing_or_invalid_values_to_zero(tmp_path, text):
    path = tmp_path / 'stack-size'
    if text is not None:
        path.write_bytes(text)
    with pytest.raises(TaoscError, match='stack-size must be decimal 0..1048576'):
        read_stack_size(path)


@pytest.mark.parametrize('text', ['0\n', '0000032\n', '1048576\n'])
def test_measure_stack_reuses_valid_measurement_without_tools(installed, text):
    work, environment, prefix = installed
    (work / 'stack-size').write_text(text)
    shutil.rmtree(prefix)
    (work / 'args').unlink()
    (work / 'fixture.orig').unlink()
    result = measure_stack(work, 3, environment)
    assert result['stack_size'] == int(text)
    assert result['verified'] is False
    assert (work / 'stack-size').read_text() == text
    assert not (work / 'events').exists()
    assert not list(work.glob('.upstream-stage-*'))


@pytest.mark.parametrize('location', ['10\n', '0x10\n'])
@pytest.mark.parametrize('stack', ['0', '32', '1048576'])
def test_measure_stack_only_measures_and_preserves_all_inputs(installed, location, stack):
    work, environment, _ = installed
    (work / 'patch-location').write_text(location)
    (work / 'patch-format').write_text('Single CWE-617\n')
    (work / 'patch-destination').write_text('20\n30\n')
    (work / 'trace/crash.log').write_text('#0 0x10\n#1 0x40\n')
    (work / 'trace/malloc.calls').write_text('0 20\n')
    (work / 'trace/malloc.returns').write_text('30\n')
    before = {path: path.read_bytes() for path in work.rglob('*') if path.is_file()}
    settings = {**environment, 'STACK_SIZE': stack}
    result = measure_stack(work, 3, settings)
    assert result['stack_size'] == int(stack) and result['verified'] is False
    assert (work / 'events').read_text() == f'measure:{work}/fixture.orig:0x10\n'
    assert {path: path.read_bytes() for path in before} == before
    assert not (work / 'fixture.patched').exists()
    # A second preparation is a cache hit, even with a helper configured to fail.
    assert measure_stack(work, 3, {**settings, 'MODE': 'stack-error'}) == result
    assert (work / 'events').read_text() == f'measure:{work}/fixture.orig:0x10\n'
    assert not list(work.glob('.upstream-stage-*'))


@pytest.mark.parametrize('initial', ['', 'not known\n', '1048577\n'])
def test_measure_stack_rejects_invalid_existing_measurement_without_replacing_it(installed, initial):
    work, environment, _ = installed
    (work / 'stack-size').write_text(initial)
    with pytest.raises(TaoscError, match='stack-size'):
        measure_stack(work, 3, environment)
    assert (work / 'stack-size').read_text() == initial
    assert not (work / 'events').exists()


@pytest.mark.parametrize('stack', ['', '-1', '1048577', '00000000', 'not known'])
def test_measure_stack_invalid_output_is_removed_before_retry(installed, stack):
    work, environment, _ = installed
    with pytest.raises(TaoscError, match='stack-size'):
        measure_stack(work, 3, {**environment, 'STACK_SIZE': stack})
    assert not (work / 'stack-size').exists()
    assert measure_stack(work, 3, environment)['stack_size'] == 32
    assert (work / 'events').read_text().splitlines() == [
        f'measure:{work}/fixture.orig:0x10'] * 2


@pytest.mark.parametrize(('mode', 'message'), [
    ('stack-missing', 'stack-size'), ('stack-error', r'failed \(9\)'),
    ('stack-partial-error', r'failed \(9\)'),
    ('stack-timeout', 'exceeded its timeout'),
    ('stack-partial-timeout', 'exceeded its timeout'),
    ('stack-trap-timeout', 'exceeded its timeout'),
    ('stack-symlink', 'regular stage file'),
])
def test_measure_stack_failure_drains_and_removes_only_measurement_output(installed, mode, message):
    work, environment, _ = installed
    before = {path: path.read_bytes() for path in work.rglob('*') if path.is_file()}
    with pytest.raises(TaoscError, match=message):
        measure_stack(work, 0.5 if 'timeout' in mode else 3, {**environment, 'MODE': mode})
    assert not (work / 'stack-size').exists()
    assert not (work / 'stack-size').is_symlink()
    assert {path: path.read_bytes() for path in before} == before
    marker = work / 'child.pid'
    if marker.exists():
        with pytest.raises(ProcessLookupError):
            os.kill(int(marker.read_text()), 0)
    assert not list(work.glob('.upstream-stage-*'))
    # A valid-looking partial file from a failed helper cannot hide the retry.
    assert measure_stack(work, 3, environment)['stack_size'] == 32
    assert (work / 'events').read_text().splitlines() == [
        f'measure:{work}/fixture.orig:0x10'] * 2


@pytest.mark.parametrize('configured', [None, '', '4,2'])
def test_measure_stack_uses_sanitized_private_environment(installed, tmp_path, configured):
    work, environment, prefix = installed
    hook = tmp_path / 'hook'
    marker = tmp_path / 'unexpected-hook'
    hook.write_text(f'touch "{marker}"\n')
    environment.update(BASH_ENV=str(hook), ENV=str(hook), SHELLOPTS='xtrace',
                       BASHOPTS='extdebug', HOME='/nonprivate', TMPDIR='/nonprivate',
                       **{'BASH_FUNC_measure_stack_size%%': '() { return 13; }'})
    if configured is not None:
        environment['OMP_NUM_THREADS'] = configured
    expected = configured or '8'
    checks = r'''
test "$HOME" = "$TMPDIR"
test -d "$HOME"
test "$LC_ALL" = C
test -z "${BASH_ENV:-}${ENV:-}"
'''
    helpers = prefix / 'libexec/taosc/helpers'
    helpers.write_text(_HELPERS + checks + f'\ntest "$OMP_NUM_THREADS" = "{expected}"\n')
    before = dict(environment)
    assert measure_stack(work, 3, environment)['stack_size'] == 32
    assert environment == before
    assert not marker.exists()


@pytest.mark.parametrize('failure', [False, True])
def test_measure_stack_module_cli_uses_installed_helper_and_nonsecret_environment(installed, failure):
    work, environment, prefix = installed
    helpers = prefix / 'libexec/taosc/helpers'
    checks = r'''
test -z "${EXAMPLE_API_KEY:-}${BASH_ENV:-}${MODE:-}"
test "$OMP_NUM_THREADS" = 4
'''
    if failure:
        checks += r'''
measure_stack_size() {
  printf '32\n' > "$wd/stack-size"
  return 9
}
'''
    helpers.write_text(_HELPERS + checks)
    result = subprocess.run(
        [sys.executable, '-m', 'binradar.taosc_adapter', '--measure-stack', str(work),
         '--timeout', '3'], capture_output=True, text=True, timeout=10,
        env={**environment, 'OMP_NUM_THREADS': '4', 'EXAMPLE_API_KEY': 'fixture-not-a-secret',
             'BASH_ENV': '/not-a-hook', 'MODE': 'stack-error'})
    if failure:
        assert result.returncode != 0
        assert 'failed (9)' in result.stderr
        assert not result.stdout.strip()
        assert not (work / 'stack-size').exists()
    else:
        assert result.returncode == 0, result.stderr
        receipt = json.loads(result.stdout)
        assert receipt['stack_size'] == 32 and receipt['verified'] is False
        assert (work / 'events').read_text() == f'measure:{work}/fixture.orig:0x10\n'
    assert not (work / 'fixture.patched').exists()


@pytest.mark.parametrize('timeout', [0, -1, float('nan'), float('inf'), True])
def test_measure_stack_requires_finite_positive_timeout(installed, timeout):
    work, environment, _ = installed
    with pytest.raises(TaoscError, match='finite and positive'):
        measure_stack(work, timeout, environment)
    assert not (work / 'events').exists()


@pytest.fixture(scope='module')
def openmp_probe(tmp_path_factory):
    compiler = shutil.which('gcc')
    if compiler is None:
        pytest.skip('gcc with OpenMP is required')
    directory = tmp_path_factory.mktemp('openmp')
    source = directory / 'probe.c'
    source.write_text(r'''
#include <omp.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    int expected = atoi(argv[1]);
    /* Fail before creating a host-sized team if the default regresses. */
    if (omp_get_max_threads() != expected) return 2;
    int threads = 0;
    #pragma omp parallel reduction(+:threads)
    threads += 1;
    printf("%d\n", threads);
    return threads == expected ? 0 : 3;
}
''')
    executable = directory / 'probe'
    subprocess.run([compiler, '-fopenmp', str(source), '-o', str(executable)],
                   check=True, capture_output=True, timeout=10)
    return executable


@pytest.mark.parametrize(('format_text', 'launches'), [
    ('Single CWE-617', 1), ('Single CWE-805', 2),
    ('ERM generic', 1), ('ERM CWE-805', 3),
])
@pytest.mark.parametrize('configured', [None, '', '4', '16', '4,2'])
def test_stage_bounds_openmp_teams_without_overriding_caller(
        installed, openmp_probe, monkeypatch, format_text, launches, configured):
    work, environment, prefix = installed
    # A library caller's supplied mapping, not ambient process state, owns policy.
    monkeypatch.setenv('OMP_NUM_THREADS', '32')
    if configured is not None:
        environment['OMP_NUM_THREADS'] = configured
    expected = int((configured or '8').split(',')[0])
    helpers = prefix / 'libexec/taosc/helpers'
    helpers.write_text(_HELPERS + f'\n"{openmp_probe}" {expected} >> "{work / "omp-teams"}"\n')
    before = dict(environment)
    stage(work, format_text, '0x10', '0', 3, environment)
    assert (work / 'omp-teams').read_text().splitlines() == [str(expected)] * launches
    assert environment == before
    assert os.environ['OMP_NUM_THREADS'] == '32'


@pytest.mark.parametrize('format_text', ['Single CWE-617', 'Single CWE-369', 'Single CWE-823'])
@pytest.mark.parametrize('status', [0, 1])
def test_single_executes_guard_with_two_arguments_and_real_complete_outputs(installed, format_text, status):
    work, _, _ = installed
    result = invoke(installed, format_text, MODE='reject' if status else '')
    assert result['kind'] == 'upstream-taosc-stage'
    assert result['status'] == 'built' and result['guard_status'] == status
    assert result['verified'] is False
    assert result['patch_format'] == format_text
    assert result['patch_location'] == '0x10' and result['patch_destination'] == '0x0'
    assert result['original_sha256'] == hashlib.sha256(b'frozen executable fixture').hexdigest()
    assert (work / 'events').read_text() == 'guard:2:3\n'
    assert (work / 'destinations').read_text() == '0\n'
    assert set(result['artifacts']) == {'fixture.patched', 'fixture.brpatched', 'fixture.brpatched.json'}
    for name, record in result['artifacts'].items():
        data = (work / name).read_bytes()
        assert record == {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}
    assert not (work / 'fixture.patched.json').exists()
    assert not any((work / name).exists() for name in
                   ('patch-stage.json', 'poc-exit-code', 'source-binary', 'original-sha256', 'patch-candidates'))
    assert not list(work.glob('.upstream-stage-*'))


@pytest.mark.parametrize('metadata', [
    _E9_STREAM,
    _E9_STREAM.replace('\n', ''),
    _E9_STREAM.replace('"offset":16', '"offset":"0x80000000"'),
    _E9_STREAM.replace('"offset":16', '"offset":"2147483648"').replace(
        '"address":"0x10"', '"address":"18446744073709551615"'),
    '\n'.join(json.dumps(json.loads(line), indent=2) for line in _E9_STREAM.splitlines()),
    _E9_STREAM.replace('"$DATA"]', '"$DATA", ]').replace(
        '"$DATA":[{"int32":0}]}', '"$DATA":[{"int32":0,}, ], }'),
])
def test_single_accepts_complete_native_e9_streams(installed, metadata):
    work, _, _ = installed
    result = invoke(installed, E9_METADATA=metadata)
    assert result['status'] == 'built' and result['verified'] is False
    assert result['artifacts']['fixture.brpatched.json'] == {
        'sha256': hashlib.sha256(metadata.encode()).hexdigest(), 'bytes': len(metadata.encode())}
    assert (work / 'fixture.brpatched.json').read_text() == metadata


@pytest.mark.parametrize('value', [
    'literal ,] and ,} must survive',
    'quoted "commas,]" and a backslash\\',
    r'escaped \"commas,}\" and backslashes\\,]',
])
def test_e9_trailing_commas_never_change_strings(installed, value):
    # Assert decoded values as well as stage success: naive regex removal can
    # silently corrupt these strings while leaving syntactically valid JSON.
    metadata = '{"$DATA":[' + json.dumps(value) + ', ], }'
    assert json.loads(_e9_json(metadata)) == {'$DATA': [value]}
    stream = _E9_STREAM.replace('{"$DATA":[{"int32":0}]}', metadata)
    assert invoke(installed, E9_METADATA=stream)['status'] == 'built'


@pytest.mark.parametrize('metadata', [
    ' ', '{}', '[]',
    _E9_STREAM.splitlines()[0],
    '\n'.join(_E9_STREAM.splitlines()[:-1]),
    _E9_STREAM[:-2],
    _E9_STREAM + '{"jsonrpc":',
    _E9_STREAM + 'garbage',
    'garbage\n' + _E9_STREAM,
    _E9_STREAM.replace('"$DATA":[{"int32":0}]', '"$DATA":[,]'),
    _E9_STREAM.replace('"$DATA":[{"int32":0}]', '"$DATA":[1,,]'),
    _E9_STREAM.replace('"int32":0', '"int32":NaN'),
    _E9_STREAM.replace('"int32":0', '"int32":Infinity'),
    _E9_STREAM.replace('"int32":0', '"int32":-Infinity'),
    _E9_STREAM.replace('"id":4', '"id":4,"id":4'),
    _E9_STREAM.replace('"id":6', '"id":99'),
    _E9_STREAM.replace('"id":6', '"id":true'),
    _E9_STREAM.replace('"method":"patch"', '"method":"unknown"'),
    _E9_STREAM.replace('"jsonrpc":"2.0"', '"jsonrpc":"1.0"', 1),
    _E9_STREAM.replace('"length":1', '"length":0'),
    _E9_STREAM.replace('"length":1', '"length":true'),
    _E9_STREAM.replace('"address":"0x10"', '"address":"invalid"'),
    _E9_STREAM.replace('"offset":16},"id":6', '"offset":99},"id":6'),
    _E9_STREAM.replace('"trampoline":"$tmp_0"', '"trampoline":""'),
    _E9_STREAM.replace('"metadata":{"$DATA":[{"int32":0}]}', '"metadata":[]'),
    _E9_STREAM.replace('"format":"binary"', '"format":"patch"'),
    _E9_STREAM.replace('"filename":"a.out"', '"filename":""'),
    _E9_STREAM.replace('"mode":"elf.exe"', '"mode":"unknown"'),
    _E9_STREAM + _E9_STREAM,
])
@pytest.mark.parametrize('status', [0, 1])
def test_single_invalid_or_incomplete_e9_stream_is_operational(installed, metadata, status):
    with pytest.raises(TaoscError, match='invalid E9 JSON stream'):
        invoke(installed, E9_METADATA=metadata, MODE='reject' if status else '')


def test_single_requires_a_patch_before_final_e9_emission(installed):
    messages = [json.loads(line) for line in _E9_STREAM.splitlines()]
    messages = [message for message in messages if message['method'] != 'patch']
    for index, message in enumerate(messages):
        message['id'] = index
    with pytest.raises(TaoscError, match='no patched binary emission'):
        invoke(installed, E9_METADATA='\n'.join(json.dumps(message) for message in messages))


@pytest.mark.parametrize('stack', ['0', '32', '1048576'])
def test_generic_erm_only_calls_installed_stack_measurement(installed, stack):
    work, _, _ = installed
    result = invoke(installed, 'ERM generic', STACK_SIZE=stack)
    assert result['status'] == 'prepared' and 'guard_status' not in result
    assert set(result['artifacts']) == {'stack-size'}
    assert (work / 'stack-size').read_text() == stack + '\n'
    assert (work / 'events').read_text() == f'measure:{work}/fixture.orig:0x10\n'
    assert not (work / 'fixture.patched').exists()


def test_cwe805_measures_init_stack_then_refreshes_private_qasan_for_allocator(installed):
    work, _, _ = installed
    result = invoke(installed, 'ERM CWE-805')
    events = (work / 'events').read_text().splitlines()
    assert events == [f'measure:{work}/fixture.orig:0x10',
                      f'qasan:{work}/input/poc/sample:{work}/fixture.orig',
                      f'allocator:{work}/fixture.orig']
    assert '/external/fixture' not in (work / 'trace/qasan.log').read_text()
    assert set(result['artifacts']) == {'stack-size', 'trace/qasan.log',
                                        'trace/malloc.calls', 'trace/malloc.returns'}
    assert (work / 'trace/crash.address').read_text() == '10\n'
    assert not (work / 'poc-exit-code').exists()


@pytest.fixture
def indirect(installed):
    work, environment, _ = installed
    (work / 'trace/crash.address').write_bytes(b'')
    (work / 'trace/crash.log').write_text('#1 0x0000000000000015\n#3 0x0000000000000040\n')
    (work / 'trace/crash.calls').write_text('10\n35\n')
    environment.update(REFRESH_FRAME='1', REFRESH_FAULT='15')
    return installed


@pytest.mark.parametrize('first_frame', [1, 3])
def test_indirect805_preserves_empty_fault_and_binds_all_caller_frames(indirect, first_frame):
    work, _, _ = indirect
    (work / 'trace/crash.log').write_text(
        f'#{first_frame} 0x0000000000000015\n#{first_frame + 2} 0x0000000000000040\n')
    retained = {name: (work / name).read_bytes() for name in
                ('trace/crash.address', 'trace/crash.log', 'trace/crash.calls',
                 'fixture.orig', 'input/poc/sample')}
    result = invoke(indirect, 'ERM CWE-805', REFRESH_FRAME=str(first_frame))
    assert result['status'] == 'prepared' and result['verified'] is False
    assert result['patch_location'] == '0x10' and result['patch_destination'] == '0x0'
    assert set(result['artifacts']) == {'stack-size', 'trace/qasan.log',
                                       'trace/malloc.calls', 'trace/malloc.returns'}
    assert (work / 'trace/malloc.calls').read_text() == '0 20\n1 25\n'
    assert (work / 'trace/malloc.returns').read_text() == '30\n'
    assert (work / 'stack-size').read_text() == '32\n'
    assert f'in fixture {work}/fixture.orig' in (work / 'trace/qasan.log').read_text()
    assert {name: (work / name).read_bytes() for name in retained} == retained
    assert not (work / 'fixture.patched').exists()


@pytest.mark.parametrize('environment', [
    {'REFRESH_FRAME': '0'}, {'REFRESH_FRAME': '2'},
    {'REFRESH_FAULT': '16'}, {'REFRESH_CALLER': '41'}, {'REFRESH_WEAKNESS': 'unknown'},
    {'REFRESH_STATUS': '0'}, {'REFRESH_STATUS': '124'}, {'REFRESH_STATUS': '134'},
])
def test_indirect805_accepts_allocator_trace_despite_signal_or_frame_drift(indirect, environment):
    result = invoke(indirect, 'ERM CWE-805', **environment)
    assert result['status'] == 'prepared'
    assert {'trace/malloc.calls', 'trace/malloc.returns', 'stack-size'} <= result['artifacts'].keys()


@pytest.mark.parametrize(('name', 'value', 'message'), [
    ('trace/crash.address', ' \n', 'invalid stage address'),
    ('trace/crash.address', 'bogus\n', 'invalid stage address'),
    ('trace/crash.log', '', 'nonempty regular file'),
    ('trace/crash.log', ' \n', 'missing upstream crash frames'),
    ('trace/crash.log', '#0 0x15\n#3 0x40\n', 'caller/site evidence'),
    ('trace/crash.log', '#1 invalid\n', 'invalid upstream crash frames'),
    ('trace/crash.log', '#3 0x15\n#1 0x40\n', 'unordered upstream crash frames'),
    ('trace/crash.log', '#1 0x15\n#1 0x40\n', 'unordered upstream crash frames'),
    ('trace/crash.calls', '', 'nonempty regular file'),
    ('trace/crash.calls', '11\n35\n', 'caller/site evidence'),
    ('trace/crash.calls', '10\nbogus\n', 'invalid stage address'),
])
def test_indirect805_rejects_inconsistent_init_evidence(indirect, name, value, message):
    work, _, _ = indirect
    (work / name).write_text(value)
    with pytest.raises(TaoscError, match=message):
        invoke(indirect, 'ERM CWE-805')
    assert not (work / 'events').exists()


@pytest.mark.parametrize('name', ['trace/crash.address', 'trace/crash.log', 'trace/crash.calls'])
@pytest.mark.parametrize('kind', ['missing', 'symlink', 'directory'])
def test_indirect805_requires_regular_evidence_even_for_empty_fault(indirect, name, kind):
    work, _, _ = indirect
    path = work / name
    path.unlink()
    if kind == 'symlink':
        target = work / 'empty'
        target.touch()
        path.symlink_to(target)
    elif kind == 'directory':
        path.mkdir()
    with pytest.raises(TaoscError, match='regular.*file'):
        invoke(indirect, 'ERM CWE-805')
    assert not (work / 'events').exists()


def test_single805_does_not_accept_indirect_empty_fault(indirect):
    work, _, _ = indirect
    with pytest.raises(TaoscError, match='nonempty regular file: crash.address'):
        invoke(indirect, 'Single CWE-805')
    assert not (work / 'events').exists()


@pytest.mark.parametrize(('environment', 'message'), [
    ({'MODE': 'allocator-missing'}, 'complete allocator trace'),
    ({'MODE': 'allocator-partial'}, 'incomplete allocator trace'),
    ({'MODE': 'allocator-malformed'}, '64-bit trace mask'),
    ({'MODE': 'stack-missing'}, 'stack-size'),
])
def test_indirect805_keeps_allocator_and_stack_gates(indirect, environment, message):
    with pytest.raises(TaoscError, match=message):
        invoke(indirect, 'ERM CWE-805', **environment)


def test_single805_uses_guard_after_qasan_refresh_without_stack_synthesis(installed):
    work, _, _ = installed
    result = invoke(installed, 'Single CWE-805')
    assert result['status'] == 'built' and result['guard_status'] == 0
    assert 'trace/malloc.calls' in result['artifacts']
    assert not (work / 'stack-size').exists()
    assert 'measure:' not in (work / 'events').read_text()


def test_verbose_guard_can_complete(installed):
    assert invoke(installed, MODE='diagnostic')['status'] == 'built'


def test_verbose_guard_failure_retains_bounded_tail(installed):
    with pytest.raises(TaoscError, match='end of guard log') as raised:
        invoke(installed, MODE='verbose-error')
    assert len(str(raised.value)) < 66000


@pytest.mark.parametrize(('mode', 'message'), [
    ('missing', 'fixture.patched'), ('partial', 'fixture.brpatched'),
    ('error', r'failed \(7\): upstream failure'), ('json', 'invalid E9 JSON'),
    ('symlink', 'regular stage file'),
    ('mutate-original', 'changed the frozen original'), ('wrong-selection', 'changed selected'),
])
def test_single_operational_failures_are_not_rejections(installed, mode, message):
    with pytest.raises(TaoscError, match=message):
        invoke(installed, MODE=mode)


@pytest.mark.parametrize(('mode', 'message'), [
    ('stack-error', r'failed \(9\)'), ('stack-missing', 'stack-size'),
    ('stack-symlink', 'regular stage file'), ('allocator-error', r'failed \(8\)'),
    ('allocator-missing', 'complete allocator trace'),
    ('allocator-partial', 'incomplete allocator trace'),
    ('allocator-malformed', '64-bit trace mask'), ('refresh-error', r'failed \(7\)'),
])
def test_erm_missing_partial_and_helper_errors_are_operational(installed, mode, message):
    with pytest.raises(TaoscError, match=message):
        invoke(installed, 'ERM CWE-805', MODE=mode)


@pytest.mark.parametrize('format_text', ['ERM generic', 'ERM CWE-805'])
@pytest.mark.parametrize('stack', ['-1', '+1', '0x20', '1.0', '1048577', 'not known'])
def test_stack_measurement_never_invents_zero(installed, format_text, stack):
    work, _, _ = installed
    initial_qasan = (work / 'trace/qasan.log').read_bytes()
    with pytest.raises(TaoscError, match='stack-size must be decimal'):
        invoke(installed, format_text, STACK_SIZE=stack)
    assert (work / 'trace/qasan.log').read_bytes() == initial_qasan
    assert not (work / 'trace/malloc.calls').exists()


@pytest.mark.parametrize('format_text', ['Single CWE-805', 'ERM CWE-805'])
@pytest.mark.parametrize(('status', 'fault'), [('134', '10'), ('124', '10'), ('139', '11')])
def test_refreshed_poc_uses_allocator_evidence_not_signal_or_fault(installed, format_text, status, fault):
    result = invoke(installed, format_text, REFRESH_STATUS=status, REFRESH_FAULT=fault)
    assert {'trace/malloc.calls', 'trace/malloc.returns'} <= result['artifacts'].keys()
    assert result['verified'] is False


@pytest.mark.parametrize(('format_text', 'mode'), [
    ('Single CWE-617', 'timeout'), ('Single CWE-617', 'trap-timeout'),
    ('ERM generic', 'stack-timeout'), ('ERM CWE-805', 'refresh-timeout'),
])
def test_owned_timeouts_drain_even_term_traps_and_detached_descendants(installed, format_text, mode):
    work, _, _ = installed
    with pytest.raises(TaoscError, match='exceeded its timeout'):
        invoke(installed, format_text, timeout=0.5, MODE=mode)
    marker = work / 'child.pid'
    if marker.exists():
        pid = int(marker.read_text())
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    assert not list(work.glob('.upstream-stage-*'))


def test_canonical_guard_symlink_uses_matching_installed_helpers(installed, tmp_path):
    _, environment, prefix = installed
    shim = tmp_path / 'shim'
    shim.symlink_to(prefix / 'bin/taosc-guard')
    environment['TAOSC_GUARD'] = str(shim)
    assert invoke(installed)['guard_status'] == 0


@pytest.mark.parametrize('missing', ['bin/taosc-guard', 'libexec/taosc/helpers', 'libexec/taosc/cwe805/helpers'])
def test_matching_installation_prerequisites_are_required(installed, missing):
    _, _, prefix = installed
    (prefix / missing).unlink()
    with pytest.raises(TaoscError, match='unavailable|regular stage file'):
        invoke(installed, 'ERM CWE-805')


@pytest.mark.parametrize('name', ['stack-size', 'fixture.patched', 'trace/malloc.calls'])
def test_stale_outputs_cannot_mask_failed_stages(installed, name):
    work, _, _ = installed
    (work / name).write_text('stale')
    with pytest.raises(TaoscError, match='fresh output'):
        invoke(installed, 'ERM CWE-805')


@pytest.mark.parametrize('format_text', ['ERM CWE-823', 'Single CWE-119', 'unknown'])
def test_only_supported_family_stages_are_admitted(installed, format_text):
    with pytest.raises(TaoscError, match='unsupported upstream stage format'):
        invoke(installed, format_text)


@pytest.mark.parametrize('timeout', [0, -1, float('nan'), float('inf'), True])
def test_timeout_must_be_finite_and_positive(installed, timeout):
    with pytest.raises(TaoscError, match='finite and positive'):
        invoke(installed, timeout=timeout)
