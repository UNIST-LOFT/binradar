"""Native generation/selection contracts on tiny, non-vulnerable originals."""
import argparse
from dataclasses import asdict, replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from binradar import binradar_setup as setup, concrete_stream as concrete, gpe_generation as gpe, paths
from binradar.general_patch import compile_patch
from binradar.gpe_site import Site


NEUTRAL = 'if (false) goto error_handling;'
TRUE = 'if (true) goto error_handling;'
POC = b'benign input'
SOURCE = r'''
#include <stdlib.h>
extern int scalar(void), memory(unsigned char *, unsigned long);
extern void *allocate(unsigned long);
extern void copy_memory(void *, const void *, unsigned long);
extern void copy_string(void *, const void *, unsigned long);
extern int stack_observe(void);
unsigned long stack_value = 7;
__asm__(
".text\n"
".globl scalar\n.type scalar,@function\nscalar:\nmov $7,%eax\n"
".globl scalar_site\nscalar_site:\nadd $0,%eax\nret\n.size scalar,.-scalar\n"
".globl scalar_error\n.type scalar_error,@function\nscalar_error:\nmov $42,%eax\nret\n"
".globl memory\n.type memory,@function\nmemory:\n"
".globl memory_site\nmemory_site:\nmovzbl 3(%rdi,%rsi,2),%eax\nret\n.size memory,.-memory\n"
".globl memory_error\n.type memory_error,@function\nmemory_error:\nmov $42,%eax\nret\n"
".globl allocate\n.type allocate,@function\nallocate:\nsub $8,%rsp\n"
".globl allocation_outer\nallocation_outer:\ncall allocation_inner\nadd $8,%rsp\nret\n"
".type allocation_inner,@function\nallocation_inner:\nsub $8,%rsp\n"
".globl allocation_call\nallocation_call:\ncall malloc@PLT\n"
".globl allocation_return\nallocation_return:\nadd $8,%rsp\nret\n.size allocate,.-allocate\n"
".globl copy_memory\n.type copy_memory,@function\ncopy_memory:\nsub $8,%rsp\n"
".globl copy_site\ncopy_site:\ncall memcpy@PLT\nadd $8,%rsp\nret\n"
".globl copy_string\n.type copy_string,@function\ncopy_string:\nmov %rdx,%rcx\n"
".globl string_site\nstring_site:\nrep movsb\nret\n"
".globl stack_observe\n.type stack_observe,@function\nstack_observe:\n"
"sub $4120,%rsp\nlea stack_value(%rip),%rax\n"
"mov %rax,4088(%rsp)\nmov %rax,4096(%rsp)\nmov $7,%eax\n"
"movb $0,(%rsp)\nmovw $-2,131(%rsp)\nmovl $-1,320(%rsp)\nmovq $73,4079(%rsp)\n"
".globl stack_site\nstack_site:\nadd $0,%eax\nadd $4120,%rsp\nret\n"
".size stack_observe,.-stack_observe\n");
int main(int argc, char **argv) {
    if (argc < 2 || argv[1][0] == 's') return scalar();
    if (argv[1][0] == 't') return stack_observe();
    unsigned char *p = allocate(32);
    if (!p) return 90;
    if (argv[1][0] != 'r') {
        unsigned char *q = realloc(p, 64);
        if (!q) { free(p); return 91; }
        p = q;
    }
    p[7] = 7;
    if (argv[1][0] == 'c' || argv[1][0] == 'z') {
        unsigned char *q = allocate(32);
        if (!q) { free(p); return 92; }
        for (unsigned i = 0; i < 32; ++i) q[i] = 7;
        if (argv[1][0] == 'c') copy_memory(p, q, 8);
        else copy_string(p, q, 8);
        free(q);
    }
    int result = memory(p, 2);
    free(p);
    return result;
}
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def command(argv, work):
    result = subprocess.run(list(map(str, argv)), cwd=work, capture_output=True, timeout=20)
    assert result.returncode == 0, (argv, result.stdout, result.stderr)
    return result


@pytest.fixture(scope='module')
def original(tmp_path_factory):
    if shutil.which('cc') is None:
        pytest.skip('host C compiler required')
    work = tmp_path_factory.mktemp('generation-original')
    source = work / 'fixture.c'
    source.write_text(SOURCE)
    binary = work / 'fixture.orig'
    command(['cc', '-O0', '-fno-builtin', '-fPIE', '-pie', source, '-o', binary], work)
    symbols = {parts[2]: int(parts[0], 16)
               for row in command(['nm', binary], work).stdout.decode().splitlines()
               if len(parts := row.split()) == 3}
    return binary, symbols


@pytest.fixture(scope='module')
def e9_tools():
    try:
        tools = [paths.e9tool(), paths.e9compile(), paths.e9patch()]
    except (OSError, subprocess.SubprocessError) as error:
        pytest.skip(f'E9 tools unavailable: {error}')
    if not all(os.access(tool, os.X_OK) for tool in tools):
        pytest.skip('executable E9 tools required')
    return tools


def prepared(work, original, *, site='scalar_site', streamed=True, execution=None):
    binary, symbols = original
    source, run = work / 'init', work / 'concrete'
    source.mkdir(parents=True)
    run.mkdir()
    shutil.copyfile(binary, source / 'fixture.orig')
    (source / 'poc').write_bytes(POC)
    location = hex(symbols[site])
    (source / 'patch-location').write_text(location + '\n')
    error = symbols['scalar_error' if site == 'scalar_site' else 'memory_error']
    (source / 'destinations').write_text(f'0\n{error:x}\n')
    setup.save_env({'BINARY': 'fixture', 'PATCH_LOC': location,
                    'TEST_CMD': '@@', 'POC_INPUT': 'poc'}, source / 'generate-concrete.env')
    identity = {'schema_version': 1, 'kind': 'original-only-minimizer', 'binary': 'fixture',
                'original_sha256': digest(binary.read_bytes()), 'invocation': ['@@'],
                'patch_location': location, 'poc': {'path': 'poc', 'sha256': digest(POC)}}
    (run / 'original-identity.json').write_text(json.dumps(identity))
    (run / 'minimizer.sbsv').write_bytes(concrete.HEADER)
    writer = None
    if streamed:
        writer = concrete.ConcreteWriter(run, identity, started_at=1000, execution=execution)
    else:
        with (run / 'minimizer.sbsv').open('ab') as stream:
            stream.write(b'[minimizer] [done]\n')
    return source, run, writer


@pytest.fixture(scope='module')
def scalar_generation(tmp_path_factory, original, e9_tools):
    work = tmp_path_factory.mktemp('scalar-generation')
    source, run, writer = prepared(work, original, execution={
        'engine': {'sha256': 'e' * 64}, 'settings': {'timeout': 3}})
    try:
        generation = gpe.build_generation(source, run, work / 'generation',
                                          inputs=gpe.Inputs(registers_only=True))
        yield source, run, generation, original[1], writer
    finally:
        writer.close('cancelled')


def execute(generation, mode='s', selection=None):
    return subprocess.run([str(generation.artifact), mode],
                          env={'PATH': os.defpath, **(selection or {})},
                          capture_output=True, timeout=5)


def test_scalar_selections_reuse_exact_artifact(scalar_generation, monkeypatch):
    _, _, generation, _ = scalar_generation[:4]
    state = generation.artifact.stat()
    def unexpected(*args, **kwargs):
        raise AssertionError('selection must not invoke tools or hash artifacts')
    monkeypatch.setattr(gpe, 'cached_sha256', unexpected)
    monkeypatch.setattr(gpe.subprocess, 'run', unexpected)
    neutral = generation.selection(0, NEUTRAL)
    first = generation.selection(1, 'if (rax == 7) goto error_handling;')
    second = generation.selection(2, 'if (rax == 8) goto error_handling;')
    monkeypatch.undo()
    assert execute(generation, selection=neutral).returncode == 7
    assert execute(generation, selection=first).returncode == 128
    assert execute(generation, selection=second).returncode == 7
    assert generation.artifact.stat() == state
    manifest = json.loads((generation.artifact.parent / 'generation.json').read_text())
    assert manifest['providers']['allocator'] is None
    assert 'scalar_probe_pc' not in manifest['providers']
    assert len(manifest['instrumentation']['entries']) == 1
    assert manifest['e9']['num_traps'] == setup.parse_e9patch_config(generation.artifact)['num_traps']
    assert 'qemu_compatible' not in manifest['e9']


def test_historical_generation_without_optional_trap_count(scalar_generation, tmp_path):
    _, run, generation, _ = scalar_generation[:4]
    output = tmp_path / 'historical'
    shutil.copytree(generation.artifact.parent, output)
    manifest_path = output / 'generation.json'
    manifest = json.loads(manifest_path.read_text())
    manifest.pop('generation_id')
    manifest['e9'].pop('num_traps')
    manifest['generation_id'] = gpe._digest(manifest)
    manifest_path.write_text(json.dumps(manifest))
    loaded = gpe.load_generation(output, run)
    assert execute(loaded, selection=loaded.selection(1, TRUE)).returncode == 128


@pytest.mark.parametrize('candidate_id,expression,expected_branch', [
    (0, 'false', 0), (1, 'rax == 7', 1), (2, 'rax / 0 == 0', 2),
])
def test_generation_emits_bound_brgc(scalar_generation, tmp_path, candidate_id,
                                     expression, expected_branch):
    from binradar.gpe_capture import decode_manifest, decode_program, evaluate_program, read_capture
    _, _, generation, _ = scalar_generation[:4]
    manifest = generation.manifest
    table = decode_manifest((generation.artifact.parent / manifest['runtime_manifest']).read_bytes())
    assert table['binding'] == generation.binding
    assert table['plan'] == generation.plan and not table['candidates']
    selection = generation.selection(candidate_id, f'if ({expression}) goto error_handling;')
    with (tmp_path / 'capture.brgc').open('w+b') as capture, (tmp_path / 'branch.log').open('w+b') as log:
        result = subprocess.run([str(generation.artifact), 's'],
            env={'PATH': os.defpath, **selection, 'PATCH_FD': str(log.fileno()),
                 'PATCH_CACHED_FD': str(capture.fileno())},
            pass_fds=(log.fileno(), capture.fileno()), capture_output=True, timeout=5)
        assert result.returncode == (128 if expected_branch == 1 else 7), result.stderr
        capture.seek(0)
        saved = read_capture(capture.read(), generation.binding,
                             selected_id=candidate_id, iteration=0)
        log.seek(0)
        assert f'[id {candidate_id}] [br {expected_branch}]'.encode() in log.read()
    assert saved.complete and saved.branches == (expected_branch,)
    program = decode_program(bytes.fromhex(selection['TAOSC_PRED']), generation.plan)
    assert tuple(evaluate_program(program, frame) for frame in saved.records) == saved.branches


@pytest.mark.parametrize('field,value', [('brgc_version', 2), ('selector_version', 2),
                                         ('execution_sha256', 'f' * 64)])
def test_generation_rejects_mixed_capture_contract(scalar_generation, tmp_path, field, value):
    _, run, generation, _ = scalar_generation[:4]
    output = tmp_path / 'generation'
    shutil.copytree(generation.artifact.parent, output)
    path = output / 'generation.json'
    manifest = json.loads(path.read_bytes())
    manifest.pop('generation_id')
    manifest[field] = value
    manifest['generation_id'] = gpe._digest(manifest)
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='incompatible|binding'):
        gpe.load_generation(output, run)


@pytest.mark.parametrize('audit', [False, True])
@pytest.mark.parametrize('lifetime_source', [None, 'qasan'])
def test_native_generation_resident_zero_inventory(original, e9_tools, tmp_path, monkeypatch,
                                                    audit, lifetime_source):
    from binradar.gpe_replay import GPEReplayClient, resident
    if not os.access(paths.TRACER_BIN, os.X_OK):
        pytest.skip('rebuilt native tracer required')
    site = 'memory_site' if lifetime_source else 'scalar_site'
    mode = 'm' if lifetime_source else 's'
    source, concrete_run, _ = prepared(tmp_path, original, site=site, streamed=False)
    env_path = source / 'generate-concrete.env'
    setup.save_env({**setup.load_env(env_path), 'TEST_CMD': f'{mode} @@'}, env_path)
    identity_path = concrete_run / 'original-identity.json'
    identity = json.loads(identity_path.read_bytes())
    identity['invocation'] = [mode, '@@']
    identity_path.write_text(json.dumps(identity))
    inputs = (gpe.Inputs(lifetime=True, lifetime_source=lifetime_source) if lifetime_source
              else gpe.Inputs(registers_only=True))
    generation = gpe.build_generation(source, concrete_run, tmp_path / 'generation', inputs=inputs)
    output = tmp_path / 'resident'
    monkeypatch.setenv('BINRADAR_REPLAY_STRICT_AUDIT', '1' if audit else '0')
    with resident(generation, source, concrete_run, output, timeout=180,
                  child_timeout=120, attempts=1,
                  entrypoint=original[1]['memory' if lifetime_source else 'scalar']) as active:
        assert active.inventory['mutation_ids'] == []
        assert (active.tracer.env.get('BINRADAR_GPE_QASAN') == '1') is bool(lifetime_source)
        if lifetime_source:
            assert generation.binding.provider == 3
            assert active.tracer.env['BINRADAR_GPE_QASAN_LIBRARY_SHA256'] == generation.manifest['qasan_system']['runtime']
        assert (active.tracer.env.get('BINRADAR_REPLAY_STRICT_AUDIT') == '1') is audit
        assert active.tracer.env['BINRADAR_FORKSERVER_CHILD_TIMEOUT'] == '120'
        assert active.tracer.env['BINRADAR_REPLAY_CHILD_TIMEOUT'] == '60'
        table = Path(active.tracer.env['PLT_INFO_FILE'])
        assert 'fixture.orig,malloc,' in table.read_text()
        assert active.service.model_sha256 == digest(table.read_bytes())
        with pytest.raises(ValueError, match='active writer'):
            gpe.build_generation(source, concrete_run, output, overwrite=True)
        assert active.inventory['retained_mutations'] == 0
        # Runtime allocator metadata must not become a false target finding.
        # A normal baseline can leave pending plans at the one-attempt limit.
        if lifetime_source:
            from binradar.binradar_evidence import read_binradar
            baseline, = read_binradar(output / 'binradar.br')
            assert baseline.iteration == 1
            assert baseline.groups[0].outcome == 'normal'
            assert baseline.groups[0].source is None
        client = GPEReplayClient(output / 'replay.sock', generation)
        assert client.status()['state'] == 'ready'
        metadata = json.loads((output / 'gpe-run.json').read_bytes())
        assert metadata['verified'] is False
        assert metadata['generation_id'] == generation.generation_id
        assert metadata['retained_mutations'] == 0
        assert metadata['strict_audit'] is audit
        assert metadata['model_sha256'] == active.service.model_sha256
        assert metadata['execution_sha256'] == client.status()['execution_sha256']
    assert not (output / 'replay.sock').exists()
    assert generation.artifact.exists() and (source / 'poc').read_bytes() == POC


def test_shadow_runtime_activation_in_concrete_and_resident(original, e9_tools, tmp_path, monkeypatch):
    from binradar.gpe_evaluation import Selection
    from binradar.gpe_qasan import GpeQasan
    from binradar.gpe_replay import resident

    if not all(os.access(p, os.X_OK) for p in (paths.TRACER_BIN, paths.QASAN_QEMU_BIN,
                                                paths.qasan_library())):
        pytest.skip('requires both rebuilt engines and guest runtime')
    source, run, _ = prepared(tmp_path, original, site='memory_site', streamed=False)
    (source / 'fixture.orig').chmod(0o755)
    inputs = gpe.Inputs(lifetime=True, lifetime_source='qasan')
    generation = gpe.build_generation(source, run, tmp_path / 'generation', inputs=inputs)
    runner = GpeQasan(generation, source, generation.artifact)
    descriptor = compile_patch('if (freed(mem[0])) goto error_handling;', generation.plan)
    for selection in (None, Selection(descriptor)):
        probe, branches, gap = runner.probe(source / 'poc', tmp_path, 10, 6144, selection=selection)
        assert gap is None and probe.exit_info == 'ok' and probe.patch_hit_cnt == 1
        if selection is not None:
            assert b'[br 0]' in branches

    # This preload passes the bound file check and loads, but never initializes
    # QASAN. The scalar entry returns without ever reaching the memory hook.
    library = tmp_path / 'libqasan.so'
    command(['cc', '-shared', '-fPIC', '-x', 'c', '/dev/null', '-o', library], tmp_path)
    monkeypatch.setattr(paths, 'qasan_library', lambda *args: library)
    env_path = source / 'generate-concrete.env'
    setup.save_env({**setup.load_env(env_path), 'TEST_CMD': 's @@'}, env_path)
    identity_path = run / 'original-identity.json'
    identity = json.loads(identity_path.read_bytes())
    identity['invocation'] = ['s', '@@']
    identity_path.write_text(json.dumps(identity))
    inactive = gpe.build_generation(source, run, tmp_path / 'inactive', inputs=inputs)
    runner = GpeQasan(inactive, source, inactive.artifact)
    probe, _, gap = runner.probe(source / 'poc', tmp_path, 10, 6144, selection=Selection(descriptor))
    assert probe is None and gap == 'qasan-runtime-not-initialized'
    with pytest.raises(RuntimeError, match='no usable committed baseline'):
        with resident(inactive, source, run, tmp_path / 'resident', timeout=60, child_timeout=20,
                      attempts=1, entrypoint=original[1]['scalar']):
            pytest.fail('uninitialized preload supplied a resident baseline')


def test_neutral_missing_positive_descriptor_and_trap(scalar_generation):
    _, _, generation, _ = scalar_generation[:4]
    assert execute(generation).returncode == 7
    assert execute(generation, selection={'PATCH_ID': '0'}).returncode == 7
    missing = execute(generation, selection={'PATCH_ID': '1'})
    assert missing.returncode == 125 and b'[gpe-error]' in missing.stderr
    assert execute(generation, selection=generation.selection(1, TRUE)).returncode == 128
    trap = generation.selection(3, 'if (1 / 0 == 0) goto error_handling;')
    assert execute(generation, selection=trap).returncode == 7
    with pytest.raises(ValueError, match='neutral'):
        generation.selection(0, TRUE)
    for candidate_id in (-1, 123456, 2**32, True):
        with pytest.raises(ValueError, match='ID'):
            generation.selection(candidate_id, TRUE)


def test_changed_action_builds_pie_recovery_generation(scalar_generation):
    source, run, old, symbols = scalar_generation[:4]
    generation = gpe.build_generation(source, run, old.artifact.parent.with_name('recovery'),
                                      inputs=gpe.Inputs(registers_only=True),
                                      destination=symbols['scalar_error'])
    assert generation.generation_id != old.generation_id
    assert execute(generation, selection=generation.selection(1, TRUE)).returncode == 42
    assert execute(generation, selection=generation.selection(0, NEUTRAL)).returncode == 7


def test_appended_cases_do_not_rebuild_and_execution_drift_rejects(scalar_generation, monkeypatch):
    _, run, generation, _ = scalar_generation[:4]
    watermark = run / concrete.WATERMARK
    writer = scalar_generation[4]
    payload = POC
    (run / 'minimized').mkdir(exist_ok=True)
    (run / 'minimized' / '0_input').write_bytes(payload)
    location = writer.identity['patch_location'].removeprefix('0x')
    row = (f'[testcase] [original-result] [id 0] [file 0_input] '
           f'[input-sha256 {digest(payload)}] [version 4] [exit ok] '
           f'[patch-loc {location}] [func-entry {location}] [patch-hit 1] [func-hit 1] '
           '[fault-addr 0] [tracer-fault-valid false] [tracer-fault-source unavailable] '
           '[tracer-fault-addr 0] [tracer-fault-image none] [tracer-fault-image-offset 0] '
           '[memcheck-policy unavailable] [patch-func-candidates []] [stacktrace []] '
           '[concrete-oracle qasan-main-v2] [concrete-fault-valid false] '
           '[raw-fault-addr 0] [concrete-fault-source unavailable] [time 1]\n').encode()
    with (run / 'minimizer.sbsv').open('ab') as stream:
        stream.write(row)
    writer.append(row)
    writer.commit(digest(payload))
    writer.publish()
    saved = watermark.read_bytes()
    boundary = json.loads(saved)
    def unexpected(*args, **kwargs):
        raise AssertionError('loading must not build or scan corpus inputs')
    monkeypatch.setattr(gpe, '_build', unexpected)
    try:
        loaded = gpe.load_generation(generation.artifact.parent, run)
        assert loaded.generation_id == generation.generation_id
        assert execute(loaded, selection=loaded.selection(1, TRUE)).returncode == 128
        boundary['execution']['settings']['timeout'] = 4
        watermark.write_text(json.dumps(boundary))
        with pytest.raises(ValueError, match='stale'):
            gpe.load_generation(generation.artifact.parent, run)
    finally:
        watermark.write_bytes(saved)


def test_readmission_reuses_cached_native_hashes(scalar_generation, monkeypatch):
    from binradar import native_exec
    _, run, generation, _ = scalar_generation[:4]
    assert gpe.load_generation(generation.artifact.parent, run) == generation
    def unexpected(*args, **kwargs):
        raise AssertionError('unchanged generation readmission must not rehash native files')
    monkeypatch.setattr(native_exec, 'sha256', unexpected)
    assert gpe.load_generation(generation.artifact.parent, run) == generation


def test_artifact_mismatch_is_rejected(scalar_generation, tmp_path):
    _, run, generation, _ = scalar_generation[:4]
    output = tmp_path / 'generation'
    shutil.copytree(generation.artifact.parent, output)
    with (output / generation.artifact.name).open('ab') as stream:
        stream.write(b'changed')
    with pytest.raises(ValueError, match='artifact changed'):
        gpe.load_generation(output, run)


def test_input_identity_mismatches_are_rejected(original, tmp_path):
    source, run, writer = prepared(tmp_path, original)
    try:
        producer, _ = gpe._run_binding(run)
        expected_source = gpe._source(source, producer['identity'])
        original_file = source / 'fixture.orig'
        original_file.chmod(original_file.stat().st_mode ^ 0o100)
        assert gpe._source(source, producer['identity']) == expected_source
        (source / 'poc').write_bytes(b'different input')
        with pytest.raises(ValueError, match='PoC'):
            gpe._source(source, producer['identity'])
        (source / 'poc').write_bytes(POC)
        with (source / 'fixture.orig').open('ab') as stream:
            stream.write(b'different original')
        with pytest.raises(ValueError, match='original differs'):
            gpe._source(source, producer['identity'])
    finally:
        writer.close('cancelled')


@pytest.mark.parametrize('field', ['PATCH_LOC', 'patch_location'])
@pytest.mark.parametrize('spelling', ['uppercase', 'padded', 'bare'])
def test_equivalent_source_site_spellings(original, tmp_path, field, spelling):
    source, run, _ = prepared(tmp_path, original, streamed=False)
    identity = gpe._run_binding(run)[0]['identity']
    location = original[1]['scalar_site']
    value = {'uppercase': f'0X{location:X}', 'padded': f'0x{location:016x}',
             'bare': f'{location:X}'}[spelling]
    if field == 'PATCH_LOC':
        env_path = source / 'generate-concrete.env'
        setup.save_env({**setup.load_env(env_path), field: value}, env_path)
    else:
        identity[field] = value
    assert gpe._source(source, identity) == (source / 'fixture.orig', location)


@pytest.mark.parametrize('field', ['PATCH_LOC', 'patch_location'])
@pytest.mark.parametrize('value', ['different', 'not-hex'])
def test_source_site_changes_have_named_errors(original, tmp_path, field, value):
    source, run, _ = prepared(tmp_path, original, streamed=False)
    identity = gpe._run_binding(run)[0]['identity']
    value = hex(original[1]['scalar_site'] + 1) if value == 'different' else value
    if field == 'PATCH_LOC':
        env_path = source / 'generate-concrete.env'
        setup.save_env({**setup.load_env(env_path), field: value}, env_path)
    else:
        identity[field] = value
    with pytest.raises(ValueError, match=f'{field}.*{value}.*(patch-location|hexadecimal site)'):
        gpe._source(source, identity)


def test_explicit_overwrite_public_cli_and_active_writer(original, e9_tools, tmp_path,
                                                         monkeypatch, capsys):
    source, run, writer = prepared(tmp_path, original)
    output = tmp_path / 'generation'
    output.mkdir()
    (output / 'unrelated-name').write_text('explicitly replace this safe output')
    try:
        with (tmp_path / '.generation.gpe.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with pytest.raises(ValueError, match='active writer'):
                gpe.build_generation(source, run, output, overwrite=True)
        with pytest.raises(ValueError, match='already exists'):
            gpe.build_generation(source, run, output)
        monkeypatch.setattr(sys, 'argv', ['binradar-setup', '--generate-gpe', '-w', str(source),
                                        '--concrete-run', str(run), '--output', str(output),
                                        '--registers-only', '--overwrite'])
        setup.main()
        summary = json.loads(capsys.readouterr().out)
        assert summary['verified'] is False
        assert not (output / 'unrelated-name').exists()
        generation = gpe.load_generation(output, run)
        assert summary['generation_id'] == generation.generation_id
        assert Path(summary['artifact']) == generation.artifact
        assert execute(generation, selection=generation.selection(1, TRUE)).returncode == 128
    finally:
        writer.close('cancelled')


def test_resident_cannot_replace_active_generation(scalar_generation, tmp_path):
    from binradar.gpe_replay import resident
    source, run, generation, _ = scalar_generation[:4]
    output = tmp_path / 'publishing'
    output.mkdir()
    saved = output / 'keep'
    saved.write_text('in progress')
    with gpe._output_lock(output), pytest.raises(ValueError, match='active writer'):
        with resident(generation, source, run, output, overwrite=True):
            pytest.fail('an active generation must not be replaced')
    assert saved.read_text() == 'in progress'


def test_source_output_overlap_preserves_inputs(original, tmp_path):
    source, run, writer = prepared(tmp_path, original)
    try:
        for output in (source, source / 'generation', run, tmp_path):
            with pytest.raises(ValueError, match='overlaps'):
                gpe.build_generation(source, run, output, overwrite=True)
        assert (source / 'poc').read_bytes() == POC
    finally:
        writer.close('cancelled')


def test_completed_run_without_watermark_is_usable(original, e9_tools, tmp_path):
    source, run, _ = prepared(tmp_path, original, streamed=False)
    path = tmp_path / 'plan.json'
    path.write_text(json.dumps(observation(digest((source / 'fixture.orig').read_bytes()),
                                          original[1]['scalar_site'], concrete_source={
        'identity_sha256': digest((run / 'original-identity.json').read_bytes()),
        'minimizer_sha256': digest((run / 'minimizer.sbsv').read_bytes())})))
    generation = gpe.build_generation(source, run, tmp_path / 'generation', observation_plan=path)
    assert gpe.load_generation(generation.artifact.parent, run) == generation
    assert execute(generation, selection=generation.selection(1,
        'if (obs[0] == 7) goto error_handling;')).returncode == 128


@pytest.mark.parametrize('provider', ['plt', 'ring'])
def test_actual_memory_inputs_and_bound_providers(original, e9_tools, tmp_path, provider):
    source, run, writer = prepared(tmp_path, original, site='memory_site')
    symbols = original[1]
    if provider == 'ring':
        trace = source / 'trace'
        trace.mkdir()
        (trace / 'malloc.calls').write_text(
            f"0 {symbols['allocation_call']:x}\n1 {symbols['allocation_outer']:x}\n")
        (trace / 'malloc.returns').write_text(f"{symbols['allocation_return']:x}\n")
    try:
        generation = gpe.build_generation(source, run, tmp_path / 'generation', inputs=gpe.Inputs(
            heap=provider, projection=True, lifetime=provider == 'plt', permissions=True,
            quarantine_bytes=32 if provider == 'plt' else 0))
        assert generation.plan.memory_count == 1
        assert generation.plan.heap_mask == generation.plan.denied_mask == 1
        assert generation.plan.freed_mask == (1 if provider == 'plt' else 0)
        mode = 'm' if provider == 'plt' else 'r'
        assert execute(generation, mode).returncode == 7
        expr = ('mem[0].addr == rdi + 2 * rsi + 3 && mem[0].size == 1 '
                '&& mem[0].access == READ')
        assert execute(generation, mode, generation.selection(1,
            f'if ({expr}) goto error_handling;')).returncode == 128
        assert execute(generation, mode, generation.selection(2,
            'if (heap_oob(mem[0]) || access_denied(mem[0])) goto error_handling;')).returncode == 7
        assert execute(generation, mode, generation.selection(3,
            'if (none(c, fits(c, mem[0].addr, 1))) goto error_handling;')).returncode == 7
        if provider == 'plt':
            assert execute(generation, mode, generation.selection(4,
                'if (freed(mem[0])) goto error_handling;')).returncode == 7
        manifest = json.loads((generation.artifact.parent / 'generation.json').read_text())
        assert manifest['site']['memory_widths'] == [1]
        assert manifest['providers']['permissions_binding']['capability'] == 'guest-mapping-query-v1'
        from binradar.gpe_selection import fixed_templates
        assert fixed_templates('CWE-823', generation) == (
            'if (access_denied(mem[0])) goto error_handling;',)
        assert manifest['providers']['quarantine_bytes'] == (32 if provider == 'plt' else 0)
        assert manifest['providers']['allocator'] == ('main-libc-plt' if provider == 'plt' else 'trace-ring')
        assert 'not process-wide' in manifest['providers']['scope']
    finally:
        writer.close('cancelled')


@pytest.mark.parametrize(('site', 'mode', 'kind'), [
    ('copy_site', 'c', 'wrapper'), ('string_site', 'z', 'movs'),
])
def test_generated_dynamic_ranges_cover_both_safe_heap_buffers(original, e9_tools, tmp_path,
                                                               site, mode, kind):
    from binradar.gpe_selection import fixed_templates
    source, run, _ = prepared(tmp_path, original, site=site, streamed=False)
    built = gpe.build_generation(source, run, tmp_path / 'generation',
                                 inputs=gpe.Inputs(heap='plt'))
    saved = gpe.load_generation(built.artifact.parent, run)
    assert saved.manifest['site']['memory_kind'] == kind
    assert saved.plan.memory_count == 2 and saved.plan.heap_mask == 3
    fixed, = fixed_templates('CWE-805', saved)
    assert fixed == 'if (heap_oob(mem[0]) || heap_oob(mem[1])) goto error_handling;'
    assert execute(saved, mode).returncode == 7
    assert execute(saved, mode, saved.selection(1, fixed)).returncode == 7
    span = ('mem[0].addr == rsi && mem[0].size == 8 && mem[0].access == READ '
            '&& mem[1].addr == rdi && mem[1].size == 8 && mem[1].access == WRITE')
    assert execute(saved, mode, saved.selection(2, f'if ({span}) goto error_handling;')).returncode == 128


def observation(original, location, **extra):
    return {'schema_version': 1, 'artifact_orig_sha256': original,
            'patch_location': hex(location), 'analysis_status': 'ok',
            'slots': [{'id': 0, 'kind': 'reg', 'width': 8, 'signed': False,
                       'root': {'kind': 'reg', 'reg': 'rax'}}], **extra}


@pytest.fixture
def frozen_inputs(tmp_path, original):
    from binradar.binradar_verifier import BinRadarProbeResult, CONCRETE_ORACLE
    from binradar.frozen_corpus import create_view

    source, old_run, writer = prepared(tmp_path, original)
    (old_run / 'minimized').mkdir()
    location = original[1]['scalar_site']
    for index, (payload, timestamp) in enumerate(((POC, 125), (b'selected normal', 900),
                                                 (b'distinct excluded normal', 1201))):
        normal = index != 0
        (old_run / 'minimized' / str(index)).write_bytes(payload)
        observation = BinRadarProbeResult(location, location, [], 'ok' if normal else 'crash',
            1, 1, 0 if normal else location + 1, [], concrete_oracle=CONCRETE_ORACLE,
            concrete_fault_valid=not normal,
            concrete_fault_source='unavailable' if normal else 'native')
        raw = (f'[testcase] [original-result] [id {index}] [file {index}] '
               f'[input-sha256 {digest(payload)}] {observation.serialize()} [time {timestamp}]\n').encode()
        with (old_run / 'minimizer.sbsv').open('ab') as stream:
            stream.write(raw)
        writer.append(raw)
        writer.commit(digest(payload))
    terminal = b'[minimizer] [done]\n'
    with (old_run / 'minimizer.sbsv').open('ab') as stream:
        stream.write(terminal)
    writer.append(terminal)
    writer.close('done')
    run = source / 'out/br-gen-con'
    run.parent.mkdir()
    old_run.rename(run)
    view = create_view(source, tmp_path / 'consumer/frozen-view.json', cutoff_ms=900)
    later = create_view(source, tmp_path / 'later/frozen-view.json', cutoff_ms=1201)
    same_rows = create_view(source, tmp_path / 'same-rows/frozen-view.json', cutoff_ms=1000)
    return source, run, view, later, same_rows


def _frozen_analysis(view, directory):
    available = [f"corpus:{row['id']}" for row in view.rows]
    inventory = {'available_ids': available, 'sampled_ids': available, 'usable_ids': available}
    return observation(view.identity['original_sha256'], int(view.identity['patch_location'], 16),
        slots=[], concrete_source={'kind': 'frozen-view', **view.binding},
        frozen_view=view.reference(directory), frozen_inputs=view.binding,
        concrete_snapshot={'identity': view.identity, 'boundary': view.boundary,
                           'frozen_view': view.binding, **inventory}, corpus_inventory=inventory)


@pytest.mark.parametrize('fallback', [False, True])
def test_frozen_plan_rejects_later_foreign_or_unbound_selection(frozen_inputs, tmp_path, fallback):
    source, run, view, later, same_rows = frozen_inputs
    producer, boundary = gpe._run_binding(run)
    work = tmp_path / 'work'
    work.mkdir()
    path = tmp_path / 'plan.json'
    plan = _frozen_analysis(view, path.parent)
    if fallback:
        plan.update(analysis_status='missing_target_crash', k0_fallback=True)
    path.write_text(json.dumps(plan))
    admitted, binding = gpe._observations(work, path, producer, boundary,
        int(view.identity['patch_location'], 16), frozen_view=view)
    assert admitted['frozen_inputs'] == view.binding and binding['count'] == 0
    for different in (later, same_rows):
        with pytest.raises(ValueError, match='different frozen view'):
            gpe._observations(work, path, producer, boundary,
                int(view.identity['patch_location'], 16), frozen_view=different)
    for different in (later, same_rows):
        path.write_text(json.dumps(_frozen_analysis(different, path.parent)))
        with pytest.raises(ValueError, match='different frozen view'):
            gpe._observations(work, path, producer, boundary,
                int(view.identity['patch_location'], 16), frozen_view=view)
    path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match='requires its frozen view'):
        gpe._observations(work, path, producer, boundary, int(view.identity['patch_location'], 16))
    plan['concrete_snapshot']['identity'] = {**view.identity, 'binary': 'foreign'}
    path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match='different frozen view'):
        gpe._observations(work, path, producer, boundary,
            int(view.identity['patch_location'], 16), frozen_view=view)


def test_frozen_plan_membership_is_metadata_only_and_cached(frozen_inputs, tmp_path, monkeypatch):
    from binradar import frozen_corpus
    _, _, view, _, _ = frozen_inputs
    analysis = _frozen_analysis(view, tmp_path)
    analysis['slots'] = observation(view.identity['original_sha256'],
                                    int(view.identity['patch_location'], 16))['slots']
    frozen_corpus._CACHE.clear()
    gpe._FROZEN_PLAN_CHECKS.clear()
    original_open = Path.open
    def no_inventory(path, *args, **kwargs):
        assert path != view.inventory_path, 'plan admission decoded the whole inventory'
        return original_open(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', no_inventory)
    loads = []
    load_view = frozen_corpus.load_view
    def loaded(*args, **kwargs):
        loads.append(args[0])
        return load_view(*args, **kwargs)
    monkeypatch.setattr(frozen_corpus, 'load_view', loaded)
    first = gpe.validate_frozen_plan(analysis, view.path, base=tmp_path)
    assert first._rows is None and loads == [view.path]
    with monkeypatch.context() as patch:
        def no_work(*args, **kwargs):
            pytest.fail('repeated plan binding performed admission or serialization')
        patch.setattr(gpe, '_admitted_view', no_work)
        patch.setattr(gpe, '_referenced_view', no_work)
        patch.setattr(gpe, '_digest', no_work)
        patch.setattr(Path, 'stat', no_work)
        for _ in range(5):
            assert gpe.validate_frozen_plan(analysis, view.path, base=tmp_path) is first
    assert len(gpe._FROZEN_PLAN_CHECKS) == 1
    analysis['corpus_inventory']['usable_ids'] = ['corpus:outside-cut']
    with pytest.raises(ValueError, match='different frozen inventory'):
        gpe.validate_frozen_plan(analysis, view.path, base=tmp_path)


@pytest.mark.parametrize('old_receipt', ['missing', 'corrupt'])
def test_equivalent_explicit_view_replaces_only_missing_receipt(frozen_inputs, tmp_path, old_receipt):
    from binradar import frozen_corpus
    _, _, view, later, _ = frozen_inputs
    analysis = _frozen_analysis(view, tmp_path)
    manifest = {'run': view.run_binding, 'input_mode': 'frozen',
                'frozen_view': view.reference(tmp_path), 'frozen_inputs': view.binding}
    replacement = view.path.with_name('equivalent.json')
    replacement.write_bytes(view.path.read_bytes() + b' ')
    alternate = frozen_corpus.load_view(replacement, verify_inputs=False)
    assert alternate.binding == view.binding and alternate.run_binding == view.run_binding
    if old_receipt == 'missing':
        view.path.unlink()
        assert gpe.generation_frozen_view(tmp_path, manifest, frozen_view=alternate) is alternate
        assert gpe.validate_frozen_plan(analysis, alternate, base=tmp_path) is alternate
        with pytest.raises(ValueError, match='frozen view'):
            gpe.generation_frozen_view(tmp_path, manifest, frozen_view=later)
        with pytest.raises(ValueError, match='frozen view'):
            gpe.validate_frozen_plan(analysis, later, base=tmp_path)
    else:
        view.path.write_bytes(b'{}')
        with pytest.raises(ValueError, match='checksum'):
            gpe.generation_frozen_view(tmp_path, manifest, frozen_view=alternate)
        with pytest.raises(ValueError, match='checksum'):
            gpe.validate_frozen_plan(analysis, alternate, base=tmp_path)


def test_cached_plan_does_not_replace_generation_boundary_validation(frozen_inputs, tmp_path):
    source, _, view, _, _ = frozen_inputs
    analysis = _frozen_analysis(view, tmp_path)
    manifest = {'run': view.run_binding, 'input_mode': 'frozen',
                'frozen_view': view.reference(tmp_path), 'frozen_inputs': view.binding}
    assert gpe.validate_frozen_plan(analysis, view, base=tmp_path) is view
    (source / 'destinations').write_text('1\n')
    with pytest.raises(ValueError, match='frozen init identity changed'):
        gpe.generation_frozen_view(tmp_path, manifest, frozen_view=view)


@pytest.mark.parametrize('defect', ['missing-reference', 'checksum', 'binding', 'mode'])
def test_frozen_generation_reference_never_falls_back_to_physical_run(frozen_inputs, tmp_path, defect):
    source, run, view, later, same_rows = frozen_inputs
    manifest = {'run': view.run_binding, 'input_mode': 'frozen',
                'frozen_view': view.reference(tmp_path), 'frozen_inputs': view.binding}
    if defect == 'missing-reference':
        del manifest['frozen_view']
    elif defect == 'checksum':
        manifest['frozen_view']['sha256'] = 'f' * 64
    elif defect == 'binding':
        manifest['frozen_inputs'] = later.binding
    else:
        del manifest['input_mode']
    with pytest.raises(ValueError, match='frozen'):
        gpe.generation_frozen_view(tmp_path, manifest)


@pytest.mark.parametrize('fallback', [False, True])
def test_frozen_generation_reload_preserves_cut_and_never_opens_suffix(
        frozen_inputs, tmp_path, monkeypatch, fallback):
    source, run, view, later, same_rows = frozen_inputs
    path = tmp_path / 'plan.json'
    analysis = _frozen_analysis(view, path.parent)
    if fallback:
        analysis.update(analysis_status='missing_target_crash', k0_fallback=True)
    path.write_text(json.dumps(analysis))
    suffix = run / 'minimized/2'
    opened, stated = Path.open, Path.stat

    def selected_open(path, *args, **kwargs):
        assert path != suffix, 'generation opened excluded payload'
        return opened(path, *args, **kwargs)

    def selected_stat(path, *args, **kwargs):
        assert path != suffix, 'generation inspected excluded payload'
        return stated(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'open', selected_open)
    monkeypatch.setattr(Path, 'stat', selected_stat)

    def controlled_build(work, original, location, destination, site, plan, inputs,
                         layout, observation, producer, **kwargs):
        providers = {'allocator': None, 'quarantine_bytes': 0}
        binding = gpe._capture_binding(plan, location, destination, observation, providers, 'e' * 64)
        artifact, runtime = work / 'fixture.brgpatched', work / 'gpe-runtime.brgm'
        artifact.write_bytes(b'inert generation artifact; never executed')
        runtime.write_bytes(gpe.encode_manifest(binding))
        files = (artifact, runtime, work / 'observation-plan.json')
        return {'schema_version': 1, 'gpe_version': 1, 'brgc_version': 1, 'selector_version': 1,
                'artifact': artifact.name, 'runtime_manifest': runtime.name,
                'files': {item.name: digest(item.read_bytes()) for item in files},
                'run': producer, 'plan': gpe._plan_fields(plan),
                'site': {'address': location}, 'destination': destination,
                'observation': observation, 'providers': providers,
                'execution_sha256': 'e' * 64, 'brgc_binding': gpe.encode_binding(binding).hex(),
                'verified': False}

    monkeypatch.setattr(gpe, '_build', controlled_build)
    output = tmp_path / 'generation'
    generation = gpe.build_generation(source, run, output, observation_plan=path,
        inputs=gpe.Inputs(registers_only=True), frozen_view=view)
    assert generation.manifest['run'] == view.run_binding == gpe._run_binding(run)[0]
    assert generation.manifest['frozen_inputs'] == view.binding
    assert gpe.load_generation(output, run).manifest == generation.manifest
    assert gpe.load_generation(output, run, frozen_view=view).manifest == generation.manifest
    for different in (later, same_rows):
        with pytest.raises(ValueError, match='different frozen view'):
            gpe.load_generation(output, run, frozen_view=different)
    manifest = json.loads((output / 'generation.json').read_bytes())
    manifest['frozen_view'] = later.reference(output)
    manifest['frozen_inputs'] = later.binding
    manifest['generation_id'] = gpe._digest({key: value for key, value in manifest.items()
                                             if key != 'generation_id'})
    (output / 'generation.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='different frozen view'):
        gpe.load_generation(output, run)


def test_frozen_observations_accept_committed_source_without_certification(original, tmp_path):
    source, run, writer = prepared(tmp_path, original)
    work = tmp_path / 'work'
    work.mkdir()
    path = tmp_path / 'plan.json'
    try:
        bound, boundary = gpe._run_binding(run)
        # A planning prefix is nonempty; its identity/source is independent of
        # any optional target-reproduction certification annotation.
        boundary.update(sequence=1, offset=boundary['offset'] + 1, prefix_sha256='b' * 64)
        plan = observation(bound['identity']['original_sha256'], original[1]['scalar_site'],
                           concrete_snapshot={'identity': bound['identity'], 'boundary': boundary},
                           concrete_source={**boundary, 'kind': 'committed-prefix'})
        path.write_text(json.dumps(plan))
        admitted, binding = gpe._observations(work, path, bound, boundary, original[1]['scalar_site'])
        assert admitted == plan and binding['count'] == 1
        plan['concrete_source']['run_id'] = 'another-run'
        path.write_text(json.dumps(plan))
        with pytest.raises(ValueError, match='different concrete snapshot'):
            gpe._observations(work, path, bound, boundary, original[1]['scalar_site'])
        path.write_text(json.dumps(observation('f' * 64, original[1]['scalar_site'])))
        with pytest.raises(ValueError, match='binding mismatch'):
            gpe._observations(work, path, bound, boundary, original[1]['scalar_site'])
    finally:
        writer.close('cancelled')


def test_completed_source_observation_binding(original, tmp_path):
    _, run, _ = prepared(tmp_path, original, streamed=False)
    work = tmp_path / 'work'
    work.mkdir()
    bound, boundary = gpe._run_binding(run)
    plan = observation(bound['identity']['original_sha256'], original[1]['scalar_site'],
                       concrete_source={'identity_sha256': digest((run / 'original-identity.json').read_bytes()),
                                        'minimizer_sha256': digest((run / 'minimizer.sbsv').read_bytes())})
    path = tmp_path / 'plan.json'
    path.write_text(json.dumps(plan))
    assert gpe._observations(work, path, bound, boundary, original[1]['scalar_site'])[1]['count'] == 1


def _stack_generation(work, original, slots):
    source, run, _ = prepared(work, original, site='stack_site', streamed=False)
    env_path = source / 'generate-concrete.env'
    setup.save_env({**setup.load_env(env_path), 'TEST_CMD': 't @@'}, env_path)
    identity_path = run / 'original-identity.json'
    identity = json.loads(identity_path.read_bytes())
    identity['invocation'] = ['t', '@@']
    identity_path.write_text(json.dumps(identity))
    path = work / 'plan.json'
    path.write_text(json.dumps(observation(identity['original_sha256'], original[1]['stack_site'],
                                           slots=slots)))
    generation = gpe.build_generation(source, run, work / 'generation', observation_plan=path)
    return source, run, generation


def _rsp_slot(index, offset, width, signed=False):
    return {'id': index, 'kind': 'deref_chain', 'root': {'kind': 'reg', 'reg': 'rsp'},
            'offsets': [offset], 'width': width, 'signed': signed}


@pytest.fixture(scope='module')
def selected_stack(tmp_path_factory, original, e9_tools):
    slots = [_rsp_slot(0, 0, 1), _rsp_slot(1, 131, 2, True), _rsp_slot(2, 320, 4),
             _rsp_slot(3, 4079, 8)]
    return _stack_generation(tmp_path_factory.mktemp('stack-scalars'), original, slots)


@pytest.mark.parametrize('engine', ['native', 'qasan'])
@pytest.mark.parametrize('active', [False, True])
def test_selected_stack_captures_only_frozen_scalars(selected_stack, engine, active, tmp_path):
    from types import SimpleNamespace
    from binradar.gpe_capture import decode_program, evaluate_program, read_capture, frame_layout
    from binradar.gpe_qasan import GpeQasan
    source, run, built = selected_stack
    generation = gpe.load_generation(built.artifact.parent, run)
    assert generation.observation_slots == built.observation_slots
    assert [s['width'] for s in generation.observation_slots] == [1, 2, 4, 8]
    assert len(generation.manifest['instrumentation']['entries']) == 1
    assert not generation.plan.stack_size
    assert frame_layout(generation.plan)['size'] - frame_layout(replace(
        generation.plan, observation_count=0, signed_observations=0))['size'] == 40
    statement = ('if (obs[0] == 0 && obs[1] == -2 && obs[2] == 4294967295 && obs[3] == 73) '
                 'goto error_handling;')
    candidate = compile_patch(statement, generation.plan)
    identity = int(active)
    selected = statement if active else NEUTRAL
    with (tmp_path / 'stack.brgc').open('w+b') as capture:
        if engine == 'native':
            selection = generation.selection(identity, selected)
            proc = subprocess.run([str(generation.artifact), 't'], capture_output=True, timeout=5,
                env={'PATH': os.defpath, 'PATCH_CACHED_FD': str(capture.fileno()), **selection},
                pass_fds=(capture.fileno(),))
            assert proc.returncode == (128 if active else 7), proc.stderr
        else:
            runner = GpeQasan(generation, source, generation.artifact)
            try:
                staged = tmp_path / 'input'
                shutil.copyfile(source / 'poc', staged)
                choice = SimpleNamespace(id=identity, descriptor=compile_patch(selected, generation.plan))
                probe, branches, failure = runner.probe(staged, tmp_path, 10, 6144,
                                                        selection=choice, capture=capture)
                assert failure is None and probe.exit_info == 'ok', (failure, branches)
            finally:
                runner.close()
        capture.seek(0)
        recorded = read_capture(capture.read(), generation.binding, identity, 0)
    assert recorded.complete and recorded.branches == (identity,)
    hit, = recorded.records
    assert hit.stack == b'' and hit.observation_status == (0, 0, 0, 0)
    assert hit.observations == (0, (1 << 64) - 2, 0xffffffff, 73)
    assert evaluate_program(decode_program(candidate, generation.plan), hit) == 1
    with pytest.raises(ValueError, match='stack'):
        generation.selection(1, 'if (true || stack(0, 1) == 0) goto error_handling;')


@pytest.mark.parametrize('brgc', [False, True], ids=['standalone', 'brgc'])
def test_stack_observation_is_independent_of_tracker_and_adjacent_bytes(selected_stack, tmp_path, brgc):
    # Exercise the generated rows on a private readable page with a gap before
    # the final slot. Decision-only must not touch the unvisited fields.
    _, _, generation = selected_stack
    work = generation.artifact.parent
    source = tmp_path / 'stack.c'
    source.write_text(r'''
#define TAOSC_DEST 0
#include "br_general_patch.c"
int main(int argc, char **argv, char **envp) {
    init(argc, (const char *const *)argv, envp);
    static unsigned char pages[8192] __attribute__((aligned(4096)));
    pages[4096] = 73;
    struct STATE state = {.rsp=(uintptr_t)pages + 17, .rip=BROBS_PATCH_LOCATION};
    if (mprotect(pages, 4096, PROT_NONE)) return 10;
    brobs_tracker_failed = 1;
    struct gpe_hit h = {.state=&state, .frame=&gpe_record.frame};
    if (gpe_evaluate(&gpe_selected, &h) != GP_REPAIR) return 11;
    if (gpe_collect(&h, &gpe_record) || h.frame->obs.status[0] != BR_OBS_UNMAPPED ||
        h.frame->obs.status[3] || h.frame->obs.values[3] != 73) return 12;
    if (gpe_evaluate(&gpe_selected, &h) != GP_REPAIR) return 13;
    if (gpe_hex("475045012006000200") || gpe_evaluate(&gpe_selected, &h) != GP_TRAP) return 14;
    /* Force EBADF on write after successful validation and drain. An earlier
     * EFAULT on the protected page must not have disabled the channel. */
    brobs_pipe[1] = brobs_pipe[0];
    brobs_pipe_flags[1] = brobs_pipe_flags[0];
    if (!brobs_validate_channel()) return 15;
    state.rsp = (uintptr_t)pages + 4096;
    h = (struct gpe_hit){.state=&state, .frame=&gpe_record.frame};
    if (gpe_evaluate(&gpe_selected, &h) != GP_UNAVAILABLE || brobs_channel_live) return 16;
    return 0;
}
''')
    binary = tmp_path / 'stack'
    flags = ['-DGPE_BRGC'] if brgc else []
    command(['cc', '-O2', '-fno-builtin', *flags, '-I' + str(work),
             '-I' + str(paths.BR_GENERAL_SOURCE.parents[2] / 'utils/e9patch/examples'), source, '-o', binary], tmp_path)
    statement = 'if (obs[3] == 73 || obs[0] == 0) goto error_handling;'
    result = subprocess.run([binary], env={**os.environ, **generation.selection(1, statement)},
                            capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr


def test_stack_root_and_direct_leaf_coexist(original, e9_tools, tmp_path):
    direct = _rsp_slot(0, 4088, 8)
    pointer = dict(direct, id=1, root={'kind': 'stack', 'offset': 4088}, offsets=[0])
    _, _, generation = _stack_generation(tmp_path, original, [direct, pointer])
    assert len(generation.manifest['instrumentation']['entries']) > 1
    statement = 'if (obs[0] != 7 && obs[1] == 7) goto error_handling;'
    assert execute(generation, 't', generation.selection(1, statement)).returncode == 128


@pytest.mark.parametrize('offset', [4088, 4096], ids=['collector-minimum', 'explicit-extent'])
def test_stack_observation_plan_boundary(original, e9_tools, tmp_path, offset):
    source, run, _ = prepared(tmp_path, original, site='stack_site', streamed=False)
    # Init's extent is deliberately sufficient but must never be imported.
    (source / 'stack-size').write_text('8192\n')
    path = tmp_path / 'plan.json'
    path.write_text(json.dumps(observation(digest((source / 'fixture.orig').read_bytes()),
        original[1]['stack_site'], slots=[{'id': 0, 'kind': 'deref_chain', 'width': 8,
            'signed': False, 'root': {'kind': 'stack', 'offset': offset}, 'offsets': [0]}])))
    inputs = gpe.Inputs()
    output = tmp_path / 'generation'
    if offset == 4096:
        with pytest.raises(ValueError, match='stack root exceeds observation stack extent'):
            gpe.build_generation(source, run, output, observation_plan=path)
        assert not output.exists()
        inputs = gpe.Inputs(stack_size=offset + 8)
    generation = gpe.build_generation(source, run, output, observation_plan=path, inputs=inputs)
    assert generation.plan.stack_size == inputs.stack_size
    assert execute(generation, 't').returncode == 7
    assert execute(generation, 't', generation.selection(1,
        'if (valid(obs[0]) && obs[0] == 7) goto error_handling;')).returncode == 128
    if offset == 4088:
        with pytest.raises(ValueError, match='stack'):
            generation.selection(2, 'if (stack(0, 8) == 0) goto error_handling;')


def test_capability_gaps_leave_scalar_guards_eligible(tmp_path, monkeypatch):
    site = Site(b'\x90', (), 0, None, (), 'nop')
    inputs = gpe.Inputs(heap='plt', lifetime=True, permissions=True)
    plan = inputs.resolve(site, [])
    def unexpected(*args, **kwargs):
        raise AssertionError('absent memory queries must not install provider dependencies')
    monkeypatch.setattr(gpe.observations, '_allocator_routes', unexpected)
    plan, spec, defines, providers = gpe._instrument(tmp_path, tmp_path / 'unused', 0x1000,
                                                   plan, inputs, gpe.observations.ObservationLayout())
    assert compile_patch('if (rax == 0) goto error_handling;', plan)
    for expr in ('heap_oob(mem[0])', 'freed(mem[0])', 'access_denied(mem[0])'):
        with pytest.raises(ValueError):
            compile_patch(f'if ({expr}) goto error_handling;', plan)
    assert providers['capability_gaps'] and providers['allocator'] is None
    assert len(spec.entries) == 1 and defines == []


def test_unavailable_allocator_preserves_memory_and_scalar_inputs(tmp_path, monkeypatch):
    site = Site(b'\x8b\x07', (), 1, None, (), 'mov', memory_widths=(4,), memory_access=(1,))
    inputs = gpe.Inputs(heap='plt', lifetime=True, projection=True, permissions=True)
    monkeypatch.setattr(gpe.observations, '_allocator_routes', lambda *args, **kwargs: ([], []))
    monkeypatch.setattr(gpe, 'libc_plt_symbols', lambda *args: {})
    plan, spec, _, providers = gpe._instrument(tmp_path, tmp_path / 'unused', 0x1000,
                                              inputs.resolve(site, []), inputs, gpe.observations.ObservationLayout())
    assert plan.memory_count == plan.denied_mask == 1
    assert not (plan.heap_mask or plan.freed_mask or plan.projection)
    assert compile_patch('if (mem[0].size == 4 && rax == 0) goto error_handling;', plan)
    with pytest.raises(ValueError):
        compile_patch('if (none(c, true)) goto error_handling;', plan)
    assert providers['capability_gaps'] and len(spec.entries) == 1


def test_trace_ring_does_not_assume_a_wrapper_uses_allocator_arguments(tmp_path, monkeypatch):
    from binradar.binradar_taosc_predicates import AllocatorTrace
    site = Site(b'\x8b\x07', (), 1, None, (), 'mov', memory_widths=(4,), memory_access=(1,))
    trace = AllocatorTrace('malloc', [(0, '1100'), (1, '1200')], ['1105'])
    monkeypatch.setattr(gpe, 'parse_allocator_trace', lambda *a: trace)
    monkeypatch.setattr(gpe, 'decode_site', lambda *a: Site(b'\xe8\0\0\0\0', (), 0, None, (), 'call'))
    inputs = gpe.Inputs(heap='ring', lifetime=True, lifetime_source='qasan')
    plan, _, _, providers = gpe._instrument(tmp_path, tmp_path / 'unused', 0x1000,
        inputs.resolve(site, []), inputs, gpe.observations.ObservationLayout())
    assert plan.heap_mask == 0 and plan.freed_mask == 1
    assert providers['allocator'] is None
    assert providers['allocator_availability']['reason'] == 'unproved-trace-allocator-abi'


@pytest.mark.parametrize('qasan', [False, True])
def test_fresh_provider_fallback_preserves_only_available_independent_capabilities(tmp_path, monkeypatch,
                                                                                 qasan):
    site = Site(b'\x8b\x07', (), 1, None, (), 'mov', memory_widths=(4,), memory_access=(1,))
    inputs = gpe.Inputs(heap='plt', projection=True, lifetime=True,
                        lifetime_source='qasan' if qasan else 'plt', permissions=True)
    monkeypatch.setattr(gpe.observations, '_allocator_routes', lambda *a, **k: ([], []))
    monkeypatch.setattr(gpe, 'libc_plt_symbols', lambda *a: {})
    plan, _, _, providers = gpe._instrument(tmp_path, tmp_path / 'unused', 0x1000,
        inputs.resolve(site, []), inputs, gpe.observations.ObservationLayout())
    manifest = {'providers': providers, 'requested_inputs': asdict(inputs)}
    generation = gpe.Generation('incomplete-provider', tmp_path / 'unused', plan, 0,
                                 manifest=manifest)
    assert providers['allocator_availability']['status'] == 'unavailable'
    fallback = gpe.fresh_generation_fallback(generation, tmp_path)
    assert fallback.heap is None and not fallback.projection and fallback.permissions
    assert fallback.lifetime is qasan
    assert fallback.lifetime_source == inputs.lifetime_source
    assert plan.denied_mask == 1 and plan.freed_mask == int(qasan)
    manifest['providers']['allocator_availability']['status'] = 'available'
    assert gpe.fresh_generation_fallback(generation, tmp_path) is None


@pytest.mark.parametrize('proved_free', [False, True])
def test_mixed_allocator_entries_preserve_proved_capabilities(tmp_path, monkeypatch, proved_free):
    site = Site(b'\x8b\x07', (), 1, None, (), 'mov', memory_widths=(4,), memory_access=(1,))
    inputs = gpe.Inputs(heap='plt', lifetime=True, projection=True)
    entries = [(0x1100, 0), (0x1120, 2), (0x1130, 3), (0x1140, 1)]
    if proved_free:
        entries.append((0x1150, 3))
    calls = [(0x2000, 0x2005, 1), (0x2010, 0x2015, 0), (0x2020, 0x2023, -1)]
    names = {0x1100: 'malloc', 0x1140: 'custom_calloc', 0x1150: 'free'}
    monkeypatch.setattr(gpe.observations, '_allocator_routes', lambda *args, **kwargs: (entries, calls))
    monkeypatch.setattr(gpe, 'libc_plt_symbols', lambda *args: names)
    monkeypatch.setattr(gpe.observations, '_runtime_allocator_routes',
                        lambda *args: (entries, calls[:2]))
    slots = [{'id': 0, 'kind': 'heap_meta', 'signed': False,
              'root': {'kind': 'alloc_site', 'site_pc': '0x2015'}}]
    layout = gpe.observations.observation_layout(tmp_path / 'unused', slots, gpe=True)
    plan, spec, _, providers = gpe._instrument(tmp_path, tmp_path / 'unused', 0x1000,
                                              inputs.resolve(site, slots), inputs, layout)
    hooks = dict(spec.entries)
    assert plan.heap_mask == 1 and plan.projection
    assert plan.freed_mask == int(proved_free)
    assert providers['allocator'] == 'main-libc-plt'
    assert 'not process-wide' in providers['scope']
    assert hooks['0x1100'].startswith('cwe805_alloc_entry(addr,0,')
    assert ('0x1150' in hooks) == proved_free
    for excluded in (0x1120, 0x1130, 0x1140):
        assert hex(excluded) not in hooks
        assert any(hex(excluded) in gap for gap in providers['capability_gaps'])
    # Preserve the original observation-site index, including gaps before it;
    # all direct, wrapper and indirect return candidates remain available.
    assert hooks['0x2015'].startswith('cwe805_alloc_leave(1,')
    assert hooks['0x2005'].startswith('cwe805_alloc_leave(0,')
    assert hooks['0x2023'].startswith('cwe805_alloc_leave(4294967295,')
    assert compile_patch('if (heap_oob(mem[0])) goto error_handling;', plan)
    if proved_free:
        assert compile_patch('if (freed(mem[0])) goto error_handling;', plan)
        assert providers['lifetime'] == 'requested-bytes'
    else:
        with pytest.raises(ValueError):
            compile_patch('if (freed(mem[0])) goto error_handling;', plan)
        assert providers['lifetime'] is None
        assert any('no proved free or realloc' in gap for gap in providers['capability_gaps'])


@pytest.mark.parametrize('heap', [None, 'plt', 'ring'])
def test_qasan_lifetime_generation_keeps_exact_artifact_and_profile(original, e9_tools, tmp_path,
                                                                    heap):
    from binradar.gpe_selection import fixed_templates
    source, run, _ = prepared(tmp_path, original, site='memory_site', streamed=False)
    symbols = original[1]
    if heap == 'ring':
        trace = source / 'trace'
        trace.mkdir()
        (trace / 'malloc.calls').write_text(
            f"0 {symbols['allocation_call']:x}\n1 {symbols['allocation_outer']:x}\n")
        (trace / 'malloc.returns').write_text(f"{symbols['allocation_return']:x}\n")
    built = gpe.build_generation(source, run, tmp_path / 'shadow-generation',
        inputs=gpe.Inputs(lifetime=True, lifetime_source='qasan', heap=heap,
                          projection=heap is not None))
    saved = gpe.load_generation(built.artifact.parent, run)
    assert saved.manifest == built.manifest and saved.binding == built.binding
    assert saved.binding.provider == 3
    assert not any((saved.binding.alignment, saved.binding.lifetime_capacity,
                    saved.binding.quarantine_bytes, saved.binding.quarantine_slots))
    assert saved.manifest['providers']['lifetime'] == 'qasan-heap-freed-shadow-v1'
    assert saved.manifest['providers']['allocator'] == {
        None: None, 'plt': 'main-libc-plt', 'ring': 'trace-ring'}[heap]
    assert saved.plan.freed_mask == 1
    assert saved.plan.heap_mask == int(heap is not None)
    assert saved.plan.projection is (heap is not None)
    assert fixed_templates('CWE-416', saved) == ('if (freed(mem[0])) goto error_handling;',)
    hooks = dict(saved.manifest['instrumentation']['entries'])
    if heap is None:
        assert len(hooks) == 1
    else:
        assert hex(symbols['allocation_return']) in hooks
        assert ('cwe805_alloc_leave(' if heap == 'plt' else 'set_base(') in hooks[
            hex(symbols['allocation_return'])]
    if heap is None:
        # Native execution cannot silently fall back to main-PLT lifetime history.
        result = execute(saved, mode='m', selection=saved.selection(1,
            'if (freed(mem[0])) goto error_handling;'))
        assert result.returncode == 125 and b'required input unavailable' in result.stderr
        assert execute(saved, mode='m', selection=saved.selection(1,
            'if (false && freed(mem[0])) goto error_handling;')).returncode == 7


def test_contradictory_provider_policy_is_explicit():
    site = Site(b'\x90', (), 0, None, (), 'nop')
    with pytest.raises(ValueError, match='ring cannot supply lifetime'):
        gpe.Inputs(heap='ring', lifetime=True).resolve(site, [])
    with pytest.raises(ValueError, match='quarantine requires'):
        gpe.Inputs(quarantine_bytes=32).resolve(site, [])


def test_standalone_cli_uses_input_defaults(original, e9_tools, tmp_path, capsys):
    source, run, _ = prepared(tmp_path, original, streamed=False)
    (source / 'stack-size').write_text('8192\n')
    output = tmp_path / 'generation'
    parser = argparse.ArgumentParser()
    parser.add_argument('-w', '--workdir', type=Path)
    gpe.add_arguments(parser)
    args = parser.parse_args(['-w', str(source), '--concrete-run', str(run),
                              '--output', str(output)])
    gpe.prepare(args)
    summary = json.loads(capsys.readouterr().out)
    generation = gpe.load_generation(output, run)
    assert Path(summary['artifact']) == generation.artifact
    assert generation.plan == gpe.Inputs().resolve(gpe.decode_site(
        source / 'fixture.orig', original[1]['scalar_site']), [])
    assert execute(generation, selection=generation.selection(1,
        'if (op[0] == 0) goto error_handling;')).returncode == 128


@pytest.mark.parametrize('trap_count', [0, 3])
def test_build_records_extracted_native_traps(original, tmp_path, monkeypatch, capsys, trap_count):
    binary, symbols = original
    work = tmp_path / 'work'
    work.mkdir()
    site = gpe.decode_site(binary, symbols['scalar_site'])
    inputs = gpe.Inputs(registers_only=True)
    parser_calls = []
    parse_config = setup.parse_e9patch_config

    def parse_once(artifact):
        parser_calls.append(artifact)
        return parse_config(artifact)

    def synthetic_backend(workdir, original_binary, metadata, artifact, *args, **kwargs):
        assert kwargs['require_qemu_compatible'] is False
        # Exercise the actual config parser and metadata extraction once at
        # the E9 boundary; no compiler/backend or vulnerable subject is run.
        config = setup.E9_CONFIG_STRUCT
        values = list(config.unpack(bytes(config.size)))
        values[0] = b'E9PATCH\0'
        values[3] = setup.PAGE_SIZE
        values[4] = 0x70000000
        values[20] = trap_count
        artifact.write_bytes(config.pack(*values))
        metadata.write_text('{}\n')
        return setup.extract_e9_runtime_metadata(artifact, original_binary=original_binary,
                                                  require_qemu_compatible=False)

    for name in ('e9tool', 'e9compile', 'e9patch'):
        monkeypatch.setattr(gpe.paths, name, lambda: sys.executable)
    monkeypatch.setattr(gpe, '_compile_plugin', lambda *args, **kwargs: None)
    monkeypatch.setattr(setup, 'parse_e9patch_config', parse_once)
    monkeypatch.setattr(setup, '_build_e9_and_extract_metadata', synthetic_backend)
    monkeypatch.setattr(gpe, '_check_hooks', lambda *args: None)
    manifest = gpe._build(work, binary, symbols['scalar_site'], 0, site,
                          inputs.resolve(site, []), inputs, gpe.observations.ObservationLayout(),
                          gpe.observations.zero_observation_binding(),
                          {'identity': {'original_sha256': digest(binary.read_bytes())}})
    assert len(parser_calls) == 1
    assert manifest['e9']['num_traps'] == trap_count
    assert 'qemu_compatible' not in manifest['e9']
    stderr = capsys.readouterr().err
    if trap_count:
        assert f'{trap_count} E9 B0 trap(s)' in stderr
        assert 'QEMU' in stderr and 'seccomp' in stderr and 'native build remains usable' in stderr
    else:
        assert 'Warning:' not in stderr


@pytest.mark.parametrize('origin', [None, 'native', 'qasan'])
@pytest.mark.parametrize('lifetime', [False, True])
@pytest.mark.parametrize('weakness', [None, '', 'unknown', 'CWE-617', 'CWE-369',
                                      'CWE-416', 'CWE-805', 'CWE-823'])
def test_new_generation_manifest_matches_saved_json_without_reread(tmp_path, monkeypatch, weakness,
                                                                  lifetime, origin):
    source, run, output = (tmp_path / name for name in ('source', 'run', 'generation'))
    source.mkdir()
    run.mkdir()
    original = source / 'benign.orig'
    original.write_bytes(b'inert generation identity')
    if weakness is not None:
        (source / 'weakness').write_text(f'  {weakness}\n', encoding='utf-8')
    from binradar.binradar_verifier import CONCRETE_ORACLE
    execution = {'engine': {'path': '/unavailable/qemu', 'sha256': 'a' * 64},
                 'runtime': {'path': '/unavailable/libqasan.so', 'sha256': 'b' * 64}}
    if origin is not None:
        execution.update(schema_version=1, oracle=CONCRETE_ORACLE if origin == 'qasan' else 'native')
    qasan = lifetime or weakness in ('CWE-416', 'CWE-805') or origin == 'qasan'
    producer = {'run_id': 'benign',
                'identity': {'original_sha256': digest(original.read_bytes()),
                             'binary': 'benign', 'invocation': ['@@']},
                'execution': execution}
    site = Site(b'\x90', (), 0, 'memcpy', (('rsi', 'rdx'), ('rdi', 'rdx')), 'call',
                gaps=('synthetic site',))
    observation = {'plan_sha256': '0' * 64}
    providers = {'allocator': 'main-libc-plt', 'quarantine_bytes': 0}
    execution = 'e' * 64
    monkeypatch.setattr(gpe, '_run_binding', lambda path: (producer, {}))
    monkeypatch.setattr(gpe, '_source', lambda *args: (original, 0x1000))
    monkeypatch.setattr(gpe, '_destinations', lambda path: [0])
    monkeypatch.setattr(gpe, 'decode_site', lambda *args: site)
    monkeypatch.setattr(gpe, '_observations', lambda *args: (None, observation))
    monkeypatch.setattr(gpe.observations, 'emit_observation_plan', lambda *args, **kwargs: None)

    def build(work, original, location, destination, site, plan, inputs, layout, observation, run,
              *, require_qemu_compatible):
        assert require_qemu_compatible is qasan
        artifact = work / 'benign.brgpatched'
        artifact.write_bytes(b'inert artifact; never executed')
        binding = gpe._capture_binding(plan, location, destination, observation, providers, execution)
        runtime = work / 'gpe-runtime.brgm'
        runtime.write_bytes(gpe.encode_manifest(binding))
        spec = gpe.InstrumentationSpec(((hex(location), 'hook()'),), o0=True)
        return {'schema_version': 1, 'gpe_version': 1, 'brgc_version': 1, 'selector_version': 1,
                'artifact': artifact.name, 'runtime_manifest': runtime.name,
                'files': {path.name: digest(path.read_bytes()) for path in (artifact, runtime)},
                'run': run, 'plan': gpe._plan_fields(plan),
                'site': {**asdict(site), 'encoded': site.encoded.hex(), 'address': location},
                'destination': destination, 'instrumentation': asdict(spec),
                'observation': observation, 'providers': providers,
                'execution_sha256': execution, 'brgc_binding': gpe.encode_binding(binding).hex(),
                'e9': {'exclude_ranges': '', 'relocated_calls': '', 'num_traps': 0},
                'verified': False}

    monkeypatch.setattr(gpe, '_build', build)
    read_bytes = Path.read_bytes
    read_text = Path.read_text

    def forbid_manifest_read(path, *args, **kwargs):
        assert path.name != 'generation.json', 'new generation must not reread its manifest'
        return read_bytes(path, *args, **kwargs)

    def forbid_manifest_text(path, *args, **kwargs):
        assert path.name != 'generation.json', 'new generation must not reread its manifest'
        return read_text(path, *args, **kwargs)

    with monkeypatch.context() as guard:
        guard.setattr(Path, 'read_bytes', forbid_manifest_read)
        guard.setattr(Path, 'read_text', forbid_manifest_text)
        generation = gpe.build_generation(source, run, output, inputs=gpe.Inputs(lifetime=lifetime))
    saved = json.loads((output / 'generation.json').read_bytes())
    assert generation.manifest == saved
    assert saved['plan']['ranges'] == ([['rsi', 'rdx'], ['rdi', 'rdx']] if lifetime else [])
    assert saved['site']['ranges'] == [['rsi', 'rdx'], ['rdi', 'rdx']]
    assert saved['site']['gaps'] == ['synthetic site']
    assert saved['instrumentation']['entries'] == [['0x1000', 'hook()']]
    assert generation.plan.ranges == (site.ranges if lifetime else ())
    assert generation.manifest == gpe.load_generation(output, run).manifest
    assert generation.generation_id == gpe._digest({key: value for key, value in saved.items()
                                                    if key != 'generation_id'})
    assert saved['execution_sha256'] == execution
    from binradar.gpe_evaluation import Evaluator, Oracle, system_oracle
    native = Oracle('normal', 17)
    if qasan:
        assert saved['qasan_system'] == {'source': str(source), 'engine': 'a' * 64, 'runtime': 'b' * 64}
        assert system_oracle(generation, native).kind == 'qasan-normal'
        assert generation.generation_id != gpe._digest({key: value for key, value in saved.items()
                                                       if key not in ('generation_id', 'qasan_system')})
        # A bound but unavailable peer is a gap, not a native outcome. No
        # process, toolchain or QASAN guest is started by this controlled seam.
        from types import SimpleNamespace
        from binradar import gpe_qasan, qasan_compat
        monkeypatch.setattr(gpe_qasan.PrivateQemuRunner, '__init__', lambda *a, **kw: None)
        monkeypatch.setattr(qasan_compat, 'require_options', lambda *a, **kw: None)
        monkeypatch.setattr(gpe_qasan.paths, 'QASAN_QEMU_BIN', str(tmp_path / 'missing-qemu'))
        monkeypatch.setattr(gpe_qasan.paths, 'qasan_library', lambda: tmp_path / 'missing-runtime')
        evaluator = SimpleNamespace(_qasan=None, generation=generation, artifact=generation.artifact,
                                    execution_policy=None)
        result = Evaluator._execute_qasan(evaluator, None, None, tmp_path, None)
        assert result.verdict == 'unavailable'
        assert 'QASAN engine missing or changed' in result.reason
        engine = tmp_path / 'bound-qemu'
        engine.write_bytes(b'inert pinned peer, never executed')
        monkeypatch.setattr(gpe_qasan.paths, 'QASAN_QEMU_BIN', str(engine))
        monkeypatch.setattr(gpe_qasan, 'cached_sha256', lambda path: 'a' * 64)
        result = Evaluator._execute_qasan(evaluator, None, None, tmp_path, None)
        assert result.verdict == 'unavailable'
        assert 'QASAN runtime missing or changed' in result.reason
    else:
        assert 'qasan_system' not in saved
        assert system_oracle(generation, native) is native
    if weakness and weakness.startswith('CWE-'):
        assert saved['weakness'] == weakness
        assert generation.generation_id != gpe._digest({key: value for key, value in saved.items()
                                                        if key not in ('generation_id', 'weakness')})
    else:
        assert 'weakness' not in saved
    if qasan:
        # Historical manifests retain their recorded native oracle even if
        # their weakness or producer would select QASAN for a fresh build.
        saved.pop('qasan_system')
        saved.pop('generation_id')
        saved['generation_id'] = gpe._digest(saved)
        (output / 'generation.json').write_text(json.dumps(saved))
        historical = gpe.load_generation(output, run)
        assert system_oracle(historical, native) is native


@pytest.fixture
def plt_builder(tmp_path, monkeypatch):
    """Controlled backend for inert bytes, retaining real hook/binding checks."""
    source, work = tmp_path / 'source', tmp_path / 'build'
    source.mkdir()
    original = source / 'benign.orig'
    original.write_bytes(b'inert original, never executed')
    entries = [(0x1100, 0), (0x1120, 3)]
    attempts, compiled = [], []
    slot = {'id': 0, 'kind': 'heap_meta', 'width': 8, 'signed': False,
            'root': {'kind': 'reg', 'reg': 'rdi'}, 'meta_op': 'obj_size',
            'allocator_ret_pcs': ['0x2025']}
    site = Site(b'\x90', (), 0, None, (), 'nop')
    run = {'run_id': 'benign', 'identity': {'original_sha256': digest(original.read_bytes())}}

    for name in ('e9compile', 'e9tool', 'e9patch'):
        monkeypatch.setattr(gpe.paths, name, lambda: sys.executable)
    monkeypatch.setattr(gpe, '_COMPILED_PLUGINS', {})
    monkeypatch.setattr(gpe, 'libc_plt_symbols', lambda *args: {0x1100: 'malloc', 0x1120: 'free'})
    monkeypatch.setattr(gpe.observations, '_probe_pc', lambda *args: 0x8888)

    def compile_guest(argv, *, cwd, **kwargs):
        include = (cwd / 'br_general_plan.inc').read_text()
        compiled.append(include.split('#define GPE_EXECUTION_SHA256 "')[1].split('"')[0])
        (cwd / gpe._PLUGIN).write_bytes(b'controlled inert plugin')
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(gpe.subprocess, 'run', compile_guest)

    def build(traps, *, optional_count=2, trace=True, require_qemu_compatible=True):
        work.mkdir()
        optional = [0x3005 + index * 16 for index in range(optional_count)]
        calls = [(0x2000, 0x2005, 0), (0x2010, 0x2015, -1), (0x2020, 0x2025, -1),
                 *((ret - 5, ret, -1) for ret in optional)]

        def routes(original, *, required_returns=None, max_calls=4096):
            selected = calls if required_returns is None else [
                call for call in calls if call[2] >= 0 or call[1] in required_returns]
            return entries, selected

        monkeypatch.setattr(gpe.observations, '_allocator_routes', routes)
        (work / 'observation-plan.json').write_text(json.dumps({
            'schema_version': 1, 'analysis_status': 'ok',
            'artifact_orig_sha256': run['identity']['original_sha256'],
            'patch_location': '0x1000', 'slots': [slot]}))
        if trace:
            (source / 'trace').mkdir()
            (source / 'trace/malloc.calls').write_text('0 2010\n')
            (source / 'trace/malloc.returns').write_text('2015\n')

        def backend(workdir, original_binary, metadata, artifact, location, spec, **kwargs):
            assert kwargs['require_qemu_compatible'] is require_qemu_compatible
            csv = workdir / 'cwe805_rets.csv'
            hooks = {int(address, 16) for address, _ in spec.entries
                     if not address.startswith('defined(')}
            table = csv.read_bytes() if csv.exists() else None
            if table is not None:
                hooks.update(int(line.split(b',')[0], 16) for line in table.splitlines())
            attempts.append({'spec': asdict(spec), 'csv': table,
                             'execution': compiled[-1], 'hooks': hooks})
            count, addresses = traps[min(len(attempts) - 1, len(traps) - 1)]
            if require_qemu_compatible and count:
                raise setup.QEMUIncompatibleE9ArtifactError(
                    'controlled B0 trap', num_traps=count, trap_addrs=addresses)
            rows = []
            for offset, address in enumerate(sorted(hooks)):
                rows.extend([json.dumps({'method': 'instruction', 'address': hex(address),
                                         'length': 1, 'offset': offset}),
                             json.dumps({'method': 'patch', 'offset': offset})])
            metadata.write_text('\n'.join(rows) + '\n')
            artifact.write_text(json.dumps({'execution': compiled[-1], 'hooks': sorted(hooks)}))
            (workdir / f'{artifact.name}.e9map.json').write_text(json.dumps({
                'original-sha256': run['identity']['original_sha256'],
                'artifact-sha256': digest(artifact.read_bytes())}))
            return setup.E9RuntimeMetadata((), (), num_traps=count)

        monkeypatch.setattr(setup, '_build_e9_and_extract_metadata', backend)
        inputs = gpe.Inputs(projection=True)
        _, observation = gpe.observations.load_observation_plan(work / 'observation-plan.json')
        layout = gpe.observations.observation_layout(original, [slot], gpe=True)
        return gpe._build(work, original, 0x1000, 0, site, inputs.resolve(site, [slot]),
                          inputs, layout, observation, run,
                          require_qemu_compatible=require_qemu_compatible)

    return build, work, attempts, compiled


@pytest.mark.parametrize('trace', [False, True], ids=['without-trace', 'with-trace'])
@pytest.mark.parametrize('optional_count', [2, 30, 31], ids=['explicit', 'csv-to-explicit', 'csv'])
def test_qasan_plt_optional_b0_prunes_and_rebinds_final_execution(plt_builder, trace, optional_count):
    build, work, attempts, compiled = plt_builder
    manifest = build([(1, (0x3005,)), (0, ())], trace=trace, optional_count=optional_count)
    assert len(attempts) == 2
    assert attempts[0]['hooks'] - attempts[1]['hooks'] == {0x3005}
    assert {0x1000, 0x1100, 0x1120, 0x2005, 0x2015, 0x2025} <= attempts[1]['hooks']
    assert manifest['instrumentation'] == attempts[1]['spec']
    assert manifest['e9']['num_traps'] == 0
    assert compiled[0] != compiled[1] == manifest['execution_sha256']
    assert manifest['execution_sha256'] == gpe._digest({
        'gpe_version': 1, 'brgc_version': 1, 'selector_version': 1,
        'run': manifest['run'], 'site': manifest['site'], 'destination': manifest['destination'],
        'plan': manifest['plan'], 'observation': manifest['observation'],
        'providers': manifest['providers'], 'instrumentation': manifest['instrumentation'],
        'return_sites_sha256': manifest['return_sites_sha256'],
        'policy': manifest['policy'], 'tools': manifest['e9']['tools']})
    manifest['generation_id'] = gpe._digest(manifest)
    generation = gpe._generation(work, manifest)
    artifact = json.loads(generation.artifact.read_bytes())
    assert artifact['execution'] == generation.binding.execution_sha256 == compiled[-1]
    assert set(artifact['hooks']) == attempts[-1]['hooks']
    csv = work / 'cwe805_rets.csv'
    if optional_count == 31:
        assert attempts[0]['spec'] == attempts[1]['spec']
        assert attempts[0]['csv'] != attempts[1]['csv']
        assert manifest['return_sites_sha256'] == manifest['files'][csv.name] == digest(csv.read_bytes())
        assert b'0x3005,' not in csv.read_bytes()
        assert b'0x2025,1\n' in csv.read_bytes()  # Frozen observation-site ordinal.
    else:
        assert not csv.exists() and manifest['return_sites_sha256'] is None
        assert csv.name not in manifest['files']


@pytest.mark.parametrize(('count', 'traps'), [
    (1, (0x1000,)), (1, (0x1100,)), (1, (0x1120,)),
    (1, (0x2005,)), (1, (0x2015,)), (1, (0x2025,)),
    (1, (0xdead,)), (2, (0x3005, 0x2005)), (2, (0x3005,)), (1, ()),
], ids=['patch-site', 'allocator-entry', 'release-entry', 'direct-return', 'trace-return',
        'observation-return', 'unknown', 'mixed-required', 'incomplete-trap-set', 'missing-trap-set'])
def test_qasan_plt_required_or_unproved_b0_is_fatal(plt_builder, count, traps):
    build, work, attempts, _ = plt_builder
    with pytest.raises(setup.QEMUIncompatibleE9ArtifactError, match='controlled B0 trap'):
        build([(count, traps)])
    assert len(attempts) == 1
    assert not (work / 'benign.brgpatched.brobs.json').exists()


def test_qasan_plt_repeated_pruned_trap_is_fatal(plt_builder):
    build, _, attempts, _ = plt_builder
    with pytest.raises(setup.QEMUIncompatibleE9ArtifactError):
        build([(1, (0x3005,))])
    assert len(attempts) == 2
    assert 0x3005 not in attempts[-1]['hooks']


def test_qasan_plt_pruning_has_three_round_limit(plt_builder):
    build, _, attempts, _ = plt_builder
    with pytest.raises(RuntimeError, match='failed to eliminate E9 B0 traps'):
        build([(1, (ret,)) for ret in (0x3005, 0x3015, 0x3025, 0x3035)], optional_count=4)
    assert len(attempts) == 4


def test_native_only_plt_b0_retains_hooks_as_diagnostic(plt_builder, capsys):
    build, _, attempts, compiled = plt_builder
    manifest = build([(1, (0x3005,))], require_qemu_compatible=False)
    assert len(attempts) == 1 and 0x3005 in attempts[0]['hooks']
    assert manifest['e9']['num_traps'] == 1
    assert manifest['execution_sha256'] == compiled[0]
    assert 'native build remains usable' in capsys.readouterr().err


def test_optional_execution_policy_binds_native_generation_and_saved_manifest(original, e9_tools, tmp_path):
    source, run, writer = prepared(tmp_path, original, streamed=False)
    policy = {'format': 'gpe-execution-policy-v1', 'case_timeout': 180,
              'memory_mb': 12288, 'mount_namespace': False,
              'capture_max_bytes': 67108864, 'lifetime_source': 'plt'}
    first = gpe.build_generation(source, run, tmp_path / 'first',
                                inputs=gpe.Inputs(registers_only=True, execution_policy=policy))
    second = gpe.build_generation(source, run, tmp_path / 'second',
                                 inputs=gpe.Inputs(registers_only=True, execution_policy={
                                     **policy, 'capture_max_bytes': 8388608}))
    assert first.manifest['execution_policy']['case_timeout'] == 180
    assert first.manifest['execution_policy']['memory_mb'] == 12288
    assert first.manifest['execution_policy']['capture_max_bytes'] == 67108864
    assert first.generation_id != second.generation_id
    assert first.binding.execution_sha256 != second.binding.execution_sha256
    assert gpe.load_generation(first.artifact.parent, run).manifest == first.manifest


def test_permission_generation_fresh_final_peer_rechecks_guest_facts(original, e9_tools, tmp_path):
    from types import SimpleNamespace
    from binradar.gpe_capture import read_capture
    from binradar.gpe_qasan import GpeQasan
    source, run, writer = prepared(tmp_path, original, site='memory_site', streamed=False)
    (source / 'fixture.orig').chmod(0o755)
    generation = gpe.build_generation(source, run, tmp_path / 'generation',
                                      inputs=gpe.Inputs(permissions=True))
    descriptor = compile_patch('if (access_denied(mem[0])) goto error_handling;', generation.plan)
    selection = SimpleNamespace(id=1, descriptor=descriptor)
    vectors = []
    for label in ('system', 'fresh-final'):
        work = tmp_path / label
        work.mkdir()
        staged = work / 'input.json'
        shutil.copyfile(source / 'poc', staged)
        runner = GpeQasan(generation, source, generation.artifact)
        try:
            with (work / 'capture.brgc').open('w+b') as capture:
                probe, branches, failure = runner.probe(staged, work, 10, 6144,
                                                        selection=selection, capture=capture)
                assert failure is None and probe.exit_info == 'ok', (failure, branches)
                capture.seek(0)
                frozen = read_capture(capture.read(), generation.binding, 1, 0)
        finally:
            runner.close()
        assert frozen.complete and frozen.branches == (0,)
        vectors.append(tuple((frame.denied, frame.branch) for frame in frozen.records))
    assert vectors == [((0, 0),), ((0, 0),)]


def test_native_permission_resident_namespace_reports_proven_layout(original, e9_tools, tmp_path):
    from binradar.gpe_replay import GPEReplayClient, resident
    source, run, writer = prepared(tmp_path, original, site='memory_site', streamed=False)
    env = setup.load_env(source / 'generate-concrete.env')
    setup.save_env({**env, 'TEST_CMD': 'm @@'}, source / 'generate-concrete.env')
    identity_path = run / 'original-identity.json'
    identity = json.loads(identity_path.read_bytes())
    identity['invocation'] = ['m', '@@']
    identity_path.write_text(json.dumps(identity))
    generation = gpe.build_generation(source, run, tmp_path / 'generation',
                                      inputs=gpe.Inputs(permissions=True))
    output = tmp_path / 'resident with spaces'
    try:
        with resident(generation, source, run, output, timeout=30, child_timeout=10,
                      attempts=1, entrypoint=original[1]['memory'], mount_namespace=True,
                      capture_max_bytes=65536) as active:
            metadata = json.loads((output / 'gpe-run.json').read_bytes())
            assert metadata['guest_layout'] == {
                'binary': '/mnt/' + generation.artifact.name, 'input': '/mnt/poc',
                'cwd': '/mnt', 'pwd': '/mnt'}
            assert metadata['mount_namespace'] is True and metadata['capture_max_bytes'] == 65536
            assert metadata['mapping_provider'] == 'guest-v1'
            assert active.inventory['mutation_ids'] == []
            assert GPEReplayClient(output / 'replay.sock', generation).status()['retained_mutations'] == 0
    except RuntimeError as error:
        if 'PermissionError' in str(error) and 'unshare' in str(error):
            pytest.skip('host denies user namespaces; deterministic refusal is covered separately')
        raise
    assert not (output / 'replay.sock').exists()
    assert not list(tmp_path.glob('.resident with spaces.runtime-*'))
    assert (source / 'poc').read_bytes() == POC
