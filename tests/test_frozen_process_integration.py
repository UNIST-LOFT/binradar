"""Real benign native subprocess handoffs: collection, K>0 build, resident and FINAL.

The fixture init adapter supplies a deliberately trapping toy executable instead
of running benchmark discovery. No generation, replay, coordinator, publication,
QASAN observation or FINAL implementation is replaced by a test double.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

import pytest

from binradar import concrete_stream, frozen_corpus, gpe_generation, paths

ROOT = Path(__file__).resolve().parents[1]
CONSUMER = ROOT / 'utils/taosc-llm/src'
PROGRAM = r'''
#include <stdio.h>
extern int classify(int);
__asm__(
".text\n.globl classify\n.type classify,@function\nclassify:\n"
"mov %edi,%eax\n.globl check_site\ncheck_site:\nadd $0,%eax\n"
"cmp $66,%eax\nje deliberate_trap\nxor %eax,%eax\nret\n"
".globl deliberate_trap\ndeliberate_trap:\nud2\n"
".globl first_destination\nfirst_destination:\nud2\n"
".globl second_destination\nsecond_destination:\nxor %eax,%eax\nret\n"
".size classify,.-classify\n");
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    int c = fgetc(f);
    fclose(f);
    return c == EOF ? 4 : classify(c);
}
'''

DRIVER = r'''
import json, os, shutil, subprocess, sys
from pathlib import Path
from binradar.binradar_setup import load_env
from binradar.binradar_minimizer import BinRadarMinimizer
from binradar.binradar_config import ConcreteBaseline
from binradar.binradar_verifier import BinRadarQemuRunner
mode, work = sys.argv[1], Path(sys.argv[2]).resolve()
fixture = json.loads(Path(os.environ['FROZEN_NATIVE_FIXTURE']).read_text())
if mode == 'init':
    work.mkdir()
    shutil.copy2(fixture['binary'], work / 'toy.orig')
    shutil.copy2(Path.cwd() / 'config.env', work / 'config.env')
    (work / 'inputs').mkdir()
    (work / 'inputs/crash.bin').write_bytes(b'B')
    (work / 'queue').mkdir()
    (work / 'queue/normal.bin').write_bytes(b'G')
    (work / 'queue/later.bin').write_bytes(b'Z')
    (work / 'args').write_text('toy @@\n')
    (work / 'poc').write_text('inputs/crash.bin\n')
    (work / 'weakness').write_text('unknown\n')
    (work / 'patch-format').write_text('ERM generic\n')
    (work / 'patch-location').write_text(hex(fixture['site']) + '\n')
    (work / 'destinations').write_text('\n'.join(hex(value) for value in fixture['destinations']) + '\n')
else:
    assert mode == 'collect'
    subprocess.run([sys.executable, '-m', 'binradar.binradar_setup', '--generate-concrete',
        '-w', str(work), '-c', str(work), '--collection-execution-policy',
        os.environ['BINRADAR_COLLECTION_EXECUTION_POLICY']], check=True)
    config = load_env(work / 'generate-concrete.env')
    runner = BinRadarQemuRunner.from_env(str(work), config)
    poc = work / config['POC_INPUT']
    probe = runner.test_with_original(str(poc), verbose=False)
    assert probe is not None and probe.exit_info == 'crash', runner.run_results
    run = work / 'out/br-gen-con'
    run.mkdir(parents=True)
    minimizer = BinRadarMinimizer(str(work), str(run), probe, [str(work / 'queue')],
        config, min_file_age=0, baseline=ConcreteBaseline.ORIGINAL)
    assert minimizer.run_testcases(timeout=min(float(sys.argv[3]), 5)) is False
    (run / 'probe-results.sbsv').write_text('[probe-info] ' + probe.serialize() + '\n')
    (work / 'trace').mkdir()
    (work / 'trace/qasan.log').write_text(runner.run_results.stderr)
'''


def _run(command, *, cwd, env, timeout=20):
    result = subprocess.run(list(map(str, command)), cwd=cwd, env=env,
                            capture_output=True, text=True, timeout=timeout)
    assert result.returncode == 0, (command, result.stdout, result.stderr)
    return result


@pytest.fixture
def native_collection(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(CONSUMER))
    if not all(shutil.which(tool) for tool in ('cc', 'nm', 'just')):
        pytest.skip('C compiler, nm and just required')
    peers = [paths.QASAN_QEMU_BIN, paths.TRACER_BIN, paths.qasan_library(),
             paths.e9tool(), paths.e9compile(), paths.e9patch()]
    if not all(os.access(peer, os.X_OK) for peer in peers):
        pytest.skip('matching native QASAN/tracer/E9 tools required')
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('BINRADAR_EXPERIMENT_', 'BINRADAR_OBS_', 'TAOSC_LLM_'))}
    env['PYTHONPATH'] = os.pathsep.join((str(ROOT), str(CONSUMER)))
    env['BINRADAR_QASAN_QEMU'] = str(paths.QASAN_QEMU_BIN)
    program = tmp_path / 'toy.c'
    program.write_text(PROGRAM)
    binary = tmp_path / 'toy.orig'
    _run(['cc', '-O0', '-no-pie', program, '-o', binary], cwd=tmp_path, env=env)
    symbols = {parts[2]: int(parts[0], 16) for line in
               _run(['nm', binary], cwd=tmp_path, env=env).stdout.splitlines()
               if len(parts := line.split()) == 3}
    fixture = tmp_path / 'fixture.json'
    fixture.write_text(json.dumps({'binary': str(binary), 'site': symbols['check_site'],
        'destinations': [symbols['first_destination'], symbols['second_destination']]}))
    env['FROZEN_NATIVE_FIXTURE'] = str(fixture)
    driver = tmp_path / 'fixture_driver.py'
    driver.write_text(DRIVER)
    bench, subject = tmp_path / 'bench', tmp_path / 'bench/toy'
    subject.mkdir(parents=True)
    (bench / 'exp.list').write_text('toy\n')
    (subject / 'config.env').write_text('BINARY=toy\nPOC_DIR=inputs\nPOC_INPUT=inputs/crash.bin\n'
        'TEST_CMD=@@\nBINRADAR_QEMU_EXEC_TIMEOUT=3\nBINRADAR_QEMU_MEMORY_MB=1024\n')
    runner = f'{shlex.quote(sys.executable)} {shlex.quote(str(driver))}'
    (subject / 'Justfile').write_text(
        'taosc-init workdir:\n    ' + runner + ' init {{quote(workdir)}}\n'
        'br-gen-con workdir timeout="7200":\n    ' + runner + ' collect {{quote(workdir)}} {{quote(timeout)}}\n')
    _run([sys.executable, ROOT / 'benchmarks/scripts/experiment.py', 'run', 'source',
          '--workflow', 'gpe', '--collect-only', '--collect-timeout', '5', '--jobs', '1'],
         cwd=bench, env=env, timeout=15)
    source = subject / 'source'
    collection = json.loads((source / 'frozen-corpus.json').read_bytes())
    assert collection['status'] == 'completed' and collection['corpus_status'] == 'complete', collection
    run = source / 'out/br-gen-con'
    rows, terminal = concrete_stream.completed_rows(run, symbols['check_site'], check_inputs=True)
    assert terminal == 'done' and len(rows) == 3
    assert rows[0]['original']['concrete-fault-valid'] and rows[0]['original']['exit'] == 'crash'
    assert all(row['original']['exit'] == 'ok' for row in rows[1:])
    return source, run, rows, symbols, env


def test_frozen_automatic_planning_and_independent_mutation_final(native_collection, tmp_path):
    source, _, rows, symbols, env = native_collection
    view = frozen_corpus.create_view(source, tmp_path / 'automatic/frozen-view.json',
                                     cutoff_ms=rows[1]['original']['time'])
    output = tmp_path / 'automatic/consumer'
    planned = _run([sys.executable, '-m', 'taosc_llm.incremental', 'coordinate',
        '--frozen-view', view.path, '--output', output, '--destination', hex(symbols['second_destination']),
        '--entrypoint', hex(symbols['classify']), '--mode', 'manual',
        '--statement', 'if (rax == 66) goto error_handling;', '--attempts', '1',
        '--case-timeout', '3', '--child-timeout', '3', '--workers', '2', '--subject-timeout', '30',
        '--planner-timeout', '10', '--max-evaluations', '16'], cwd=tmp_path, env=env, timeout=35)
    result = json.loads(planned.stdout)
    assert result['status'] == 'evaluated' and result['reconciled'], result
    admission = result['plan_admission']
    assert not admission['k0_fallback'] and admission['concrete_snapshot']['frozen_view'] == view.binding
    assert admission['corpus_inventory']['available_ids'] == list(view.available_ids)
    assert result['input_scope']['system']['admitted'] == len(view.rows)
    final_dir = tmp_path / 'automatic/verification'
    _run([sys.executable, '-m', 'binradar.gpe_verification', '--publication', output / 'result.json',
          '--output', final_dir, '--entrypoint', hex(symbols['classify']), '--attempts', '1',
          '--concrete-engine', 'qasan', '--timeout', '10'], cwd=tmp_path, env=env, timeout=15)
    final = json.loads((final_dir / 'gpe-final.json').read_bytes())
    assert 'mutation' in final['required_domains'] and final['concrete']['status'] == 'not_rejected', final
    # Attempt 1 is the reference only. An empty fresh inventory must not
    # inherit the successful SYSTEM result or borrow the synthesis resident.
    assert final['mutation']['reason'] == 'zero-retained-mutations', final['mutation']
    assert final['mutation']['resident_id'] and (final_dir / 'mutation/gpe-run.json').is_file()
    assert final['verdict'] == 'unavailable' and final['verified'] is False


def test_real_collection_nonempty_second_destination_resident_publication_and_final(native_collection, tmp_path):
    from taosc_llm.incremental.producers import Preparation
    from binradar.gpe_policy import resolve_execution_policy
    from binradar.gpe_verification import load_published_selection

    source, run, rows, symbols, env = native_collection
    attempt = tmp_path / 'attempt'
    view = frozen_corpus.create_view(source, attempt / 'frozen-view.json',
                                     cutoff_ms=rows[1]['original']['time'], subject='toy')
    before = {str(path.relative_to(source)): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in source.rglob('*') if path.is_file()}
    plan_path = attempt / 'planning/observation-plan.json'
    plan_path.parent.mkdir()
    inventory = {'available_ids': list(view.available_ids), 'sampled_ids': list(view.available_ids),
                 'usable_ids': list(view.available_ids)}
    # Authored input plan: actual native compilation/capture must honor this slot.
    plan = {'schema_version': 1, 'artifact_orig_sha256': view.identity['original_sha256'],
            'patch_location': hex(symbols['check_site']), 'analysis_status': 'ok',
            'slots': [{'id': 0, 'kind': 'reg', 'width': 8, 'signed': False,
                       'root': {'kind': 'reg', 'reg': 'rax'}}],
            'concrete_source': {'kind': 'frozen-view', **view.binding},
            'frozen_view': view.reference(plan_path.parent), 'frozen_inputs': view.binding,
            'concrete_snapshot': {'identity': view.identity, 'boundary': view.boundary,
                                 'frozen_view': view.binding, **inventory}, 'corpus_inventory': inventory}
    plan_path.write_text(json.dumps(plan))
    policy = resolve_execution_policy(source, options={'child_timeout': 3}, environ={})
    first = Preparation(source, attempt / 'no-llm/destination-trials/0',
                        frozen_view=view, execution_policy=policy)
    first.stage_source()
    argv = first.generation_argv(symbols['first_destination'], observation_plan=plan_path)
    assert Path(argv[argv.index('-w') + 1]) == source
    _run(argv, cwd=tmp_path, env=env)
    built = gpe_generation.load_generation(first.generation, run)
    assert built.manifest is not None
    assert built.plan.observation_count == 1 and built.manifest['observation']['count'] == 1
    assert set(path.name for path in first.workdir.iterdir()) == {'config.env', '.preparation.json'}

    # A real fresh coordinator at the same nesting as a later destination owns
    # actual build, warm, resident and search subprocesses, not prebuilt doubles.
    output = attempt / 'no-llm/runs/outer/destination-search/1'
    result = _run([sys.executable, '-m', 'taosc_llm.incremental', 'coordinate',
        '--frozen-view', view.path, '--output', output, '--observation-plan', plan_path,
        '--destination', hex(symbols['second_destination']), '--entrypoint', hex(symbols['classify']),
        '--mode', 'manual', '--statement', 'if (valid(obs[0]) && obs[0] == 66) goto error_handling;',
        '--subject-timeout', '20', '--collect-until', '14', '--search-until', '18',
        '--cleanup-reserve', '.5', '--drain-timeout', '.5', '--attempts', '1', '--child-timeout', '3',
        '--case-timeout', '3', '--workers', '2', '--first-wait', '.01', '--drained-wait', '.01',
        '--priority-cooldown', '.01', '--epoch-interval', '.01', '--max-evaluations', '16'],
        cwd=tmp_path, env=env, timeout=25)
    record = json.loads(result.stdout)
    assert record['status'] == 'evaluated' and record['reconciled'] is True, record
    assert record['candidate'] is not None and record['verified'] is False
    nested_result = output / 'result.json'
    selected = load_published_selection(nested_result)
    assert selected.generation.plan.observation_count == 1
    assert selected.generation.destination == symbols['second_destination']
    assert selected.frozen_view is not None and selected.frozen_view.binding == view.binding
    residents = list(output.glob('runs/*/resident/gpe-run.json'))
    assert len(residents) == 1
    resident = json.loads(residents[0].read_bytes())
    assert resident['generation_id'] == selected.generation.generation_id
    assert not record.get('cleanup_gaps')
    assert not list(output.rglob('original-identity.json')), 'frozen reuse launched another original producer'
    assert not list(output.rglob('toy.orig')), 'frozen preparation copied immutable init binary'

    final_dir = attempt / 'final'
    _run([sys.executable, '-m', 'binradar.gpe_verification', '--publication', nested_result,
          '--output', final_dir, '--concrete-engine', 'native', '--disable-binradar',
          '--timeout', '5'], cwd=tmp_path, env=env, timeout=10)
    final = json.loads((final_dir / 'gpe-final.json').read_bytes())
    assert final['concrete']['status'] == 'not_rejected', final
    assert final['frozen_inputs']['input_digest'] == view.binding['input_digest']
    assert len(final['concrete']['cases']) == len(view.rows)
    assert final['verified'] is True and final['verdict'] == 'not_rejected'

    # Move actual writer output without editing embedded paths; hide the old
    # source so an accidentally retained absolute locator cannot pass this test.
    moved = tmp_path.with_name(tmp_path.name + '-archive')
    shutil.copytree(tmp_path, moved)
    moved_result = moved / nested_result.relative_to(tmp_path)
    moved_selection = load_published_selection(moved_result)
    assert moved_selection.frozen_view is not None
    old_source = source.with_name(source.name + '-hidden')
    source.rename(old_source)
    try:
        warmed = _run([sys.executable, '-m', 'taosc_llm.incremental', 'warm',
            '--generation', moved_selection.generation.artifact.parent,
            '--concrete-run', moved_selection.frozen_view.run,
            '--pool', moved / 'relocated-warm', '--workers', '2', '--case-timeout', '3', '--seal'],
            cwd=moved, env=env, timeout=8)
        assert json.loads(warmed.stdout)['states'] == {'usable': len(view.rows)}
        _run([sys.executable, '-m', 'binradar.gpe_verification', '--publication', moved_result,
              '--output', moved / 'relocated-final', '--concrete-engine', 'qasan',
              '--disable-binradar', '--timeout', '5'], cwd=moved, env=env, timeout=8)
        archived = json.loads((moved / 'relocated-final/gpe-final.json').read_bytes())
        assert archived['verified'] is True and archived['verdict'] == 'not_rejected', archived
    finally:
        old_source.rename(source)
    # The ordinary automatic path must also advance from the deliberately
    # unrepaired first action to the second, with independent action journals.
    automatic = attempt / 'automatic'
    automated = _run([sys.executable, '-m', 'taosc_llm.incremental', 'coordinate',
        '--frozen-view', view.path, '--output', automatic, '--observation-plan', plan_path,
        '--entrypoint', hex(symbols['classify']), '--mode', 'no-llm',
        '--subject-timeout', '20', '--collect-until', '14', '--search-until', '18',
        '--cleanup-reserve', '.5', '--drain-timeout', '.5', '--attempts', '1', '--child-timeout', '3',
        '--case-timeout', '3', '--workers', '2', '--first-wait', '.01', '--drained-wait', '.01',
        '--priority-cooldown', '.01', '--epoch-interval', '.01', '--max-evaluations', '128',
        '--max-atoms', '32', '--beam-width', '2', '--rounds', '1'],
        cwd=tmp_path, env=env, timeout=25)
    automatic_result = json.loads(automated.stdout)
    assert automatic_result['status'] == 'evaluated' and automatic_result['reconciled'], automatic_result
    assert automatic_result['destination_search']['selected'] == 1, automatic_result
    automatic_selection = load_published_selection(automatic / 'result.json')
    assert automatic_selection.generation.destination == symbols['second_destination']
    assert automatic_selection.generation.plan.observation_count == 1
    _run([sys.executable, '-m', 'binradar.gpe_verification', '--publication', automatic / 'result.json',
          '--output', attempt / 'automatic-final', '--concrete-engine', 'qasan', '--disable-binradar',
          '--timeout', '5'], cwd=tmp_path, env=env, timeout=8)
    automatic_final = json.loads((attempt / 'automatic-final/gpe-final.json').read_bytes())
    assert automatic_final['verified'] and automatic_final['verdict'] == 'not_rejected', automatic_final
    assert before == {str(path.relative_to(source)): hashlib.sha256(path.read_bytes()).hexdigest()
                      for path in source.rglob('*') if path.is_file()}
