"""Benign host-only QEMU capability checks and their real launch callers."""
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from binradar import binradar_verifier as verifier, gpe_qasan, paths, qasan_compat as compat


def engine_fixture(path, options=compat.STACKTRACE_OPTIONS, *, status=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'#!{sys.executable}\nimport sys\n'
                    'assert sys.argv[1:] == ["--help"], "guest must not execute"\n'
                    f'print({chr(10).join(option + " address" for option in options)!r})\n'
                    f'sys.exit({status})\n')
    path.chmod(0o755)
    return path


@pytest.mark.parametrize('present', [False, True])
def test_required_e9_option_is_admitted_without_dropping_argument(tmp_path, monkeypatch, present):
    selected = engine_fixture(tmp_path / 'selected qemu', (compat.E9_OPTION,) if present else ())
    monkeypatch.setattr(paths, 'QASAN_QEMU_BIN', str(selected))
    runner = verifier.BinRadarQemuRunner(str(tmp_path), 'fixture', '@@', '0x1000')
    monkeypatch.setattr(runner, 'tracer_original_entrypoint', lambda binary: '401000')
    monkeypatch.setattr(runner, 'e9_metadata_for_binary', lambda binary: ('', []))
    if present:
        command = runner.get_qemu_stacktrace_command_for_binary('fixture.brgpatched', 'input')
        assert command[0] == str(selected)
        assert command[command.index(compat.E9_OPTION) + 1] == '0x401000'
    else:
        with pytest.raises(ValueError, match=f'{selected} lacks required option.*{compat.E9_OPTION}'):
            runner.get_qemu_stacktrace_command_for_binary('fixture.brgpatched', 'input')


def test_original_probe_does_not_require_unneeded_e9_option(tmp_path, monkeypatch):
    selected = engine_fixture(tmp_path / 'older engine', ())
    monkeypatch.setattr(paths, 'QASAN_QEMU_BIN', str(selected))
    runner = verifier.BinRadarQemuRunner(str(tmp_path), 'fixture', '@@', '0x1000')
    command = runner.get_qemu_stacktrace_command(False, 'input')
    assert command[0] == str(selected) and compat.E9_OPTION not in command


def test_system_admission_reports_engine_capability_before_generation_or_workers(tmp_path, monkeypatch):
    selected = engine_fixture(tmp_path / 'older engine', compat.STACKTRACE_OPTIONS[:-1])
    monkeypatch.setattr(paths, 'QASAN_QEMU_BIN', str(selected))
    monkeypatch.setattr(gpe_qasan, 'NamespaceWorkers', lambda: pytest.fail('incompatible engine started workers'))
    with pytest.raises(ValueError, match='lacks required option.*e9-original-entrypoint'):
        gpe_qasan.GpeQasan(SimpleNamespace(), tmp_path, tmp_path / 'artifact')


@pytest.mark.parametrize('damage', ['prefix', 'failed-query', 'replacement'])
def test_help_query_is_exact_successful_and_invalidated_on_engine_replacement(tmp_path, damage):
    selected = engine_fixture(tmp_path / 'engine')
    assert compat.require_options(selected) == selected
    if damage == 'prefix':
        engine_fixture(selected, (*compat.STACKTRACE_OPTIONS[:-1], compat.E9_OPTION + '-unused'))
    elif damage == 'failed-query':
        engine_fixture(selected, status=2)
    else:
        replacement = engine_fixture(tmp_path / 'replacement', ())
        os.replace(replacement, selected)
    with pytest.raises(ValueError, match='capability query failed|lacks required option'):
        compat.require_options(selected)


@pytest.mark.parametrize('layout', ['sibling', 'guix'])
def test_peer_cli_selects_runtime_from_same_resolved_prefix(tmp_path, capsys, layout):
    selected = engine_fixture(tmp_path / 'pair/bin/afl-qemu-trace')
    runtime = selected.with_name('libqasan.so') if layout == 'sibling' else tmp_path / 'pair/lib/afl/libqasan.so'
    runtime.parent.mkdir(parents=True, exist_ok=True)
    runtime.write_bytes(b'benign identity fixture')
    runtime.chmod(0o755)
    compat.main(['--engine', str(selected)])
    assert capsys.readouterr().out.splitlines() == [str(selected), str(runtime)]
