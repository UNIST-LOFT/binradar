"""Benign native diagnostics and trusted local input-version regressions."""
import os
import subprocess
import sys

import pytest

from binradar import native_exec


@pytest.mark.parametrize('launcher', ['native', 'planner', 'upstream-helper'])
@pytest.mark.parametrize('inherited', [None, 'C', 'C.UTF-8'])
def test_guest_locale_is_utf8_despite_inherited_ascii(tmp_path, monkeypatch, launcher, inherited):
    monkeypatch.setenv('LANG', 'C')
    monkeypatch.setenv('LC_CTYPE', 'C')
    if inherited is None:
        monkeypatch.delenv('LC_ALL', raising=False)
    else:
        monkeypatch.setenv('LC_ALL', inherited)
    code = ('import locale,os,sys; locale.setlocale(locale.LC_ALL, ""); '
            'assert os.environ["LC_ALL"] == "C.UTF-8"; '
            'encoding = locale.nl_langinfo(locale.CODESET); '
            'assert bytes([195,169]).decode(encoding) == "\\u00e9"; '
            'sys.stdout.buffer.write("\\u00e9".encode(encoding))')
    command = [sys.executable, '-I', '-S', '-c', code]
    if launcher == 'native':
        result = native_exec.run_native(command, tmp_path, timeout=3)
    else:
        if launcher == 'planner':
            from binradar.plan_observations import _environment
            environment = _environment(tmp_path, 85)
        else:
            from binradar.taosc_adapter import _helper_environment
            environment = _helper_environment(dict(os.environ), tmp_path)
        result = subprocess.run(command, cwd=tmp_path, env=environment,
                                capture_output=True, timeout=3, check=True)
    assert result.stdout == b'\xc3\xa9'


def test_targeted_fuzzer_forwards_utf8_locale_to_guest(tmp_path, monkeypatch):
    from binradar.binradar_fuzzer import TargetedSimpleFuzzer

    monkeypatch.setenv('LC_ALL', 'C')
    code = ('import locale,os; locale.setlocale(locale.LC_ALL, ""); '
            'assert os.environ["LC_ALL"] == "C.UTF-8"; '
            'assert bytes([195,169]).decode(locale.nl_langinfo(locale.CODESET)) == "\\u00e9"; '
            'print("utf8-guest")')
    fuzzer = TargetedSimpleFuzzer(str(tmp_path), str(tmp_path / 'out'),
                                  'benign', 'input', '0x10', '@@')
    monkeypatch.setattr(fuzzer, 'get_qemu_targeted_simple_command',
                        lambda *args: [sys.executable, '-I', '-S', '-c', code])
    process = fuzzer.start()
    assert process.wait(timeout=3) == 0
    assert (tmp_path / 'out/fuzzer.log').read_bytes() == b'utf8-guest\n'


def test_verbose_native_tools_keep_complete_parser_output_and_diagnostic_tail(tmp_path):
    code = ('import sys; sys.stdout.write("A" * 200000 + "parser-end\\n"); '
            'sys.stderr.write("B" * 200000 + "diagnostic-end\\n")')
    result = native_exec.run_native([sys.executable, '-c', code], tmp_path, timeout=3)
    assert result.returncode == 0
    assert result.stdout == b'A' * 200000 + b'parser-end\n'
    assert len(result.stderr) == 65536 and result.stderr.endswith(b'diagnostic-end\n')


def test_verbose_output_does_not_replace_native_execution_timeout(tmp_path):
    code = 'import sys,time; sys.stdout.write("A" * 200000); sys.stdout.flush(); time.sleep(30)'
    with pytest.raises(subprocess.TimeoutExpired):
        native_exec.run_native([sys.executable, '-c', code], tmp_path, timeout=0.05)


def test_cached_content_ignores_permission_changes_and_detects_replacement(tmp_path, monkeypatch):
    path = tmp_path / 'input'
    path.write_bytes(b'first version')
    scope = object()
    expected = native_exec.cached_sha256(path, scope=scope)
    original = native_exec.sha256
    calls = []

    def record(file):
        calls.append(file)
        return original(file)

    monkeypatch.setattr(native_exec, 'sha256', record)
    path.chmod(path.stat().st_mode ^ 0o100)
    assert native_exec.cached_sha256(path, scope=scope) == expected
    assert not calls
    replacement = tmp_path / 'replacement'
    replacement.write_bytes(b'other version')
    replacement.replace(path)
    assert native_exec.cached_sha256(path, scope=scope) != expected
    assert calls == [path.absolute()]
