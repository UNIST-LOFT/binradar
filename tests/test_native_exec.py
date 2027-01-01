"""Benign native diagnostics and trusted local input-version regressions."""
import subprocess
import sys

import pytest

from binradar import native_exec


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
