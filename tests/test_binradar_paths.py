"""E9 deployment overrides and Guix discovery must not silently switch tools."""

import subprocess
import sys

import pytest

from binradar import paths


@pytest.fixture(autouse=True)
def isolated_lookup(monkeypatch):
    monkeypatch.delenv("E9TOOL", raising=False)
    monkeypatch.delenv("E9COMPILE", raising=False)
    monkeypatch.delenv("E9PATCH", raising=False)
    paths._guix_e9_bin_dir.cache_clear()
    yield
    paths._guix_e9_bin_dir.cache_clear()


def no_guix(*args, **kwargs):
    pytest.fail("an explicit E9 override must not invoke Guix")


@pytest.mark.parametrize("name", ["e9tool", "e9compile", "e9patch"])
def test_explicit_relative_executable_survives_child_cwd(name, tmp_path, monkeypatch):
    executable = tmp_path / "selected tool"
    executable.symlink_to(sys.executable)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(name.upper(), "./selected tool")
    monkeypatch.setattr(paths.subprocess, "check_output", no_guix)
    assert getattr(paths, name)() == str(executable)


def test_explicit_command_name_resolves_on_path(tmp_path, monkeypatch):
    executable = tmp_path / "selected-e9tool"
    executable.symlink_to(sys.executable)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("E9TOOL", executable.name)
    monkeypatch.setattr(paths.subprocess, "check_output", no_guix)
    assert paths.e9tool() == str(executable)


@pytest.mark.parametrize("name", ["e9tool", "e9compile", "e9patch"])
def test_invalid_override_does_not_fall_back(name, tmp_path, monkeypatch):
    not_executable = tmp_path / name
    not_executable.write_text("not an executable")
    monkeypatch.setenv(name.upper(), str(not_executable))
    monkeypatch.setattr(paths.subprocess, "check_output", no_guix)
    with pytest.raises(FileNotFoundError):
        getattr(paths, name)()


def test_guix_lookup_does_not_freeze_environment_overrides(tmp_path, monkeypatch):
    store = tmp_path / "e9patch"
    binaries = store / "bin"
    binaries.mkdir(parents=True)
    for name in ("e9tool", "e9compile"):
        (binaries / name).symlink_to(sys.executable)
    monkeypatch.setattr(paths.subprocess, "check_output", lambda *a, **kw: f"{store}\n")
    monkeypatch.setenv("E9TOOL", "")
    assert paths.e9tool() == str(binaries / "e9tool")

    # Resolution of the other tool must still work from the cached store path,
    # but a later explicit override must take precedence over that cache.
    monkeypatch.setattr(paths.subprocess, "check_output", no_guix)
    monkeypatch.setenv("E9TOOL", sys.executable)
    assert paths.e9tool() == sys.executable
    assert paths.e9compile() == str(binaries / "e9compile")
    monkeypatch.delenv("E9TOOL")
    assert paths.e9tool() == str(binaries / "e9tool")


@pytest.mark.parametrize("output", ["", "relative-store\n", "/store/one\n/store/two\n"])
def test_invalid_guix_output_cannot_become_a_local_command(output, monkeypatch):
    monkeypatch.setattr(paths.subprocess, "check_output", lambda *a, **kw: output)
    with pytest.raises(RuntimeError):
        paths.e9tool()


def test_failed_guix_lookup_can_be_retried(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(23, ["guix", "build"])

    monkeypatch.setattr(paths.subprocess, "check_output", fail)
    with pytest.raises(subprocess.CalledProcessError) as error:
        paths.e9compile()
    assert error.value.returncode == 23

    store = tmp_path / "e9patch"
    (store / "bin").mkdir(parents=True)
    executable = store / "bin/e9compile"
    executable.symlink_to(sys.executable)
    monkeypatch.setattr(paths.subprocess, "check_output", lambda *a, **kw: f"{store}\n")
    assert paths.e9compile() == str(executable)


@pytest.mark.parametrize("backend_present", [True, False])
def test_backend_follows_real_frontend_not_ambient_path(tmp_path, monkeypatch, backend_present):
    selected = tmp_path / "selected"
    ambient = tmp_path / "ambient"
    selected.mkdir()
    ambient.mkdir()
    frontend = selected / "e9tool"
    frontend.write_text("#!/bin/sh\nexit 0\n")
    frontend.chmod(0o755)
    alias = tmp_path / "frontend alias"
    alias.symlink_to(frontend)
    backend = selected / "e9patch"
    if backend_present:
        backend.write_text("#!/bin/sh\nexit 0\n")
        backend.chmod(0o755)
    other_backend = ambient / "e9patch"
    other_backend.write_text("#!/bin/sh\nexit 0\n")
    other_backend.chmod(0o755)
    monkeypatch.setenv("E9TOOL", str(alias))
    monkeypatch.setenv("PATH", str(ambient))
    monkeypatch.setattr(paths.subprocess, "check_output", no_guix)
    if backend_present:
        assert paths.e9patch() == str(backend)
    else:
        with pytest.raises(FileNotFoundError, match="E9PATCH"):
            paths.e9patch()


@pytest.mark.parametrize('layout', ['sibling', 'guix'])
def test_relative_qasan_override_survives_changed_cwd(tmp_path, monkeypatch, layout):
    from pathlib import Path
    import runpy

    executable = tmp_path / 'selected/bin/afl-qemu-trace'
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b'engine identity only')
    library = (executable.with_name('libqasan.so') if layout == 'sibling'
               else tmp_path / 'selected/lib/afl/libqasan.so')
    library.parent.mkdir(parents=True, exist_ok=True)
    library.write_bytes(b'runtime identity only')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('BINRADAR_QASAN_QEMU', 'selected/bin/afl-qemu-trace')
    selected = runpy.run_path(paths.__file__)
    scratch = tmp_path / 'scratch'
    scratch.mkdir()
    monkeypatch.chdir(scratch)
    assert Path(selected['QASAN_QEMU_BIN']) == executable
    assert selected['qasan_library']() == library
    assert selected['qasan_library_dir']() == library.parent


def test_missing_store_executable_does_not_use_path(tmp_path, monkeypatch):
    ambient = tmp_path / "ambient"
    ambient.mkdir()
    (ambient / "e9tool").symlink_to(sys.executable)
    monkeypatch.setenv("PATH", str(ambient))
    monkeypatch.setattr(paths.subprocess, "check_output", lambda *a, **kw: f"{tmp_path}\n")
    with pytest.raises(FileNotFoundError):
        paths.e9tool()
