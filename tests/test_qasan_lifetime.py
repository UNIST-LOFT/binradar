"""Benign allocator operations and explicit shadow queries, never invalid accesses."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from binradar import paths


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"
QEMU_HEADERS = ROOT / "utils/binradar-aflplusplus/qemu_mode/qemuafl/qemuafl"
RUNTIME = ROOT / "utils/binradar-aflplusplus/qemu_mode/libqasan"


@pytest.fixture(scope="module")
def compiler():
    cc = shutil.which("cc")
    if cc is None:
        pytest.skip("C compiler required")
    return cc


@pytest.fixture(scope="module")
def lifetime_guest(compiler, tmp_path_factory):
    qemu = Path(paths.QASAN_QEMU_BIN)
    library = paths.qasan_library(qemu)
    if not qemu.is_file() or not library.is_file():
        pytest.skip("built BinRadar QEMU and libqasan required")
    directory = tmp_path_factory.mktemp("qasan-lifetime")
    guest = directory / "guest"
    dso = directory / "allocator-routes.so"
    subprocess.run(
        [compiler, "-O0", "-g", "-fno-builtin", "-fno-pie", "-no-pie",
         "-I", str(QEMU_HEADERS), str(FIXTURES / "qasan_lifetime.c"),
         "-ldl", "-o", str(guest)],
        check=True, capture_output=True, timeout=30,
    )
    subprocess.run(
        [compiler, "-O0", "-fno-builtin", "-shared", "-fPIC",
         str(FIXTURES / "qasan_lifetime_dso.c"), "-o", str(dso)],
        check=True, capture_output=True, timeout=30,
    )
    return qemu, guest, dso


def _run_guest(lifetime_guest, *, enabled, engine="concrete", metadata_only=False):
    qemu, guest, dso = lifetime_guest
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("AFL_", "__AFL_", "QASAN_", "BINRADAR_"))
           and key not in ("LD_PRELOAD", "QEMU_SET_ENV", "QEMU_UNSET_ENV")}
    env["AFL_PATH"] = str(paths.qasan_library_dir(qemu))
    argument = "metadata" if metadata_only else str(dso) if enabled else "unavailable"
    if engine == "native":
        native = ROOT / "tracer/build/x86_64-linux-user/qemu-x86_64"
        if not native.is_file():
            pytest.skip("built native tracer required")
        env["BINRADAR_GPE_QASAN"] = "1"
        command = [str(native), "-E", "LD_PRELOAD=" + str(paths.qasan_library(qemu)),
                   str(guest), argument]
    else:
        command = [str(qemu), "--asan", "host" if enabled else "none",
                   str(guest), argument]
    return subprocess.run(
        command, env=env, text=True, capture_output=True, timeout=25, check=False,
    )


def test_allocator_routes_alignment_and_shadow_only_freed_queries(lifetime_guest):
    result = _run_guest(lifetime_guest, enabled=True)
    assert result.returncode == 0, result.stderr
    assert "[exit] [result ok]" in result.stderr
    assert "[qemu-exit] [kind crash]" not in result.stderr


def test_disabled_qasan_is_explicitly_unavailable(lifetime_guest):
    result = _run_guest(lifetime_guest, enabled=False)
    assert result.returncode == 0, result.stderr
    assert "[exit] [result ok]" in result.stderr


@pytest.mark.parametrize("engine", ["concrete", "native"])
def test_shadow_page_boundaries_sparse_ranges_and_partial_granules(lifetime_guest, engine):
    result = _run_guest(lifetime_guest, enabled=True, engine=engine, metadata_only=True)
    assert result.returncode == 0, result.stderr
    assert "[qemu-exit] [kind crash]" not in result.stderr


def test_replaced_allocation_contexts_and_guarded_shadow_metadata(compiler, tmp_path):
    executable = tmp_path / "lifetime-metadata"
    subprocess.run(
        [compiler, "-O0", "-ffunction-sections", "-fdata-sections",
         "-Wl,--gc-sections", "-I", str(QEMU_HEADERS.parent),
         str(FIXTURES / "qasan_lifetime_metadata.c"), "-o", str(executable)],
        check=True, capture_output=True, timeout=30,
    )
    subprocess.run([str(executable)], check=True, capture_output=True, timeout=5)


def test_quarantine_fifo_accounting_and_bypass_metadata(compiler, tmp_path):
    executable = tmp_path / "quarantine"
    subprocess.run(
        [compiler, "-O0", "-fno-builtin", "-I", str(QEMU_HEADERS),
         str(FIXTURES / "qasan_quarantine.c"), str(RUNTIME / "string.c"),
         "-ldl", "-pthread", "-o", str(executable)],
        check=True, capture_output=True, timeout=30,
    )
    subprocess.run([str(executable)], check=True, capture_output=True, timeout=5)
