"""Deployment paths: checkout defaults, patchable in one place by packagers.

Set BINRADAR_QASAN_QEMU before import to use the same QEMU as taosc-init.
E9 lookup is lazy; E9TOOL/E9COMPILE select executables, never shell commands.
"""

import os
import shutil
import subprocess
import sys
from functools import cache
from pathlib import Path

_PACKAGE_DIR = Path(__file__).resolve().parent
_CHECKOUT = _PACKAGE_DIR.parent

TRACER_BIN = str(_CHECKOUT / "tracer/build/x86_64-linux-user/qemu-x86_64")
SOLVER_SMT_BIN = str(_CHECKOUT / "solver/build/solver-smt")
SOLVER_FUZZY_BIN = str(_CHECKOUT / "solver/build/solver-fuzzy")
AFL_FUZZ_BIN = str(_CHECKOUT / "utils/binradar-aflplusplus/afl-fuzz")
AFL_SUPPORT_DIR = str(_CHECKOUT / "utils/binradar-aflplusplus")
QASAN_QEMU_BIN = os.environ.get("BINRADAR_QASAN_QEMU") or str(_CHECKOUT / "utils/binradar-aflplusplus/afl-qemu-trace")
if not os.path.isabs(QASAN_QEMU_BIN):
    QASAN_QEMU_BIN = os.path.abspath(QASAN_QEMU_BIN)
TARGETED_FUZZER_BIN = str(_CHECKOUT / "LibAFL/fuzzers/binary_only/qemu_targeted_simple/target/release/qemu_targeted_simple")
LEGACY_AFL_SUPPORT_DIR = str(_CHECKOUT.parent / "AFLplusplus")

FIND_MODELS_SCRIPT = str(_PACKAGE_DIR / "find_models_addrs.py")
OBJDUMP_BIN = "objdump"
NM_BIN = "nm"
LDD_BIN = "ldd"
LOFTIX_DIR = str(_CHECKOUT / "benchmarks/loftix")
BENCHMARK_SCRIPTS = _CHECKOUT / "benchmarks/scripts"
BRPATCH_SOURCE = _CHECKOUT / "resources/patches/brpatch.c"
BRPATCH_CACHED_SOURCE = _CHECKOUT / "resources/patches/brpatch-cached.c"
BR_OBSERVATION_SOURCE = _CHECKOUT / "resources/patches/br-observation.h"
BR_GENERAL_SOURCE = _CHECKOUT / "resources/patches/br_general_patch.c"
BR_LIFETIME_SOURCE = _CHECKOUT / "resources/patches/br-lifetime.h"

E9_GUIX_SPEC = "e9patch@1.0.1"


def qasan_library(qemu_bin: str | os.PathLike[str] | None = None) -> Path:
    """Prefer the resolved QEMU's sibling, then Guix's <prefix>/lib/afl preload."""
    qemu = Path(QASAN_QEMU_BIN if qemu_bin is None else qemu_bin).resolve()
    sibling = qemu.with_name("libqasan.so")
    if sibling.is_file():
        return sibling
    guix_lib = qemu.parent.parent / "lib" / "afl" / "libqasan.so"
    if guix_lib.is_file():
        return guix_lib
    return sibling


def qasan_library_dir(qemu_bin: str | os.PathLike[str] | None = None) -> Path:
    """Return the AFL_PATH for the selected preload, defaulting to QEMU's directory."""
    return qasan_library(qemu_bin).parent


def find_models_command(binary: str, output: str, *, isolated: bool = False) -> list[str]:
    """Launch the stdlib-only helper with the deployment's native tools."""
    return [sys.executable, *(["-I", "-S"] if isolated else []), FIND_MODELS_SCRIPT,
            "--objdump", OBJDUMP_BIN, "--nm", NM_BIN, "--ldd", LDD_BIN,
            "-o", output, "--", binary]


@cache
def _guix_e9_bin_dir() -> Path:
    output = subprocess.check_output(
        ["guix", "build", E9_GUIX_SPEC], text=True).strip()
    root = Path(output)
    if not root.is_absolute() or "\n" in output:
        raise RuntimeError(
            f"guix build {E9_GUIX_SPEC} did not return one absolute store path: "
            f"{output!r}")
    return root / "bin"


def _e9_executable(name: str) -> str:
    variable = name.upper()
    override = os.environ.get(variable)
    if override:
        executable = shutil.which(override)
        if executable is None:
            raise FileNotFoundError(
                f"{variable} does not name an executable: {override!r}")
        return os.path.abspath(executable)

    executable = _guix_e9_bin_dir() / name
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise FileNotFoundError(
            f"{E9_GUIX_SPEC} does not provide executable {executable}; "
            f"set {variable} to an executable path")
    return str(executable)


def e9tool() -> str:
    """Return E9TOOL's executable, or the absolute Guix e9tool path."""
    return _e9_executable("e9tool")


def e9patch() -> str:
    """Use E9PATCH, or the backend beside the selected real e9tool binary."""
    if os.environ.get("E9PATCH"):
        return _e9_executable("e9patch")
    executable = Path(e9tool()).resolve().with_name("e9patch")
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise FileNotFoundError(
            f"selected e9tool has no executable sibling backend {executable}; "
            "set E9PATCH to the matching executable")
    return str(executable)


def e9compile() -> str:
    """Return E9COMPILE's executable, or the absolute Guix e9compile path."""
    return _e9_executable("e9compile")
