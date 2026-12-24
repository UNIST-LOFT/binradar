"""Exercise the solver's private bit-vector lowering against its real Z3."""

import shlex
import subprocess
from pathlib import Path

import pytest


def test_concat_slices_and_model_constraints(tmp_path):
    root = Path(__file__).resolve().parents[1]
    z3 = root / "solver/build/fuzzy-sat/fuzzolic-z3"
    if not (z3 / "libz3.so").is_file():
        pytest.skip("built solver Z3 required for native expression checks")
    glib = subprocess.check_output(
        ["pkg-config", "--cflags", "--libs", "glib-2.0"], text=True
    )
    binary = tmp_path / "solver-concat"
    subprocess.run([
        "cc", "-std=gnu11", "-ffunction-sections", "-fdata-sections",
        "-I", str(root / "solver/fuzzy-sat/fuzzolic-z3/src/api"),
        "-Wl,--gc-sections", str(Path(__file__).with_suffix(".c")),
        f"-Wl,-rpath,{z3}", f"-L{z3}", "-lz3", *shlex.split(glib), "-o", str(binary),
    ], check=True, timeout=20)
    subprocess.run([binary], check=True, timeout=15, cwd=tmp_path)
