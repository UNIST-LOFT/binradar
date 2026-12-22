#!/usr/bin/python3

import os
from pathlib import Path
import shutil
import subprocess

import pytest


@pytest.fixture(scope="session")
def taosc_patched_source(tmp_path_factory):
    """Apply the campaign's native patches privately, never to an upstream checkout."""
    root = Path(__file__).resolve().parents[1]
    upstream = root / "utils/taosc-fossil"
    names = ("common.c", "stack.c", "cwe823/patch.c", "helpers.in", "init.in", "filter.zig")
    if not all((upstream / name).is_file() for name in names):
        pytest.skip("local Taosc alpha.14 source checkout required")
    source = tmp_path_factory.mktemp("taosc-alpha14-patched")
    for name in names:
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(upstream / name, target)
    for name in ("taosc-stack-measure-guard-minimal.patch",
                 "taosc-alpha14-cwe823-filter-minimal.patch",
                 "taosc-init-dest-timeout-minimal.patch"):
        with (root / "agent-docs/resources" / name).open("rb") as patch:
            subprocess.run(["patch", "--batch", "--fuzz=0", "-p1"], cwd=source,
                           stdin=patch, check=True, capture_output=True, timeout=5)
    # Upstream e9compile supplies an empty include for a Single build.
    (source / "cwe823/predicates.inc").write_text("")
    return source


@pytest.fixture(scope="session")
def taosc_e9_tools():
    tools = {name: shutil.which(os.environ.get(name, name.lower()))
             for name in ("E9TOOL", "E9COMPILE")}
    if not all(tools.values()):
        pytest.skip("E9TOOL/E9COMPILE or an e9patch tool environment required")
    return tools


def pytest_addoption(parser):
    parser.addoption("--fuzzy", action="store_true")


@pytest.fixture
def fuzzy(request):
    return request.config.getoption("--fuzzy")
