"""Compile the locally patched alpha14 probe; touch only owned guarded mappings."""
import shutil
import signal
import subprocess
from pathlib import Path

import pytest


_FIXTURES = Path(__file__).parent / "fixtures"
_DIAGNOSTIC = "taosc: CWE-823 access probe failed"


@pytest.fixture(scope="module")
def native_probe(tmp_path_factory, taosc_patched_source):
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("native probe regressions require cc")
    build = tmp_path_factory.mktemp("native-probe")
    (build / "cwe823").mkdir(parents=True)
    for relative in ("common.c", "cwe823/patch.c"):
        shutil.copyfile(taosc_patched_source / relative, build / relative)
    # A real compiled no_call switch case selects this process's owned range.
    (build / "cwe823/predicates.inc").write_text(
        "case 1: address = (int64_t)s->rax; size = (size_t)s->rbx; break;\n"
    )
    shutil.copyfile(_FIXTURES / "taosc_local_probe_stdlib.c", build / "stdlib.c")
    shutil.copyfile(_FIXTURES / "taosc_local_probe.c", build / "probe.c")
    executable = build / "probe"
    command = [
        compiler, "-std=gnu11", "-O0", "-fno-builtin-log", "-pthread",
        "probe.c", "-o", str(executable),
        "-Wl,--wrap=pipe", "-Wl,--wrap=write", "-Wl,--wrap=read",
        "-Wl,--wrap=fopen", "-Wl,--wrap=getrandom",
    ]
    compiled = subprocess.run(command, cwd=build, capture_output=True, text=True,
                              timeout=15)
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr

    def run(scenario, access="rw", extent="large", caller="jsegv"):
        return subprocess.run([str(executable), scenario, access, extent, caller],
                              cwd=build, capture_output=True, text=True, timeout=3)

    return run


def _assert_result(completed, bad):
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    lines = completed.stdout.splitlines()
    assert lines[0] == f"[patch] [id 1] [br {int(bad)}] [v 0]"
    assert len(lines) == 2
    values = dict(field.split("=", 1) for field in lines[1].split())
    assert values["result"] == str(int(bad))
    assert values["preserved"] == "1", "the probe changed owned backing bytes"
    return values


@pytest.mark.parametrize("access", ["read", "write", "rw"])
@pytest.mark.parametrize("extent", ["small", "large", "end"])
def test_valid_ranges_preserve_contents(native_probe, access, extent):
    _assert_result(native_probe("valid", access, extent), bad=False)


@pytest.mark.parametrize("scenario,bad", [("valid", False), ("cross-guard", True)])
def test_no_call_preserves_owned_range_and_returns_guard_result(native_probe,
                                                               scenario, bad):
    _assert_result(native_probe(scenario, extent="end", caller="no_call"), bad=bad)


def test_no_call_pipe_failure_aborts_before_branch_logging(native_probe):
    completed = native_probe("pipe-error", caller="no_call")
    assert completed.returncode == -signal.SIGABRT, completed.stderr
    assert completed.stderr.startswith(_DIAGNOSTIC)
    assert completed.stdout == "", "infrastructure error was logged as a repair decision"


@pytest.mark.parametrize("scenario,bad", [
    ("zero-width", False), ("no-access", False), ("overflow", True),
])
def test_empty_and_wrapped_extents_need_no_pipe(native_probe, scenario, bad):
    # pipe() would fail: these outcomes must be decided without probing memory.
    _assert_result(native_probe(scenario), bad=bad)


@pytest.mark.parametrize("access", ["read", "write", "rw"])
def test_partial_progress_and_eintr_preserve_full_range(native_probe, access):
    values = _assert_result(native_probe("partial-eintr", access, "end"), bad=False)
    assert int(values["write_partial"]) > 1
    assert int(values["read_partial"]) > 1
    assert values["write_eintr"] == values["read_eintr"] == "1"


@pytest.mark.parametrize("access", ["read", "write", "rw"])
@pytest.mark.parametrize("scenario", ["guard", "cross-guard"])
def test_owned_inaccessible_guard_selects_repair(native_probe, access, scenario):
    _assert_result(native_probe(scenario, access, "end"), bad=True)


def test_readonly_owned_destination_selects_repair(native_probe):
    _assert_result(native_probe("readonly-destination", "write"), bad=True)


def test_readback_efault_is_a_data_access_failure(native_probe):
    _assert_result(native_probe("read-efault"), bad=True)


@pytest.mark.parametrize("scenario", [
    "fallback-writable", "fallback-adjacent", "progress-fallback-writable",
])
def test_writeonly_source_efault_uses_nonmutating_maps_fallback(native_probe, scenario):
    # These are genuinely PROT_WRITE-owned pages. The injected source-read EFAULT
    # must validate all remaining maps, not write getrandom bytes into the target.
    _assert_result(native_probe(scenario, "write", "end"), bad=False)


@pytest.mark.parametrize("scenario", [
    "fallback-cross-guard", "progress-fallback-cross-guard", "fallback-readonly",
])
def test_maps_fallback_checks_beyond_first_chunk(native_probe, scenario):
    _assert_result(native_probe(scenario, "write", "end"), bad=True)


@pytest.mark.parametrize("scenario,access", [
    ("pipe-error", "rw"),
    ("write-error", "read"), ("write-error", "write"), ("write-error", "rw"),
    ("write-zero", "read"), ("write-zero", "write"), ("write-zero", "rw"),
    ("read-error", "read"), ("read-error", "write"), ("read-error", "rw"),
    ("read-zero", "read"), ("read-zero", "write"), ("read-zero", "rw"),
    ("maps-open-error", "write"), ("maps-read-error", "write"),
    ("maps-parse-error", "write"), ("maps-reversed-error", "write"),
    ("maps-partial-error", "write"), ("maps-midline-error", "write"),
])
def test_probe_infrastructure_errors_abort_before_branch_logging(native_probe,
                                                               scenario, access):
    completed = native_probe(scenario, access)
    assert completed.returncode == -signal.SIGABRT, completed.stderr
    assert completed.stderr.startswith(_DIAGNOSTIC)
    assert completed.stdout == "", "infrastructure error was logged as a repair decision"
