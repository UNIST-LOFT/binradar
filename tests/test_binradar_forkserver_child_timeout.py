#!/usr/bin/env python3
"""Child caps share the native attempt budget, not Python's response grace.

A configured child cap may reach the full native attempt budget; larger caps
are clamped. A positive phase budget caps children; the runtime independently
bounds response waiting by the remaining phase deadline.
"""

import argparse
from types import SimpleNamespace

import pytest


from binradar import cli as binradar
from binradar import binradar_artifacts
from binradar import binradar_config
from test_binradar_e9_metadata import _write_bound_identity_artifacts


def _executor(
        tmp_path, timeout=21600,
        cap=binradar_config.FORKSERVER_CHILD_TIMEOUT_DEFAULT):
    _write_bound_identity_artifacts(tmp_path, "bin")
    executor = binradar.BinRadarExecutor.__new__(binradar.BinRadarExecutor)
    executor.workdir = str(tmp_path)
    executor.binary = "bin"
    executor.test_cmd = "@@"
    executor.patch_loc = "0x401000"
    executor.timeout = timeout
    executor.forkserver_child_timeout = cap
    executor.probe_result = SimpleNamespace(patch_func_hit_cnt=1)
    executor.filter_result = [1, 2, 3]
    executor.reverse_directed = False
    executor.config = {
        "BRPATCHED_E9_EXCLUDE_RANGES": "0x70000000-0x70001000",
    }
    executor.brpatched_total_patches = len(executor.filter_result)
    executor.outdir = str(tmp_path)
    executor.artifacts = binradar_artifacts.ArtifactSet(
        str(tmp_path), "bin", "", 0, executor.brpatched_total_patches)
    return executor


def _phase_env(executor, mode, run_dir):
    artifact = None
    if mode == "binradar":
        artifact = executor.artifacts.select_tracer(executor.filter_result)
    return executor._phase_environment(mode, str(run_dir), artifact)


@pytest.mark.parametrize("mode", ["binradar", "directed"])
@pytest.mark.parametrize("timeout", [0, -1, 21600])
@pytest.mark.parametrize("cap,expected", [
    (600, 600), (1500, 1500), (1700, 1700), (1800, 1800), (2400, 1800),
])
def test_child_cap_does_not_shrink_or_exceed_native_attempt_budget(
        tmp_path, mode, timeout, cap, expected):
    executor = _executor(tmp_path, timeout=timeout, cap=cap)
    env = _phase_env(executor, mode, tmp_path)
    assert int(env["BINRADAR_FORKSERVER_CHILD_TIMEOUT"]) == expected
    assert env["BINRADAR_FORKSERVER_ITERATION_TIMEOUT"] == "1800"


def test_reverse_directed_is_enabled_only_for_directed_mode(tmp_path):
    executor = _executor(tmp_path)
    executor.reverse_directed = True
    assert _phase_env(executor, "directed", tmp_path)["BINRADAR_REVERSE_DIRECTED"] == "1"
    for mode in ("fuzzolic", "binradar"):
        assert _phase_env(executor, mode, tmp_path)["BINRADAR_REVERSE_DIRECTED"] == "0"


@pytest.mark.parametrize("mode", ["binradar", "directed"])
@pytest.mark.parametrize("cap,expected", [(300, 300), (900, 600), (2400, 600)])
def test_positive_phase_budget_bounds_children(
        tmp_path, mode, cap, expected):
    executor = _executor(tmp_path, timeout=600, cap=cap)
    env = _phase_env(executor, mode, tmp_path)
    assert int(env["BINRADAR_FORKSERVER_CHILD_TIMEOUT"]) == expected


@pytest.mark.parametrize("cap", [0, -1])
def test_non_positive_cap_is_rejected_at_phase_start(tmp_path, cap):
    executor = _executor(tmp_path, cap=cap)
    with pytest.raises(RuntimeError, match="must be positive"):
        _phase_env(executor, "binradar", tmp_path)


@pytest.mark.parametrize("cap", [0, -1])
def test_non_positive_cap_is_rejected_by_cli_type(cap):
    with pytest.raises(argparse.ArgumentTypeError, match="positive integer"):
        binradar.positive_int(str(cap))


def test_fuzzolic_mode_does_not_enable_forkserver(tmp_path):
    executor = _executor(tmp_path)
    env = _phase_env(executor, "fuzzolic", tmp_path)
    assert env["BINRADAR_FORKSERVER_ENABLE"] == "0"
    assert "BINRADAR_FORKSERVER_CHILD_TIMEOUT" not in env


@pytest.mark.parametrize("value", ["0", "-1", "2.5", "nan", "inf", "invalid", "2147483648"])
def test_replay_cap_rejects_invalid_values_before_preparation(tmp_path, value):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path / "out"),
        "BINRADAR_TIMEOUT": "3600", "BINARY": "bin", "POC_INPUT": "poc",
        "TEST_CMD": "@@", "PATCH_LOC": "0x1234", "TOTAL_PATCHES": "1",
        "BINRADAR_REPLAY_CHILD_TIMEOUT": value,
    }
    with pytest.raises(ValueError, match="BINRADAR_REPLAY_CHILD_TIMEOUT"):
        binradar_config.RunConfig.from_environment(str(tmp_path), env)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("value,expected", [(None, "60"), ("2", "2"), ("2147483647", "2147483647")])
def test_replay_cap_is_resolved_separately_from_generation(tmp_path, value, expected):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path / "out"),
        "BINRADAR_TIMEOUT": "3600", "BINARY": "bin", "POC_INPUT": "poc",
        "TEST_CMD": "@@", "PATCH_LOC": "0x1234", "TOTAL_PATCHES": "1",
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP": "900",
    }
    if value is not None:
        env["BINRADAR_REPLAY_CHILD_TIMEOUT"] = value
    config = binradar_config.RunConfig.from_environment(str(tmp_path), env)
    base = binradar_config.build_base_environment(config, "unused-plt")
    phase = binradar_config.PhaseEnvironmentConfig(
        timeout=3600, forkserver_child_timeout=900,
        reverse_directed=False, active_patch_count=1)
    for mode in ("binradar", "directed", "fuzzolic"):
        resolved = binradar_config.build_phase_environment(
            mode, str(tmp_path), base, phase,
            inherited_environment={"BINRADAR_REPLAY_CHILD_TIMEOUT": "999"})
        if mode == "binradar":
            assert resolved["BINRADAR_REPLAY_CHILD_TIMEOUT"] == expected
            assert resolved["BINRADAR_FORKSERVER_CHILD_TIMEOUT"] == "900"
        else:
            assert "BINRADAR_REPLAY_CHILD_TIMEOUT" not in resolved
    worker = binradar_config.build_worker_environment(config, base)
    assert "BINRADAR_REPLAY_CHILD_TIMEOUT" not in worker


@pytest.mark.parametrize("generation,resident,cap,timeout,baseline,child", [
    (False, False, None, 3600, None, 900),
    (True, False, None, 3600, 900, 60),
    (True, True, None, 0, 900, 60),
    (True, False, None, 300, 300, 60),
    (True, True, None, 42, 42, 42),
    (True, False, 900, 3600, 900, 900),
    (True, True, 60, 3600, 60, 60),
    (True, True, 17, 3600, 17, 17),
    (True, False, 2400, 3600, 1800, 1800),
])
def test_generation_child_cap_is_separate_from_case_and_probe(
        tmp_path, generation, resident, cap, timeout, baseline, child):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path / "out"), "BINRADAR_TIMEOUT": str(timeout),
        "BINARY": "bin", "POC_INPUT": "poc", "TEST_CMD": "@@",
        "PATCH_LOC": "0x1234", "TOTAL_PATCHES": "0",
        "BINRADAR_GENERATE_BINRADAR": str(int(generation)),
        "BINRADAR_PATCH_KIND": "generic-erm",
        "BINRADAR_REPLAY_SERVER": str(int(resident)),
        "BINRADAR_REPLAY_CHILD_TIMEOUT": "13",
    }
    if cap is not None:
        env["BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP"] = str(cap)
    config = binradar_config.RunConfig.from_environment(str(tmp_path), env)
    key = "BINRADAR_FORKSERVER_BASELINE_TIMEOUT"
    base = binradar_config.build_base_environment(config, "unused-plt")
    settings = binradar_config.PhaseEnvironmentConfig(
        timeout=config.timeout, forkserver_child_timeout=config.forkserver_child_timeout,
        reverse_directed=False, active_patch_count=0, cache_enabled=generation)
    phase = binradar_config.build_phase_environment(
        "binradar", str(tmp_path), base, settings, inherited_environment={key: "7"})
    assert phase.get(key) == (str(baseline) if generation else None)
    assert key not in binradar_config.build_worker_environment(config, base)
    for mode in ("directed", "fuzzolic"):
        assert key not in binradar_config.build_phase_environment(
            mode, str(tmp_path), base, settings, inherited_environment={key: "7"})
    assert phase["BINRADAR_FORKSERVER_CHILD_TIMEOUT"] == str(child)
    assert phase["BINRADAR_FORKSERVER_ITERATION_TIMEOUT"] == "1800"
    assert phase["BINRADAR_REPLAY_CHILD_TIMEOUT"] == "13"
    assert phase["BINRADAR_PROBE_TRACER_TIMEOUT"] == "900"
    assert phase["BINRADAR_SYMBOLIC_DEADLINE_MS"] == "0"


@pytest.mark.parametrize("cap,remaining,expected", [
    (None, 3600, 900), (None, 123, 123), (47, 3600, 47), (2400, 3600, 1800),
])
def test_generation_preflight_bounds_original_and_cached_baselines(
        tmp_path, monkeypatch, cap, remaining, expected):
    _write_bound_identity_artifacts(tmp_path, "bin")
    (tmp_path / "plt_info.txt").touch()
    env = {
        "BINRADAR_OUTDIR": str(tmp_path), "BINRADAR_TIMEOUT": "3600",
        "BINARY": "bin", "POC_INPUT": "poc", "TEST_CMD": "@@",
        "PATCH_LOC": "0x401000", "BINRADAR_GENERATE_BINRADAR": "1",
        "BINRADAR_PATCH_KIND": "generic-erm",
        "BRCACHED_E9_EXCLUDE_RANGES": "0x70000000-0x70001000",
    }
    if cap is not None:
        env["BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP"] = str(cap)
    executor = binradar.BinRadarExecutor.from_env(str(tmp_path), env)
    executor.run_dir = str(tmp_path)
    executor.probe_result = SimpleNamespace(
        tracer_fault_reference=None, memcheck_policy=binradar.binradar_verifier.MEMCHECK_POLICY)
    artifact = binradar_artifacts.ArtifactSelection(
        executor.artifacts.cached, "brcached", True, True, "patch zero")
    phase = executor._phase_environment("binradar", str(tmp_path), artifact)
    launches = []

    def launch(workdir, binary, environment, test_cmd, testcase, timeout, stderr_path):
        launches.append((binary, timeout))
        return None

    monkeypatch.setattr(binradar.binradar_baseline, "_run_tracer", launch)
    deadline = SimpleNamespace(remaining=lambda limit: min(limit, remaining), expires_at=None)
    executor._validate_baseline(artifact.path, executor.resolved_poc_input(), phase, deadline)
    assert launches == [(executor.artifacts.original, expected), (artifact.path, expected)]


def test_from_env_reads_the_cap_env_key(tmp_path):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path),
        "BINRADAR_TIMEOUT": "3600",
        "BINARY": "bin",
        "POC_INPUT": "poc",
        "TEST_CMD": "./bin @@",
        "PATCH_LOC": "0x1234",
        "TOTAL_PATCHES": "1",
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP": "600",
    }
    executor = binradar.BinRadarExecutor.from_env(str(tmp_path), env)
    assert executor.forkserver_child_timeout == 600


@pytest.mark.parametrize("cap", [0, -1])
def test_from_env_rejects_non_positive_cap(tmp_path, cap):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path),
        "BINRADAR_TIMEOUT": "3600",
        "BINARY": "bin",
        "POC_INPUT": "poc",
        "TEST_CMD": "./bin @@",
        "PATCH_LOC": "0x1234",
        "TOTAL_PATCHES": "1",
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP": str(cap),
    }
    with pytest.raises(ValueError, match="must be positive"):
        binradar.BinRadarExecutor.from_env(str(tmp_path), env)


