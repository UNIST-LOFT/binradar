from types import SimpleNamespace

import pytest


from binradar import cli as binradar
from binradar import binradar_artifacts
from binradar import binradar_config
from test_binradar_e9_metadata import _write_bound_identity_artifacts


@pytest.mark.parametrize("absolute", [False, True])
def test_canonical_testcase_matches_symbolic_name_and_guest_argv(tmp_path, absolute):
    workdir = tmp_path / "work"
    (workdir / "child").mkdir(parents=True)
    (tmp_path / "cwd").symlink_to(workdir / "child", target_is_directory=True)
    data = tmp_path / "input directory"
    (data / "nested").mkdir(parents=True)
    (workdir / "alias").symlink_to(data / "nested", target_is_directory=True)
    target = data / "guest's input"
    target.write_bytes(b"input")
    (data / "poc").symlink_to(target)
    name = "alias/../poc"
    if absolute:
        name = str(workdir / name)
    (tmp_path / "plt_info.txt").touch()
    instance = binradar.BinRadarExecutor.from_env(str(tmp_path / "cwd" / ".."), {
        "BINARY": "guest", "BINRADAR_TIMEOUT": "3600", "BINRADAR_OUTDIR": str(tmp_path),
        "TEST_CMD": '"two words" @@ --input="@@"', "POC_INPUT": name,
        "TOTAL_PATCHES": "0", "PATCH_LOC": "0x401000",
    })
    expected = str(target.resolve())
    assert instance.run_config.resolved_poc_input() == instance.resolved_poc_input() == expected
    instance.probe_result = SimpleNamespace(patch_func_hit_cnt=1)
    phase = instance._phase_environment("directed", str(tmp_path))
    tracer = binradar.binradar_runtime.TracerExecutor(
        "directed", phase, instance.workdir, str(tmp_path), "guest", instance.test_cmd,
        instance.resolved_poc_input(), binradar.binradar_runtime.Deadline(None))
    assert tracer.env["SYMBOLIC_TESTCASE_NAME"] == expected
    assert tracer.command[5:] == ["two words", expected, f"--input={expected}"]


@pytest.fixture
def executor(tmp_path):
    _write_bound_identity_artifacts(tmp_path, "bin")
    instance = object.__new__(binradar.BinRadarExecutor)
    instance.workdir = str(tmp_path)
    instance.binary = "bin"
    instance.test_cmd = "@@"
    instance.patch_loc = "0x401000"
    instance.config = {"BINARY": "bin", "TEST_CMD": "@@", "PATCH_LOC": "0x401000"}
    instance.probe_result = SimpleNamespace(patch_func_hit_cnt=3)
    instance.timeout = 17
    instance.reverse_directed = False
    instance.config.update({
        "BRPATCHED_E9_EXCLUDE_RANGES": "0x70000000-0x70001000",
        "BRPATCHED_E9_RELOCATED_CALL_JUMPS":
            "0x70000010:0x401000:0x401005",
    })
    instance.forkserver_child_timeout = 900
    instance.filter_result = [1, 2]
    instance.artifacts = binradar_artifacts.ArtifactSet(
        str(tmp_path), "bin", "", 0, 2)
    return instance, tmp_path


def _phase_env(instance, mode, run_dir):
    artifact = None
    if mode == "binradar":
        artifact = binradar_artifacts.ArtifactSelection(
            instance.artifacts.patched, "brpatched", False, False,
            "cached artifact not required")
    return instance._phase_environment(mode, str(run_dir), artifact)


@pytest.mark.parametrize(
    "mode, expected_osprey",
    [("fuzzolic", "0"), ("directed", "0"), ("binradar", "1"), ("other", "0")],
)
def test_get_env_gates_osprey_by_mode(monkeypatch, executor, mode, expected_osprey):
    instance, run_dir = executor
    monkeypatch.setenv("BINRADAR_OSPREY_ENABLE", "1")
    env = _phase_env(instance, mode, run_dir)
    assert env["BINRADAR_OSPREY_ENABLE"] == expected_osprey
    assert env["BINRADAR_TRACER_LOG_FILE"] == str(run_dir / f"{mode}-tracer-msg.log")
    if mode == "binradar":
        assert env["E9_EXCLUDE_RANGES"] == "0x70000000-0x70001000"
        assert env["E9_RELOCATED_CALL_JUMPS"] == \
            "0x70000010:0x401000:0x401005"
        assert env["BINRADAR_EVIDENCE_FILE"] == str(run_dir / "binradar.br")
    else:
        assert env["E9_EXCLUDE_RANGES"] == ""
        assert env["E9_RELOCATED_CALL_JUMPS"] == ""


@pytest.mark.parametrize("configured,inherited", [(None, None), (None, "1"), ("0", "1"), ("1", None)])
@pytest.mark.parametrize("resident", [False, True])
def test_strict_audit_only_reaches_resident_generation(
        executor, monkeypatch, configured, inherited, resident):
    instance, run_dir = executor
    key = "BINRADAR_REPLAY_STRICT_AUDIT"
    monkeypatch.delenv(key, raising=False)
    if inherited is not None:
        monkeypatch.setenv(key, inherited)
    env = dict(instance.config, BINRADAR_OUTDIR=str(run_dir / "out"),
               BINRADAR_TIMEOUT="60", POC_INPUT="poc", BINRADAR_GENERATE_BINRADAR="1",
               BINRADAR_PATCH_KIND="generic-erm", BINRADAR_REPLAY_SERVER=str(int(resident)))
    if configured is not None:
        env[key] = configured
    config = binradar_config.RunConfig.from_environment(instance.workdir, env)
    instance.config = binradar_config.build_base_environment(config, "unused-plt")
    assert key not in binradar_config.build_worker_environment(config, instance.config)
    for mode in ("binradar", "directed", "fuzzolic", "probe"):
        phase = _phase_env(instance, mode, run_dir)
        expected = configured if configured is not None else inherited
        assert phase.get(key) == (expected if resident and mode == "binradar" else None)


@pytest.mark.parametrize("value,expected", [(None, 64), ("0", 0), ("065", 65),
                                             ("2147483647", 2147483647)])
@pytest.mark.parametrize("resident", [False, True])
def test_replay_miss_limit_is_frozen_only_for_resident_generation(
        executor, monkeypatch, value, expected, resident):
    instance, run_dir = executor
    key = "BINRADAR_REPLAY_NO_OBSERVATION_LIMIT"
    monkeypatch.setenv(key, "999")
    env = dict(instance.config, BINRADAR_OUTDIR=str(run_dir / "out"),
               BINRADAR_TIMEOUT="60", POC_INPUT="poc", BINRADAR_GENERATE_BINRADAR="1",
               BINRADAR_PATCH_KIND="generic-erm", BINRADAR_REPLAY_SERVER=str(int(resident)))
    if value is not None:
        env[key] = value
    config = binradar_config.RunConfig.from_environment(instance.workdir, env)
    env[key] = "123"
    instance.config = binradar_config.build_base_environment(config, "unused-plt")
    assert config.replay_no_observation_limit == expected
    assert key not in binradar_config.build_worker_environment(config, instance.config)
    for mode in ("binradar", "directed", "fuzzolic", "probe"):
        phase = _phase_env(instance, mode, run_dir)
        if resident and mode == "binradar":
            assert phase[key] == str(expected)
        else:
            assert key not in phase


@pytest.mark.parametrize("value", ["", "-1", "+1", " 1", "1 ", "1.5", "0x10", "1_0", "１２",
                                   "2147483648", "18446744073709551616"])
def test_invalid_replay_miss_limit_fails_before_executor_preparation(tmp_path, value):
    key = "BINRADAR_REPLAY_NO_OBSERVATION_LIMIT"
    env = {"BINRADAR_OUTDIR": str(tmp_path / "out"), "BINRADAR_TIMEOUT": "60",
           "BINARY": "bin", "POC_INPUT": "poc", "TEST_CMD": "@@", "PATCH_LOC": "0x1000",
           "BINRADAR_GENERATE_BINRADAR": "1", "BINRADAR_PATCH_KIND": "generic-erm",
           "BINRADAR_REPLAY_SERVER": "1", key: value}
    with pytest.raises(ValueError, match=key):
        binradar.BinRadarExecutor.from_env(str(tmp_path), env)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("value", ["", "0", "67108865", "1_000", "0x10", "1" * 5000],
                         ids=["empty", "zero", "over-cap", "separator", "hex", "oversized"])
def test_invalid_brcache_budget_fails_before_runtime_setup(executor, value):
    instance, run_dir = executor
    env = dict(instance.config, BINRADAR_OUTDIR=str(run_dir / "out"),
               BINRADAR_TIMEOUT="60", POC_INPUT="poc", TOTAL_PATCHES="2",
               BINRADAR_PATCH_KIND="CWE805-erm", BRCACHE_MAX_CAPTURE_BYTES=value)
    with pytest.raises(ValueError, match="BRCACHE_MAX_CAPTURE_BYTES"):
        binradar_config.RunConfig.from_environment(instance.workdir, env)


@pytest.mark.parametrize("resident", [False, True])
@pytest.mark.parametrize("configured,expected", [(None, None), ("0008192", "8192"),
                                                 ("67108864", "67108864")])
def test_brcache_limit_only_reaches_cached_phase(
        executor, monkeypatch, resident, configured, expected):
    instance, run_dir = executor
    key = "BRCACHE_MAX_CAPTURE_BYTES"
    monkeypatch.setenv(key, "111")
    monkeypatch.setenv("BRCACHE_MAX_BYTES", "222")
    env = dict(instance.config, BINRADAR_OUTDIR=str(run_dir / "out"),
               BINRADAR_TIMEOUT="60", POC_INPUT="poc", BINRADAR_GENERATE_BINRADAR="1",
               BINRADAR_PATCH_KIND="CWE805-erm", BINRADAR_REPLAY_SERVER=str(int(resident)),
               BRCACHED_E9_EXCLUDE_RANGES="0x70000000-0x70001000")
    if configured is not None:
        env[key] = configured
    config = binradar_config.RunConfig.from_environment(instance.workdir, env)
    instance.config = binradar_config.build_base_environment(config, "unused-plt")
    cached = binradar_artifacts.ArtifactSelection(
        instance.artifacts.cached, "brcached", True, True, "patch zero")
    phase = instance._phase_environment("binradar", str(run_dir), cached)
    assert phase.get("BRCACHE_MAX_BYTES") == expected and key not in phase
    for mode in ("binradar", "directed", "fuzzolic", "probe"):
        uncached = _phase_env(instance, mode, run_dir)
        assert "BRCACHE_MAX_BYTES" not in uncached and key not in uncached


def test_binradar_disables_trace_artifact(executor):
    instance, run_dir = executor
    env = _phase_env(instance, "binradar", run_dir)
    assert env["BINRADAR_TRACE_FILE"] == "none"
    assert not (run_dir / "binradar-tracer-trace.log").exists()


def test_non_binradar_modes_cannot_inherit_osprey(monkeypatch, executor):
    instance, run_dir = executor
    monkeypatch.setenv("BINRADAR_OSPREY_ENABLE", "1")
    for mode in ("fuzzolic", "directed"):
        env = _phase_env(instance, mode, run_dir / mode)
        assert env["BINRADAR_OSPREY_ENABLE"] == "0"
        assert env["BINRADAR_TRACE_FILE"] == "none"


def test_binradar_keeps_developer_dump_paths_output_only(monkeypatch, executor):
    monkeypatch.delenv("BINRADAR_OSPREY_DUMP_FILE", raising=False)
    monkeypatch.delenv("BINRADAR_OSPREY_GRAPH_DUMP_FILE", raising=False)
    instance, run_dir = executor
    env = _phase_env(instance, "binradar", run_dir)
    assert "BINRADAR_OSPREY_DUMP_FILE" not in env
    assert "BINRADAR_OSPREY_GRAPH_DUMP_FILE" not in env
    assert env["BINRADAR_TRACER_LOG_FILE"].endswith("binradar-tracer-msg.log")


def test_probe_tracer_cannot_inherit_osprey(monkeypatch, tmp_path):
    workdir = tmp_path / "work"
    run_dir = tmp_path / "run"
    workdir.mkdir()
    run_dir.mkdir()
    (workdir / "target.orig").write_bytes(b"binary")
    (workdir / "input").write_bytes(b"input")

    instance = object.__new__(binradar.BinRadarExecutor)
    instance.workdir = str(workdir)
    instance.binary = "target"
    instance.poc_input = "input"
    instance.test_cmd = "@@"
    instance.run_dir = str(run_dir)
    instance.run_prefix = "run"
    instance.run_id = 0
    instance.config = {"QEMU_RAND_SEED": ""}
    instance._worker_environment = dict
    instance.forkserver_child_timeout = (
        binradar_config.FORKSERVER_CHILD_TIMEOUT_DEFAULT)
    instance.probe_tracer_timeout = 30.0
    instance.artifacts = SimpleNamespace(
        original=str(workdir / "target.orig"))
    instance.save_progress = lambda _row: None

    probe_result = SimpleNamespace(
        patch_func_entry=0x1000,
        fault_addr=0x2000,
        tracer_fault_reference=None,
        patch_hit=lambda: True,
        is_timeout=lambda: False,
        is_crash=lambda: True,
        is_normal_exit=lambda: False,
        patch_func_hit=lambda: True,
        multi_patch_func=lambda: False,
        serialize=lambda: "[probe]",
    )
    file_trace_result = SimpleNamespace(
        serialize_file_trace_result=lambda: "[file-trace]"
    )
    runner = SimpleNamespace(
        test_with_original=lambda _input: probe_result,
        test_with_file_trace=lambda _input, **_kwargs: file_trace_result,
    )
    monkeypatch.setattr(
        binradar.binradar_verifier.BinRadarQemuRunner,
        "from_env",
        lambda *_args: runner,
    )

    captured = {}

    def execute(_command, **kwargs):
        assert "-symbolic" not in _command
        captured.update(kwargs["env"])
        return binradar.binradar_utils.ExecutionResult(
            success=False, exit_code=1, stdout="",
            stderr=f"[memcheck] [policy {binradar.binradar_verifier.MEMCHECK_POLICY}]\n")

    monkeypatch.setattr(binradar.binradar_utils, "execute", execute)
    monkeypatch.setenv("BINRADAR_OSPREY_ENABLE", "1")
    monkeypatch.setenv("BINRADAR_MEMCHECK_POLICY", "wrong")
    monkeypatch.setenv("BINRADAR_REPLAY_NO_OBSERVATION_LIMIT", "1")
    monkeypatch.setenv("BINRADAR_REPLAY_STRICT_AUDIT", "1")
    monkeypatch.setenv("BINRADAR_FORKSERVER_BASELINE_TIMEOUT", "42")
    monkeypatch.setenv("QEMU_RAND_SEED", "7")

    instance.run_probe()

    assert captured["QEMU_RAND_SEED"] == ""
    assert "BINRADAR_FORKSERVER_BASELINE_TIMEOUT" not in captured
    assert "BINRADAR_REPLAY_NO_OBSERVATION_LIMIT" not in captured
    assert "BINRADAR_REPLAY_STRICT_AUDIT" not in captured
    assert captured["BINRADAR_FORKSERVER_ENABLE"] == "0"
    assert captured["BINRADAR_OSPREY_ENABLE"] == "0"
    assert captured["BINRADAR_TRACE_FILE"] == "none"


def test_get_env_gates_symbolic_advisor_by_mode(monkeypatch, executor):
    instance, run_dir = executor
    monkeypatch.setenv("BINRADAR_SYMBOLIC_MUTATION_MODE", "boundary")

    env = _phase_env(instance, "binradar", run_dir)
    assert env["BINRADAR_SYMBOLIC_MUTATION_MODE"] == "boundary"

    for index, mode in enumerate(
            ["fuzzolic", "directed", "probe", "minimizer", "verifier"]):
        forced = _phase_env(instance, mode, run_dir / f"m{index}")
        assert forced["BINRADAR_SYMBOLIC_MUTATION_MODE"] == "off", mode


def test_feedback_and_symbolic_advisor_are_independent(monkeypatch, executor):
    instance, run_dir = executor
    monkeypatch.setenv("BINRADAR_SYMBOLIC_MUTATION_MODE", "boundary")

    # Feedback on does not turn the advisor on, and the advisor being on does
    # not turn feedback on: each feature reads only its own configuration.
    instance.feedback_mode = True
    feedback_on = _phase_env(instance, "binradar", run_dir)
    instance.feedback_mode = False
    feedback_off = _phase_env(instance, "binradar", run_dir / "off")

    assert feedback_on["BINRADAR_SYMBOLIC_MUTATION_MODE"] == "boundary"
    assert feedback_off["BINRADAR_SYMBOLIC_MUTATION_MODE"] == "boundary"
    # get_env is not the place that arms feedback; it must not inject the
    # staging directory in either case.
    for env in (feedback_on, feedback_off):
        assert "BINRADAR_FEEDBACK_DIR" not in env


def test_symbolic_mode_defaults_off_without_environment(monkeypatch, executor):
    instance, run_dir = executor
    monkeypatch.delenv("BINRADAR_SYMBOLIC_MUTATION_MODE", raising=False)
    env = _phase_env(instance, "binradar", run_dir)
    assert env["BINRADAR_SYMBOLIC_MUTATION_MODE"] == "off"


def test_config_overrides_inherited_symbolic_mode(monkeypatch, executor):
    instance, run_dir = executor
    monkeypatch.setenv("BINRADAR_SYMBOLIC_MUTATION_MODE", "shadow")
    instance.config["BINRADAR_SYMBOLIC_MUTATION_MODE"] = "boundary"
    env = _phase_env(instance, "binradar", run_dir)
    assert env["BINRADAR_SYMBOLIC_MUTATION_MODE"] == "boundary"


def test_symbolic_mode_rejects_unknown_value():
    with pytest.raises(ValueError):
        binradar_config.validate_symbolic_mutation_mode("aggressive")
    assert binradar_config.validate_symbolic_mutation_mode(
        " Boundary ") == "boundary"


def test_symbolic_schedule_validator_and_phase_scope():
    """Only the BinRadar phase may inherit an experimental policy."""
    with pytest.raises(ValueError):
        binradar_config.validate_symbolic_schedule("retainedfirst")
    assert binradar_config.validate_symbolic_schedule(
        " Retained-First ") == "retained-first"
    # The tracer matches the exact spelling, so normalization is the resolver's
    # job and must produce the canonical name, not the caller's casing.
    environment = binradar_config.build_phase_environment(
        "binradar", "/tmp/run",
        {"BINRADAR_SYMBOLIC_SCHEDULE": "retained-first",
         "BINRADAR_SYMBOLIC_MUTATION_MODE": "boundary"},
        binradar_config.PhaseEnvironmentConfig(
            timeout=60, forkserver_child_timeout=30,
            reverse_directed=False,
            active_patch_count=1))
    assert environment["BINRADAR_SYMBOLIC_SCHEDULE"] == "retained-first"
    pad_key = binradar_config.SYMBOLIC_SCHEDULE_LAYOUT_PAD_KEY
    existing_pad = "_" * (
        binradar_config.SYMBOLIC_SCHEDULE_LAYOUT_WIDTH - len("existing"))
    assert environment[pad_key] == ""
    existing_environment = binradar_config.build_phase_environment(
        "binradar", "/tmp/run",
        {"BINRADAR_SYMBOLIC_SCHEDULE": "existing",
         "BINRADAR_SYMBOLIC_MUTATION_MODE": "boundary"},
        binradar_config.PhaseEnvironmentConfig(
            timeout=60, forkserver_child_timeout=30,
            reverse_directed=False,
            active_patch_count=1))
    assert existing_environment[pad_key] == existing_pad
    assert (len(environment["BINRADAR_SYMBOLIC_SCHEDULE"])
            + len(environment[pad_key])) == (
                len(existing_environment["BINRADAR_SYMBOLIC_SCHEDULE"])
                + len(existing_environment[pad_key]))
    for mode in ("fuzzolic", "directed", "other"):
        environment = binradar_config.build_phase_environment(
            mode, "/tmp/run",
            {"BINRADAR_SYMBOLIC_SCHEDULE": "retained-first",
             "BINRADAR_SYMBOLIC_MUTATION_MODE": "boundary"},
            binradar_config.PhaseEnvironmentConfig(
                timeout=60, forkserver_child_timeout=30,
                reverse_directed=False,
                active_patch_count=1))
        assert environment["BINRADAR_SYMBOLIC_SCHEDULE"] == "existing"
        assert environment[pad_key] == existing_pad
        assert environment["BINRADAR_SYMBOLIC_MUTATION_MODE"] == "off"


def test_mutation_portfolio_validator_layout_and_phase_scope():
    with pytest.raises(ValueError):
        binradar_config.validate_mutation_portfolio("combined")
    assert binradar_config.validate_mutation_portfolio(" Mixed ") == "mixed"
    phase = binradar_config.PhaseEnvironmentConfig(
        timeout=60, forkserver_child_timeout=30,
        reverse_directed=False,
        active_patch_count=1)
    mixed = binradar_config.build_phase_environment(
        "binradar", "/tmp/run",
        {"BINRADAR_MUTATION_PORTFOLIO": "mixed",
         "BINRADAR_SYMBOLIC_MUTATION_MODE": "boundary"}, phase)
    replacement = binradar_config.build_phase_environment(
        "binradar", "/tmp/run",
        {"BINRADAR_MUTATION_PORTFOLIO": "replacement",
         "BINRADAR_SYMBOLIC_MUTATION_MODE": "boundary"}, phase)
    pad_key = binradar_config.MUTATION_PORTFOLIO_LAYOUT_PAD_KEY
    assert mixed["BINRADAR_MUTATION_PORTFOLIO"] == "mixed"
    assert replacement["BINRADAR_MUTATION_PORTFOLIO"] == "replacement"
    assert (len(mixed["BINRADAR_MUTATION_PORTFOLIO"]) +
            len(mixed[pad_key])) == (
                len(replacement["BINRADAR_MUTATION_PORTFOLIO"]) +
                len(replacement[pad_key]))
    for mode in ("fuzzolic", "directed", "other"):
        environment = binradar_config.build_phase_environment(
            mode, "/tmp/run",
            {"BINRADAR_MUTATION_PORTFOLIO": "mixed",
             "BINRADAR_SYMBOLIC_MUTATION_MODE": "boundary"}, phase)
        assert environment["BINRADAR_MUTATION_PORTFOLIO"] == "replacement"
        assert environment[pad_key] == ""


def test_symbolic_budget_cli_precedence_and_zero_normalization():
    """CLI wins over binradar.env, which wins over the built-in default."""
    loaded = {"BINRADAR_SYMBOLIC_DEADLINE_MS": "250",
              "BINRADAR_SYMBOLIC_MAX_WORK": "7"}

    from_cli = binradar_config.resolve_symbolic_budgets(
        {"symbolic_deadline_ms": "500", "symbolic_max_work": None}, loaded)
    assert from_cli["symbolic_deadline_ms"] == 500
    assert from_cli["symbolic_max_work"] == 7
    assert from_cli["symbolic_max_bytes"] == \
        binradar_config.SYMBOLIC_MAX_BYTES_DEFAULT

    # Work/bytes keep the tracer's zero-means-default behavior; the deadline
    # keeps its explicit zero-disables-the-guard meaning.
    zeroed = binradar_config.resolve_symbolic_budgets(
        {"symbolic_max_work": "0", "symbolic_max_bytes": "0",
         "symbolic_deadline_ms": "0"}, {})
    assert zeroed["symbolic_max_work"] == \
        binradar_config.SYMBOLIC_MAX_WORK_DEFAULT
    assert zeroed["symbolic_max_bytes"] == \
        binradar_config.SYMBOLIC_MAX_BYTES_DEFAULT
    assert zeroed["symbolic_deadline_ms"] == 0


@pytest.mark.parametrize(
    "value", ["-1", "+1", "1.5", "0x10", "1e6", "", " 12", "12 ",
              "12 34"])
def test_symbolic_budget_rejects_malformed_values(value):
    """A malformed budget is a configuration failure, never a silent wrap."""
    with pytest.raises(ValueError):
        binradar_config.resolve_symbolic_budgets(
            {"symbolic_max_work": value}, {})


def test_symbolic_budget_rejects_unrepresentable_deadline():
    with pytest.raises(ValueError):
        binradar_config.resolve_symbolic_budgets(
            {"symbolic_deadline_ms":
             str(binradar_config.SYMBOLIC_DEADLINE_MS_MAX + 1)}, {})
    # The exact ceiling the tracer's deadline arithmetic can represent is
    # accepted, so both sides agree on the boundary.
    accepted = binradar_config.resolve_symbolic_budgets(
        {"symbolic_deadline_ms":
         str(binradar_config.SYMBOLIC_DEADLINE_MS_MAX)}, {})
    assert accepted["symbolic_deadline_ms"] == \
        binradar_config.SYMBOLIC_DEADLINE_MS_MAX


@pytest.mark.parametrize("policy,expected", [(None, "fifo"), (" Novelty ", "novelty")])
def test_concrete_schedule_config_is_pure_and_worker_policy_is_frozen(
        tmp_path, policy, expected):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path / "out"),
        "BINRADAR_TIMEOUT": "60", "BINARY": "bin", "POC_INPUT": "poc",
        "TEST_CMD": "@@", "PATCH_LOC": "0x1000", "TOTAL_PATCHES": "2",
    }
    if policy is not None:
        env["BINRADAR_CONCRETE_INPUT_SCHEDULE"] = policy
    config = binradar_config.RunConfig.from_environment(str(tmp_path), env)
    env["BINRADAR_CONCRETE_INPUT_SCHEDULE"] = "random"
    worker_env = binradar_config.build_worker_environment(config, env)
    assert config.concrete_input_schedule == expected
    assert worker_env["BINRADAR_CONCRETE_INPUT_SCHEDULE"] == expected
    with pytest.raises(ValueError, match="concrete input schedule"):
        binradar_config.RunConfig.from_environment(str(tmp_path), env)
    assert not (tmp_path / "out").exists()


def test_base_environment_emits_resolved_advisor_budgets(tmp_path):
    """A per-run override must reach the phase environment, not a constant."""
    run_config = binradar_config.RunConfig.from_environment(
        str(tmp_path), {
            "BINRADAR_OUTDIR": str(tmp_path / "out"),
            "BINRADAR_TIMEOUT": "60",
            "BINARY": "bin",
            "POC_INPUT": "poc",
            "TEST_CMD": "@@",
            "PATCH_LOC": "0x1000",
            "TOTAL_PATCHES": "2",
            "BINRADAR_SYMBOLIC_MAX_WORK": "500000",
            "BINRADAR_SYMBOLIC_MAX_BYTES": "1048576",
            "BINRADAR_SYMBOLIC_DEADLINE_MS": "500",
        })

    assert run_config.symbolic_budgets == binradar_config.SymbolicBudgets(
        max_work=500000, max_bytes=1048576, deadline_ms=500)
    environment = binradar_config.build_base_environment(
        run_config, str(tmp_path / "plt"))
    assert environment["BINRADAR_SYMBOLIC_MAX_WORK"] == "500000"
    assert environment["BINRADAR_SYMBOLIC_MAX_BYTES"] == "1048576"
    assert environment["BINRADAR_SYMBOLIC_DEADLINE_MS"] == "500"


def test_memcheck_policy_is_explicit_per_mode(monkeypatch, executor):
    """The crash-detection policy is set by the phase, never inherited."""
    instance, run_dir = executor
    # An ambient value must not decide whether a phase can observe a guest
    # memory violation at all.
    monkeypatch.setenv("BINRADAR_MEMCHECK_ENABLE", "1")

    # BINRADAR must detect what PROBE detects, so it is enabled there.
    assert _phase_env(instance, "binradar", run_dir)[
        "BINRADAR_MEMCHECK_ENABLE"] == "1"
    # FUZZOLIC and DIRECTED keep their existing policy.
    for index, mode in enumerate(["fuzzolic", "directed", "probe",
                                  "minimizer", "verifier"]):
        forced = _phase_env(instance, mode, run_dir / f"m{index}")
        assert forced["BINRADAR_MEMCHECK_ENABLE"] == "0", mode


def test_memcheck_policy_overrides_inherited_disabled_value(
        monkeypatch, executor):
    instance, run_dir = executor
    monkeypatch.setenv("BINRADAR_MEMCHECK_ENABLE", "0")
    monkeypatch.setenv("BINRADAR_MEMCHECK_POLICY", "wrong")
    environment = _phase_env(instance, "binradar", run_dir)
    assert environment["BINRADAR_MEMCHECK_ENABLE"] == "1"
    for mode in ("fuzzolic", "directed"):
        environment = _phase_env(instance, mode, run_dir / mode)
        assert environment["BINRADAR_MEMCHECK_ENABLE"] == "0"
        assert "BINRADAR_MEMCHECK_POLICY" not in environment
