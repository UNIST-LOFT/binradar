"""Subject execution policy uses inert configurations, never benchmark captures."""
import json

import pytest

from binradar.gpe_policy import (
    execution_identity,
    load_execution_policy,
    resolve_execution_policy,
    validate_execution_identity,
    validate_execution_policy,
)


def subject(tmp_path, settings, name="subject"):
    source = tmp_path / name
    source.mkdir()
    (source / "config.env").write_text("".join(f'{key}="{value}"\n' for key, value in settings.items()))
    return source


@pytest.mark.parametrize("name,memory", [
    ("Jasper-9560", 6144), ("HTSlib-42482360", 6144),
    ("HTSlib-42485645", 12288), ("HTSlib-42531503", 6144),
])
def test_subject_limits_survive_independent_original_settings(tmp_path, name, memory):
    source = subject(tmp_path, {
        "BINRADAR_QEMU_EXEC_TIMEOUT": "180", "BINRADAR_QEMU_MEMORY_MB": memory,
        "BRCACHE_MAX_CAPTURE_BYTES": "67108864", "TAOSC_LLM_MOUNT_NAMESPACE": "1",
    }, name)
    # Original-only setup deliberately has no layout or capture controls.
    (source / "generate-concrete.env").write_text('BINRADAR_QEMU_EXEC_TIMEOUT="180"\n')
    policy = resolve_execution_policy(source, environ={})
    assert policy["effective"]["case_timeout"] == 180.0
    assert policy["effective"]["memory_mb"] == memory
    assert policy["effective"]["capture_max_bytes"] == 67108864
    assert policy["effective"]["mount_namespace"] is True
    assert policy["origins"]["capture_max_bytes"] == "subject"


def test_precedence_and_omitted_options_are_distinct(tmp_path):
    source = subject(tmp_path, {
        "BINRADAR_QEMU_EXEC_TIMEOUT": "180", "BINRADAR_QEMU_MEMORY_MB": "12288",
        "TAOSC_LLM_WARM_TIMEOUT": "600", "TAOSC_LLM_MOUNT_NAMESPACE": "1",
    })
    policy = resolve_execution_policy(source, options={
        "case_timeout": 42.5, "memory_mb": None, "warm_timeout": 0,
        "mount_namespace": False, "provider_env": "/not-a-policy-field",
    }, environ={"BINRADAR_QEMU_EXEC_TIMEOUT": "120", "BINRADAR_QEMU_MEMORY_MB": "768",
                "TAOSC_LLM_WARM_TIMEOUT": "300", "PROVIDER_TOKEN": "not-serialized"})
    assert {key: policy["effective"][key] for key in (
        "case_timeout", "memory_mb", "warm_timeout", "mount_namespace")} == {
        "case_timeout": 42.5, "memory_mb": 768, "warm_timeout": 0.0, "mount_namespace": False}
    assert policy["origins"]["case_timeout"] == "option"
    assert policy["origins"]["memory_mb"] == "environment"
    assert "not-serialized" not in json.dumps(policy)
    assert "provider_env" not in json.dumps(policy)


def test_direct_defaults_do_not_confuse_mutation_child_with_concrete_cap():
    policy = resolve_execution_policy(environ={"BINRADAR_FORKSERVER_CHILD_TIMEOUT": "11"},
                                      options={"child_timeout": 7})
    assert policy["effective"] == {
        "case_timeout": 60.0, "memory_mb": 6144, "concrete_child_timeout": 900,
        "planner_timeout": 1800.0, "warm_timeout": 7200.0, "mount_namespace": False,
        "capture_max_bytes": 8388608, "lifetime_source": "plt",
    }
    assert set(policy["origins"].values()) == {"default"}
    overridden = resolve_execution_policy(environ={"BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP": "999"})
    assert overridden["effective"]["concrete_child_timeout"] == 999


@pytest.mark.parametrize("field,key,value", [
    ("case_timeout", "BINRADAR_QEMU_EXEC_TIMEOUT", "0"),
    ("case_timeout", "BINRADAR_QEMU_EXEC_TIMEOUT", "nan"),
    ("case_timeout", "BINRADAR_QEMU_EXEC_TIMEOUT", "inf"),
    ("memory_mb", "BINRADAR_QEMU_MEMORY_MB", "0"),
    ("memory_mb", "BINRADAR_QEMU_MEMORY_MB", "1.5"),
    ("memory_mb", "BINRADAR_QEMU_MEMORY_MB", str(1 << 43)),
    ("concrete_child_timeout", "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP", "-1"),
    ("concrete_child_timeout", "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP", "1.5"),
    ("concrete_child_timeout", "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP", str(1 << 31)),
    ("planner_timeout", "TAOSC_LLM_OBSERVATION_TIMEOUT", "3600.1"),
    ("planner_timeout", "TAOSC_LLM_OBSERVATION_TIMEOUT", ""),
    ("warm_timeout", "TAOSC_LLM_WARM_TIMEOUT", "-1"),
    ("warm_timeout", "TAOSC_LLM_WARM_TIMEOUT", "nan"),
    ("warm_timeout", "TAOSC_LLM_WARM_TIMEOUT", "1e-400"),
    ("mount_namespace", "TAOSC_LLM_MOUNT_NAMESPACE", "yes"),
    ("capture_max_bytes", "BRCACHE_MAX_CAPTURE_BYTES", "0"),
    ("capture_max_bytes", "BRCACHE_MAX_CAPTURE_BYTES", "67108865"),
    ("capture_max_bytes", "BRCACHE_MAX_CAPTURE_BYTES", "0x800000"),
])
@pytest.mark.parametrize("origin", ["subject", "environment", "option"])
def test_invalid_selected_settings_fail_with_subject_and_field(tmp_path, field, key, value, origin):
    source = subject(tmp_path, {key: value} if origin == "subject" else {})
    with pytest.raises(ValueError, match=f"subject: {field}:"):
        resolve_execution_policy(source, environ={key: value} if origin == "environment" else {},
                                 options={field: value} if origin == "option" else {})


@pytest.mark.parametrize("limit", [1, 67108863, 67108864])
def test_capture_decimal_boundaries(tmp_path, limit):
    source = subject(tmp_path, {"BRCACHE_MAX_CAPTURE_BYTES": f"000{limit}"})
    assert resolve_execution_policy(source, environ={})["effective"]["capture_max_bytes"] == limit


def test_historical_source_has_no_invented_capture_policy(tmp_path):
    source = tmp_path / "legacy"
    source.mkdir()
    (source / "generate-concrete.env").write_text('BINRADAR_QEMU_EXEC_TIMEOUT="180"\n')
    policy = resolve_execution_policy(source, environ={})
    assert policy["effective"]["case_timeout"] == 180
    assert policy["origins"]["case_timeout"] == "subject"
    assert policy["origins"]["capture_max_bytes"] == "default"


def test_saved_receipt_ignores_changed_environment_and_subject(tmp_path, monkeypatch):
    source = subject(tmp_path, {"BINRADAR_QEMU_EXEC_TIMEOUT": "180"})
    policy = resolve_execution_policy(source, environ={})
    receipt = tmp_path / "policy.json"
    receipt.write_text(json.dumps(policy))
    (source / "config.env").write_text('BINRADAR_QEMU_EXEC_TIMEOUT="900"\n')
    monkeypatch.setenv("BINRADAR_QEMU_EXEC_TIMEOUT", "120")
    assert load_execution_policy(receipt) == policy
    assert load_execution_policy(receipt)["effective"]["case_timeout"] == 180


def test_scheduling_changes_do_not_change_case_identity():
    base = resolve_execution_policy(environ={})
    schedule = resolve_execution_policy(environ={}, options={
        "planner_timeout": 3600, "warm_timeout": 0, "concrete_child_timeout": 180,
    })
    assert execution_identity(base) == execution_identity(schedule)
    for field, value in (("case_timeout", 180), ("memory_mb", 12288),
                         ("capture_max_bytes", 67108864), ("mount_namespace", True),
                         ("lifetime_source", "qasan")):
        changed = resolve_execution_policy(environ={}, options={field: value})
        assert execution_identity(changed) != execution_identity(base)


@pytest.mark.parametrize("section,value", [
    ("effective", 120.0), ("requested", "invalid"), ("origins", "current-environment"),
])
def test_corrupt_saved_policy_is_not_reinterpreted(section, value):
    policy = resolve_execution_policy(environ={})
    policy[section]["case_timeout"] = value
    with pytest.raises(ValueError, match="case_timeout"):
        validate_execution_policy(policy)


def test_policy_receipts_cannot_carry_unrestricted_environment():
    policy = resolve_execution_policy(environ={})
    policy["effective"]["PROVIDER_TOKEN"] = "unapproved-field"
    with pytest.raises(ValueError, match="effective"):
        validate_execution_policy(policy)


@pytest.mark.parametrize("field,value", [
    ("case_timeout", "180"), ("memory_mb", "6144"), ("memory_mb", 0),
    ("mount_namespace", 1), ("capture_max_bytes", "8388608"),
    ("lifetime_source", "unknown"),
])
def test_direct_builder_rejects_untyped_or_invalid_execution_identity(field, value):
    identity = execution_identity(resolve_execution_policy(environ={}))
    identity[field] = value
    with pytest.raises(ValueError, match=field):
        validate_execution_identity(identity)


def test_equivalent_execution_seconds_have_same_native_identity():
    identity = execution_identity(resolve_execution_policy(environ={}))
    integer_seconds = {**identity, "case_timeout": 60}
    assert json.dumps(validate_execution_identity(integer_seconds), sort_keys=True) == json.dumps(identity, sort_keys=True)
    integer_seconds["warm_timeout"] = 0
    with pytest.raises(ValueError, match="execution identity"):
        validate_execution_identity(integer_seconds)


@pytest.mark.parametrize('zero', [0, 0.0, '0', '0.0', '0e-400'])
def test_literal_warm_zero_disables_only_admission_timeout(zero):
    policy = resolve_execution_policy(options={'warm_timeout': zero}, environ={})
    assert policy['effective']['warm_timeout'] == 0.0
    assert policy['effective']['case_timeout'] == 60.0


def test_concrete_child_timeout_maximum():
    policy = resolve_execution_policy(options={'concrete_child_timeout': (1 << 31) - 1}, environ={})
    assert policy['effective']['concrete_child_timeout'] == (1 << 31) - 1


@pytest.mark.parametrize('policy', [{}, {'case_timeout': 180}, {'format': 'broken'},
                                   {'requested': {}, 'origins': {}}])
def test_runtime_policy_rejects_missing_effective_receipt(policy):
    from binradar._gpe_system_worker import runtime_policy
    with pytest.raises(ValueError, match='execution policy receipt'):
        runtime_policy({}, policy)
    with pytest.raises(ValueError, match='execution identity'):
        runtime_policy({'execution_policy': policy})


def test_runtime_generation_identity_remains_supported():
    from binradar._gpe_system_worker import runtime_policy
    policy = resolve_execution_policy(options={'case_timeout': 180, 'mount_namespace': True}, environ={})
    loaded = runtime_policy({'execution_policy': execution_identity(policy)})
    assert execution_identity(loaded) == execution_identity(policy)
