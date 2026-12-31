"""Typed, nonsecret GPE execution settings shared by launchers and consumers."""
from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from .binradar_config import (
    FORKSERVER_CHILD_TIMEOUT_DEFAULT,
    resolve_brcache_max_capture_bytes,
)
from .binradar_utils import QEMU_EXEC_TIMEOUT_DEFAULT, load_env, parse_positive_timeout
from .qasan_execution import MEMORY_KEY, Limits

FORMAT = "gpe-execution-policy-v1"
# The mutation child and replay clocks are deliberately not the Concrete cap.
_FIELDS = {
    "case_timeout": ("BINRADAR_QEMU_EXEC_TIMEOUT", QEMU_EXEC_TIMEOUT_DEFAULT),
    "memory_mb": (MEMORY_KEY, Limits.memory),
    "concrete_child_timeout": (
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP", FORKSERVER_CHILD_TIMEOUT_DEFAULT),
    "planner_timeout": ("TAOSC_LLM_OBSERVATION_TIMEOUT", 1800.0),
    "warm_timeout": ("TAOSC_LLM_WARM_TIMEOUT", 7200.0),
    "mount_namespace": ("TAOSC_LLM_MOUNT_NAMESPACE", False),
    "capture_max_bytes": ("BRCACHE_MAX_CAPTURE_BYTES", 8 * 1024 * 1024),
    "lifetime_source": (None, "plt"),
}
_EXECUTION_FIELDS = (
    "case_timeout", "memory_mb", "mount_namespace", "capture_max_bytes", "lifetime_source",
)
_ORIGINS = frozenset(("option", "environment", "subject", "default"))


def _parse(field: str, value: object) -> object:
    key = _FIELDS[field][0] or field
    if field == "mount_namespace":
        if type(value) is bool:
            return value
        if type(value) in (str, int) and str(value) in ("0", "1"):
            return str(value) == "1"
        raise ValueError(f"{key} must be 0 or 1")
    if field == "lifetime_source":
        if value not in ("plt", "qasan"):
            raise ValueError("lifetime_source must be plt or qasan")
        return value
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError(f"{key} requires a numeric value")
    if field == "memory_mb":
        return Limits.from_env({MEMORY_KEY: value}).memory
    if field == "capture_max_bytes":
        return int(cast(str, resolve_brcache_max_capture_bytes({key: str(value)})))
    if field == "concrete_child_timeout":
        if not isinstance(value, (str, int)):
            raise ValueError(f"{key} must be a positive integer in seconds")
        seconds = int(value)
        if not 0 < seconds <= (1 << 31) - 1:
            raise ValueError(f"{key} must be between 1 and {(1 << 31) - 1} seconds")
        return seconds
    if field == "warm_timeout":
        # Decimal preserves nonzero literals that underflow a binary float.
        from decimal import Decimal, InvalidOperation
        try:
            if Decimal(str(value)).is_zero():
                return 0.0
        except InvalidOperation:
            pass
    seconds = parse_positive_timeout(key, value)
    if field == "planner_timeout" and seconds > 3600:
        raise ValueError(f"{key} must be at most 3600 seconds")
    return seconds


def resolve_execution_policy(
    source: Path | None = None, *, options: Mapping | None = None,
    environ: Mapping | None = None,
) -> dict:
    """Resolve explicit option > recipe environment > subject > default once.

    Read the init configuration before original-only setup strips capture/layout
    settings. The caller saves this receipt in its owned preparation, never in
    the init snapshot or the original guest environment. Historical snapshots
    with only generate-concrete.env retain the settings actually available there.
    """
    subject = "<direct>" if source is None else str(Path(source).resolve(strict=True))
    frozen = {}
    if source is not None:
        directory = Path(subject)
        config = directory / "config.env"
        if not config.is_file():
            config = directory / "generate-concrete.env"
        if config.is_file():
            frozen = load_env(str(config))
    options = {} if options is None else options
    environ = os.environ if environ is None else environ
    requested, effective, origins = {}, {}, {}
    for field, (key, default) in _FIELDS.items():
        if options.get(field) is not None:
            value, origin = options[field], "option"
        elif key is not None and key in environ:
            value, origin = environ[key], "environment"
        elif key is not None and key in frozen:
            value, origin = frozen[key], "subject"
        else:
            value, origin = default, "default"
        try:
            effective[field] = _parse(field, value)
        except (ValueError, TypeError, OverflowError) as error:
            raise ValueError(f"{subject}: {field}: {error}") from error
        requested[field], origins[field] = value, origin
    return {"format": FORMAT, "subject": subject, "requested": requested,
            "effective": effective, "origins": origins}


def validate_execution_policy(policy: Mapping) -> dict:
    """Validate a saved receipt without consulting current process settings."""
    if not isinstance(policy, Mapping) or set(policy) != {
            "format", "subject", "requested", "effective", "origins"}:
        raise ValueError("invalid GPE execution policy receipt")
    if policy["format"] != FORMAT or not isinstance(policy["subject"], str):
        raise ValueError("unsupported GPE execution policy receipt")
    subject = policy["subject"]
    for section in ("requested", "effective", "origins"):
        if not isinstance(policy[section], Mapping) or set(policy[section]) != set(_FIELDS):
            raise ValueError(f"{subject}: invalid execution policy {section}")
    for field in _FIELDS:
        try:
            parsed = _parse(field, policy["requested"][field])
            saved = policy["effective"][field]
            if type(saved) is not type(parsed) or saved != parsed:
                raise ValueError("requested and effective values differ")
            if policy["origins"][field] not in _ORIGINS:
                raise ValueError("unknown policy origin")
        except (ValueError, TypeError, OverflowError) as error:
            raise ValueError(f"{subject}: {field}: {error}") from error
    return dict(policy)


def load_execution_policy(path: Path) -> dict:
    """Read the frozen run-owned policy; never reinterpret it on resume."""
    return validate_execution_policy(json.loads(Path(path).read_bytes()))


def validate_execution_identity(identity: Mapping) -> dict:
    """Validate a direct builder's typed execution contract without defaults."""
    if (not isinstance(identity, Mapping)
            or set(identity) != {"format", *_EXECUTION_FIELDS}
            or identity["format"] != FORMAT):
        raise ValueError("invalid GPE execution identity")
    normalized = {"format": FORMAT}
    for field in _EXECUTION_FIELDS:
        value = identity[field]
        try:
            parsed = _parse(field, value)
            numeric_seconds = isinstance(parsed, float) and type(value) in (int, float)
            if not numeric_seconds and type(value) is not type(parsed):
                raise ValueError("execution identity requires typed values")
            normalized[field] = parsed
        except (ValueError, TypeError, OverflowError) as error:
            raise ValueError(f"execution identity: {field}: {error}") from error
    return normalized


def execution_identity(policy: Mapping) -> dict:
    """Execution semantics only; admission/scheduling limits stay in journals."""
    saved = validate_execution_policy(policy)
    return {"format": FORMAT,
            **{field: saved["effective"][field] for field in _EXECUTION_FIELDS}}
