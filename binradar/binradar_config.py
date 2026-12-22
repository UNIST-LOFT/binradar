"""Resolved BinRadar configuration and pure phase-environment construction."""

import os
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum

from . import binradar_utils
from . import binradar_verifier, qasan_execution

FORKSERVER_CHILD_TIMEOUT_DEFAULT = 900
GENERATION_CHILD_TIMEOUT_DEFAULT = 60
REPLAY_NO_OBSERVATION_LIMIT_DEFAULT = 64
SYMBOLIC_MUTATION_MODE_DEFAULT = "off"
SYMBOLIC_MUTATION_MODES = ("off", "shadow", "boundary")
# Concrete testcase ordering is independent of symbolic mutation scheduling.
CONCRETE_INPUT_SCHEDULE_DEFAULT = "fifo"
CONCRETE_INPUT_SCHEDULES = ("fifo", "novelty")
# Queue scheduling policy for mutation plans.  `existing` is the historical
# order and the default; `retained-first` is the one P4b B2 experiment.
SYMBOLIC_SCHEDULE_DEFAULT = "existing"
SYMBOLIC_SCHEDULES = ("existing", "retained-first")
SYMBOLIC_SCHEDULE_LAYOUT_WIDTH = max(map(len, SYMBOLIC_SCHEDULES))
SYMBOLIC_SCHEDULE_LAYOUT_PAD_KEY = "BINRADAR_SYMBOLIC_SCHEDULE_LAYOUT_PAD"
# P4c C1 portfolio.  `replacement` preserves the historical suppression
# contract; `mixed` is experimental and requires an explicit representative
# budget in the orchestrator.
MUTATION_PORTFOLIO_DEFAULT = "replacement"
MUTATION_PORTFOLIOS = ("replacement", "mixed")
MUTATION_PORTFOLIO_LAYOUT_WIDTH = max(map(len, MUTATION_PORTFOLIOS))
MUTATION_PORTFOLIO_LAYOUT_PAD_KEY = "BINRADAR_MUTATION_PORTFOLIO_LAYOUT_PAD"
REPRESENTATIVE_BUDGET_DEFAULT = 0
REPRESENTATIVE_BUDGET_MAX = 2 ** 64 - 1
SYMBOLIC_MAX_WORK_DEFAULT = 1_000_000
SYMBOLIC_MAX_BYTES_DEFAULT = 16 * 1024 * 1024
SYMBOLIC_DEADLINE_MS_DEFAULT = 0
# The tracer guards the deadline by adding the span to the monotonic clock.
# A span that cannot leave room for that sum is unrepresentable, and the
# tracer clamps to this same ceiling; both sides must agree, so a larger
# request is a configuration failure rather than a silent clamp.
SYMBOLIC_DEADLINE_MS_MAX = (2 ** 63 - 1) // 4 // 1000
SYMBOLIC_BUDGET_MAX = 2 ** 64 - 1

# CLI destination -> (environment key, default, allow-zero-means-default)
SYMBOLIC_BUDGET_FIELDS = (
    ("symbolic_max_work", "BINRADAR_SYMBOLIC_MAX_WORK",
     SYMBOLIC_MAX_WORK_DEFAULT, True),
    ("symbolic_max_bytes", "BINRADAR_SYMBOLIC_MAX_BYTES",
     SYMBOLIC_MAX_BYTES_DEFAULT, True),
    ("symbolic_deadline_ms", "BINRADAR_SYMBOLIC_DEADLINE_MS",
     SYMBOLIC_DEADLINE_MS_DEFAULT, False),
)

# We need to turn on MEMCHECK in tracer for binradar phase
MEMCHECK_ENABLED_MODES = ("binradar",)

_RETAINED_ENVIRONMENT_KEYS = (
    "BINRADAR_PATCH_KIND",
    "BRCACHE_STACK_SIZE",
    "BINRADAR_AFL_EXEC_TIMEOUT",
)


def validate_symbolic_mutation_mode(value: str) -> str:
    """Normalize and validate a symbolic advisor mode name."""
    normalized = str(value).strip().lower()
    if normalized not in SYMBOLIC_MUTATION_MODES:
        raise ValueError(
            f"invalid symbolic mutation mode {value!r}; expected one of "
            f"{', '.join(SYMBOLIC_MUTATION_MODES)}")
    return normalized


def validate_concrete_input_schedule(value: str) -> str:
    """Normalize and validate the concrete testcase ordering policy."""
    normalized = str(value).strip().lower()
    if normalized not in CONCRETE_INPUT_SCHEDULES:
        raise ValueError(
            f"invalid concrete input schedule {value!r}; expected one of "
            f"{', '.join(CONCRETE_INPUT_SCHEDULES)}")
    return normalized


def resolve_concrete_input_schedule(
        cli_value: str | None, env: Mapping[str, str]) -> str:
    """Resolve CLI > loaded environment > FIFO without startup side effects."""
    return validate_concrete_input_schedule(
        cli_value if cli_value is not None else env.get(
            "BINRADAR_CONCRETE_INPUT_SCHEDULE", CONCRETE_INPUT_SCHEDULE_DEFAULT))


class ConcreteBaseline(str, Enum):
    """Whether concrete admission observes an original or patch-capable binary."""

    ORIGINAL = "original"
    PATCHED = "patched"


def validate_original_baseline(input_schedule: str, feedback_mode: bool) -> None:
    """Reject patch-dependent features before original-only work has side effects."""
    if input_schedule != "fifo":
        raise ValueError(
            "--generate-concrete requires fifo; novelty requires patch observations")
    if feedback_mode:
        raise ValueError(
            "--generate-concrete cannot enable feedback; feedback requires patch capture")


def validate_symbolic_schedule(value: str) -> str:
    """Normalize and validate a mutation queue scheduling policy name."""
    normalized = str(value).strip().lower()
    if normalized not in SYMBOLIC_SCHEDULES:
        raise ValueError(
            f"invalid symbolic schedule {value!r}; expected one of "
            f"{', '.join(SYMBOLIC_SCHEDULES)}")
    return normalized


def validate_mutation_portfolio(value: str) -> str:
    """Normalize and validate the P4c mutation-family portfolio."""
    normalized = str(value).strip().lower()
    if normalized not in MUTATION_PORTFOLIOS:
        raise ValueError(
            f"invalid mutation portfolio {value!r}; expected one of "
            f"{', '.join(MUTATION_PORTFOLIOS)}")
    return normalized


def parse_bounded_unsigned_decimal(name: str, value: object,
                                   maximum: int) -> int:
    """Parse an unsigned decimal budget without wrapping.

    Rejects signs, whitespace, fractional, and out-of-range input
    instead of silently truncating it; a budget that cannot be represented is
    a configuration failure, not a fallback to the default.
    """
    text = str(value)
    if not text or not all(character in "0123456789" for character in text):
        raise ValueError(
            f"invalid {name} {value!r}; expected an unsigned decimal integer")
    # Check the range before integer conversion, including values longer
    # than Python's decimal conversion limit and arbitrary leading zeroes.
    digits = text.lstrip("0") or "0"
    bound = str(maximum)
    if len(digits) > len(bound) or (len(digits) == len(bound) and digits > bound):
        raise ValueError(
            f"{name} {digits} exceeds the supported maximum {maximum}")
    return int(digits, 10)


def resolve_brcache_max_capture_bytes(env: Mapping[str, str]) -> str | None:
    """Canonical guest decimal, bounded by binradar-cache.h's 64 MiB reader."""
    key = "BRCACHE_MAX_CAPTURE_BYTES"
    if key not in env:
        return None  # Leave the embedded writer's default intact.
    limit = parse_bounded_unsigned_decimal(key, env[key], 64 * 1024 * 1024)
    if not limit:
        raise ValueError(f"{key} must be positive")
    # The guest uses strtoull(..., 0); do not pass through leading zeroes.
    return str(limit)


def resolve_replay_no_observation_limit(env: Mapping[str, str]) -> int:
    key = "BINRADAR_REPLAY_NO_OBSERVATION_LIMIT"
    return parse_bounded_unsigned_decimal(
        key, env.get(key, REPLAY_NO_OBSERVATION_LIMIT_DEFAULT), 2 ** 31 - 1)


def resolve_symbolic_budgets(
        cli_values: Mapping[str, object], env: Mapping[str, str]
) -> dict[str, int]:
    """Resolve the three advisor budgets once, before any trial runs.

    Precedence is explicit CLI value, then the value loaded from the workdir's
    ``binradar.env``, then the built-in default - the same shape the advisor
    mode uses.  A work/byte zero means "use the default", matching the
    tracer's existing behavior; a deadline of zero disables the emergency
    guard and keeps that explicit meaning.
    """
    resolved: dict[str, int] = {}
    for field, key, default, zero_is_default in SYMBOLIC_BUDGET_FIELDS:
        cli_value = cli_values.get(field)
        raw = cli_value if cli_value is not None else env.get(key, default)
        maximum = (SYMBOLIC_DEADLINE_MS_MAX
                   if field == "symbolic_deadline_ms"
                   else SYMBOLIC_BUDGET_MAX)
        parsed = parse_bounded_unsigned_decimal(key, raw, maximum)
        if zero_is_default and parsed == 0:
            parsed = default
        resolved[field] = parsed
    return resolved


@dataclass(frozen=True)
class SymbolicBudgets:
    """Effective advisor budgets for one run."""

    max_work: int
    max_bytes: int
    deadline_ms: int

    @classmethod
    def from_mapping(cls, resolved: Mapping[str, int]) -> "SymbolicBudgets":
        return cls(
            max_work=resolved["symbolic_max_work"],
            max_bytes=resolved["symbolic_max_bytes"],
            deadline_ms=resolved["symbolic_deadline_ms"],
        )

    def environment(self) -> dict[str, str]:
        return {
            "BINRADAR_SYMBOLIC_MAX_WORK": str(self.max_work),
            "BINRADAR_SYMBOLIC_MAX_BYTES": str(self.max_bytes),
            "BINRADAR_SYMBOLIC_DEADLINE_MS": str(self.deadline_ms),
        }


def resolve_poc_input(workdir: str, poc_input: str) -> str:
    """Use the same canonical name for guest argv and the replay audit."""
    return os.path.realpath(os.path.join(workdir, poc_input))


@dataclass(frozen=True)
class RunConfig:
    """Immutable options resolved before executor startup has side effects."""

    workdir: str
    outdir: str
    timeout: int
    binary: str
    poc_input: str
    test_cmd: str
    patch_loc: str
    total_patches: int
    brpatched_total_patches: int
    filter_total_patches: int
    fuzzy: bool
    reverse_directed: bool
    disable_binradar: bool
    less_strict: bool
    feedback_mode: bool
    forkserver_child_timeout: int
    forkserver_baseline_timeout: int
    symbolic_mutation_mode: str
    symbolic_schedule: str
    mutation_portfolio: str
    representative_budget: int
    symbolic_budgets: SymbolicBudgets
    requested_candidate_scope: str
    candidate_scope_status: str
    candidate_scope_reason: str
    invocation: str
    e9_metadata_prefix: str
    retained_environment: tuple[tuple[str, str], ...]
    concrete_input_schedule: str = CONCRETE_INPUT_SCHEDULE_DEFAULT
    qemu_exec_timeout: float = binradar_utils.QEMU_EXEC_TIMEOUT_DEFAULT
    probe_tracer_timeout: float = binradar_utils.PROBE_TRACER_TIMEOUT_DEFAULT
    generate_concrete: bool = False
    generate_binradar: bool = False
    replay_server: bool = False
    replay_child_timeout: int = 60
    replay_no_observation_limit: int = REPLAY_NO_OBSERVATION_LIMIT_DEFAULT

    def __post_init__(self) -> None:
        if self.replay_server and not self.generate_binradar:
            raise ValueError("--replay-server requires --generate-binradar")
        if not self.generate_binradar:
            return
        if self.generate_concrete:
            raise ValueError("Generation modes are mutually exclusive")
        if self.disable_binradar:
            raise ValueError("--generate-binradar requires the BINRADAR phase")
        if not self.feedback_mode:
            raise ValueError("--generate-binradar requires feedback capture")
        if any((self.total_patches, self.brpatched_total_patches,
                self.filter_total_patches)):
            raise ValueError("--generate-binradar requires patch 0 only")
        if dict(self.retained_environment).get("BINRADAR_PATCH_KIND") not in (
                "generic-erm", "CWE805-erm"):
            raise ValueError("--generate-binradar requires an ERM patch family")

    @property
    def concrete_baseline(self) -> ConcreteBaseline:
        return (ConcreteBaseline.ORIGINAL if self.generate_concrete
                else ConcreteBaseline.PATCHED)

    @classmethod
    def from_environment(
            cls, workdir: str, env: Mapping[str, str]) -> "RunConfig":
        generate_concrete = env.get("BINRADAR_GENERATE_CONCRETE", "0") == "1"
        generate_binradar = env.get("BINRADAR_GENERATE_BINRADAR", "0") == "1"
        baseline_only = generate_concrete or generate_binradar
        input_schedule = resolve_concrete_input_schedule(None, env)
        feedback_mode = generate_binradar or env.get("BINRADAR_FEEDBACK_MODE", "0") == "1"
        if generate_concrete:
            validate_original_baseline(input_schedule, feedback_mode)
        # Only observation-only mutation children get the short default.
        # An explicit cap (even 60) applies to preflight and attempt 1 too.
        cap_key = "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP"
        baseline_timeout = int(env.get(cap_key, FORKSERVER_CHILD_TIMEOUT_DEFAULT))
        child_timeout = (GENERATION_CHILD_TIMEOUT_DEFAULT
                         if generate_binradar and cap_key not in env else baseline_timeout)
        if baseline_timeout <= 0:
            raise ValueError(
                "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP must be positive")

        replay_timeout = parse_bounded_unsigned_decimal(
            "BINRADAR_REPLAY_CHILD_TIMEOUT",
            env.get("BINRADAR_REPLAY_CHILD_TIMEOUT", 60), 2 ** 31 - 1)
        if replay_timeout == 0:
            raise ValueError("BINRADAR_REPLAY_CHILD_TIMEOUT must be positive")

        prefix = "brpatched" if generate_concrete else env.get("E9_METADATA_PREFIX", "brpatched")
        # Validate the name before any executor preparation starts.
        binradar_utils.e9_metadata_keys(prefix)

        limits = qasan_execution.Limits.from_env(env)
        retained = {qasan_execution.MEMORY_KEY: str(limits.memory)}
        if env.get("BINRADAR_REPLAY_SERVER") == "1" and "BINRADAR_REPLAY_STRICT_AUDIT" in env:
            retained["BINRADAR_REPLAY_STRICT_AUDIT"] = env["BINRADAR_REPLAY_STRICT_AUDIT"]
        if "QEMU_RAND_SEED" in env:
            retained["QEMU_RAND_SEED"] = env["QEMU_RAND_SEED"]
        if not generate_concrete:
            capture_limit = resolve_brcache_max_capture_bytes(env)
            if capture_limit is not None:
                retained["BRCACHE_MAX_CAPTURE_BYTES"] = capture_limit
            for artifact in binradar_utils.E9_METADATA_PREFIXES:
                ranges_key, calls_key = binradar_utils.e9_metadata_keys(artifact)
                for key in (ranges_key, calls_key):
                    if key in env:
                        retained[key] = env[key]
        retained_keys = (("BINRADAR_AFL_EXEC_TIMEOUT",) if generate_concrete
                         else _RETAINED_ENVIRONMENT_KEYS)
        for key in retained_keys:
            if key in env:
                retained[key] = env[key]

        total_patches = 0 if baseline_only else int(env["TOTAL_PATCHES"])
        symbolic_mode = validate_symbolic_mutation_mode(env.get(
            "BINRADAR_SYMBOLIC_MUTATION_MODE",
            SYMBOLIC_MUTATION_MODE_DEFAULT))
        symbolic_schedule = validate_symbolic_schedule(env.get(
            "BINRADAR_SYMBOLIC_SCHEDULE", SYMBOLIC_SCHEDULE_DEFAULT))
        mutation_portfolio = validate_mutation_portfolio(env.get(
            "BINRADAR_MUTATION_PORTFOLIO", MUTATION_PORTFOLIO_DEFAULT))
        representative_budget = parse_bounded_unsigned_decimal(
            "BINRADAR_REPRESENTATIVE_BUDGET",
            env.get("BINRADAR_REPRESENTATIVE_BUDGET",
                    REPRESENTATIVE_BUDGET_DEFAULT),
            REPRESENTATIVE_BUDGET_MAX)
        if mutation_portfolio == "mixed":
            if symbolic_mode != "boundary":
                raise ValueError(
                    "mixed mutation portfolio requires symbolic mutation "
                    "mode boundary")
            if symbolic_schedule != SYMBOLIC_SCHEDULE_DEFAULT:
                raise ValueError(
                    "mixed mutation portfolio requires symbolic schedule "
                    "existing")
            if representative_budget == 0:
                raise ValueError(
                    "mixed mutation portfolio requires a nonzero "
                    "representative budget")
        return cls(
            workdir=os.path.realpath(workdir),
            outdir=os.path.abspath(env["BINRADAR_OUTDIR"]),
            timeout=int(env["BINRADAR_TIMEOUT"]),
            binary=env["BINARY"],
            poc_input=env["POC_INPUT"],
            test_cmd=env["TEST_CMD"],
            patch_loc=env["PATCH_LOC"],
            total_patches=total_patches,
            brpatched_total_patches=(0 if baseline_only else int(env.get(
                "BRPATCHED_TOTAL_PATCHES", env["TOTAL_PATCHES"]))),
            filter_total_patches=(0 if baseline_only else int(env.get(
                "FILTER_TOTAL_PATCHES", env["TOTAL_PATCHES"]))),
            fuzzy=env.get("BINRADAR_FUZZY", "0") == "1",
            reverse_directed=(
                env.get("BINRADAR_REVERSE_DIRECTED", "0") == "1"),
            disable_binradar=(generate_concrete or
                              env.get("BINRADAR_DISABLE_BINRADAR", "0") == "1"),
            less_strict=env.get("BINRADAR_LESS_STRICT", "0") == "1",
            feedback_mode=feedback_mode,
            generate_concrete=generate_concrete,
            generate_binradar=generate_binradar,
            replay_server=env.get("BINRADAR_REPLAY_SERVER", "0") == "1",
            forkserver_child_timeout=child_timeout,
            forkserver_baseline_timeout=baseline_timeout,
            replay_child_timeout=replay_timeout,
            replay_no_observation_limit=resolve_replay_no_observation_limit(env),
            qemu_exec_timeout=binradar_utils.parse_positive_timeout(
                "BINRADAR_QEMU_EXEC_TIMEOUT", env.get(
                    "BINRADAR_QEMU_EXEC_TIMEOUT",
                    binradar_utils.QEMU_EXEC_TIMEOUT_DEFAULT)),
            probe_tracer_timeout=binradar_utils.parse_positive_timeout(
                "BINRADAR_PROBE_TRACER_TIMEOUT", env.get(
                    "BINRADAR_PROBE_TRACER_TIMEOUT",
                    binradar_utils.PROBE_TRACER_TIMEOUT_DEFAULT)),
            symbolic_mutation_mode=symbolic_mode,
            symbolic_schedule=symbolic_schedule,
            mutation_portfolio=mutation_portfolio,
            representative_budget=representative_budget,
            # CLI overrides arrive pre-merged into `env`, so the effective
            # value here is already the resolved one.
            symbolic_budgets=SymbolicBudgets.from_mapping(
                resolve_symbolic_budgets({}, env)),
            requested_candidate_scope=env.get(
                "BINRADAR_TARGET_PATCHES", "configured"),
            candidate_scope_status=env.get(
                "BINRADAR_TARGET_PATCHES_STATUS", "configured"),
            candidate_scope_reason=env.get(
                "BINRADAR_TARGET_PATCHES_REASON", "not-recorded"),
            invocation=env.get("BINRADAR_INVOCATION", ""),
            e9_metadata_prefix=prefix,
            retained_environment=tuple(retained.items()),
            concrete_input_schedule=input_schedule,
        )

    def resolved_poc_input(self) -> str:
        return resolve_poc_input(self.workdir, self.poc_input)


def build_base_environment(config: RunConfig, plt_info_file: str) -> dict[str, str]:
    """Build the executor's stable environment after preparation completes."""
    environment = {
        "BINRADAR_TIMEOUT": str(config.timeout),
        "BINRADAR_QEMU_EXEC_TIMEOUT": f"{config.qemu_exec_timeout:g}",
        "BINRADAR_PROBE_TRACER_TIMEOUT": f"{config.probe_tracer_timeout:g}",
        "BINRADAR_REPLAY_CHILD_TIMEOUT": str(config.replay_child_timeout),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "BINRADAR_SYMBOLIC_MUTATION_MODE": config.symbolic_mutation_mode,
        "BINRADAR_SYMBOLIC_SCHEDULE": config.symbolic_schedule,
        "BINRADAR_CONCRETE_INPUT_SCHEDULE": config.concrete_input_schedule,
        "BINRADAR_MUTATION_PORTFOLIO": config.mutation_portfolio,
        "SYMBOLIC_TESTCASE_NAME": config.resolved_poc_input(),
        "PLT_INFO_FILE": plt_info_file,
    }
    # The resolved budgets, not the module defaults: a per-run override must
    # reach the tracer, and nothing later may overwrite it with a constant.
    environment.update(config.symbolic_budgets.environment())
    if config.timeout > 0:
        environment["SOLVER_TIMEOUT"] = str(int(config.timeout * 1000))
    environment.update(config.retained_environment)
    environment["BINRADAR_REPLAY_SERVER"] = "1" if config.replay_server else "0"
    if config.replay_server:
        environment["BINRADAR_REPLAY_NO_OBSERVATION_LIMIT"] = str(
            config.replay_no_observation_limit)
    if config.generate_binradar:
        environment.update({
            "BINRADAR_GENERATE_BINRADAR": "1",
            "BINRADAR_FORKSERVER_BASELINE_TIMEOUT": str(config.forkserver_baseline_timeout),
            "BINRADAR_GENERATE_CONCRETE": "0",
            "BINRADAR_FEEDBACK_MODE": "1",
            "TOTAL_PATCHES": "0",
            "BRPATCHED_TOTAL_PATCHES": "0",
            "FILTER_TOTAL_PATCHES": "0",
        })
    return environment


def build_worker_environment(
        config: RunConfig, dynamic_environment: Mapping[str, str]) -> dict[str, str]:
    """Build the config consumed by verifier, minimizer, and fuzzer workers."""
    environment = dict(dynamic_environment)
    environment.pop("BINRADAR_FORKSERVER_BASELINE_TIMEOUT", None)
    environment.pop("BINRADAR_REPLAY_CHILD_TIMEOUT", None)
    environment.pop("BINRADAR_REPLAY_NO_OBSERVATION_LIMIT", None)
    environment.pop("BINRADAR_REPLAY_STRICT_AUDIT", None)
    environment.update({
        "BINRADAR_OUTDIR": config.outdir,
        "BINRADAR_TIMEOUT": str(config.timeout),
        "BINARY": config.binary,
        "POC_INPUT": config.poc_input,
        "TEST_CMD": config.test_cmd,
        "PATCH_LOC": config.patch_loc,
        "E9_METADATA_PREFIX": config.e9_metadata_prefix,
        "TOTAL_PATCHES": str(config.total_patches),
        "BINRADAR_GENERATE_CONCRETE": "1" if config.generate_concrete else "0",
        "BINRADAR_GENERATE_BINRADAR": "1" if config.generate_binradar else "0",
        "BINRADAR_REPLAY_SERVER": "0",
        "BINRADAR_FEEDBACK_MODE": "1" if config.feedback_mode else "0",
        "BINRADAR_CONCRETE_INPUT_SCHEDULE": config.concrete_input_schedule,
    })
    return environment


@dataclass(frozen=True)
class PhaseEnvironmentConfig:
    """Inputs needed to construct one tracer/solver phase environment."""

    timeout: int
    forkserver_child_timeout: int
    reverse_directed: bool
    active_patch_count: int
    e9_exclude_ranges: str = ""
    e9_relocated_calls: str = ""
    e9_relocated_instructions: str = ""
    e9_original_entrypoint: str = ""
    observation_environment: tuple[tuple[str, str], ...] = ()
    cache_enabled: bool = False


def phase_log_file(mode: str, run_dir: str) -> str:
    return os.path.join(run_dir, f"{mode}-tracer-msg.log")


def build_phase_environment(
        mode: str,
        run_dir: str,
        base_environment: Mapping[str, str],
        phase: PhaseEnvironmentConfig,
        *,
        inherited_environment: Mapping[str, str] | None = None,
        forkserver_read_timeout: float = 2100,
        forkserver_analyze_margin: float = 300) -> dict[str, str]:
    """Build a phase environment without touching files or process state."""
    environment = dict(
        os.environ if inherited_environment is None else inherited_environment)
    environment.update(base_environment)
    environment.pop(qasan_execution.MEMORY_KEY, None)
    # Include standalone artifact preflight in the same AT_RANDOM policy.
    environment.setdefault("QEMU_RAND_SEED", "1")
    environment.pop("BINRADAR_TRACER_STDERR_FD", None)
    environment.pop("BINRADAR_FORKSERVER_BASELINE_TIMEOUT", None)
    # Only a configured cached artifact may override the embedded BRCH limit.
    environment.pop("BRCACHE_MAX_CAPTURE_BYTES", None)
    environment.pop("BRCACHE_MAX_BYTES", None)
    if mode == "binradar" and phase.cache_enabled:
        limit = base_environment.get("BRCACHE_MAX_CAPTURE_BYTES")
        if limit is not None:
            environment["BRCACHE_MAX_BYTES"] = limit
    resident = mode == "binradar" and base_environment.get("BINRADAR_REPLAY_SERVER") == "1"
    if not resident:
        environment.pop("BINRADAR_REPLAY_STRICT_AUDIT", None)
    if not resident or "BINRADAR_REPLAY_NO_OBSERVATION_LIMIT" not in base_environment:
        environment.pop("BINRADAR_REPLAY_NO_OBSERVATION_LIMIT", None)
    # Only resident BINRADAR startup enables this, after ordinary preflight.
    environment["BINRADAR_REPLAY_SERVER"] = "0"
    environment.pop("BINRADAR_REPLAY_CANCEL_FD", None)
    environment.pop("BINRADAR_REPLAY_DIR", None)
    if mode == "binradar":
        environment["BINRADAR_REPLAY_CHILD_TIMEOUT"] = base_environment.get(
            "BINRADAR_REPLAY_CHILD_TIMEOUT", "60")
    else:
        environment.pop("BINRADAR_REPLAY_CHILD_TIMEOUT", None)
    environment["BINRADAR_OSPREY_ENABLE"] = (
        "1" if mode == "binradar" else "0")

    requested_mode = validate_symbolic_mutation_mode(
        base_environment.get(
            "BINRADAR_SYMBOLIC_MUTATION_MODE",
            environment.get("BINRADAR_SYMBOLIC_MUTATION_MODE",
                            SYMBOLIC_MUTATION_MODE_DEFAULT)))
    environment["BINRADAR_SYMBOLIC_MUTATION_MODE"] = (
        requested_mode if mode == "binradar" else "off")
    requested_schedule = validate_symbolic_schedule(
        base_environment.get(
            "BINRADAR_SYMBOLIC_SCHEDULE",
            environment.get("BINRADAR_SYMBOLIC_SCHEDULE",
                            SYMBOLIC_SCHEDULE_DEFAULT)))
    # The schedule only permutes mutation plans, which exist only in this
    # phase; every other phase would inherit a meaningless value.  Keep the
    # combined schedule+padding value width fixed so an A/B policy spelling
    # cannot shift the guest's initial stack and manufacture different plan
    # addresses before the scheduler runs.
    effective_schedule = (
        requested_schedule if mode == "binradar" else SYMBOLIC_SCHEDULE_DEFAULT)
    environment["BINRADAR_SYMBOLIC_SCHEDULE"] = effective_schedule
    environment[SYMBOLIC_SCHEDULE_LAYOUT_PAD_KEY] = (
        "_" * (SYMBOLIC_SCHEDULE_LAYOUT_WIDTH - len(effective_schedule)))
    requested_portfolio = validate_mutation_portfolio(
        base_environment.get(
            "BINRADAR_MUTATION_PORTFOLIO",
            environment.get("BINRADAR_MUTATION_PORTFOLIO",
                            MUTATION_PORTFOLIO_DEFAULT)))
    effective_portfolio = (
        requested_portfolio if mode == "binradar"
        else MUTATION_PORTFOLIO_DEFAULT)
    environment["BINRADAR_MUTATION_PORTFOLIO"] = effective_portfolio
    environment[MUTATION_PORTFOLIO_LAYOUT_PAD_KEY] = (
        "_" * (MUTATION_PORTFOLIO_LAYOUT_WIDTH - len(effective_portfolio)))
    environment["BINRADAR_TRACER_LOG_FILE"] = phase_log_file(mode, run_dir)

    # Explicit crash-detection policy.
    environment["BINRADAR_MEMCHECK_ENABLE"] = (
        "1" if mode in MEMCHECK_ENABLED_MODES else "0")
    if mode in MEMCHECK_ENABLED_MODES:
        environment["BINRADAR_MEMCHECK_POLICY"] = binradar_verifier.MEMCHECK_POLICY
    else:
        environment.pop("BINRADAR_MEMCHECK_POLICY", None)

    # Only the artifact validator may grant a runtime observation capability.
    from .observation_plan import cleared_observation_environment
    environment.update(cleared_observation_environment())
    # Original-binary phases must not inherit patched E9 metadata.
    environment["E9_EXCLUDE_RANGES"] = ""
    environment["E9_RELOCATED_CALL_JUMPS"] = ""
    environment["E9_RELOCATED_INSTRUCTIONS"] = ""
    environment["E9_ORIGINAL_ENTRYPOINT"] = ""
    if mode == "binradar":
        environment["E9_EXCLUDE_RANGES"] = phase.e9_exclude_ranges
        environment["E9_RELOCATED_CALL_JUMPS"] = phase.e9_relocated_calls
        environment["E9_RELOCATED_INSTRUCTIONS"] = phase.e9_relocated_instructions
        environment["E9_ORIGINAL_ENTRYPOINT"] = phase.e9_original_entrypoint
        environment.update(phase.observation_environment)

    environment["BINRADAR_REVERSE_DIRECTED"] = "0"
    if mode == "fuzzolic":
        environment["BINRADAR_PROBE_FILE"] = os.path.join(
            run_dir, "probe-result-fuzzolic.sbsv")
        environment["BINRADAR_FORKSERVER_ENABLE"] = "0"
        environment["BINRADAR_TRACE_FILE"] = "none"
        return environment

    if mode not in ("directed", "binradar"):
        return environment

    if phase.forkserver_child_timeout <= 0:
        raise RuntimeError("forkserver child timeout cap must be positive")
    iteration_timeout = int(forkserver_read_timeout - forkserver_analyze_margin)
    if iteration_timeout <= 0:
        raise RuntimeError("forkserver response timeout must leave a positive attempt budget")
    budget = min(iteration_timeout, phase.timeout) if phase.timeout > 0 else iteration_timeout
    if mode == "binradar" and base_environment.get("BINRADAR_GENERATE_BINRADAR") == "1":
        baseline_timeout = int(base_environment["BINRADAR_FORKSERVER_BASELINE_TIMEOUT"])
        environment["BINRADAR_FORKSERVER_BASELINE_TIMEOUT"] = str(min(baseline_timeout, budget))

    environment["BINRADAR_FORKSERVER_ENABLE"] = "1"
    environment["BINRADAR_FORKSERVER_CHILD_TIMEOUT"] = str(min(phase.forkserver_child_timeout, budget))
    environment["BINRADAR_FORKSERVER_ITERATION_TIMEOUT"] = str(iteration_timeout)
    if mode == "directed":
        environment["BINRADAR_REVERSE_DIRECTED"] = (
            "1" if phase.reverse_directed else "0")
        environment["BINRADAR_QUERY_WINDOW_FILE"] = os.path.join(
            run_dir, "binradar-query-window.sbsv")
        environment["BINRADAR_TRACE_FILE"] = "none"
    else:
        environment["BINRADAR_TRACE_FILE"] = "none"
        environment["PATCH_ID"] = "123456"
        environment["BINRADAR_PATCH_CNT"] = str(phase.active_patch_count)
        environment["BINRADAR_EVIDENCE_FILE"] = os.path.join(
            run_dir, "binradar.br")
    return environment
