"""Pure fixed-proposal and observed-evidence policies for opt-in GPE search.

The host owns generation admission and all execution. A hit count denotes a
complete authenticated vector; None is not zero. Observed firing/traps survive
an incomplete suffix without pretending the complete vector is available.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .general_patch import compile_patch
from .gpe_capture import plan_digest

if TYPE_CHECKING:
    from .gpe_generation import Generation


@dataclass(frozen=True, slots=True)
class Observation:
    scope: str
    outcome: str | None
    hits: int | None
    fired: bool = False
    trapped: bool = False

    def __post_init__(self) -> None:
        kinds = ('target', 'normal', 'other-crash')
        if self.scope not in kinds or self.outcome not in (*kinds, None):
            raise ValueError('unknown fixed-trial scope or outcome')
        if self.hits is not None and (type(self.hits) is not int or self.hits < 0):
            raise ValueError('hits requires a complete authenticated vector count or None')
        if type(self.fired) is not bool or type(self.trapped) is not bool:
            raise ValueError('activity flags must be Boolean')
        if self.hits == 0 and (self.fired or self.trapped):
            raise ValueError('a complete zero-hit vector cannot contain activity')


@dataclass(frozen=True, slots=True)
class Decision:
    accepted: bool
    stop_guard: bool
    reason: str
    repairs: int
    normal_controls: int
    gaps: int
    rejections: int = 0
    target_failures: int = 0
    other_crashes: int = 0
    normal_activations: int = 0
    traps: int = 0
    required_gaps: int = 0


def fixed_templates(weakness: str | None, generation: Generation) -> tuple[str, ...]:
    """Return full failure-polarity statements supported by this frozen site.

    Direct accesses are offered in memory-ordinal order. A proved wrapper is
    one guard over its entire ordered range contract, never its call-target
    memory operand or a guessed argument. Missing providers exclude only the
    dependent proposals.
    """
    plan = generation.plan
    manifest = generation.manifest or {}
    if weakness is None:
        weakness = manifest.get('weakness')
    site = manifest.get('site', {})
    providers = manifest.get('providers', {})
    expressions = []
    if weakness == 'CWE-617':
        expressions.append('true')
    elif weakness == 'CWE-369':
        if site.get('mnemonic') in ('div', 'idiv') and plan.operands:
            expressions.append('valid(op[0]) && op[0] == 0' if plan.operands[0].kind == 'mem'
                               else 'op[0] == 0')
    elif weakness in ('CWE-416', 'CWE-805', 'CWE-823'):
        if weakness == 'CWE-416':
            supported = (providers.get('lifetime') == 'qasan-heap-freed-shadow-v1'
                         or (providers.get('allocator') == 'main-libc-plt'
                             and providers.get('lifetime') == 'requested-bytes'))
            mask, predicate = plan.freed_mask, 'freed'
        elif weakness == 'CWE-805':
            supported = providers.get('allocator') in ('main-libc-plt', 'trace-ring')
            mask, predicate = plan.heap_mask, 'heap_oob'
        else:
            supported = providers.get('permissions') in (
                'guest-mapping-query-v1', 'native-linux-proc-self-maps')
            mask, predicate = plan.denied_mask, 'access_denied'
        if supported:
            widths, accesses = site.get('memory_widths', ()), site.get('memory_access', ())
            direct_count = (0 if weakness == 'CWE-416' and site.get('callee') else
                            min(plan.memory_count, site.get('memory_count', 0)))
            direct = [f'{predicate}(mem[{ordinal}])' for ordinal in range(direct_count)
                      if (mask & (1 << ordinal) and ordinal < len(widths)
                          and ordinal < len(accesses) and accesses[ordinal] & 3)]
            if site.get('memory_kind') in ('wrapper', 'movs', 'stos'):
                if direct_count and len(direct) == direct_count:
                    expressions.append(' || '.join(direct))
            else:
                expressions.extend(direct)
            if weakness == 'CWE-416' and site.get('callee'):
                ranges = tuple(tuple(pair) for pair in site.get('ranges', ()))
                if ranges and all(pair in plan.ranges for pair in ranges):
                    expressions.append(' || '.join(
                        f'freed_range({base}, {size})' for base, size in ranges))
    statements = tuple(f'if ({expression}) goto error_handling;' for expression in expressions)
    # The compiler remains the single authority on declared source types and
    # capabilities, including every range in a short-circuit wrapper guard.
    for statement in statements:
        compile_patch(statement, plan)
    return statements


def decide(observations: Iterable[Observation]) -> Decision:
    """Require an observed fired target repair and no observed rejection.

    Gaps stay visible but do not erase other observations or count as passes.
    Diagnostic other-crash cases do not impose repair obligations. An actual
    semantic trap is a veto in every scope, even without a completed outcome.
    """
    repairs = controls = gaps = required_gaps = rejections = 0
    target_failures = other_crashes = normal_activations = traps = 0
    stop_guard = False
    reason = None
    for observation in observations:
        scope, outcome, hits = observation.scope, observation.outcome, observation.hits
        required = scope != 'other-crash'
        gap = outcome is None or hits is None
        if gap:
            gaps += 1
            required_gaps += required
        trapped = observation.trapped
        if trapped:
            traps += 1
            rejections += 1
            # Trap evidence is sticky and takes priority over all outcomes.
            reason = 'predicate-trap'
        if not required:
            continue
        fired = observation.fired
        normal_fire = scope == 'normal' and fired
        if normal_fire:
            normal_activations += 1
            stop_guard = True
        missed_target = scope == 'target' and hits is not None and hits > 0 and not fired and not trapped
        if missed_target:
            stop_guard = True
        rejection = None
        if outcome in ('target', 'other-crash'):
            rejection = 'target_crash' if outcome == 'target' else 'other_crash'
            other_crashes += outcome == 'other-crash'
        elif normal_fire:
            rejection = 'normal_repair_fired'
        elif missed_target:
            # A complete nonempty all-zero vector is decisive even if the
            # outcome channel failed. Other missing observations remain gaps.
            rejection = 'repair_not_observed'
        elif not gap and not trapped:
            if scope == 'target':
                if fired:
                    repairs += 1
                else:
                    rejection = 'repair_not_observed'
            else:
                controls += 1
        if rejection is not None:
            if not trapped:
                rejections += 1
            target_failures += scope == 'target'
            if reason is None:
                reason = rejection
    accepted = repairs > 0 and rejections == 0
    return Decision(accepted, stop_guard, reason or ('accepted' if accepted else 'no-target-repair'),
                    repairs, controls, gaps, rejections, target_failures, other_crashes,
                    normal_activations, traps, required_gaps)


def preferred_destination(destinations: Sequence[int],
                          trials: Iterable[tuple[int, Decision]]) -> int:
    """Prefer demonstrated viable repair, then the evidence-sensitive fallback.

    Rejections accumulate across guards/trials; a later gap cannot erase them.
    With no viable repair, avoid observed new crashes where possible, retaining
    upstream order within each tier. Untried actions are not fictitious repairs.
    """
    if not destinations:
        raise ValueError('at least one admitted destination is required')
    repaired, rejected, other_crashes = set(), set(), set()
    for destination, decision in trials:
        # Mixed target success can demonstrate a useful action for a different
        # expression. It does not qualify the guard or authorize comparing raw
        # repair counts across generations with different populations.
        if decision.repairs and (decision.accepted or decision.target_failures):
            repaired.add(destination)
        if (decision.normal_activations or decision.traps or decision.other_crashes
                or decision.rejections > decision.target_failures
                or (decision.target_failures and not decision.repairs)):
            rejected.add(destination)
        if decision.other_crashes:
            other_crashes.add(destination)
    for destination in destinations:
        if destination in repaired and destination not in rejected:
            return destination
    for destination in destinations:
        if destination not in other_crashes:
            return destination
    return destinations[0]


def _freeze(value):
    if isinstance(value, dict):
        return tuple((key, _freeze(item)) for key, item in sorted(value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(map(_freeze, value))
    return value


def pre_action_key(generation: Generation) -> tuple:
    """Identify unchanged guard inputs without conflating different actions.

    This is a scheduling key, not an execution/outcome reuse key. Artifact,
    action, execution digest and rewritten-code addresses necessarily change
    per destination and must not defeat an otherwise valid guard-wide stop.
    No files are read or hashed here.
    """
    manifest = generation.manifest
    if manifest is None:
        # Without the admitted producer/site/provider facts, only this exact
        # generation can safely share a stop decision.
        return ('gpe-pre-action-v1', generation.generation_id, plan_digest(generation.plan))
    providers = {key: value for key, value in manifest.get('providers', {}).items()
                 if key != 'scalar_probe_pc'}
    inputs = {key: manifest.get(key) for key in (
        'schema_version', 'gpe_version', 'brgc_version', 'selector_version',
        'run', 'site', 'observation', 'policy', 'instrumentation', 'frozen_inputs')}
    if inputs['frozen_inputs'] and generation.observation_slots:
        # The artifact hashes the whole plan, including its owner-relative view
        # locator. Only the admitted recipes and hooks affect pre-transfer values.
        inputs['observation'] = generation.observation_slots
        inputs['return_sites_sha256'] = manifest.get('return_sites_sha256')
    return ('gpe-pre-action-v1', plan_digest(generation.plan), _freeze(inputs),
            _freeze(providers), _freeze(manifest.get('e9', {}).get('tools')))
