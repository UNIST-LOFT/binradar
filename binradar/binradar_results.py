"""Final BinRadar evidence reduction and report rendering."""

import os
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass

from . import binradar_baseline
from . import binradar_evidence
from . import binradar_verifier
from . import logger
import sbsv

IterationResults = tuple[int, dict[int, dict]]

# Serialization bound for the exact rejection ID sets.  The sets themselves
# stay exact; only a single report row is bounded so a 100k-candidate subject
# cannot emit a megabyte-long line.
REJECTION_ID_LIMIT = 512


@dataclass(frozen=True)
class FinalResultRequest:
    run_dir: str
    run_prefix: str
    run_id: int
    candidates: Sequence[int]
    probe_memcheck_policy: str | None
    disable_binradar: bool
    binradar_failed: bool
    wall_time_reached: bool
    failed_phases: Sequence[str]
    save_progress: Callable[[str], None]
    record_wall_time_reached: Callable[[], None]
    progress_filename: str | None = None


def _fault_identity_key(result: dict) -> tuple:
    if "exact_fault_key" in result:
        return result["exact_fault_key"]
    image = result.get("image_id")
    offset = result.get("image_offset")
    if (image is None) != (offset is None):
        raise ValueError("missing result fault image/offset pair")
    if image is not None:
        image, offset = binradar_verifier.decode_fault_image_fields(
            {"image": image, "image-offset": offset})
        return ("image", image, offset)
    return ("main", result.get("fault_addr"))


def iter_legacy_binradar_results(trace_file: str) -> Iterator[IterationResults]:
    """Stream old per-patch SBSV traces one iteration at a time."""
    parser = sbsv.parser()
    parser.add_schema(
        "[binradar] [crash] [iter: int] [patch: int] "
        "[guest_pc: hex] [guest_cs_base: hex] [fault_addr: hex] "
        "[host_fault_addr: hex]")
    site_parser = sbsv.parser()
    site_parser.add_schema(
        "[binradar] [crash] [iter: int] [patch: int] "
        "[guest_pc: hex] [guest_cs_base: hex] [fault_addr: hex] "
        "[host_fault_addr: hex] [image: str] [image-offset: hex]")
    source_parser = sbsv.parser()
    source_parser.add_schema(
        "[binradar] [crash] [iter: int] [patch: int] "
        "[guest_pc: hex] [guest_cs_base: hex] [fault_addr: hex] "
        "[host_fault_addr: hex] [source: str] [image: str] [image-offset: hex]")
    parser.add_schema("[binradar] [normal] [iter: int] [patch: int]")
    parser.add_schema(
        "[binradar] [commit] [iter: int] [patch: int] [br: str]")
    current_iteration = None
    current: dict[int, dict] = {}
    with open(trace_file, "r", encoding="utf-8") as stream:
        for line in stream:
            has_site_fields = "[image " in line or "[image-offset " in line
            if has_site_fields and line.strip().startswith("[binradar] [normal]"):
                raise ValueError("normal BINRADAR outcome carries fault site")
            row_parser = (source_parser if "[source " in line else
                          site_parser if has_site_fields else parser)
            result = row_parser.parse_line_detached(line)
            if result is None:
                continue
            iteration = result["iter"]
            if current_iteration is None:
                current_iteration = iteration
            elif iteration != current_iteration:
                if iteration < current_iteration:
                    raise ValueError(
                        "legacy BINRADAR trace iterations are unordered")
                yield current_iteration, current
                current_iteration = iteration
                current = {}
            patch = result["patch"]
            patch_result = current.setdefault(patch, {})
            if result.schema_name == "binradar$crash":
                patch_result["result"] = "crash"
                patch_result["fault_addr"] = result["fault_addr"]
                source = binradar_verifier._row_field(result, "source")
                if source is not None and source not in (*binradar_verifier.TRACER_FAULT_VALID_SOURCES, "unknown"):
                    raise ValueError("invalid diagnostic fault source")
                patch_result["source"] = None if source == "unknown" else source
                image, offset = binradar_verifier.decode_fault_image_fields(
                    result, required=False)
                patch_result["image_id"] = image
                patch_result["image_offset"] = offset
            elif result.schema_name == "binradar$normal":
                patch_result["result"] = "normal"
            else:
                patch_result["br"] = result["br"]
    if current_iteration is not None:
        yield current_iteration, current


def _run_stop(path: str, prefix: str, run_id: int) -> dict[str, str]:
    """Read the last terminal row for this run, not another run's progress."""
    stop: dict[str, str] = {}
    if not os.path.isfile(path):
        return stop
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            if not line.startswith("[binradar] [stop] "):
                continue
            fields = dict(re.findall(r"\[([\w-]+) ([^\]]*)\]", line))
            if fields.get("prefix") == prefix and fields.get("id") == str(run_id):
                stop = fields
    return stop


def _stopped_before_first_commit(stop: dict[str, str]) -> bool:
    return stop.get("committed") == "0" and stop.get("reason") in (
        "wall-time-reached", "representative-budget-unavailable", "baseline-unavailable")


def _last_acknowledged_attempt(stop: dict[str, str]) -> int | None:
    """Bound interrupted evidence, including an unacknowledged baseline."""
    if (stop.get("reason") == "wall-time-reached"
            and stop.get("representative-runs-partial") == "true"):
        return int(stop.get("attempt", ""))
    return None


def _has_complete_coverage_contract(
        stop: dict[str, str], raw_committed: int,
        patch0_no_observation: int) -> bool:
    """Prove that the finite P3 queue completed from the full stop record.

    P2 stop rows carried only reason/attempt/remaining/commit counts.  They
    cannot prove that no request was in flight or that every planned mutation
    was accounted for, so they remain partial even when their scalar counts
    happen to match the evidence file.
    """
    integer_fields = (
        "attempt", "remaining", "committed", "discarded", "attempted",
        "representative-runs", "planned", "queued", "mutation-attempted",
        "mutation-discarded", "mutation-committed", "mutation-pending",
    )
    try:
        counters = {name: int(stop[name]) for name in integer_fields}
    except (KeyError, ValueError):
        return False

    planned = raw_committed - 1
    return (
        raw_committed > 0
        and patch0_no_observation == 0
        and stop.get("reason") == "exhausted"
        and stop.get("collection-complete") == "true"
        and stop.get("representative-runs-partial") == "false"
        and counters["attempt"] == raw_committed
        and counters["remaining"] == 0
        and counters["committed"] == raw_committed
        and counters["discarded"] == 0
        and counters["attempted"] == raw_committed
        and counters["representative-runs"] >= raw_committed
        and counters["planned"] == planned
        and counters["queued"] == 0
        and counters["mutation-attempted"] == planned
        and counters["mutation-discarded"] == 0
        and counters["mutation-committed"] == planned
        and counters["mutation-pending"] == 0)


def _plan_attempt_discard_failures(
        path: str, prefix: str, run_id: int) -> tuple[int, int]:
    """Count total and non-`no-observation` discarded mutation plan-attempts."""
    total = failed = 0
    if not os.path.isfile(path):
        return total, failed
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            if not line.startswith("[binradar] [plan-attempt] "):
                continue
            fields = dict(re.findall(r"\[([\w-]+) ([^\]]*)\]", line))
            if fields.get("prefix") != prefix or fields.get("id") != str(run_id):
                continue
            total += 1
            result = fields.get("attempt-result")
            if result not in ("completed", "no-observation"):
                failed += 1
    return total, failed


def _has_exhausted_mutation_queue(
        stop: dict[str, str], raw_committed: int) -> bool:
    """Check that an exhausted BINRADAR queue accounted for every planned mutation.

    Unlike `_has_complete_coverage_contract`, legitimate discarded attempts (such
    as `no-observation` when a mutated execution never reaches the patch site)
    create iteration gaps and increment `discarded` without making an exhausted
    sweep incomplete. Collection capacity limits the generated queue, not the
    validity of completed comparisons; collection completeness is checked separately.
    """
    integer_fields = (
        "attempt", "remaining", "committed", "discarded", "attempted",
        "representative-runs", "planned", "queued", "mutation-attempted",
        "mutation-discarded", "mutation-committed", "mutation-pending",
    )
    try:
        counters = {name: int(stop[name]) for name in integer_fields}
    except (KeyError, ValueError):
        return False

    return (
        raw_committed > 0
        and stop.get("reason") == "exhausted"
        and stop.get("representative-runs-partial") == "false"
        and counters["remaining"] == 0
        and counters["queued"] == 0
        and counters["mutation-pending"] == 0
        and counters["committed"] == raw_committed
        and counters["mutation-committed"] == raw_committed - 1
        and counters["committed"] + counters["discarded"] == counters["attempted"]
        and counters["attempted"] == counters["attempt"]
        and (counters["mutation-committed"] + counters["mutation-discarded"]
             == counters["mutation-attempted"])
        and counters["mutation-attempted"] == counters["planned"]
        and counters["representative-runs"] >= raw_committed)


def _compact_outcomes(frame: binradar_evidence.BinradarIteration, expected_mutation: set[int], *, exact: bool):
    expected = {0} if frame.iteration == 1 else expected_mutation
    actual = {member for group in frame.groups for member in group.members}
    if actual != expected:
        raise ValueError(
            f"BINRADAR iteration {frame.iteration} coverage mismatch: "
            f"missing {sorted(expected - actual)}; unexpected {sorted(actual - expected)}")

    def outcome(group):
        result = {"result": group.outcome, "br": group.branches, "fault_addr": group.fault_addr,
                  "image_id": group.image_id, "image_offset": group.image_offset}
        if exact and group.outcome == "crash":
            result["exact_fault_key"] = binradar_verifier.TracerFaultReference(
                group.fault_addr, group.source, group.image_id, group.image_offset,
                group.fault_signal, group.callee_image_id, group.callee_image_offset).exact_fault_key
        return result

    original = next(group for group in frame.groups if 0 in group.members)
    return outcome(original), ((group.members, outcome(group)) for group in frame.groups)


def _mutation_observation(original: dict, candidate: dict, reference: tuple | None) -> str | None:
    """One comparable pair under the artifact's committed patch-0 oracle."""
    if original.get("br") in (None, "null") or candidate.get("br") in (None, "null"):
        return None
    if candidate["result"] == "normal":
        if original["result"] == "crash":
            return "crash-normal"
        return "normal-equal" if original["br"] == candidate["br"] else "normal-different"
    if reference is not None and _fault_identity_key(candidate) == reference:
        if original["result"] == "normal":
            return "introduced-crash"
        if _fault_identity_key(original) == reference:
            return "same-crash"
    return None


def single_mutation_result(run_dir: str) -> dict:
    """Reduce a fresh exact-output BINRADAR phase for candidate 1, never a FINAL.

    A committed counterexample survives later gaps or cutoffs. Judge only
    usable comparisons; skipped observations and failed attempts limit coverage,
    not the verdict on the remaining evidence.
    A pending child may still write a frame while being interrupted.
    """
    progress_path = os.path.join(run_dir, "progress.sbsv")
    stop = _run_stop(progress_path, "run", 0)
    if not stop.get("reason"):
        raise ValueError("Single verification has no BINRADAR stop record")
    path = os.path.join(run_dir, "binradar.br")
    if not os.path.isfile(path) and _stopped_before_first_commit(stop):
        frames = ()
    else:
        version = binradar_evidence.evidence_version(path, binradar_evidence.EvidenceKind.BINRADAR)
        if version != binradar_evidence.BINRADAR_VERSION:
            raise ValueError(f"Single verification requires canonical BINRADAR v{binradar_evidence.BINRADAR_VERSION}")
        frames = binradar_evidence.read_binradar(path, allow_truncated_tail=stop["reason"] != "exhausted")

    partial_stop = stop["reason"] in (
        "wall-time-reached", "representative-budget-reached", "failure-limit")
    last_reply = _last_acknowledged_attempt(stop)
    reference = rejection = rejected_at = None
    committed = observed = differences = missing_original = missing_candidate = 0
    other_crashes = introduced_other_crashes = 0
    expected = {0, 1}
    for frame in frames:
        if last_reply is not None and frame.iteration > last_reply:
            break
        committed += 1
        iteration = frame.iteration
        if iteration == 1:
            baseline = binradar_baseline.reference_from_baseline(frame)
            if baseline is not None:
                reference = baseline.exact_fault_key
            missing_original += frame.groups[0].branches is None
            continue
        original, groups = _compact_outcomes(frame, expected, exact=True)
        if original["br"] in (None, "null"):
            missing_original += 1
            continue
        candidate = next(result for members, result in groups if 1 in members)
        if candidate["br"] in (None, "null"):
            missing_candidate += 1
            continue
        outcome = _mutation_observation(original, candidate, reference)
        if outcome is None:
            if reference is not None and candidate["result"] == "crash":
                other_crashes += 1
                if original["result"] == "normal":
                    introduced_other_crashes += 1
            continue
        observed += 1
        differences += outcome == "normal-different"
        if rejection is None and outcome in ("same-crash", "introduced-crash"):
            rejection, rejected_at = outcome, iteration

    mutations = max(0, committed - 1)
    try:
        mutation_discarded = int(stop["mutation-discarded"])
    except (KeyError, ValueError):
        mutation_discarded = 0
    queue_exhausted = _has_exhausted_mutation_queue(stop, committed)
    clean_exhausted = (queue_exhausted and stop.get("collection-complete") == "true"
                       and not missing_original and not missing_candidate)
    if clean_exhausted and mutation_discarded:
        plan_attempts, failed_discards = _plan_attempt_discard_failures(progress_path, "run", 0)
        clean_exhausted = plan_attempts == mutations + mutation_discarded and failed_discards == 0
    # A torn pending tail is harmless, but losing an acknowledged frame is not.
    observed_prefix = (partial_stop and observed > 0
                       and stop.get("committed") == str(committed)
                       and stop.get("mutation-committed") == str(mutations))
    coverage = "complete" if clean_exhausted else "partial" if mutations else "unavailable"
    if rejection is not None:
        status, reason = "rejected", rejection
    elif reference is None:
        status, reason = "unavailable", "no-fault-reference"
    elif observed == 0 and other_crashes == 0:
        status, reason = "unavailable", "no-observation"
    elif not (queue_exhausted or observed_prefix):
        status, reason = "unavailable", "incomplete-coverage"
    else:
        status, reason = "not_rejected", None
    return {"status": status, "reason": reason, "iteration": rejected_at,
            "coverage": {"binradar-coverage": coverage, "stop-reason": stop["reason"],
                         "collection-complete": stop.get("collection-complete", "unknown"),
                         "fault-reference-valid": reference is not None,
                         "mutation-committed": mutations,
                         "mutation-discarded": mutation_discarded,
                         "patch0-no-observation": missing_original,
                         "candidate-no-observation": missing_candidate,
                         "observed": observed,
                         "other-crashes": other_crashes,
                         "introduced-other-crashes": introduced_other_crashes,
                         "normal-branch-differences": differences}}


def write_final_result(request: FinalResultRequest) -> None:
    """Reduce verifier and BinRadar evidence and write final.sbsv.

    Compact evidence stays streaming: only one iteration is expanded at once.
    Progress publication intentionally retains the historical ordering where
    the final done row precedes the final.sbsv write.
    """
    verifier_result_file = os.path.join(request.run_dir, "verifier.br")
    legacy_verifier_file = os.path.join(request.run_dir, "verifier.sbsv")
    if not os.path.exists(verifier_result_file):
        verifier_result_file = legacy_verifier_file
    binradar_evidence_file = os.path.join(request.run_dir, "binradar.br")
    trace_msg_log_file = os.path.join(
        request.run_dir, "binradar-tracer-msg.log")
    request.save_progress(
        f"[final] [start] [prefix {request.run_prefix}] "
        f"[id {request.run_id}]")
    if not os.path.exists(verifier_result_file):
        logger.error(
            "Verifier result file not found. BinRadar results might be "
            "incomplete.")
        raise FileNotFoundError(
            f"Verifier result file not found: {verifier_result_file}")

    candidates = list(request.candidates)
    remaining_patches = set(candidates)
    concrete_verifier_result = \
        binradar_verifier.BinRadarConcreteVerifierResult.from_file(
            verifier_result_file)
    if concrete_verifier_result is None:
        logger.error(
            "Failed to parse verifier result. BinRadar results might be "
            "incomplete.")
        raise ValueError("Failed to parse verifier result.")

    wall_time_reached = request.wall_time_reached
    if (concrete_verifier_result.stop_reason == "wall-time-reached"
            and not wall_time_reached):
        request.record_wall_time_reached()
        wall_time_reached = True
    try:
        concrete_verifier_result.require_complete_verdicts(candidates)
    except ValueError as exc:
        logger.error(f"Incomplete verifier result: {exc}")
        raise

    accept_evidences = {
        patch: concrete_verifier_result.accept_evidences.get(patch, 0)
        for patch in candidates
    }
    total_evidences = {
        patch: concrete_verifier_result.total_evidences.get(patch, 0)
        for patch in candidates
    }

    binradar_observed: set[int] = set()

    def record_evidence(patch: int, accepted: bool) -> None:
        binradar_observed.add(patch)
        total_evidences[patch] = total_evidences.get(patch, 0) + 1
        if accepted:
            accept_evidences[patch] = accept_evidences.get(patch, 0) + 1

    skip_binradar_analysis = (
        request.disable_binradar or request.binradar_failed)
    compact_binradar = False
    required_version, _ = binradar_evidence.MUTATION_VERSIONS.get(
        request.probe_memcheck_policy, (None, None))
    source_bearing_policy = required_version is not None
    exact = required_version == 6
    # Exact --output puts progress inside the run, not in its parent.
    progress = request.progress_filename or os.path.join(
        os.path.dirname(os.path.normpath(request.run_dir)), "progress.sbsv")
    stop = ({} if skip_binradar_analysis else
            _run_stop(progress, request.run_prefix, request.run_id))
    last_reply = _last_acknowledged_attempt(stop)
    if stop.get("reason") == "wall-time-reached" and not wall_time_reached:
        request.record_wall_time_reached()
        wall_time_reached = True
    if request.disable_binradar:
        logger.info(
            "[FINAL] BinRadar phase disabled; skipping evidence analysis.")
        binradar_iterations = iter(())
    elif request.binradar_failed:
        logger.warning(
            "[FINAL] BinRadar phase failed under --less-strict; ignoring "
            "its potentially incomplete evidence and using concrete "
            "verifier evidence only.")
        binradar_iterations = iter(())
    elif os.path.exists(binradar_evidence_file):
        version = binradar_evidence.evidence_version(
            binradar_evidence_file, binradar_evidence.EvidenceKind.BINRADAR)
        if version == 6 and not source_bearing_policy:
            raise ValueError("BINRADAR v6 FINAL requires coverage-v9")
        if source_bearing_policy and version != required_version:
            raise ValueError(
                f"{request.probe_memcheck_policy} FINAL requires canonical BINRADAR v{required_version} evidence")
        compact_binradar = True
        binradar_iterations = binradar_evidence.read_binradar(
            binradar_evidence_file)
    elif _stopped_before_first_commit(stop):
        binradar_iterations = iter(())
    elif os.path.exists(trace_msg_log_file):
        if source_bearing_policy:
            raise ValueError(f"source-bearing FINAL requires canonical BINRADAR v{required_version} evidence")
        binradar_iterations = iter_legacy_binradar_results(
            trace_msg_log_file)
    else:
        logger.error(
            "BINRADAR evidence file not found. Results might be incomplete.")
        raise FileNotFoundError(
            f"BINRADAR evidence file not found: {binradar_evidence_file}")

    for patch_id in candidates:
        if not concrete_verifier_result.patch_verified[patch_id]:
            remaining_patches.discard(patch_id)
    binradar_remaining_patches = remaining_patches.copy()
    binradar_reject_reasons: dict[int, tuple[str, int]] = {}
    fault_reference = None
    fault_reference_valid = False
    poc_fault_loc = None

    expected_candidates = set(candidates)
    expected_mutation = expected_candidates | {0} if compact_binradar else None
    processed_iterations = raw_committed = patch0_no_observation = 0
    original_normal = original_poc_crash = original_other_crash = 0
    original_unclassified_crash = normal_branch_differences = 0
    standalone_rejections: set[int] = set()
    for frame in binradar_iterations:
        if compact_binradar:
            assert isinstance(frame, binradar_evidence.BinradarIteration)
            iteration = frame.iteration
            if last_reply is not None and iteration > last_reply:
                break
            if iteration == 1:
                fault_reference = binradar_baseline.reference_from_baseline(frame)
                if (fault_reference is not None
                        and fault_reference.source == "syscall-request"
                        and not source_bearing_policy):
                    raise ValueError(
                        "syscall-request FINAL requires source-bearing memcheck policy "
                        "and matching canonical BINRADAR evidence")
                fault_reference_valid = fault_reference is not None
                poc_fault_loc = ((fault_reference.exact_fault_key if exact else fault_reference.identity_key)
                                 if fault_reference_valid else None)
            original, groups = _compact_outcomes(frame, expected_mutation, exact=exact)
        else:
            assert not isinstance(frame, binradar_evidence.BinradarIteration)
            iteration, iteration_results = frame
            if last_reply is not None and iteration > last_reply:
                break
            original = iteration_results.get(0)
            groups = (([patch], result)
                      for patch, result in iteration_results.items())
        raw_committed += 1
        if (original is None or "result" not in original
                or "br" not in original or original["br"] in (None, "null")):
            patch0_no_observation += 1
            continue
        processed_iterations += 1
        if original["result"] == "normal":
            original_normal += 1
        elif fault_reference_valid:
            if _fault_identity_key(original) == poc_fault_loc:
                original_poc_crash += 1
            else:
                original_other_crash += 1
        else:
            original_unclassified_crash += 1
        for members, patch_result in groups:
            if "result" not in patch_result:
                continue
            observation = _mutation_observation(original, patch_result, poc_fault_loc)
            if observation is None:
                continue
            for patch in members:
                if patch not in expected_candidates:
                    continue
                if observation in ("same-crash", "introduced-crash"):
                    standalone_rejections.add(patch)
                    if patch in remaining_patches:
                        record_evidence(patch, False)
                        binradar_remaining_patches.discard(patch)
                        binradar_reject_reasons[patch] = (observation, iteration)
                elif patch in remaining_patches:
                    different = observation == "normal-different"
                    record_evidence(patch, not different)
                    if different:
                        normal_branch_differences += 1

    if not skip_binradar_analysis and not fault_reference_valid:
        logger.warning(
            "[FINAL] No validated artifact baseline fault reference; BINRADAR hard-crash "
            "classification is unavailable. Concrete verdicts and "
            "normal/normal confidence evidence remain available.")
    if not skip_binradar_analysis:
        logger.info(
            f"[FINAL] Processed {processed_iterations} complete "
            f"BINRADAR evidence iteration(s); rejected "
            f"{len(remaining_patches - binradar_remaining_patches)} "
            f"patch(es).")

    concrete_rejected = expected_candidates - remaining_patches
    overlap = standalone_rejections & concrete_rejected
    incremental = standalone_rejections - concrete_rejected
    # `representative-budget-unavailable` stops before the first attempt, so
    # the phase produced no BinRadar evidence at all: that is the same
    # no-evidence class as a disabled/failed/baseline-unavailable phase, not a
    # partial sweep of real attempts.
    if (skip_binradar_analysis or processed_iterations == 0
            or stop.get("reason") in ("baseline-unavailable",
                                      "representative-budget-unavailable")):
        coverage = "unavailable"
    elif _has_complete_coverage_contract(
            stop, raw_committed, patch0_no_observation):
        coverage = "complete"
    elif raw_committed or stop:
        coverage = "partial"
    else:
        coverage = "unavailable"
    coverage_row = (
        f"[final] [coverage] [binradar-coverage {coverage}] "
        f"[raw-committed {raw_committed}] [processed {processed_iterations}] "
        f"[patch0-no-observation {patch0_no_observation}] "
        f"[original-normal {original_normal}] "
        f"[original-poc-crash {original_poc_crash}] "
        f"[original-other-crash {original_other_crash}] "
        f"[original-unclassified-crash {original_unclassified_crash}] "
        f"[normal-branch-differences {normal_branch_differences}] "
        f"[standalone-rejected {len(standalone_rejections)}] "
        f"[overlap-rejected {len(overlap)}] "
        f"[incremental-rejected {len(incremental)}] "
        f"[final-survivors {len(binradar_remaining_patches)}] "
        f"[subject-kind {'singleton' if len(candidates) == 1 else 'multi' if candidates else 'empty'}] "
        f"[fault-reference-valid {str(fault_reference_valid).lower()}] "
        f"[collection-complete {stop.get('collection-complete', 'unknown')}] "
        f"[collection-reason {stop.get('collection-reason', 'unknown')}]")
    request.save_progress(coverage_row)

    def bounded_ids(ids: set[int]) -> tuple[str, bool]:
        """Comma-joined sorted IDs plus whether the list hit the cap.

        The sets themselves stay exact; only this row's serialization is
        bounded, so a 100,000-candidate subject cannot write a megabyte-long
        line.  Exact totals remain in the coverage row.
        """
        ordered = sorted(ids)
        if len(ordered) > REJECTION_ID_LIMIT:
            return (",".join(str(entry)
                             for entry in ordered[:REJECTION_ID_LIMIT]), True)
        return ",".join(str(entry) for entry in ordered), False

    # The exact standalone/overlap/incremental membership, not only the
    # scalar counts.  These are FINAL's own classification: the standalone
    # set includes patches the concrete verifier already rejected, so the
    # intersection here is the genuine overlap.
    fields = {
        "standalone": standalone_rejections,
        "overlap": overlap,
        "incremental": incremental,
        "final-survivors": binradar_remaining_patches,
    }
    rendered: dict[str, str] = {}
    truncated_sets: list[str] = []
    for name, ids in fields.items():
        text, truncated = bounded_ids(ids)
        rendered[name] = text
        if truncated:
            truncated_sets.append(name)
    rejection_sets_row = (
        f"[final] [rejection-sets] "
        f"[standalone {rendered['standalone']}] "
        f"[overlap {rendered['overlap']}] "
        f"[incremental {rendered['incremental']}] "
        f"[final-survivors {rendered['final-survivors']}] "
        f"[truncated-sets {','.join(truncated_sets)}]")
    request.save_progress(rejection_sets_row)

    failed_phases = list(request.failed_phases)
    issues_suffix = (
        f" [issues true] [failed-phases {','.join(failed_phases)}]"
        if failed_phases else " [issues false] [failed-phases none]")
    wall_time_suffix = (
        " [wall-time-reached true]" if wall_time_reached
        else " [wall-time-reached false]")
    coverage_suffix = f" [binradar-coverage {coverage}]"
    if failed_phases:
        request.save_progress(
            f"[final] [failed-phases] [prefix {request.run_prefix}] "
            f"[id {request.run_id}] "
            f"[failed-phases {','.join(failed_phases)}]")
    if wall_time_reached:
        request.save_progress(
            f"[final] [wall-time-reached] [prefix {request.run_prefix}] "
            f"[id {request.run_id}]")
    request.save_progress(
        f"[final] [done] [prefix {request.run_prefix}] "
        f"[id {request.run_id}] "
        f"[remaining_patches {sorted(remaining_patches)}] "
        f"[binradar_remaining_patches {sorted(binradar_remaining_patches)}]"
        f"{issues_suffix}{wall_time_suffix}{coverage_suffix}")

    final_result_file = os.path.join(request.run_dir, "final.sbsv")
    if request.disable_binradar:
        trace_metadata = "[binradar disabled]"
    elif request.binradar_failed:
        trace_metadata = "[binradar failed]"
    elif compact_binradar:
        trace_metadata = (
            f"[evidence {os.path.basename(binradar_evidence_file)}]")
    elif _stopped_before_first_commit(stop):
        trace_metadata = "[binradar unavailable]"
    else:
        trace_metadata = f"[trace {os.path.basename(trace_msg_log_file)}]"

    with open(final_result_file, "w", encoding="utf-8") as result_file:
        result_file.write(
            f"[final] [start] [prefix {request.run_prefix}] "
            f"[id {request.run_id}] "
            f"[verifier {os.path.basename(verifier_result_file)}] "
            f"{trace_metadata}\n")
        reference_source = (fault_reference.source if fault_reference is not None
                            else "unavailable")
        reference_address = (fault_reference.address if fault_reference is not None
                             else 0)
        crash_classification = (
            "available" if fault_reference_valid and not skip_binradar_analysis
            else "unavailable")
        extra = ""
        if exact:
            ref = fault_reference
            extra = (f"[signal {ref.signal if ref else 0}] "
                     f"[callee-image {ref.callee_image_id if ref and ref.callee_image_id else 'none'}] "
                     f"[callee-offset {ref.callee_image_offset if ref and ref.callee_image_id else 0:x}] ")
        result_file.write(
            f"[final] [fault-reference] [version {4 if exact else 3}] "
            f"[valid {str(fault_reference_valid).lower()}] "
            f"[source {reference_source}] [address {reference_address:x}] "
            f"[image {fault_reference.image_id if fault_reference_valid and fault_reference.image_id is not None else 'none'}] "
            f"[image-offset {fault_reference.image_offset if fault_reference_valid and fault_reference.image_offset is not None else 0:x}] "
            f"{extra}[hard-crash-classification {crash_classification}]\n")
        result_file.write(coverage_row + "\n")
        result_file.write(rejection_sets_row + "\n")
        if failed_phases:
            result_file.write(
                f"[final] [failed-phases] [prefix {request.run_prefix}] "
                f"[id {request.run_id}] "
                f"[failed-phases {','.join(failed_phases)}]\n")
        if wall_time_reached:
            result_file.write(
                f"[final] [wall-time-reached] "
                f"[prefix {request.run_prefix}] [id {request.run_id}]\n")
        for patch_id in sorted(candidates):
            verified = concrete_verifier_result.patch_verified[patch_id]
            result = "verified" if verified else "rejected"
            result_file.write(
                f"[final] [verifier] [patch {patch_id}] "
                f"[res {result}]\n")

        confidence_rows = []
        for patch_id in sorted(candidates):
            if not concrete_verifier_result.patch_verified[patch_id]:
                continue
            accepted = accept_evidences.get(patch_id, 0)
            total = total_evidences.get(patch_id, 0)
            confidence = accepted / total if total > 0 else 0.0
            confidence_rows.append((patch_id, confidence, accepted, total))
        confidence_rows.sort(key=lambda row: row[1], reverse=True)
        for patch_id, confidence, accepted, total in confidence_rows:
            result_file.write(
                f"[final] [confidence] [patch {patch_id}] "
                f"[score {confidence:.6f}] "
                f"[accept-evidences {accepted}] "
                f"[total-evidences {total}]\n")

        if not skip_binradar_analysis:
            for patch_id in sorted(remaining_patches):
                if patch_id not in binradar_observed:
                    result_file.write(
                        f"[final] [binradar] [patch {patch_id}] "
                        f"[res unavailable] [reason no-observation] [iter -1]\n")
                elif patch_id in binradar_remaining_patches:
                    result_file.write(
                        f"[final] [binradar] [patch {patch_id}] "
                        f"[res verified] [reason none] [iter -1]\n")
                else:
                    reason, reject_iter = binradar_reject_reasons.get(
                        patch_id, ("unknown", -1))
                    result_file.write(
                        f"[final] [binradar] [patch {patch_id}] "
                        f"[res rejected] [reason {reason}] "
                        f"[iter {reject_iter}]\n")
        result_file.write(
            f"[final] [done] [prefix {request.run_prefix}] "
            f"[id {request.run_id}] "
            f"[remaining_patches {sorted(remaining_patches)}] "
            f"[binradar_remaining_patches "
            f"{sorted(binradar_remaining_patches)}]"
            f"{issues_suffix}{wall_time_suffix}{coverage_suffix}\n")
    logger.info(f"[FINAL] Saved final result: {final_result_file}")
