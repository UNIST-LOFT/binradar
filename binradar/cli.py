#!/usr/bin/python3 -u

import argparse
from contextlib import contextmanager, nullcontext
import enum
import os
import queue
import re
import resource
import shlex
import shutil
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import binradar_artifacts
from . import binradar_baseline
from . import binradar_config
from . import binradar_feedback
from .binradar_feedback_capture import write_mutation_context
from .binradar_taosc_predicates import RUNTIME_MANIFEST_NAME
from . import binradar_fuzzer
from . import binradar_minimizer
from . import binradar_pipeline
from .binradar_probe_diagnostics import ProbeTraceDiagnostics
from . import binradar_replay
from . import binradar_results
from . import binradar_run_records
from . import binradar_runtime
from . import binradar_utils
from . import binradar_verifier
from . import logger
from . import paths
import sbsv

MINIMIZER_VERIFIER_TIMEOUT_GRACE_SECONDS = 600
MAX_VIRTUAL_MEMORY = 256 * 1024 * 1024 * 1024 * 1024  # 256 TB (for ASAN shadow mapping)


def parse_bool(value):
    """Parse a boolean CLI value while retaining bare-flag compatibility."""
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if normalized in ("1", "true", "t", "yes", "y", "on"):
        return True
    if normalized in ("0", "false", "f", "no", "n", "off"):
        return False
    raise argparse.ArgumentTypeError(
        f"expected a boolean value, got {value!r}")


def positive_int(value):
    """Parse a strictly positive integer CLI value."""
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError(
            f"expected a positive integer, got {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError(
            f"expected a positive integer, got {value!r}")
    return parsed


class BinRadarPhase(enum.IntEnum):
    ALL = 0
    PROBE = 1
    FUZZOLIC = 2
    DIRECTED = 3
    FUZZER = 4
    MINIMIZER = 5
    VERIFIER = 6
    BINRADAR = 7
    FINAL = 8
    FEEDBACK = 9
    # Combined single phase: minimizer + concrete verifier running
    # concurrently over already-produced testcases (same as their part of
    # --seq). CLI name: "minimizer-verifier".
    MINIMIZER_VERIFIER = 10


def phase_from_name(name: str) -> BinRadarPhase:
    """Map a --run-single-phase name to its phase value.

    Dashes map to the underscore in the enum member name, so the CLI can
    use "minimizer-verifier" while the enum member is MINIMIZER_VERIFIER.
    """
    return BinRadarPhase[name.upper().replace("-", "_")]


# Forkserver budget constants as configured for production.  Snapshotted at
# import so the stop row's margin arithmetic reports the real limits even when
# a test substitutes the executor class.
FORKSERVER_READ_TIMEOUT = (
    binradar_runtime.TracerExecutor.forkserver_response_timeout())
FORKSERVER_ANALYZE_MARGIN = (
    binradar_runtime.TracerExecutor.forkserver_analyze_margin)

# Valid --run-single-phase names; each must map through phase_from_name.
SINGLE_PHASE_NAMES = ["probe", "fuzzolic", "directed", "fuzzer",
                      "minimizer", "verifier", "minimizer-verifier",
                      "binradar", "feedback", "final"]


def _require_binradar_generation_phase(phase: BinRadarPhase) -> None:
    if phase not in (BinRadarPhase.PROBE, BinRadarPhase.BINRADAR):
        name = phase.name.lower().replace("_", "-")
        raise ValueError(f"--generate-binradar does not support phase {name!r}")


def _require_original_phase(phase: BinRadarPhase) -> None:
    if phase not in (BinRadarPhase.PROBE, BinRadarPhase.FUZZOLIC,
                     BinRadarPhase.DIRECTED, BinRadarPhase.FUZZER,
                     BinRadarPhase.MINIMIZER):
        name = phase.name.lower().replace("_", "-")
        raise ValueError(f"--generate-concrete does not support phase {name!r}")


def _read_binradar_advisor_metrics(
        log_path: Optional[str], effective_mode: str) -> Dict[str, object]:
    """Read bounded advisor summaries and per-attempt child-use aggregates."""
    keys = (
        "candidates_generated", "families_generated", "families_accepted",
        "unsupported_abstentions", "budget_abstentions",
        "families_executed", "child_uses",
    )
    metrics: Dict[str, object] = {"mode": effective_mode or "off"}
    default_count = 0 if metrics["mode"] == "off" else None
    metrics.update({key: default_count for key in keys})
    # The profile row is optional: a run from a tracer without the P4a
    # release simply has no attribution, which is reported as unknown
    # rather than as a zero that looks measured.
    metrics["profile"] = {}
    if not log_path:
        return metrics

    summary = None
    profile: Dict[str, str] = {}
    executed_families = set()
    child_uses = 0
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if "[symbolic-advisor] [summary]" in line:
                    fields = re.findall(r"\[([^\]]*)\]", line)
                    summary = {}
                    for field in fields[2:]:
                        name, separator, value = field.partition(" ")
                        if separator:
                            summary[name] = value
                elif "[symbolic-advisor] [profile]" in line:
                    fields = re.findall(r"\[([^\]]*)\]", line)
                    row = {}
                    for field in fields[2:]:
                        name, separator, value = field.partition(" ")
                        if separator:
                            row[name] = value
                    profile = row
                elif "[binradar] [advisor-attempt]" in line:
                    fields = re.findall(r"\[([^\]]*)\]", line)
                    attempt = {}
                    for field in fields[2:]:
                        name, separator, value = field.partition(" ")
                        if separator:
                            attempt[name] = value
                    try:
                        if int(attempt.get("advisor-id", "-1")) != 2:
                            continue
                        uses = int(attempt["child-uses"])
                        family = int(attempt["family"])
                        source = int(attempt["source"])
                    except (KeyError, ValueError):
                        continue
                    if uses < 0:
                        continue
                    child_uses += uses
                    if uses > 0:
                        executed_families.add((family, source))
    except OSError:
        return metrics

    if summary is not None:
        metrics["mode"] = summary.get("mode", metrics["mode"])
        summary_keys = {
            "candidates_generated": "candidates-generated",
            "families_generated": "families-generated",
            "families_accepted": "families-accepted",
            "unsupported_abstentions": "unsupported",
            "budget_abstentions": "budget",
        }
        for output_key, summary_key in summary_keys.items():
            try:
                count = int(summary[summary_key])
            except (KeyError, ValueError):
                continue
            if count >= 0:
                metrics[output_key] = count
    metrics["families_executed"] = len(executed_families)
    metrics["child_uses"] = child_uses
    metrics["profile"] = profile
    return metrics


_PLAN_ATTEMPT_SOURCE_KINDS = frozenset((
    "primitive", "pointer", "argument-primitive", "argument-pointer",
    "unknown"))
_PLAN_ATTEMPT_SEED_SEMANTICS = frozenset((
    "snapshot-state", "observed-read", "unknown"))
_PLAN_ATTEMPT_RESULTS = frozenset((
    "completed", "no-observation", "unusable-exit", "timeout", "capacity", "unknown"))
_PLAN_ATTEMPT_EXITS = frozenset(("normal", "crash", "unusable", "unknown"))
_PLAN_ATTEMPT_WITNESSES = frozenset((
    "matched-value", "different-value", "unknown", "not-applicable"))
_PLAN_ATTEMPT_SITES = frozenset(("yes", "no", "unknown"))
_PLAN_ATTEMPT_FAULT_SOURCES = frozenset((
    "guest-signal", "provenance-access", "syscall-request", "unavailable", "unknown"))
_PLAN_FUNNEL_ADVISORS = ("generic", "osprey", "symbolic", "unknown")
_PLAN_FUNNEL_SOURCE_KINDS = (
    "primitive", "pointer", "argument-primitive", "argument-pointer",
    "unknown")
_PLAN_FUNNEL_COUNTERS = (
    "attempted", "applied", "not-applied", "applied-unknown",
    "retained", "not-retained", "retention-unknown",
    "matched-witness", "matched-value", "different-value",
    "witness-not-applicable",
    "witness-unknown", "site-yes", "site-no", "site-unknown",
    "normal", "poc-crash", "other-crash", "unclassified-crash",
    "unusable", "outcome-unknown", "unknown", "discarded",
    "committed-useful", "representative-runs", "time-ms",
)


def _bracket_event_fields(line: str, event: str) -> Dict[str, str]:
    """Read scalar fields after one exact BINRADAR tracer event marker."""
    marker = f"[binradar] [{event}]"
    offset = line.find(marker)
    if offset < 0:
        return {}
    fields: Dict[str, str] = {}
    for field in re.findall(r"\[([^\]]*)\]", line[offset:])[2:]:
        name, separator, value = field.partition(" ")
        if separator:
            fields[name] = value.strip().strip('"')
    return fields


def _unsigned_diagnostic_value(value: str) -> Optional[int]:
    """Parse a non-negative diagnostic integer, accepting decimal or hex."""
    try:
        parsed = int(value, 10)
    except (TypeError, ValueError):
        try:
            parsed = int(value, 0)
        except (TypeError, ValueError):
            return None
    return parsed if parsed >= 0 else None


def _hex_diagnostic_value(value: str) -> Optional[int]:
    """Tracer fault addresses follow the `%lx` format without a `0x` prefix."""
    if value.lower().startswith("0x"):
        return _unsigned_diagnostic_value(value)
    try:
        parsed = int(value, 16)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def _normalize_plan_attempt(fields: Dict[str, str]) -> Optional[Dict[str, str]]:
    """Validate and normalize one complete tracer plan-attempt row."""
    if fields.get("version") not in ("1", "2", "3"):
        return None
    attempt = _unsigned_diagnostic_value(fields.get("attempt", ""))
    if attempt is None or attempt == 0:
        return None
    required = (
        "epoch", "advisor-id", "family-id", "source-ordinal", "source-kind",
        "seed-semantics", "write-count", "patch0-applied",
        "patch0-read-witness", "patch0-site", "patch0-exit",
        "patch0-fault-valid", "patch0-fault-source", "patch0-fault-addr",
        "attempt-result", "committed", "source-retained",
    )
    if any(name not in fields for name in required):
        return None
    site_fields = ("patch0-fault-image", "patch0-fault-image-offset")
    exact_fields = ("patch0-fault-signal", "patch0-fault-callee-image", "patch0-fault-callee-offset")
    if fields["version"] in ("2", "3") and any(name not in fields for name in site_fields):
        return None
    if fields["version"] == "3" and any(name not in fields for name in exact_fields):
        return None

    def number_or_unknown(name: str) -> str:
        value = fields[name]
        if value == "unknown":
            return value
        parsed = _unsigned_diagnostic_value(value)
        return str(parsed) if parsed is not None else "unknown"

    def enum_or_unknown(name: str, valid_values) -> str:
        value = fields[name]
        return value if value in valid_values else "unknown"

    def bool_or_unknown(name: str) -> str:
        value = fields[name].lower()
        return value if value in ("true", "false", "unknown") else "unknown"

    def address_or_unknown() -> str:
        value = fields["patch0-fault-addr"]
        if value == "unknown" or _hex_diagnostic_value(value) is not None:
            return value
        return "unknown"

    normalized = {
        "version": fields["version"],
        "epoch": number_or_unknown("epoch"),
        "attempt": str(attempt),
        "advisor-id": number_or_unknown("advisor-id"),
        "family-id": number_or_unknown("family-id"),
        "source-ordinal": number_or_unknown("source-ordinal"),
        "source-kind": enum_or_unknown(
            "source-kind", _PLAN_ATTEMPT_SOURCE_KINDS),
        "seed-semantics": enum_or_unknown(
            "seed-semantics", _PLAN_ATTEMPT_SEED_SEMANTICS),
        "write-count": number_or_unknown("write-count"),
        "patch0-applied": bool_or_unknown("patch0-applied"),
        "patch0-read-witness": enum_or_unknown(
            "patch0-read-witness", _PLAN_ATTEMPT_WITNESSES),
        "patch0-site": enum_or_unknown("patch0-site", _PLAN_ATTEMPT_SITES),
        "patch0-exit": enum_or_unknown("patch0-exit", _PLAN_ATTEMPT_EXITS),
        "patch0-fault-valid": bool_or_unknown("patch0-fault-valid"),
        "patch0-fault-source": enum_or_unknown(
            "patch0-fault-source", _PLAN_ATTEMPT_FAULT_SOURCES),
        "patch0-fault-addr": address_or_unknown(),
        "attempt-result": enum_or_unknown(
            "attempt-result", _PLAN_ATTEMPT_RESULTS - {"unknown"}),
        "committed": bool_or_unknown("committed"),
        "source-retained": bool_or_unknown("source-retained"),
    }
    for name in site_fields + exact_fields:
        if name in fields:
            normalized[name] = fields[name]
    if normalized["patch0-fault-source"] not in (
            "guest-signal", "provenance-access", "syscall-request", "unavailable", "unknown"):
        normalized["patch0-fault-source"] = "unknown"
    return normalized


def _classify_plan_attempt_outcome(
        row: Dict[str, str], reference) -> str:
    """Classify a patch-0 crash only against the typed persisted PROBE ref."""
    if row.get("attempt-result") == "capacity":
        return "unknown"
    patch0_exit = row.get("patch0-exit", "unknown")
    if patch0_exit == "normal":
        return "normal"
    if patch0_exit == "unusable":
        return "unusable"
    if patch0_exit != "crash":
        return "unknown"
    if not isinstance(reference, binradar_verifier.TracerFaultReference):
        return "unclassified-crash"
    if not reference.valid:
        return "unclassified-crash"
    if (row.get("patch0-fault-valid") != "true"
            or row.get("patch0-fault-source") not in
            binradar_verifier.TRACER_FAULT_VALID_SOURCES):
        return "unclassified-crash"
    address = _hex_diagnostic_value(row.get("patch0-fault-addr", ""))
    if address is None:
        return "unclassified-crash"
    image = row.get("patch0-fault-image")
    offset_text = row.get("patch0-fault-image-offset")
    if row.get("version") == "3" or "patch0-fault-signal" in row:
        try:
            observed = binradar_verifier.decode_snapshot_fault_reference({
                "version": 4, "valid": True, "source": row["patch0-fault-source"],
                "address": address, "image": image, "image-offset": _hex_diagnostic_value(offset_text),
                "signal": _unsigned_diagnostic_value(row["patch0-fault-signal"]),
                "callee-image": row["patch0-fault-callee-image"],
                "callee-offset": _hex_diagnostic_value(row["patch0-fault-callee-offset"])})
        except (KeyError, TypeError, ValueError):
            return "unclassified-crash"
        return "poc-crash" if observed.same_fault(reference) else "other-crash"
    if reference.image_id is not None or image is not None or offset_text is not None:
        if image is None or offset_text is None:
            return "unclassified-crash"
        offset = _hex_diagnostic_value(offset_text)
        try:
            image, offset = binradar_verifier.decode_fault_image_fields(
                {"image": image, "image-offset": offset})
            observed = binradar_verifier.TracerFaultReference(
                address, row["patch0-fault-source"], image, offset)
        except ValueError:
            return "unclassified-crash"
        return ("poc-crash" if observed.identity_key == reference.identity_key
                else "other-crash")
    if address == reference.address:
        return "poc-crash"
    return "other-crash"


def _read_new_plan_attempt_rows(
        log_path: Optional[str], offset: int
) -> Tuple[List[Dict[str, str]], Optional[Dict[str, str]], int]:
    """Incrementally read bounded mutation and queue-bin events from tracer."""
    if not log_path:
        return [], None, offset
    rows: List[Dict[str, str]] = []
    queue_bins = None
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as stream:
            stream.seek(offset)
            while True:
                line_offset = stream.tell()
                line = stream.readline()
                if not line:
                    break
                if not line.endswith("\n"):
                    stream.seek(line_offset)
                    break
                if "[binradar] [plan-attempt]" in line:
                    parsed = _normalize_plan_attempt(
                        _bracket_event_fields(line, "plan-attempt"))
                    if parsed is not None:
                        rows.append(parsed)
                elif "[binradar] [queue-bins]" in line:
                    fields = _bracket_event_fields(line, "queue-bins")
                    if fields.get("version") == "1":
                        queue_bins = fields
            offset = stream.tell()
    except OSError:
        return rows, queue_bins, offset
    return rows, queue_bins, offset


def _scheduled_plan_bins(
        row: Optional[Dict[str, str]]) -> Optional[Dict[Tuple[str, str], Dict[str, Optional[int]]]]:
    """Decode exact v1 plan and retained-source denominators."""
    if row is None or row.get("version") != "1":
        return None
    # The producer folds any missing advisor/source identity into one unknown
    # bin. All other impossible combinations are measured zero once the entire
    # queue row validates; leaving them absent makes pending accounting fail
    # while traversing the fixed advisor × source-kind output grid.
    counts: Dict[Tuple[str, str], Dict[str, Optional[int]]] = {
        (advisor, source_kind): {"scheduled": 0, "retained": 0}
        for advisor in _PLAN_FUNNEL_ADVISORS
        for source_kind in _PLAN_FUNNEL_SOURCE_KINDS
    }
    specs = (
        ("generic", ("primitive", "pointer", "argument-primitive",
                     "argument-pointer")),
        ("osprey", ("primitive", "pointer")),
        ("symbolic", ("primitive", "pointer")),
    )
    scheduled_total = 0
    for advisor, source_kinds in specs:
        for source_kind in source_kinds:
            key = f"{advisor}-{source_kind}"
            value = _unsigned_diagnostic_value(row.get(key, ""))
            if value is None:
                return None
            retained_key = f"{key}-retained"
            retained = _unsigned_diagnostic_value(row.get(retained_key, ""))
            if retained is not None and retained > value:
                return None
            counts[(advisor, source_kind)] = {
                "scheduled": value,
                "retained": retained,
            }
            scheduled_total += value
    unknown = _unsigned_diagnostic_value(row.get("unknown", ""))
    total = _unsigned_diagnostic_value(row.get("total", ""))
    if unknown is None or total is None or scheduled_total + unknown != total:
        return None
    counts[("unknown", "unknown")] = {
        "scheduled": unknown, "retained": None,
    }
    return counts


def _plan_funnel_bin(row: Dict[str, str]) -> Tuple[str, str]:
    advisor_id = row.get("advisor-id", "unknown")
    advisor = {"0": "generic", "1": "osprey", "2": "symbolic"}.get(
        advisor_id, "unknown")
    source_kind = row.get("source-kind", "unknown")
    if source_kind not in _PLAN_FUNNEL_SOURCE_KINDS:
        source_kind = "unknown"
    if advisor == "unknown" or source_kind == "unknown":
        return "unknown", "unknown"
    return advisor, source_kind


def _render_plan_attempt_progress(
        row: Dict[str, str], *, outcome: str, diagnostic_available: bool,
        representative_runs: str, elapsed_ms: str, prefix: str, run_id: int,
        pending: bool = False) -> str:
    fields = ["[binradar] [plan-attempt] [version 1]"]
    for name in (
            "epoch", "attempt", "advisor-id", "family-id", "source-ordinal",
            "source-kind", "seed-semantics", "source-retained", "write-count",
            "patch0-applied", "patch0-read-witness", "patch0-site",
            "patch0-exit", "patch0-fault-valid", "patch0-fault-source",
            "patch0-fault-addr"):
        fields.append(f"[{name} {row.get(name, 'unknown')}]")
    fields.append(f"[patch0-outcome {outcome}]")
    for name in ("attempt-result", "committed"):
        fields.append(f"[{name} {row.get(name, 'unknown')}]")
    fields.extend((
        f"[diagnostic-available {str(diagnostic_available).lower()}]",
        f"[representative-runs {representative_runs}]",
        f"[elapsed-ms {elapsed_ms}]",
        f"[pending {str(pending).lower()}]",
        f"[prefix {prefix}]", f"[id {run_id}]",
    ))
    return " ".join(fields)


def _empty_plan_attempt(attempt: int, protocol_result: str) -> Dict[str, str]:
    row = {
        "version": "1", "epoch": "unknown", "attempt": str(attempt),
        "advisor-id": "unknown", "family-id": "unknown",
        "source-ordinal": "unknown", "source-kind": "unknown",
        "seed-semantics": "unknown", "write-count": "unknown",
        "patch0-applied": "unknown", "patch0-read-witness": "unknown",
        "patch0-site": "unknown", "patch0-exit": "unknown",
        "patch0-fault-valid": "unknown", "patch0-fault-source": "unknown",
        "patch0-fault-addr": "unknown", "attempt-result": protocol_result,
        "committed": "unknown", "source-retained": "unknown",
    }
    return row


def _increment_plan_counter(
        bucket: Dict[str, Optional[int]], name: str) -> None:
    current = bucket[name]
    if current is None:
        raise AssertionError(f"plan funnel counter {name} is unavailable")
    bucket[name] = current + 1


def _build_plan_funnel(
        attempts: List[Dict[str, object]],
        scheduled: Optional[Dict[Tuple[str, str], Dict[str, Optional[int]]]],
        remaining: str, pending_attempt: bool
) -> List[Dict[str, str]]:
    """Build fixed advisor/source bins; absent schedule metadata stays unknown."""
    counters: Dict[Tuple[str, str], Dict[str, Optional[int]]] = {
        (advisor, source_kind): dict.fromkeys(_PLAN_FUNNEL_COUNTERS, 0)
        for advisor in _PLAN_FUNNEL_ADVISORS
        for source_kind in _PLAN_FUNNEL_SOURCE_KINDS
    }
    unknown_attempts = 0
    for attempt in attempts:
        row = attempt["row"]
        assert isinstance(row, dict)
        bucket = counters[_plan_funnel_bin(row)]
        _increment_plan_counter(bucket, "attempted")
        if row.get("patch0-applied") == "true":
            _increment_plan_counter(bucket, "applied")
        elif row.get("patch0-applied") == "false":
            _increment_plan_counter(bucket, "not-applied")
        else:
            _increment_plan_counter(bucket, "applied-unknown")
        retained = row.get("source-retained", "unknown")
        if retained == "true":
            _increment_plan_counter(bucket, "retained")
        elif retained == "false":
            _increment_plan_counter(bucket, "not-retained")
        else:
            _increment_plan_counter(bucket, "retention-unknown")
        witness = row.get("patch0-read-witness", "unknown")
        if witness in ("matched-value", "different-value"):
            _increment_plan_counter(bucket, "matched-witness")
            _increment_plan_counter(
                bucket, "matched-value" if witness == "matched-value"
                else "different-value")
        elif witness == "not-applicable":
            _increment_plan_counter(bucket, "witness-not-applicable")
        elif witness == "unknown":
            _increment_plan_counter(bucket, "witness-unknown")
        site = row.get("patch0-site", "unknown")
        if site in ("yes", "no"):
            _increment_plan_counter(bucket, f"site-{site}")
        else:
            _increment_plan_counter(bucket, "site-unknown")
        outcome = str(attempt.get("outcome", "unknown"))
        if outcome in ("normal", "poc-crash", "other-crash",
                       "unclassified-crash", "unusable"):
            _increment_plan_counter(bucket, outcome)
        else:
            _increment_plan_counter(bucket, "outcome-unknown")
        if (not bool(attempt.get("diagnostic-available"))
                or row.get("patch0-applied") == "unknown"
                or witness == "unknown" or site == "unknown"
                or outcome == "unknown" or row.get("committed") == "unknown"
                or row.get("source-retained") == "unknown"):
            _increment_plan_counter(bucket, "unknown")
        result = str(attempt.get("protocol-result", "unknown"))
        if (row.get("committed") == "false"
                or result in ("no-observation", "unusable-exit", "timeout")):
            _increment_plan_counter(bucket, "discarded")
        if (row.get("committed") == "true" and site == "yes"
                and outcome in ("normal", "poc-crash")):
            _increment_plan_counter(bucket, "committed-useful")
        for name, value in (
                ("representative-runs", attempt.get("representative-runs")),
                ("time-ms", attempt.get("elapsed-ms"))):
            current = bucket[name]
            if not isinstance(value, int):
                bucket[name] = None
            elif current is not None:
                bucket[name] = current + value
        if not bool(attempt.get("diagnostic-available")):
            unknown_attempts += 1

    remaining_count = _unsigned_diagnostic_value(remaining)
    has_unattributed = unknown_attempts > 0 or pending_attempt
    pending_by_key = None
    if (remaining_count is not None and remaining_count > 0
            and scheduled is not None and not has_unattributed):
        pending_by_key = {}
        for key, bucket in counters.items():
            denominator = scheduled.get(key)
            if (denominator is None or denominator["scheduled"] is None
                    or int(bucket["attempted"] or 0) >
                    denominator["scheduled"]):
                pending_by_key = None
                break
            pending_by_key[key] = (
                denominator["scheduled"] - int(bucket["attempted"] or 0))
        if (pending_by_key is not None
                and sum(pending_by_key.values()) != remaining_count):
            pending_by_key = None
    output: List[Dict[str, str]] = []
    for key in sorted(counters):
        advisor, source_kind = key
        bucket = counters[key]
        denominator = scheduled.get(key) if scheduled is not None else None
        scheduled_value = (
            str(denominator["scheduled"])
            if denominator is not None and denominator["scheduled"] is not None
            else "unknown")
        scheduled_retained = (
            denominator["retained"] if denominator is not None else None)
        if denominator is None or denominator["scheduled"] is None:
            retained_value = not_retained_value = retention_unknown_value = "unknown"
        elif scheduled_retained is None:
            retained_value = "unknown"
            not_retained_value = "unknown"
            retention_unknown_value = str(denominator["scheduled"])
        else:
            retained_value = str(scheduled_retained)
            not_retained_value = str(denominator["scheduled"] - scheduled_retained)
            retention_unknown_value = "0"
        if remaining_count is None:
            pending_value = "unknown"
        elif remaining_count == 0:
            pending_value = "0"
        elif pending_by_key is not None:
            pending_value = str(pending_by_key[key])
        else:
            pending_value = "unknown"
        rendered = {
            "version": "1", "advisor": advisor, "source-kind": source_kind,
            "scheduled": scheduled_value,
            "scheduled-retained": retained_value,
            "scheduled-not-retained": not_retained_value,
            "scheduled-retention-unknown": retention_unknown_value,
            **{name: ("unknown" if value is None else str(value))
               for name, value in bucket.items()},
            "pending": pending_value,
        }
        output.append(rendered)
    return output


def setlimits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(
        resource.RLIMIT_AS, (MAX_VIRTUAL_MEMORY, MAX_VIRTUAL_MEMORY))


class BinRadarExecutor:
    # Config from binradar.env and command line arguments
    workdir: str
    outdir: str
    timeout: int
    binary: str
    poc_input: str
    test_cmd: str
    patch_loc: str
    run_config: binradar_config.RunConfig
    artifacts: binradar_artifacts.ArtifactSet
    total_patches: int
    # Candidate ids compiled into the .brpatched predicate table. With
    # --target-patches all and a cached artifact covering the full setup-filter
    # survivor list, total_patches exceeds this cap.
    brpatched_total_patches: int
    fuzzy: bool
    reverse_directed: bool
    disable_binradar: bool
    less_strict: bool
    binradar_failed: bool
    # An evidence-producing phase reached its configured wall-clock budget.
    # This is a planned, graceful cutoff, not a phase failure, so it is
    # tracked separately from ``phase_failures`` throughout.
    wall_time_reached: bool
    feedback_mode: bool
    # Symbolic boundary advisor mode for the BinRadar tracer phase only:
    # "off" | "shadow" | "boundary".  Always explicit so an inherited CLI
    # environment cannot enable it in another phase.
    symbolic_mutation_mode: str
    # Mutation queue scheduling policy for the BinRadar tracer phase:
    # "existing" | "retained-first".  Explicit for the same reason as the
    # mode: an inherited environment must not select an experiment.
    symbolic_schedule: str
    concrete_input_schedule: str = binradar_config.CONCRETE_INPUT_SCHEDULE_DEFAULT
    generate_concrete: bool = False
    generate_binradar: bool = False
    replay_server: bool = False
    # Class default so `__new__`-constructed executors (tests and library
    # callers) can consult the resident service before `from_env` runs.
    _replay_service: Optional["binradar_replay.ReplayServer"] = None
    concrete_baseline = binradar_config.ConcreteBaseline.PATCHED
    # P4c C1 family portfolio and Python-owned complete-attempt budget.
    mutation_portfolio: str
    representative_budget: int
    # Effective advisor budgets, resolved before the run starts: the tracer
    # must receive exactly the values recorded in the settings row.
    symbolic_budgets: binradar_config.SymbolicBudgets
    requested_candidate_scope: str
    candidate_scope_status: str
    candidate_scope_reason: str
    filter_total_patches: int
    invocation: str
    # Control
    phase_failures: Dict[str, str]
    phase_failure_lock: threading.Lock
    # Data
    config: Dict[str, str]
    progress_filename: str
    previous_progress: Optional[binradar_run_records.BinRadarProgress]
    run_records: binradar_run_records.RunRecordStore
    run_prefix: str
    run_id: int
    run_dir: str
    probe_result: Optional[binradar_verifier.BinRadarProbeResult]
    filter_result: List[int]
    start_time: float
    def __init__(self, config: binradar_config.RunConfig, *,
                 exact_output: bool = False):
        self.run_config = config
        self.workdir = config.workdir
        self.outdir = config.outdir
        self.exact_output = exact_output
        if exact_output:
            self._prepare_exact_output(self.workdir, self.outdir)
        self.timeout = config.timeout
        self.forkserver_child_timeout = config.forkserver_child_timeout
        self.probe_tracer_timeout = config.probe_tracer_timeout
        self.binary = config.binary
        self.poc_input = config.poc_input
        self.total_patches = config.total_patches
        self.brpatched_total_patches = config.brpatched_total_patches
        self.fuzzy = config.fuzzy
        self.reverse_directed = config.reverse_directed
        self.disable_binradar = config.disable_binradar
        self.less_strict = config.less_strict
        self.feedback_mode = config.feedback_mode
        self.symbolic_mutation_mode = config.symbolic_mutation_mode
        self.symbolic_schedule = config.symbolic_schedule
        self.concrete_input_schedule = config.concrete_input_schedule
        self.generate_concrete = config.generate_concrete
        self.generate_binradar = config.generate_binradar
        self.replay_server = config.replay_server
        self._replay_service = None
        self.concrete_baseline = config.concrete_baseline
        self.mutation_portfolio = config.mutation_portfolio
        self.representative_budget = config.representative_budget
        self.symbolic_budgets = config.symbolic_budgets
        self.requested_candidate_scope = config.requested_candidate_scope
        self.candidate_scope_status = config.candidate_scope_status
        self.candidate_scope_reason = config.candidate_scope_reason
        self.filter_total_patches = config.filter_total_patches
        self.invocation = config.invocation
        self.binradar_failed = False
        self.wall_time_reached = False
        self._fuzzer_output_prepared = False
        self.phase_failures = {}
        self.phase_failure_lock = threading.Lock()
        self.test_cmd = config.test_cmd
        self.patch_loc = config.patch_loc
        self.filter_result = list(range(1, config.total_patches + 1))

        os.makedirs(self.outdir, exist_ok=True)
        self.progress_filename = os.path.join(self.outdir, "progress.sbsv")
        self.previous_progress = None
        self.start_time = time.time()
        self.run_records = binradar_run_records.RunRecordStore(
            self.outdir, self.progress_filename, self.start_time)

        retained = dict(config.retained_environment)
        self.artifacts = binradar_artifacts.ArtifactSet(
            workdir=self.workdir,
            binary=self.binary,
            patch_kind=retained.get("BINRADAR_PATCH_KIND", ""),
            stack_size=int(retained.get("BRCACHE_STACK_SIZE", "0"), 0),
            compiled_total=self.brpatched_total_patches,
        )
        plt_info = self.set_plt_info(os.path.join(self.outdir, "plt_info.txt"))
        self.config = binradar_config.build_base_environment(config, plt_info)

        self.probe_result = None
        self.run_dir = ""
        self.run_prefix = ""
        self.run_id = -1

    @staticmethod
    def from_workdir(workdir: str, outdir: Optional[str] = None,
                     timeout: int = 3600) -> "BinRadarExecutor":
        env = binradar_utils.load_env(os.path.join(workdir, "binradar.env"))
        env["BINRADAR_OUTDIR"] = (
            outdir if outdir is not None else os.path.join(workdir, "out"))
        env["BINRADAR_TIMEOUT"] = str(timeout)
        return BinRadarExecutor.from_env(workdir, env)

    @staticmethod
    def _prepare_exact_output(workdir: str, outdir: str) -> None:
        """Replace only the requested leaf, before any run files are opened."""
        canonical_workdir = os.path.realpath(workdir)
        canonical_output = os.path.realpath(outdir)
        if os.path.commonpath((canonical_workdir, canonical_output)) == canonical_output:
            raise ValueError("--output cannot be the workdir or an ancestor of it")
        if os.path.islink(outdir):
            os.unlink(outdir)
        elif os.path.isdir(outdir):
            # Preserve the lock inode while replacing an inactive run. Removing
            # the directory first would let a second writer bypass its lock.
            from .concrete_stream import _writer_lock
            with _writer_lock(Path(outdir)):
                for entry in Path(outdir).iterdir():
                    if entry.name == ".concrete-writer.lock":
                        continue
                    if entry.is_dir() and not entry.is_symlink():
                        shutil.rmtree(entry)
                    else:
                        entry.unlink()
        elif os.path.lexists(outdir):
            raise ValueError("--output must be a directory, not a regular file or other entry")
        os.makedirs(outdir, exist_ok=True)

    @staticmethod
    def from_env(workdir: str, env: Dict[str, str], *,
                 exact_output: bool = False) -> "BinRadarExecutor":
        return BinRadarExecutor(
            binradar_config.RunConfig.from_environment(workdir, env),
            exact_output=exact_output)

    def _worker_environment(self) -> Dict[str, str]:
        return binradar_config.build_worker_environment(
            self.run_config, self.config)

    def _record_tolerated_phase_failure(
            self, phase: str, exc: BaseException) -> None:
        """Record an optional evidence phase that failed under --less-strict.

        Required phases (probe, minimizer, verifier, and final) never
        call this helper. Keeping the failure separate from a successful
        ``[phase] [done]`` marker prevents a run with failed optional phases
        from masquerading as a complete run in progress logs.
        """
        if phase not in binradar_pipeline.OPTIONAL_EVIDENCE_PHASES:
            raise ValueError(
                f"Required phase {phase!r} cannot be tolerated")
        if not hasattr(self, "phase_failure_lock"):
            # Some unit tests construct executors with __new__. Production
            # executors initialize these fields in __init__.
            self.phase_failure_lock = threading.Lock()
            self.phase_failures = {}
        detail = f"{type(exc).__name__}: {exc}"
        with self.phase_failure_lock:
            self.phase_failures[phase] = detail
            if phase == "binradar":
                self.binradar_failed = True
        logger.warning(
            f"[LESS-STRICT] [{phase}] failed ({detail}); continuing with "
            f"the evidence produced by the remaining phases.")
        self.save_progress(
            f"[{phase}] [failed] [prefix {self.run_prefix}] "
            f"[id {self.run_id}] [less-strict true]")

    def _run_optional_phase(self, phase: str, target) -> bool:
        """Run an evidence-producing phase, optionally tolerating failure."""
        if phase not in binradar_pipeline.OPTIONAL_EVIDENCE_PHASES:
            raise ValueError(f"Phase {phase!r} is not optional")
        try:
            target()
            return True
        except Exception as exc:
            if not self.less_strict:
                raise
            self._record_tolerated_phase_failure(phase, exc)
            return False

    def failed_phase_names(self) -> List[str]:
        lock = self.phase_failure_lock
        if lock is None:
            return []
        with lock:
            return sorted(self.phase_failures)

    def _record_wall_time_reached(self, phases: List[str]) -> None:
        """Record a minimizer/verifier/BINRADAR wall-clock cutoff.
        Producer search budgets are phase-local, not interrupted verification.
        """
        self.wall_time_reached = True
        logger.warning(
            "[BINRADAR] Wall-clock budget reached; retaining the evidence "
            "collected so far. "
            "This is a planned graceful cutoff, not a phase failure.")
        for phase in phases:
            self.save_progress(
                f"[{phase}] [wall-time-reached] [prefix {self.run_prefix}] "
                f"[id {self.run_id}]")

    @staticmethod
    def remaining_concrete_timeout(
            deadline: binradar_runtime.Deadline) -> Optional[float]:
        return deadline.worker_timeout()

    def minimizer_verifier_timeout(self) -> Optional[float]:
        """Wall-clock budget for each minimizer/verifier phase.

        These concrete phases may need to drain testcases produced during the
        configured producer budget, so they receive 600 additional seconds.
        As elsewhere in the pipeline, a non-positive configured timeout means
        no phase deadline.
        """
        if self.timeout <= 0:
            return None
        return self.timeout + MINIMIZER_VERIFIER_TIMEOUT_GRACE_SECONDS

    def _run_record_store(self) -> binradar_run_records.RunRecordStore:
        store = getattr(self, "run_records", None)
        if (store is None
                or store.outdir != self.outdir
                or store.progress_filename != self.progress_filename
                or store.start_time != self.start_time):
            store = binradar_run_records.RunRecordStore(
                self.outdir, self.progress_filename, self.start_time)
            self.run_records = store
        return store

    def save_progress(self, data: str):
        self._run_record_store().save_progress(data)

    def set_plt_info(self, plt_info: str) -> str:
        if os.path.exists(plt_info):
            logger.info(f"PLT info file already exists: {plt_info}")
            return plt_info
        plt_result = binradar_utils.execute(
            paths.find_models_command(self.artifacts.original, plt_info))
        if not plt_result.success:
            logger.warning("Failed to find PLT info. PLT-based optimizations will be disabled.")
            sys.exit(plt_result.exit_code)
        return plt_info

    def resolved_poc_input(self) -> str:
        return binradar_config.resolve_poc_input(self.workdir, self.poc_input)

    def set_run_dir(self, run_prefix: str = "run", use_last_run_id: bool = False, resume_phase: BinRadarPhase = BinRadarPhase.ALL):
        del resume_phase
        if getattr(self, "exact_output", False):
            self.previous_progress = None
            self.run_id = 0
            self.run_dir = self.outdir
            self.run_prefix = "run"
            self.save_progress(
                f"[rundir] [set] [prefix run] [id 0] [dir {self.run_dir}]")
            return
        previous, run_id, run_dir = self._run_record_store().select_run_directory(run_prefix, use_last_run_id)
        self.previous_progress = previous
        self.run_id = run_id
        self.run_dir = run_dir
        self.run_prefix = run_prefix

    def write_run_settings(self, execution_mode: str) -> None:
        binradar_run_records.RunRecordStore.write_settings(
            self.run_dir,
            binradar_run_records.RunSettings(
                invocation=self.invocation,
                execution_mode=execution_mode,
                workdir=self.workdir,
                outdir=self.outdir,
                run_prefix=self.run_prefix,
                run_id=self.run_id,
                timeout=self.timeout,
                target_patches=self.requested_candidate_scope,
                target_patches_status=self.candidate_scope_status,
                target_patches_reason=self.candidate_scope_reason,
                compiled_patches=self.brpatched_total_patches,
                filtered_patches=self.filter_total_patches,
                effective_patches=self.total_patches,
                disable_binradar=self.disable_binradar,
                feedback=self.feedback_mode,
                symbolic_mutation_mode=self.symbolic_mutation_mode,
                symbolic_schedule=self.symbolic_schedule,
                concrete_input_schedule=self.concrete_input_schedule,
                concrete_execution_policy=("original-reachability-v1" if self.generate_concrete
                                           else binradar_verifier.CONCRETE_EXECUTION_POLICY),
                concrete_input_quantum_seconds=(None if self.generate_concrete
                                                else binradar_verifier.CONCRETE_INPUT_QUANTUM_SECONDS),
                mutation_portfolio=self.mutation_portfolio,
                representative_budget=self.representative_budget,
                symbolic_max_work=self.symbolic_budgets.max_work,
                symbolic_max_bytes=self.symbolic_budgets.max_bytes,
                symbolic_deadline_ms=self.symbolic_budgets.deadline_ms,
                fuzzy=self.fuzzy,
                reverse_directed=self.reverse_directed,
                less_strict=self.less_strict,
                forkserver_child_timeout=self.forkserver_child_timeout,
                memcheck_policy=binradar_verifier.MEMCHECK_POLICY,
            ),
        )

    def set_config(self, key: str, value: str):
        self.config[key] = value
        logger.debug(f"Config updated: {key}={value}")
    
    def _phase_environment(
            self, mode: str, run_dir: str,
            artifact: Optional[binradar_artifacts.ArtifactSelection] = None
    ) -> Dict[str, str]:
        if self.probe_result is None:
            raise RuntimeError(
                "Probe result is not available. Cannot set environment for "
                "tracer and solver.")

        exclude_ranges = ""
        relocated_calls = ""
        relocated_instructions = ""
        original_entrypoint = ""
        observation_environment = ()
        if mode == "binradar":
            if artifact is None:
                raise RuntimeError(
                    "BinRadar phase environment requires an artifact selection")
            exclude_ranges, relocated_calls = binradar_utils.get_e9_metadata(
                self.config, artifact.metadata_prefix)
            identity_runner = self._identity_runner()
            relocated_instructions = identity_runner.tracer_instruction_pairs(artifact.path)
            original_entrypoint = identity_runner.tracer_original_entrypoint(artifact.path)
            from .observation_plan import artifact_observation_environment
            observation_environment = tuple(artifact_observation_environment(Path(artifact.path)).items())

        log_file = binradar_config.phase_log_file(mode, run_dir)
        if os.path.exists(log_file):
            with open(log_file, "w", encoding="utf-8"):
                pass
        return binradar_config.build_phase_environment(
            mode,
            run_dir,
            self.config,
            binradar_config.PhaseEnvironmentConfig(
                timeout=self.timeout,
                forkserver_child_timeout=self.forkserver_child_timeout,
                reverse_directed=self.reverse_directed,
                active_patch_count=len(self.filter_result),
                e9_exclude_ranges=exclude_ranges,
                e9_relocated_calls=relocated_calls,
                e9_relocated_instructions=relocated_instructions,
                e9_original_entrypoint=original_entrypoint,
                observation_environment=observation_environment,
                cache_enabled=artifact is not None and artifact.cache_enabled,
            ),
            forkserver_read_timeout=(
                binradar_runtime.TracerExecutor.forkserver_response_timeout()),
            forkserver_analyze_margin=binradar_runtime.TracerExecutor.forkserver_analyze_margin,
        )

    def _identity_runner(self) -> binradar_verifier.BinRadarQemuRunner:
        """Share artifact-bound map validation across tracer preparations."""
        if not hasattr(self, "_e9_identity_runner"):
            self._e9_identity_runner = binradar_verifier.BinRadarQemuRunner.from_env(
                self.workdir, {**self.config, "BINARY": self.binary,
                               "TEST_CMD": self.test_cmd, "PATCH_LOC": self.patch_loc})
        return self._e9_identity_runner

    def _validate_baseline(
            self, tracer_binary: str, testcase: str,
            phase_environment: Dict[str, str],
            deadline: binradar_runtime.Deadline) -> None:
        """Validate the POC on the original and on the selected artifact's
        unmutated patch 0 under this phase's crash-detection policy.

        The phase environment supplies the policy (memcheck, E9 metadata)
        but every descriptor and structured destination is stripped by the
        validator: this is a pre-flight, not part of the forkserver, and it
        completes and is reaped before the phase session exists.
        """
        # Bound the pre-flight by the same child-timeout rule the phase
        # environment uses, so a hanging baseline can never consume more
        # than one child's budget.
        identity_runner = self._identity_runner()
        identity_paths = ([tracer_binary] if self.generate_binradar else [
            self.artifacts.original[:-len(".orig")] + suffix
            for suffix in (".brpatched", ".brcached")])
        for path in identity_paths:
            if os.path.exists(path):
                identity_runner.tracer_instruction_pairs(path)
        timeout = deadline.remaining(float(phase_environment.get(
            "BINRADAR_FORKSERVER_BASELINE_TIMEOUT", self.forkserver_child_timeout)))
        if timeout <= 0:
            logger.warning(
                "[binradar] [baseline] [skipped] [reason non-positive "
                "child timeout]")
            self._record_baseline_result(None)
            return
        try:
            result = binradar_baseline.validate_patch_zero_baseline(
                self.workdir,
                dict(phase_environment),
                rundir=self.run_dir,
                original=self.artifacts.original,
                probe_reference=self.probe_result.tracer_fault_reference,
                probe_policy=self.probe_result.memcheck_policy,
                selected_binary=tracer_binary,
                test_cmd=self.test_cmd,
                testcase=testcase,
                timeout=timeout,
                phase_deadline=deadline.expires_at,
                identity_runner=identity_runner,
                **({"selected_only": True} if self.generate_binradar else {}),
            )
        except Exception as exc:
            logger.warning(
                f"[binradar] [baseline] [unusable] [detail {type(exc).__name__}: "
                f"{exc}]")
            self._record_baseline_result(None)
            return
        binradar_baseline.log_result(result)
        self._record_baseline_result(result)

    def _record_baseline_result(
            self, result: Optional[binradar_baseline.BaselineResult]) -> None:
        """Persist the baseline outcome as an ignorable diagnostic row.

        The row uses no registered action, so progress/collector consumers
        skip it, and it is deliberately not a `[binradar] [crash]` row: the
        canonical evidence must not carry a fabricated iteration.
        """
        if result is None or result.selected is None:
            self.save_progress(
                f"[binradar] [baseline] [unusable] "
                f"[prefix {self.run_prefix}] [id {self.run_id}]")
            return
        reference = result.reference
        reference_text = (
            f"{reference.address:x} {reference.source}"
            if reference is not None else "unavailable 0")
        entry = result.selected
        self.save_progress(
            f"[binradar] [baseline] [{entry.status.value}] "
            f"[artifact {entry.artifact}] [reference {reference_text}] "
            f"[prefix {self.run_prefix}] [id {self.run_id}]")

    def run_probe(self):
        def require_replay_bias(probe):
            if getattr(self, "_replay_pie", False) and (
                    probe.load_bias is None or probe.patch_loc != int(self.patch_loc, 16)
                    or not probe.patch_hit() or not probe.patch_func_entry):
                raise ValueError("PIE replay requires a load-bias-aware QASAN probe at PATCH_LOC")

        self._check_replay_shutdown()
        if not os.path.exists(self.artifacts.original):
            sys.exit("ERROR: binary does not exist.")
        testcase = self.resolved_poc_input()
        if not os.path.exists(testcase):
            sys.exit("ERROR: input does not exist.")
        probe_file = os.path.join(self.run_dir, "probe-results.sbsv")
        if os.path.exists(probe_file):
            self.probe_result = binradar_verifier.BinRadarProbeResult.from_sbsv(
                probe_file)
            if self.probe_result is None:
                sys.exit(
                    "ERROR: existing probe result is unreadable; start a fresh "
                    "run with --run-id n instead of overwriting it.")
            try:
                self.probe_result.require_current_memcheck_policy()
            except ValueError as exc:
                sys.exit(f"ERROR: {exc}")
            require_replay_bias(self.probe_result)
            self.set_config("BINRADAR_ENTRYPOINT",
                            hex(self.probe_result.patch_func_entry))
            logger.info(
                f"[PROBE] Loaded existing probe result: "
                f"{self.probe_result.serialize()}")
            return
        config = self._worker_environment()
        self.save_progress(f"[probe] [start] [prefix {self.run_prefix}] [id {self.run_id}]")
        probe_runner = binradar_verifier.BinRadarQemuRunner.from_env(self.workdir, config)
        probe_result = probe_runner.test_with_original(testcase)
        self._check_replay_shutdown()
        if probe_result is None:
            logger.info("[PROBE] Failed to get probe result. Check if patch location is set or qemu_stacktrace is available.")
            sys.exit(1)
        assert probe_result is not None
        if not probe_result.patch_hit():
            logger.info(f"[PROBE] No patch hit found. The patch location might be incorrect - timeout {probe_result.is_timeout()} - crash {probe_result.is_crash()} - normal exit {probe_result.is_normal_exit()}.")
            sys.exit(1)
        if not probe_result.is_crash():
            logger.info("[PROBE] No crash found. The patch might not be effective.")
            sys.exit(1)
        if not probe_result.patch_func_hit():
            logger.info("[PROBE] No hit found in the patch function. Failed to extract patch function info.")
            sys.exit(1)
        if probe_result.multi_patch_func():
            logger.info("[PROBE] Multiple patch function hits found. Current implementation does not support this case.")
            sys.exit(1)
        require_replay_bias(probe_result)
        self.probe_result = probe_result
        # Preserve the original tracer reference for artifact preflight
        # diagnostics. BINRADAR uses its own committed unmutated baseline;
        # QASAN's concrete address remains a separate observation.
        tracer_cmd = [paths.TRACER_BIN, self.artifacts.original,
                      *binradar_runtime.tracer_arguments(self.test_cmd, testcase)]
        tracer_env = os.environ.copy()
        tracer_env.pop("BINRADAR_TRACER_STDERR_FD", None)
        tracer_env.pop("BINRADAR_FORKSERVER_BASELINE_TIMEOUT", None)
        tracer_env["QEMU_RAND_SEED"] = self.config.get(
            "QEMU_RAND_SEED", tracer_env.get("QEMU_RAND_SEED", "1"))
        tracer_env["BINRADAR_FORKSERVER_ENABLE"] = "0"
        tracer_env["BINRADAR_REPLAY_SERVER"] = "0"
        tracer_env.pop("BINRADAR_REPLAY_CANCEL_FD", None)
        tracer_env.pop("BINRADAR_REPLAY_DIR", None)
        tracer_env.pop("BINRADAR_REPLAY_NO_OBSERVATION_LIMIT", None)
        tracer_env.pop("BINRADAR_REPLAY_STRICT_AUDIT", None)
        tracer_env["BINRADAR_OSPREY_ENABLE"] = "0"
        # The probe runs the unpatched original binary; a mutated scalar would
        # corrupt the fault-address observation this path exists to produce.
        tracer_env["BINRADAR_SYMBOLIC_MUTATION_MODE"] = "off"
        tracer_env["BINRADAR_TRACE_FILE"] = "none"
        # The original binary has no E9 mappings and no relocated calls.
        tracer_env["E9_EXCLUDE_RANGES"] = ""
        tracer_env["E9_RELOCATED_CALL_JUMPS"] = ""
        tracer_env["E9_RELOCATED_INSTRUCTIONS"] = ""
        tracer_env["E9_ORIGINAL_ENTRYPOINT"] = ""
        from .observation_plan import cleared_observation_environment
        tracer_env.update(cleared_observation_environment())
        tracer_env["BINRADAR_MEMCHECK_ENABLE"] = "1"
        tracer_env["BINRADAR_MEMCHECK_POLICY"] = binradar_verifier.MEMCHECK_POLICY
        tracer_env["PLT_INFO_FILE"] = self.config.get("PLT_INFO_FILE", "")
        # The reference pass must use the same executable window as the
        # BINRADAR forkserver children: those resume at the patch function
        # entry, so a finding published before that entry can never be
        # reproduced by the sweep.  Declaring the entrypoint makes the tracer
        # exclude such pre-window events from the reference identity (they are
        # still reported as `[prov] [prefix-finding]` diagnostics) instead of
        # publishing an identity that makes `same-fault` unreachable.
        if probe_result.patch_func_entry:
            tracer_env["BINRADAR_ENTRYPOINT"] = hex(probe_result.patch_func_entry)
        # This standalone reference pass has its own execution budget, not
        # the QASAN or forkserver-child cap. Cancellation salvage must never
        # authorize the interrupted PC as a fault reference.
        probe_timeout = self.probe_tracer_timeout
        diagnostics = ProbeTraceDiagnostics(
            self.run_dir, command=tracer_cmd, cwd=self.workdir,
            environment=tracer_env, testcase=testcase,
            timeout=probe_timeout)
        tracer_started = time.monotonic()
        try:
            # The reference pass runs the same way in both modes.  Resident
            # replay never keeps this process; it only gates startup shutdown
            # between the two awaited steps.
            tracer_result = binradar_utils.execute(
                tracer_cmd, cwd=self.workdir, env=tracer_env,
                timeout=probe_timeout, verbose=False)
            self._check_replay_shutdown()
        except Exception as exc:
            diagnostics.record["elapsed_seconds"] = time.monotonic() - tracer_started
            diagnostics.publish(reason="missing-or-unusable-terminal", error=exc)
            raise
        diagnostics.record["elapsed_seconds"] = time.monotonic() - tracer_started
        diagnostics.retain_output(tracer_result)
        tracer_fault_reference = None
        admission_reason = "policy-error"
        admission_error = None
        try:
            policy_acknowledged = binradar_verifier.tracer_memcheck_policy_acknowledged(
                tracer_result.stderr or "")
            diagnostics.record["memcheck_policy_acknowledged"] = policy_acknowledged
            if not policy_acknowledged:
                sys.exit(
                    f"ERROR: tracer did not acknowledge memcheck policy {binradar_verifier.MEMCHECK_POLICY}; "
                    "use an updated tracer and start a fresh run with --run-id n.")
            probe_result.memcheck_policy = binradar_verifier.MEMCHECK_POLICY
            admission_reason = "missing-or-unusable-terminal"
            if tracer_result.timed_out:
                admission_reason = "managed-timeout"
                logger.warning(
                    f"[PROBE] Tracer reference run exceeded {probe_timeout:g}s and "
                    "was killed; no normalized fault reference is published from a "
                    "killed run (its salvaged SIGTERM fault identity would name the "
                    "kill PC, not the fault).")
            elif binradar_verifier.tracer_execution_cancelled(
                    tracer_result.exit_code):
                # communicate() success is not guest success. Genuine guest
                # SIGSEGV/BUS/ABRT remain eligible; host cancellation does not.
                admission_reason = "external-cancellation"
                logger.warning(
                    "[PROBE] Tracer reference process ended on a termination "
                    "signal; no normalized fault reference is published from "
                    "its salvaged output.")
            elif tracer_result.success:
                admission_reason = "reference-error"
                tracer_fault_reference = binradar_verifier.read_snapshot_fault_reference(
                    tracer_result.stderr, require_current=True)
                if (binradar_verifier.read_snapshot_finding_stop(tracer_result.stderr)
                        and tracer_result.exit_code != 0):
                    tracer_fault_reference = None
                    raise ValueError("finding-stop publisher did not complete cleanly")
                if tracer_fault_reference is not None:
                    admission_reason = "validated-reference"
                elif diagnostics.record["terminal_kind"] == "normal":
                    admission_reason = "normal-without-reference"
                elif diagnostics.record["terminal_kind"] == "signal":
                    admission_reason = "signal-with-unavailable-identity"
                else:
                    admission_reason = "missing-or-unusable-terminal"
        except BaseException as exc:
            admission_error = exc
            raise
        finally:
            diagnostics.publish(reason=admission_reason,
                                reference=tracer_fault_reference,
                                error=admission_error)

        if tracer_fault_reference is None:
            logger.warning(
                "[PROBE] Tracer did not publish a valid normalized fault "
                "reference; final BINRADAR crash classification is unavailable.")
        probe_result.tracer_fault_reference = tracer_fault_reference
        if tracer_fault_reference is not None:
            logger.info(
                f"[PROBE] Tracer fault reference: "
                f"{tracer_fault_reference.address:#x} "
                f"({tracer_fault_reference.source}) "
                f"(afl-qemu-trace fault address: {probe_result.fault_addr:#x})")
        else:
            logger.info(
                f"[PROBE] Tracer fault reference unavailable "
                f"(afl-qemu-trace fault address: {probe_result.fault_addr:#x})")
        file_trace_runner = binradar_verifier.BinRadarQemuRunner.from_env(
            self.workdir, config)
        file_trace_result = file_trace_runner.test_with_file_trace(
            testcase,
            patch_func_entry=probe_result.patch_func_entry,
            verbose=True)
        if file_trace_result is None:
            logger.info("[PROBE] Failed to get file trace result. Check if patch location is set or qemu_stacktrace is available.")
            sys.exit(1)
        # Set config
        self.set_config("BINRADAR_ENTRYPOINT", hex(probe_result.patch_func_entry))
        self.save_progress(f"[probe] [done] [prefix {self.run_prefix}] [id {self.run_id}] {probe_result.serialize()} {file_trace_result.serialize_file_trace_result()}")
        with open(os.path.join(self.run_dir, "probe-results.sbsv"), "w", encoding="utf-8") as f:
            f.write(f"[probe-info] {probe_result.serialize()}\n")
            f.write(f"[file-trace] {file_trace_result.serialize_file_trace_result()}\n")
            if getattr(probe_result, "load_bias", None) is not None:
                f.write(f"[main-image] [load-bias {probe_result.load_bias:x}]\n")

    def check_requirements(self, *, binary: str) -> None:
        """Require the selected executable, not unrelated patch artifacts."""
        for executable in {self.artifacts.original, binary}:
            if not os.path.isfile(executable):
                sys.exit(f"ERROR: binary does not exist: {executable}")
        if not os.path.isfile(self.resolved_poc_input()):
            sys.exit("ERROR: input does not exist.")
        if self.probe_result is None:
            sys.exit("ERROR: probe result not found. Please run the probe phase first.")
        if "@@" not in self.test_cmd:
            sys.exit("ERROR: current implementation requires a file-based testcase (@@).")
    
    def _run_concolic_phase(self, exec_mode: str) -> None:
        """Run fuzzolic/directed under one total, graceful phase deadline."""
        testcase = self.resolved_poc_input()
        self.check_requirements(binary=self.artifacts.original)
        phase_name = exec_mode.capitalize()

        logger.info(
            f"[BINRADAR] Running {exec_mode} in directory: {self.run_dir} "
            f"with testcase: {testcase}")
        self.save_progress(
            f"[{exec_mode}] [start] [prefix {self.run_prefix}] "
            f"[id {self.run_id}]")
        timed_out = False
        collection = binradar_runtime.CollectionStatus()
        phase_env = self._phase_environment(exec_mode, self.run_dir)
        session = binradar_runtime.PhaseSession(exec_mode, self.timeout)

        try:
            with session:
                session.shared_memory(phase_env)
                solver = session.start_solver(
                    mode=exec_mode, testcase=testcase, run_dir=self.run_dir,
                    env=phase_env, workdir=self.workdir, fuzzy=self.fuzzy,
                    reverse_directed=(self.reverse_directed
                                      if exec_mode == "directed" else False))
                if session.deadline.expired():
                    timed_out = True
                else:
                    tracer = session.start_tracer(
                        mode=exec_mode, env=phase_env, workdir=self.workdir,
                        rundir=self.run_dir, binary=self.artifacts.original,
                        test_cmd=self.test_cmd, testcase=testcase)
                    summary = tracer.run()
                    collection = summary.collection
                    tracer_time, tracer_success = (
                        summary.elapsed_ms, summary.success)
                    self.save_progress(
                        f"[{exec_mode}] [tracer] [prefix {self.run_prefix}] "
                        f"[id {self.run_id}] [tracer-time {tracer_time}] "
                        f"[tracer-success {tracer_success}] "
                        f"{collection.serialize()}")
                    if not tracer_success:
                        if (tracer.run_result is not None
                                and tracer.run_result.timed_out):
                            timed_out = True
                        else:
                            raise RuntimeError(f"{phase_name} tracer failed")
                if not timed_out:
                    if session.deadline.expired():
                        timed_out = True
                    else:
                        solver.create_inputs()
                        solver_time, solver_success = solver.wait()
                        self.save_progress(
                            f"[{exec_mode}] [solver] "
                            f"[prefix {self.run_prefix}] [id {self.run_id}] "
                            f"[solver-time {solver_time}] "
                            f"[solver-success {solver_success}]")
                        if not solver_success:
                            if solver.timed_out or session.deadline.expired():
                                timed_out = True
                            else:
                                raise RuntimeError(
                                    f"{phase_name} solver exited with status "
                                    f"{solver.process.returncode if solver.process else 'unknown'}")
        except TimeoutError as exc:
            if session.deadline.expired():
                timed_out = True
            else:
                logger.error(
                    f"Error during {exec_mode} execution: {str(exc)}")
                raise
        except Exception as exc:
            logger.error(f"Error during {exec_mode} execution: {str(exc)}")
            raise

        if timed_out:
            logger.info(
                f"[{phase_name.upper()}] Reached its configured phase "
                "wall-clock budget; keeping testcases published before the "
                "cutoff. This is a planned graceful cutoff, not a failure.")
            self.save_progress(
                f"[{exec_mode}] [wall-time-reached] "
                f"[prefix {self.run_prefix}] [id {self.run_id}]")
        self.save_progress(
            f"[{exec_mode}] [done] [prefix {self.run_prefix}] "
            f"[id {self.run_id}] {collection.serialize()}")

    def run_fuzzolic(self):
        self._run_concolic_phase("fuzzolic")

    def run_directed(self):
        self._run_concolic_phase("directed")
    
    def fuzzer_outdir(self) -> str:
        return os.path.join(self.run_dir, "fuzzer-out")

    def prepare_fuzzer_output(self) -> None:
        """Reset fuzzer output before producer/minimizer concurrency starts."""
        fuzzer_outdir = self.fuzzer_outdir()
        if os.path.exists(fuzzer_outdir):
            logger.info(
                f"Fuzzer output directory already exists: {fuzzer_outdir}. "
                f"It will be overwritten.")
            shutil.rmtree(fuzzer_outdir)
        os.makedirs(fuzzer_outdir, exist_ok=True)
        self._fuzzer_output_prepared = True

    def run_fuzzer(self):
        self.check_requirements(binary=self.artifacts.original)
        exec_mode = "fuzzer"
        self.save_progress(f"[fuzzer] [start] [prefix {self.run_prefix}] [id {self.run_id}]")
        session = binradar_runtime.PhaseSession(exec_mode, self.timeout)
        config = self._worker_environment()
        fuzzer_outdir = self.fuzzer_outdir()
        if not getattr(self, "_fuzzer_output_prepared", False):
            self.prepare_fuzzer_output()
        self._fuzzer_output_prepared = False
        fuzzer = binradar_fuzzer.AFLppFuzzer.from_env(
            self.workdir, fuzzer_outdir, config)
        with session:
            fuzzer.start()
            if fuzzer.process is None:
                raise RuntimeError("Failed to start fuzzer process")
            session.track_process(fuzzer.process)
            result = fuzzer.wait(timeout=session.deadline.remaining())
        if result is None:
            raise RuntimeError("Fuzzer process was not started")
        if result.timed_out:
            # AFL++ intentionally runs until the phase deadline. execute_await
            # terminates the process group and waits for it to exit.
            logger.info(
                "Fuzzer reached its configured phase wall-clock budget; this "
                "is a planned graceful cutoff, not a failure.")
            self.save_progress(
                f"[{exec_mode}] [wall-time-reached] "
                f"[prefix {self.run_prefix}] [id {self.run_id}]")
        elif not result.success or result.exit_code != 0:
            raise RuntimeError(
                f"Fuzzer exited unexpectedly with status {result.exit_code}")
        self.save_progress(f"[fuzzer] [done] [prefix {self.run_prefix}] [id {self.run_id}]")
    
    def _concrete_worker_factory(
            self, require_verifier: bool) -> binradar_pipeline.ConcreteWorkerFactory:
        verifier_binary = None
        if require_verifier:
            if self.generate_concrete:
                raise ValueError("--generate-concrete does not execute patch verification")
            verifier_binary = self.artifacts.select_verifier(
                self.filter_result).path
        environment = self._worker_environment()
        if self.generate_concrete:
            environment["BINRADAR_CONCRETE_STARTED_AT"] = str(
                getattr(self, "_concrete_started_at", time.time()))
            planning_started_at = getattr(self, "_concrete_planning_started_at", None)
            if planning_started_at is not None:
                environment["BINRADAR_CONCRETE_PLANNING_STARTED_AT"] = str(planning_started_at)
        return binradar_pipeline.ConcreteWorkerFactory.create(
            workdir=self.workdir,
            run_dir=self.run_dir,
            probe_result=self.probe_result,
            config=environment,
            fuzzer_outdir=self.fuzzer_outdir(),
            patches=self.filter_result,
            verifier_binary=verifier_binary,
            patched_binary_patches=range(
                1, self.brpatched_total_patches + 1),
            baseline=self.concrete_baseline)

    def run_minimizer(
            self, producer_threads: Optional[List[threading.Thread]] = None,
            producer_exc_queue: Optional["queue.Queue[BaseException]"] = None) -> bool:
        binary = (self.artifacts.original
                  if self.concrete_baseline is binradar_config.ConcreteBaseline.ORIGINAL
                  else self.artifacts.patched)
        self.check_requirements(binary=binary)
        self.save_progress(f"[minimizer] [start] [prefix {self.run_prefix}] [id {self.run_id}]")
        deadline = binradar_runtime.Deadline.from_timeout(
            self.minimizer_verifier_timeout())
        minimizer = self._concrete_worker_factory(
            require_verifier=False).build_minimizer()
        timed_out = minimizer.run_testcases(
            producer_threads=producer_threads,
            producer_exc_queue=producer_exc_queue,
            timeout=self.remaining_concrete_timeout(deadline),
            writer_lock=getattr(self, "_concrete_writer_lock", None))
        if timed_out:
            self._record_wall_time_reached(["minimizer"])
        self.save_progress(f"[minimizer] [done] [prefix {self.run_prefix}] [id {self.run_id}]")
        return timed_out

    def run_verifier(self):
        factory = self._concrete_worker_factory(require_verifier=True)
        assert factory.verifier_binary is not None
        self.check_requirements(binary=factory.verifier_binary)
        minimizer_result_file = os.path.join(self.run_dir, "minimizer.sbsv")
        if not os.path.exists(minimizer_result_file):
            logger.info("[VERIFIER] Minimizer results not found. Please run the minimizer phase first.")
            sys.exit(1)

        self.save_progress(f"[verifier] [start] [prefix {self.run_prefix}] [id {self.run_id}]")
        deadline = binradar_runtime.Deadline.from_timeout(
            self.minimizer_verifier_timeout())
        timed_out = factory.build_verifier().run_verification_streaming(
            factory.minimizer_result_file,
            timeout=self.remaining_concrete_timeout(deadline))
        if timed_out:
            self._record_wall_time_reached(["verifier"])
        self.save_progress(f"[verifier] [done] [prefix {self.run_prefix}] [id {self.run_id}]")

    def run_minimizer_and_verifier(self,
                                   producer_threads: Optional[List[threading.Thread]] = None,
                                   producer_exc_queue: Optional["queue.Queue[BaseException]"] = None) -> bool:
        # Run the minimizer and the concrete verifier together.
        factory = self._concrete_worker_factory(require_verifier=True)
        assert factory.verifier_binary is not None
        self.check_requirements(binary=factory.verifier_binary)
        self.save_progress(f"[minimizer] [start] [prefix {self.run_prefix}] [id {self.run_id}]")
        self.save_progress(f"[verifier] [start] [prefix {self.run_prefix}] [id {self.run_id}]")
        deadline = binradar_runtime.Deadline.from_timeout(
            self.minimizer_verifier_timeout())
        timed_out = binradar_minimizer.run_minimizer_and_verifier(
            factory.build_minimizer(), factory.build_verifier(),
            factory.minimizer_result_file,
            producer_threads=producer_threads,
            producer_exc_queue=producer_exc_queue,
            timeout=self.remaining_concrete_timeout(deadline))
        if timed_out:
            self._record_wall_time_reached(
                ["minimizer", "verifier"])
        self.save_progress(f"[minimizer] [done] [prefix {self.run_prefix}] [id {self.run_id}]")
        self.save_progress(f"[verifier] [done] [prefix {self.run_prefix}] [id {self.run_id}]")
        return timed_out

    @contextmanager
    def _replay_listener(self):
        """Own the external listener for the whole resident session.

        The socket binds before PROBE so an independent client can observe
        ``starting``; generation completion never closes it.
        """
        if not self.replay_server:
            yield
            return
        artifact = self.artifacts.select_tracer([], baseline_only=True)
        with open(artifact.path, "rb") as stream:
            header = stream.read(20)
        if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01":
            raise ValueError(
                "Replay requires an ELF64 little-endian cached artifact")
        # The resident tracer applies its own main-image bias. QASAN's
        # independent probe must supply an ELF-relative entrypoint at run_probe.
        self._replay_pie = int.from_bytes(header[16:18], "little") == 3
        family = self.config["BINRADAR_PATCH_KIND"]
        if family not in ("generic-erm", "CWE805-erm"):
            raise ValueError(
                f"--replay-server requires a supported ERM family, got {family!r}")
        service = binradar_replay.ReplayServer(
            self.run_dir, family,
            int(self.config.get("BRCACHE_STACK_SIZE", "0")))
        finished = threading.Event()

        def bound_shutdown() -> None:
            # Before a native command exists, PROBE/preflight/startup cannot
            # consume a scoped cancel.  Bound their registered cleanup too.
            while not finished.wait(0.1):
                if not service.shutdown_requested.is_set():
                    continue
                if not finished.wait(service.control_timeout):
                    binradar_runtime.PROCESS_REGISTRY.stop_all()
                return

        shutdown_worker = threading.Thread(
            target=bound_shutdown, name="replay-shutdown", daemon=True)
        try:
            service.start()
            logger.info(f"[REPLAY] Listening on {service.path}")
            self._replay_service = service
            shutdown_worker.start()
            try:
                yield service
            except Exception:
                with service._lock:
                    requested = service.client_shutdown
                    failed = service.progress.error is not None
                if not requested or failed:
                    raise
                logger.info("[REPLAY] Requested shutdown completed")
        finally:
            finished.set()
            self._replay_service = None
            try:
                service.close()
            finally:
                if shutdown_worker.ident is not None:
                    shutdown_worker.join(timeout=service.control_timeout)

    def _check_replay_shutdown(self):
        if (self._replay_service is not None and
                self._replay_service.shutdown_requested.is_set()):
            raise InterruptedError("Replay server shutdown requested")

    def run_binradar(self):
        if not self.replay_server:
            self._run_binradar_generation()
            return
        self._run_resident_binradar()

    def _run_resident_binradar(self) -> None:
        """Interleave generation and replay, then retain the same snapshot.

        One PhaseSession owns the tracer, solver, channels and mappings across
        generation and every replay request.  Generation deadlines bound only
        generation; resident idle and replay are explicit operations.
        """
        service = self._replay_service
        if service is None:
            raise RuntimeError("Replay requires an active listener")
        self._check_replay_shutdown()
        service.update_generation(state="generating")
        session = binradar_runtime.PhaseSession("binradar", self.timeout)
        try:
            tracer, stop_reason = self._run_binradar_generation(session)
            self._check_replay_shutdown()
            if tracer is None:
                raise RuntimeError(
                    "Generation stopped before a replay snapshot was available")
            if stop_reason == "baseline-unavailable":
                # No sound mutation source exists; never advertise a replay
                # service over a snapshot that cannot reproduce the baseline.
                raise RuntimeError(
                    "Generation ended without a usable baseline; the replay "
                    "server was not started")
            service.update_generation(generation_stop=stop_reason)
            info = service.finish_generation(tracer)
            coverage = " [coverage zero]" if info["retained_mutations"] == 0 else ""
            self.save_progress(
                f"[generate-binradar] [done] [prefix {self.run_prefix}] "
                f"[id {self.run_id}] [reason {stop_reason}] "
                f"[retained-mutations {info['retained_mutations']}]{coverage}")
            service.serve(tracer, info["mutation_ids"], stop_reason,
                          info["remaining_plans"])
            try:
                service.shutdown_tracer(tracer)
            except (OSError, EOFError, RuntimeError) as exc:
                service._fail(f"Resident shutdown failed: {exc}")
                raise
        finally:
            # No connection/owner may touch the native channels after teardown.
            try:
                service.close()
            finally:
                session.close()

    def _run_binradar_generation(self, resident_session=None):
        self._check_replay_shutdown()
        if self.generate_binradar and (
                self.disable_binradar or not self.feedback_mode or self.filter_result):
            raise ValueError("--generate-binradar requires enabled feedback and patch 0 only")
        if self.disable_binradar:
            logger.info("[BINRADAR] BinRadar phase disabled; skipping execution.")
            return
        testcase = self.resolved_poc_input()
        artifact = (self.artifacts.select_tracer(
            self.filter_result, baseline_only=True) if self.generate_binradar
            else self.artifacts.select_tracer(self.filter_result))
        self.check_requirements(binary=artifact.path)
        exec_mode = "binradar"
        logger.info(f"[BINRADAR] Running {exec_mode} in directory: {self.run_dir} with testcase: {testcase}")
        self.save_progress(f"[binradar] [start] [prefix {self.run_prefix}] [id {self.run_id}]")
        
        if artifact.cache_requested and not artifact.cache_enabled:
            logger.warning(
                f"[BINRADAR] Cached tracer disabled: {artifact.reason}")
        tracer_binary = artifact.path
        binradar_env = self._phase_environment(
            exec_mode, self.run_dir, artifact)
        feedback_staging = os.path.join(self.run_dir, "binradar-feedback")
        if self.feedback_mode:
            if os.path.exists(feedback_staging):
                shutil.rmtree(feedback_staging)
            context_options = ({"configuration_file": "generate-binradar.env"}
                               if self.generate_binradar else {})
            write_mutation_context(
                self.run_dir, workdir=self.workdir, artifact=tracer_binary,
                candidates=self.filter_result, input_file=testcase,
                **context_options)
        if artifact.cache_enabled:
            binradar_env["BINRADAR_PATCH_CACHE_ENABLE"] = "1"
            binradar_env["BINRADAR_PATCH_MANIFEST"] = str(
                Path(self.artifacts.manifest).resolve())
            if self.feedback_mode:
                os.makedirs(feedback_staging)
                binradar_env["BINRADAR_FEEDBACK_DIR"] = feedback_staging
        else:
            if self.feedback_mode:
                logger.warning(
                    "[BINRADAR] Mutation feedback requires .brcached; "
                    "the selected artifact has no snapshot channel")
            binradar_env.pop("BINRADAR_PATCH_CACHE_ENABLE", None)
            binradar_env.pop("BINRADAR_PATCH_MANIFEST", None)
        # Phase latency and child high-water RSS.  RUSAGE_CHILDREN is global to
        # this orchestrator process and never decreases, so a phase peak is
        # exact only when this phase raises the prior high-water mark; otherwise
        # the stop row reports it as unknown instead of reusing an earlier
        # phase's larger child.
        phase_start = time.monotonic()
        child_peak_rss_before = resource.getrusage(
            resource.RUSAGE_CHILDREN).ru_maxrss
        session = resident_session or binradar_runtime.PhaseSession(exec_mode, self.timeout)
        tracer = None
        stop_reason = None
        timed_out = False
        budget_stop_reason: Optional[str] = None
        # One complete forkserver attempt runs patch 0 plus at most every
        # currently active candidate.  Reservation uses this worst case;
        # accounting below charges the actual v4 reply count.
        representative_reservation = 1 + len(self.filter_result)
        summary = None
        collection = None
        committed = 0
        discarded = 0
        representative_runs = 0
        planned = None
        attempted = 0
        mutation_attempted = 0
        mutation_discarded = 0
        mutation_committed = 0
        mutation_pending = 0
        active_attempt = None
        tracer_log_path = binradar_env.get("BINRADAR_TRACER_LOG_FILE")
        tracer_log_offset = 0
        plan_attempt_rows: Dict[int, Dict[str, str]] = {}
        queue_bins_row: Optional[Dict[str, str]] = None
        queue_bins_persisted = False
        mutation_diagnostics: List[Dict[str, object]] = []
        mutation_reference = None

        def save_mutation_diagnostic(row: str) -> None:
            try:
                self.save_progress(row)
            except Exception as exc:
                logger.warning(
                    f"[BINRADAR] Could not persist mutation diagnostic: {exc}")

        def ingest_tracer_diagnostics() -> None:
            nonlocal tracer_log_offset, queue_bins_row, queue_bins_persisted
            rows, queue_row, tracer_log_offset = _read_new_plan_attempt_rows(
                tracer_log_path, tracer_log_offset)
            for row in rows:
                attempt_id = int(row["attempt"])
                plan_attempt_rows[attempt_id] = row
            if queue_row is not None:
                queue_bins_row = queue_row
                if not queue_bins_persisted:
                    queue_fields = ["[binradar] [queue-bins]"]
                    queue_fields.extend(
                        f"[{name} {value}]" for name, value in sorted(
                            queue_row.items()))
                    queue_fields.extend((
                        f"[prefix {self.run_prefix}]", f"[id {self.run_id}]"))
                    save_mutation_diagnostic(" ".join(queue_fields))
                    queue_bins_persisted = True

        def persist_plan_attempt(
                attempt_id: int, protocol_result: Optional[str],
                representative_count: Optional[int], elapsed_ms: Optional[int],
                pending: bool = False) -> None:
            row = plan_attempt_rows.pop(attempt_id, None)
            available = row is not None and (
                protocol_result is None
                or row.get("attempt-result") == protocol_result)
            if not available:
                row = _empty_plan_attempt(
                    attempt_id, protocol_result or "unknown")
            assert row is not None
            outcome = _classify_plan_attempt_outcome(
                row, mutation_reference
            ) if available else "unknown"
            rendered = _render_plan_attempt_progress(
                row, outcome=outcome, diagnostic_available=available,
                representative_runs=(
                    "unknown" if representative_count is None
                    else str(representative_count)),
                elapsed_ms=("unknown" if elapsed_ms is None else str(elapsed_ms)),
                prefix=self.run_prefix, run_id=self.run_id, pending=pending)
            save_mutation_diagnostic(rendered)
            mutation_diagnostics.append({
                "row": row, "outcome": outcome,
                "protocol-result": protocol_result or "unknown",
                "representative-runs": representative_count,
                "elapsed-ms": elapsed_ms,
                "diagnostic-available": available, "pending": pending,
            })

        try:
            with (nullcontext(session) if resident_session is not None else session):
                self._validate_baseline(
                    tracer_binary, testcase, binradar_env, session.deadline)
                self._check_replay_shutdown()
                if session.deadline.expired():
                    timed_out = True
                elif (self.representative_budget > 0 and
                      representative_reservation > self.representative_budget):
                    # The complete-attempt reservation is known before the
                    # solver/forkserver exists.  Do not launch processes for a
                    # trial that cannot admit even baseline attempt 1.
                    budget_stop_reason = "representative-budget-unavailable"
                else:
                    if self.replay_server:
                        binradar_env["BINRADAR_REPLAY_SERVER"] = "1"
                        binradar_env["BINRADAR_REPLAY_DIR"] = os.path.join(
                            self.run_dir, "replay")
                    session.shared_memory(binradar_env, include_patch_key=True)
                    session.start_solver(
                        mode=exec_mode, testcase=testcase, run_dir=self.run_dir,
                        env=binradar_env, workdir=self.workdir, fuzzy=self.fuzzy)
                    tracer = session.start_tracer(
                        mode=exec_mode, env=binradar_env,
                        workdir=self.workdir, rundir=self.run_dir,
                        binary=tracer_binary, test_cmd=self.test_cmd,
                        testcase=testcase, replay_mode=self.replay_server)
                    if self._replay_service is not None:
                        self._replay_service.attach_tracer(tracer)
                    while True:
                        self._check_replay_shutdown()
                        if session.deadline.expired():
                            timed_out = True
                            break
                        if (self.representative_budget > 0 and
                                representative_runs +
                                representative_reservation >
                                self.representative_budget):
                            budget_stop_reason = (
                                "representative-budget-unavailable"
                                if attempted == 0
                                else "representative-budget-reached")
                            break
                        active_attempt = (
                            tracer.iter + 1 if tracer.forkserver_mode else 0)
                        attempted += 1
                        try:
                            summary = (self._replay_service.run_generation_attempt(tracer)
                                       if self._replay_service is not None else tracer.run())
                        except binradar_replay.GenerationAdmissionClosed:
                            # Replay used the remaining phase time, not a plan.
                            attempted -= 1
                            active_attempt = None
                            raise
                        # Forkserver attempts > 1 retire symbolic collection and unlink
                        # the sidecar, so an absent (unknown) status on mutation attempts
                        # must not overwrite the baseline attempt's completeness.
                        if not (tracer.forkserver_mode and summary.attempt > 1
                                and summary.collection.complete is None):
                            collection = binradar_runtime.aggregate_collection_status(
                                collection, summary.collection)
                        if summary.representative_runs == 0:
                            # Pre-banner cutoff is not a real child attempt.
                            attempted -= 1
                        ingest_tracer_diagnostics()
                        active_attempt = None
                        if (summary.representative_runs >
                                representative_reservation):
                            raise RuntimeError(
                                "BinRadar forkserver reported more "
                                "representative runs than the complete-attempt "
                                "reservation")
                        representative_runs += summary.representative_runs
                        if (self.representative_budget > 0 and
                                representative_runs >
                                self.representative_budget):
                            raise RuntimeError(
                                "BinRadar representative-run budget "
                                "overshot its complete-attempt reservation")
                        if not tracer.forkserver_mode:
                            planned = 0
                        elif summary.attempt == 1:
                            planned = summary.remaining_plans
                            mutation_reference = binradar_baseline.read_mutation_reference(
                                os.path.join(self.run_dir, "binradar.br"))
                        elif summary.attempt > 1:
                            mutation_attempted += 1
                            if summary.attempt_result == \
                                    binradar_runtime.AttemptResult.COMPLETED:
                                mutation_committed += 1
                            else:
                                mutation_discarded += 1
                        message = (
                            f"[binradar] [tracer] [attempt {summary.attempt}] "
                            f"[representative-runs "
                            f"{summary.representative_runs}] "
                            f"[time {summary.elapsed_ms}] "
                            f"[remaining {summary.remaining_plans}] "
                            f"[attempt-result "
                            f"{binradar_runtime.protocol_enum_name(summary.attempt_result)}] "
                            f"[stop "
                            f"{binradar_runtime.protocol_enum_name(summary.stop_reason)}] "
                            f"[prefix {self.run_prefix}] [id {self.run_id}]")
                        if summary.attempt_result == \
                                binradar_runtime.AttemptResult.COMPLETED:
                            committed += 1
                            logger.debug(message)
                        elif summary.representative_runs > 0:
                            discarded += 1
                            message += " [discarded true]"
                            logger.warning(message)
                        message += " " + summary.collection.serialize()
                        self.save_progress(message)
                        if tracer.forkserver_mode and summary.attempt > 1:
                            persist_plan_attempt(
                                summary.attempt,
                                binradar_runtime.protocol_enum_name(
                                    summary.attempt_result),
                                summary.representative_runs,
                                summary.elapsed_ms)
                        if summary.terminal:
                            break
        except TimeoutError as exc:
            if session.deadline.expired():
                timed_out = True
                if active_attempt is not None:
                    collection = binradar_runtime.aggregate_collection_status(
                        collection, binradar_runtime.CollectionStatus())
                if active_attempt is not None and active_attempt > 1:
                    mutation_attempted += 1
                    mutation_pending += 1
                    ingest_tracer_diagnostics()
                    persist_plan_attempt(
                        active_attempt, None, None, None, pending=True)
            else:
                logger.error(f"Error during binradar execution: {exc}")
                raise
        except Exception as exc:
            logger.error(f"Error during binradar execution: {exc}")
            raise

        if summary is not None or timed_out or budget_stop_reason is not None:
            if timed_out:
                stop_reason = "wall-time-reached"
            elif budget_stop_reason is not None:
                stop_reason = budget_stop_reason
            else:
                assert summary is not None
                stop_reason = binradar_runtime.protocol_enum_name(
                    summary.stop_reason)
            stop_attempt = summary.attempt if summary is not None else 0
            in_flight_attempt = timed_out and active_attempt is not None
            stop_remaining = (
                "unknown" if summary is None or in_flight_attempt
                else str(summary.remaining_plans))
            planned_text = "unknown" if planned is None else str(planned)
            advisor = _read_binradar_advisor_metrics(
                binradar_env.get("BINRADAR_TRACER_LOG_FILE"),
                binradar_env.get("BINRADAR_SYMBOLIC_MUTATION_MODE", "off"))
            if mutation_pending and advisor["families_accepted"] != 0:
                advisor["families_executed"] = None
                advisor["child_uses"] = None
            advisor_value = lambda name: (
                "unknown" if advisor[name] is None else str(advisor[name]))
            # The tracer's own `[config]`/`[profile]` rows are the ground
            # truth; carrying the effective budgets here lets a trial match
            # its settings row against what the tracer actually received.
            budgets = self.symbolic_budgets
            profile = advisor["profile"] if isinstance(
                advisor["profile"], dict) else {}

            def profile_value(name: str) -> str:
                value = profile.get(name)
                return "unknown" if value is None else str(value)
            phase_ms = int((time.monotonic() - phase_start) * 1000)
            child_peak_rss_after = resource.getrusage(
                resource.RUSAGE_CHILDREN).ru_maxrss
            child_peak_rss_kib = (
                str(child_peak_rss_after)
                if child_peak_rss_after > child_peak_rss_before
                else "unknown")
            read_timeout = FORKSERVER_READ_TIMEOUT
            analyze_margin = FORKSERVER_ANALYZE_MARGIN
            effective_child_timeout = int(binradar_env.get(
                "BINRADAR_FORKSERVER_CHILD_TIMEOUT",
                self.forkserver_child_timeout))
            effective_baseline_timeout = int(binradar_env.get(
                "BINRADAR_FORKSERVER_BASELINE_TIMEOUT", effective_child_timeout))
            forkserver_margin = (read_timeout - analyze_margin -
                                 max(effective_child_timeout, effective_baseline_timeout))
            memcheck_value = binradar_env.get("BINRADAR_MEMCHECK_ENABLE")
            memcheck = ("true" if memcheck_value == "1" else
                        "false" if memcheck_value == "0" else "unknown")
            representative_runs_partial = in_flight_attempt
            representative_budget_remaining = (
                "unlimited" if self.representative_budget == 0
                else str(self.representative_budget - representative_runs))
            scheduled_bins = _scheduled_plan_bins(queue_bins_row)
            plan_funnel = _build_plan_funnel(
                mutation_diagnostics, scheduled_bins, stop_remaining,
                in_flight_attempt)
            for funnel_row in plan_funnel:
                fields = ["[binradar] [plan-funnel]"]
                fields.extend(
                    f"[{name} {value}]" for name, value in funnel_row.items())
                fields.extend((
                    "[terminal true]",
                    f"[prefix {self.run_prefix}]", f"[id {self.run_id}]"))
                save_mutation_diagnostic(" ".join(fields))
            scheduled_total = (
                queue_bins_row.get("total", "unknown")
                if scheduled_bins is not None and queue_bins_row is not None
                else "unknown")
            unknown_diagnostics = sum(
                not bool(row.get("diagnostic-available"))
                for row in mutation_diagnostics)
            self.save_progress(
                f"[binradar] [stop] "
                f"[prefix {self.run_prefix}] [id {self.run_id}] "
                f"[reason {stop_reason}] "
                f"{(collection if collection is not None else binradar_runtime.CollectionStatus()).serialize()} "
                f"[attempt {stop_attempt}] "
                f"[remaining {stop_remaining}] "
                f"[committed {committed}] "
                f"[discarded {discarded}] "
                f"[representative-runs {representative_runs}] "
                f"[representative-runs-partial "
                f"{str(representative_runs_partial).lower()}] "
                f"[representative-budget {self.representative_budget}] "
                f"[representative-budget-remaining "
                f"{representative_budget_remaining}] "
                f"[representative-reservation "
                f"{representative_reservation}] "
                f"[mutation-portfolio {self.mutation_portfolio}] "
                f"[planned {planned_text}] "
                f"[attempted {attempted}] "
                f"[mutation-attempted {mutation_attempted}] "
                f"[mutation-discarded {mutation_discarded}] "
                f"[mutation-committed {mutation_committed}] "
                f"[mutation-pending {mutation_pending}] "
                f"[queued {stop_remaining}] "
                f"[plan-funnel-version 1] "
                f"[plan-funnel-scheduled-total {scheduled_total}] "
                f"[plan-funnel-scheduled-available "
                f"{str(scheduled_bins is not None).lower()}] "
                f"[plan-funnel-attempted {mutation_attempted}] "
                f"[plan-funnel-pending {stop_remaining}] "
                f"[plan-funnel-unknown-diagnostics {unknown_diagnostics}] "
                f"[memcheck {memcheck}] "
                f"[advisor-mode {advisor['mode']}] "
                f"[advisor-schedule {self.symbolic_schedule}] "
                f"[advisor-candidates-generated "
                f"{advisor_value('candidates_generated')}] "
                f"[advisor-families-generated "
                f"{advisor_value('families_generated')}] "
                f"[advisor-families-accepted "
                f"{advisor_value('families_accepted')}] "
                f"[advisor-unsupported-abstentions "
                f"{advisor_value('unsupported_abstentions')}] "
                f"[advisor-budget-abstentions "
                f"{advisor_value('budget_abstentions')}] "
                f"[advisor-families-executed "
                f"{advisor_value('families_executed')}] "
                f"[advisor-child-uses "
                f"{advisor_value('child_uses')}] "
                f"[advisor-max-work {budgets.max_work}] "
                f"[advisor-max-bytes {budgets.max_bytes}] "
                f"[advisor-deadline-ms {budgets.deadline_ms}] "
                f"[advisor-stop-stage {profile_value('stop-stage')}] "
                f"[advisor-stop-reason {profile_value('stop-reason')}] "
                f"[advisor-would-submit-families "
                f"{profile_value('would-submit-families')}] "
                f"[advisor-would-submit-variants "
                f"{profile_value('would-submit-variants')}] "
                f"[advisor-analysis-complete "
                f"{profile_value('analysis-complete')}] "
                f"[advisor-digest {profile_value('digest')}] "
                f"[phase-ms {phase_ms}] "
                f"[child-peak-rss-kib {child_peak_rss_kib}] "
                f"[forkserver-read-timeout {read_timeout:g}] "
                f"[forkserver-child-timeout {effective_child_timeout}] "
                f"[forkserver-baseline-timeout {effective_baseline_timeout}] "
                f"[forkserver-margin {forkserver_margin:g}]")

        if timed_out:
            logger.info(
                f"[BINRADAR] [id {self.run_id}] Phase deadline reached; "
                "stopping binradar execution.")
            self._record_wall_time_reached([exec_mode])
        if summary is not None and not summary.success:
            error = (
                f"BinRadar tracer reported "
                f"{binradar_runtime.protocol_enum_name(summary.stop_reason)} "
                f"at attempt {summary.attempt} with "
                f"{summary.remaining_plans} plan(s) left")
            logger.error(error)
            raise RuntimeError(error)
        self.save_progress(
            f"[binradar] [done] [prefix {self.run_prefix}] "
            f"[id {self.run_id}] "
            f"{(collection if collection is not None else binradar_runtime.CollectionStatus()).serialize()}")
        return tracer, stop_reason

    def run_feedback(self):
        if self.probe_result is None:
            logger.error("Probe result not found. Cannot run feedback analysis.")
            raise RuntimeError("Probe result not found.")
        binradar_feedback.export_feedback(
            binradar_feedback.FeedbackExportRequest(
                workdir=self.workdir,
                run_dir=self.run_dir,
                original_binary=self.artifacts.original,
                poc_source=self.resolved_poc_input(),
                candidate_ids=tuple(self.filter_result),
                poc_concrete_fault_addr=self.probe_result.concrete_fault_addr,
                poc_memcheck_policy=self.probe_result.memcheck_policy,
                run_prefix=self.run_prefix,
                run_id=self.run_id,
                save_progress=self.save_progress,
            )
        )

    def run_final(self):
        if self.probe_result is None:
            logger.error("Probe result not found. Cannot run final analysis.")
            raise RuntimeError("Probe result not found.")
        binradar_results.write_final_result(
            binradar_results.FinalResultRequest(
                run_dir=self.run_dir,
                run_prefix=self.run_prefix,
                run_id=self.run_id,
                candidates=self.filter_result,
                probe_memcheck_policy=self.probe_result.memcheck_policy,
                progress_filename=self.progress_filename,
                disable_binradar=self.disable_binradar,
                binradar_failed=self.binradar_failed,
                wall_time_reached=self.wall_time_reached,
                failed_phases=self.failed_phase_names(),
                save_progress=self.save_progress,
                record_wall_time_reached=lambda: (
                    self._record_wall_time_reached([])),
            )
        )

    def done(self):
        self.save_progress(f"[rundir] [done] [prefix {self.run_prefix}] [id {self.run_id}] [dir {self.run_dir}]")
    
    def _concrete_producers(self) -> List[binradar_pipeline.Producer]:
        return [
            binradar_pipeline.Producer("fuzzolic", self.run_fuzzolic),
            binradar_pipeline.Producer("directed", self.run_directed),
            binradar_pipeline.Producer("fuzzer", self.run_fuzzer),
        ]

    def run_generate_binradar(self, run_prefix: str = "run") -> None:
        """Capture program-state mutations of cached patch 0 only."""
        if not self.generate_binradar:
            raise ValueError("BinRadar generation requires generation configuration")
        self.set_run_dir(run_prefix=run_prefix)
        logger.set_file(os.path.join(self.run_dir, "binradar.log"))
        self.write_run_settings("generate-binradar")
        self.save_progress(
            f"[generate-binradar] [start] [prefix {self.run_prefix}] [id {self.run_id}]")
        with self._replay_listener():
            self.run_probe()
            self.run_binradar()
            if not self.replay_server:
                self.save_progress(
                    f"[generate-binradar] [done] [prefix {self.run_prefix}] "
                    f"[id {self.run_id}]")
        self.done()

    @contextmanager
    def _concrete_producer(self):
        if not self.generate_concrete:
            yield
            return
        from .concrete_stream import PRODUCER_STATUS, _atomic_json, _writer_lock
        # Hold one stable lock across PROBE, producer startup and collection.
        # The minimizer borrows it rather than acquiring a second flock.
        with _writer_lock(Path(self.run_dir)) as lock:
            self._concrete_writer_lock = lock
            self._concrete_started_at = time.time()
            self._concrete_planning_started_at = None
            status_path = Path(self.run_dir) / PRODUCER_STATUS

            def publish(state, reason=None):
                _atomic_json(status_path, {
                    "schema_version": 1, "state": state,
                    "started_at": self._concrete_started_at, "reason": reason})

            try:
                publish("starting")
                yield publish
                publish("done")
            except BaseException as error:
                state = ("cancelled" if isinstance(error, (
                    KeyboardInterrupt, SystemExit, binradar_minimizer._MinimizerCancelled))
                         else "failed")
                try:
                    publish(state, f"{type(error).__name__}: {error}")
                except BaseException as cleanup_error:
                    logger.warning(f"Concrete producer status: {cleanup_error}")
                raise
            finally:
                self._concrete_writer_lock = None

    def run_generate_concrete(self, run_prefix: str = "run", *,
                              sequential: bool = False) -> None:
        """Generate an original-only corpus without making patch verdicts."""
        if not self.generate_concrete:
            raise ValueError("Concrete generation requires original-only configuration")
        self.set_run_dir(run_prefix=run_prefix)
        with self._concrete_producer() as publish:
            self._generate_concrete(sequential, publish)

    def _generate_concrete(self, sequential, publish) -> None:
        logger.set_file(os.path.join(self.run_dir, "binradar.log"))
        self.write_run_settings(
            "generate-concrete-sequential" if sequential else "generate-concrete")
        self.save_progress(
            f"[generate-concrete] [start] [prefix {self.run_prefix}] [id {self.run_id}]")
        self.run_probe()
        publish("collecting")
        self.prepare_fuzzer_output()
        producers = self._concrete_producers()
        if sequential:
            for producer in producers:
                self._run_optional_phase(producer.name, producer.target)
            self._concrete_planning_started_at = time.time()
            self.run_minimizer()
        else:
            binradar_pipeline.PipelineCoordinator(
                less_strict=self.less_strict,
                record_tolerated_failure=self._record_tolerated_phase_failure,
                stream_concrete=self.run_minimizer,
            ).run(producers)
        failed = self.failed_phase_names()
        self.save_progress(
            f"[generate-concrete] [done] [prefix {self.run_prefix}] [id {self.run_id}] "
            f"[wall-time-reached {str(self.wall_time_reached).lower()}] "
            f"[issues {str(bool(failed)).lower()}] "
            f"[failed-phases {','.join(failed) if failed else 'none'}]")
        self.done()

    def run_fuzzer_only(self, run_prefix: str = "run"):
        """Run the AFL++ producer and concrete verification pipeline only.

        PROBE remains mandatory; setup already filtered the candidates.
        FUZZOLIC, DIRECTED, and BINRADAR are skipped; FINAL therefore uses
        concrete-verifier evidence only. AFL++, the streaming minimizer, and
        the verifier run concurrently.
        """
        self.disable_binradar = True
        self.set_run_dir(run_prefix=run_prefix)
        logger.set_file(os.path.join(self.run_dir, "binradar.log"))
        self.write_run_settings("fuzzer-only")
        self.run_probe()
        if not self.filter_result:
            logger.info("[BINRADAR] No patch survived setup filtering. Skipping the remaining phases.")
            self.save_progress(f"[final] [done] [prefix {self.run_prefix}] [id {self.run_id}] [remaining_patches []] [binradar_remaining_patches []]")
            self.done()
            return

        # Reset the AFL++ directory before either its writer or the streaming
        # minimizer can observe it. run_fuzzer consumes this prepared marker
        # instead of deleting the directory after discovery has started.
        self.prepare_fuzzer_output()
        binradar_pipeline.PipelineCoordinator(
            less_strict=self.less_strict,
            record_tolerated_failure=self._record_tolerated_phase_failure,
            stream_concrete=self.run_minimizer_and_verifier,
        ).run([
            binradar_pipeline.Producer("fuzzer", self.run_fuzzer),
        ])
        if self.feedback_mode:
            self._run_optional_phase("feedback", self.run_feedback)
        self.run_final()
        self.done()

    def run_sequential(self, run_prefix: str = "run"):
        self.set_run_dir(run_prefix=run_prefix)
        logger.set_file(os.path.join(self.run_dir, "binradar.log"))
        self.write_run_settings("sequential")
        self.run_probe()
        if not self.filter_result:
            logger.info("[BINRADAR] No patch survived setup filtering. Skipping the remaining phases.")
            self.save_progress(f"[final] [done] [prefix {self.run_prefix}] [id {self.run_id}] [remaining_patches []] [binradar_remaining_patches []]")
            self.done()
            return
        for producer in self._concrete_producers():
            self._run_optional_phase(producer.name, producer.target)
        self.run_minimizer_and_verifier()
        if not self.disable_binradar:
            self._run_optional_phase("binradar", self.run_binradar)
        else:
            logger.info("[BINRADAR] BinRadar phase disabled; skipping execution.")
        if self.feedback_mode:
            self._run_optional_phase("feedback", self.run_feedback)
        self.run_final()
        self.done()
    
    def run_single_phase(self, run_prefix: str, run_id: str, phase: BinRadarPhase):
        if self.replay_server and phase != BinRadarPhase.BINRADAR:
            raise ValueError("--replay-server supports only single-phase binradar")
        if self.generate_binradar:
            _require_binradar_generation_phase(phase)
        if self.generate_concrete:
            _require_original_phase(phase)
        if getattr(self, "exact_output", False) or run_id in ("n", "new"):
            self.set_run_dir(run_prefix=run_prefix)
        elif run_id in ("l", "last"):
            self.set_run_dir(run_prefix=run_prefix, use_last_run_id=True)
        else:
            self.run_id = int(run_id)
            self.run_prefix = run_prefix
            self.run_dir = os.path.join(self.outdir, f"{run_prefix}-{self.run_id:05d}")
            os.makedirs(self.run_dir, exist_ok=True)
        with self._concrete_producer():
            self._run_selected_phase(phase)

    def _run_selected_phase(self, phase: BinRadarPhase) -> None:
        logger.set_file(os.path.join(self.run_dir, "binradar.log"))
        phase_name = phase.name.lower().replace("_", "-")
        mode = ("generate-binradar-" if self.generate_binradar else
                "generate-concrete-" if self.generate_concrete else "")
        self.write_run_settings(f"{mode}single-phase-{phase_name}")
        with self._replay_listener():
            self._execute_single_phase(phase)
        if phase != BinRadarPhase.PROBE:
            self.done()

    def _execute_single_phase(self, phase: BinRadarPhase):
        if phase == BinRadarPhase.FINAL:
            probe_file = os.path.join(self.run_dir, "probe-results.sbsv")
            if not os.path.exists(probe_file):
                sys.exit(
                    "ERROR: historical FINAL requires an existing "
                    "probe-results.sbsv")
            self.probe_result = (
                binradar_verifier.BinRadarProbeResult.from_sbsv(probe_file))
            if self.probe_result is None:
                sys.exit("ERROR: failed to parse historical probe result")
            self.set_config("BINRADAR_ENTRYPOINT",
                            hex(self.probe_result.patch_func_entry))
            reference = self.probe_result.tracer_fault_reference
            legacy_probe = (
                getattr(self.probe_result, "_probe_serialization_version", 1)
                != binradar_verifier.CURRENT_PROBE_RESULT_VERSION)
            if legacy_probe:
                if reference is None:
                    probe_summary = "legacy probe (fault reference unavailable)"
                else:
                    probe_summary = (
                        f"legacy reference {reference.address:#x} "
                        f"({reference.source})")
            else:
                probe_summary = self.probe_result.serialize()
            logger.info(
                f"[PROBE] Loaded historical probe result: {probe_summary}")
        else:
            self.run_probe()
        if phase == BinRadarPhase.PROBE:
            return
        if phase == BinRadarPhase.FUZZOLIC:
            self._run_optional_phase("fuzzolic", self.run_fuzzolic)
        elif phase == BinRadarPhase.DIRECTED:
            self._run_optional_phase("directed", self.run_directed)
        elif phase == BinRadarPhase.FUZZER:
            self._run_optional_phase("fuzzer", self.run_fuzzer)
        elif phase == BinRadarPhase.MINIMIZER:
            self.run_minimizer()
        elif phase == BinRadarPhase.VERIFIER:
            self.run_verifier()
        elif phase == BinRadarPhase.MINIMIZER_VERIFIER:
            self.run_minimizer_and_verifier()
        elif phase == BinRadarPhase.BINRADAR:
            if self.generate_binradar:
                self.run_binradar()
            else:
                self._run_optional_phase("binradar", self.run_binradar)
        elif phase == BinRadarPhase.FINAL:
            self.run_final()
        elif phase == BinRadarPhase.FEEDBACK:
            self._run_optional_phase("feedback", self.run_feedback)
        else:
            raise ValueError(f"Unknown phase: {phase}")

    def run_multithreaded(self, run_prefix: str = "run"):
        self.set_run_dir(run_prefix=run_prefix)
        logger.set_file(os.path.join(self.run_dir, "binradar.log"))
        self.write_run_settings("multithreaded")
        self.run_probe()

        if not self.filter_result:
            logger.info("[BINRADAR] No patch survived setup filtering. Skipping the remaining phases.")
            self.save_progress(f"[final] [done] [prefix {self.run_prefix}] [id {self.run_id}] [remaining_patches []] [binradar_remaining_patches []]")
            self.done()
            return

        # Reset output before either the fuzzer or the minimizer can touch it.
        # Queue paths are derived without constructing another fuzzer object.
        self.prepare_fuzzer_output()

        independent = None
        if not self.disable_binradar:
            independent = binradar_pipeline.IndependentWorker(
                "binradar", self.run_binradar)
        else:
            logger.info(
                "[BINRADAR] BinRadar phase disabled; skipping execution.")

        binradar_pipeline.PipelineCoordinator(
            less_strict=self.less_strict,
            record_tolerated_failure=self._record_tolerated_phase_failure,
            stream_concrete=self.run_minimizer_and_verifier,
        ).run(self._concrete_producers(), independent=independent)
        if self.feedback_mode:
            self._run_optional_phase("feedback", self.run_feedback)
        self.run_final()
        self.done()

    
def main():
    # Keep the original -u CLI's immediate text output for every entrypoint.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(line_buffering=True, write_through=True)
    setlimits()
    signal.signal(signal.SIGINT, binradar_runtime.abort_handler)
    signal.signal(signal.SIGTERM, binradar_runtime.abort_handler)

    parser = argparse.ArgumentParser(
        description="binradar: a binary patch verification tool")
    parser.add_argument(
        "-w", "--workdir", required=True,
        help="set the working directory for binradar")
    parser.add_argument(
        "-t", "--timeout", type=int, default=7200,
        help="set the base timeout in seconds (minimizer/verifier use timeout + 600 seconds; 0 is unlimited)")
    parser.add_argument(
        "-o", "--output", default="",
        help=("replace DIR and use it as the exact run directory; ignores "
              "--run-prefix/--run-id and never resumes (default: numbered "
              "runs under workdir/out; stop live users before replacement)"))
    parser.add_argument("--fuzzy", action="store_true", help="use the Fuzzy-SAT solver")
    parser.add_argument(
        "--feedback-mode", "--feedback", dest="feedback_mode",
        default=False, nargs="?", const=True, type=parse_bool,
        help="Give feedback to taosc")
    parser.add_argument(
        "--reverse-directed", default=True, nargs="?", const=True,
        type=parse_bool,
        help="prioritize directed candidates from the end of the forward trace (Z3 only); optionally pass true/false")
    parser.add_argument("--disable-binradar", action="store_true",
        help="disable the binradar phase")
    generation_modes = parser.add_mutually_exclusive_group()
    generation_modes.add_argument(
        "--generate-concrete", action="store_true",
        help=("load generate-concrete.env and generate unique, patch-location-reaching "
              "inputs on .orig without patch verification; requires fifo"))
    generation_modes.add_argument(
        "--generate-binradar", action="store_true",
        help=("load generate-binradar.env and capture cached patch-0 "
              "program-state mutation feedback; runs PROBE then BINRADAR"))
    parser.add_argument(
        "--mount-namespace", action="store_true",
        help="bind a fresh --generate-binradar workdir at /mnt in private Linux user/mount namespaces")
    parser.add_argument(
        "--replay-server", action="store_true",
        help=("keep the --generate-binradar snapshot alive for local "
              "status and predicate replay requests on <rundir>/replay.sock"))
    parser.add_argument(
        "--symbolic-mutation-mode", dest="symbolic_mutation_mode",
        choices=binradar_config.SYMBOLIC_MUTATION_MODES,
        default="boundary",
        help=("symbolic boundary advisor mode for the BinRadar tracer phase "
              "(default: boundary, or BINRADAR_SYMBOLIC_MUTATION_MODE from "
              "binradar.env); 'shadow' ranks and reports without proposing, "
              "'boundary' proposes comparison-guided values.  Every other "
              "phase always runs with the advisor off"))
    parser.add_argument(
        "--concrete-input-schedule", choices=binradar_config.CONCRETE_INPUT_SCHEDULES,
        default=None,
        help=("concrete testcase ordering (default: fifo, or "
              "BINRADAR_CONCRETE_INPUT_SCHEDULE from binradar.env; "
              "novelty prioritizes fixed admission scores)"))
    parser.add_argument(
        "--symbolic-schedule", dest="symbolic_schedule",
        choices=binradar_config.SYMBOLIC_SCHEDULES,
        default=None,
        help=("mutation queue scheduling policy for the BinRadar tracer "
              "phase (default: existing, or BINRADAR_SYMBOLIC_SCHEDULE from "
              "binradar.env); 'existing' keeps the advisors' own order and "
              "'retained-first' runs witness-capable plans first.  The policy "
              "permutes the same finite plan set; it never changes its "
              "membership or contents"))
    parser.add_argument(
        "--mutation-portfolio", dest="mutation_portfolio",
        choices=binradar_config.MUTATION_PORTFOLIOS,
        default=None,
        help=("mutation-family portfolio for the BinRadar tracer phase "
              "(default: replacement, or BINRADAR_MUTATION_PORTFOLIO from "
              "binradar.env); mixed retains generic primitive alternatives "
              "beside surviving boundary families and requires boundary "
              "mode, existing scheduling, and a representative budget"))
    parser.add_argument(
        "--binradar-representative-budget",
        dest="representative_budget", default=None,
        help=("maximum forkserver representative children for the BinRadar "
              "phase; 0 disables the limit, while mixed portfolio requires "
              "a nonzero value.  Attempts start only when their complete "
              "worst-case sweep fits"))
    parser.add_argument(
        "--symbolic-max-work", dest="symbolic_max_work", default=None,
        help=("symbolic boundary advisor work budget for the BinRadar tracer "
              "phase (default: 1000000, or BINRADAR_SYMBOLIC_MAX_WORK from "
              "binradar.env); 0 means the default"))
    parser.add_argument(
        "--symbolic-max-bytes", dest="symbolic_max_bytes", default=None,
        help=("symbolic boundary advisor byte budget for the BinRadar tracer "
              "phase (default: 16777216, or BINRADAR_SYMBOLIC_MAX_BYTES from "
              "binradar.env); 0 means the default"))
    parser.add_argument(
        "--symbolic-deadline-ms", dest="symbolic_deadline_ms", default=None,
        help=("symbolic boundary advisor emergency deadline in milliseconds "
              "for the BinRadar tracer phase (default: 0, or "
              "BINRADAR_SYMBOLIC_DEADLINE_MS from binradar.env); 0 uses only "
              "deterministic work/byte budgets; a positive deadline may "
              "make plans depend on host load"))
    parser.add_argument("--less-strict", action="store_true",
        help=("continue when optional evidence phases (fuzzolic, directed, "
              "fuzzer, binradar, or feedback) fail; final output records the "
              "failed phases as issues"))
    parser.add_argument("--fuzzer-only", action="store_true",
        help=("run probe, AFL++ fuzzer, minimizer/verifier, and final; "
              "skip fuzzolic, directed, and binradar"))
    parser.add_argument("--target-patches", choices=["top-30", "all"], default="all")
    parser.add_argument("--forkserver-child-timeout", type=positive_int,
                        default=None,
                        help=("per-child cap in seconds for directed/binradar; "
                              "overrides BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP "
                              "in the selected environment for both baseline "
                              "and mutations. Default: 900 for preflight, "
                              "attempt 1 and ordinary runs; 60 for later "
                              "--generate-binradar attempts. Bounded by the "
                              "1800s attempt budget and a positive phase timeout"))
    # The following argument is for experiments and debugging
    parser.add_argument("--run-single-phase", default="", 
        choices=SINGLE_PHASE_NAMES, help="run a specific phase")
    parser.add_argument("--run-prefix", default="run", help="set the prefix for run directories (default: run)")
    parser.add_argument("--run-id", default="n", help="n=new run (default), l=last run, or a numeric run id (only valid when --run-single-phase is set)")
    parser.add_argument("--seq", action="store_true", help="run all phases sequentially (for debugging)")
    args = parser.parse_args()
    if args.fuzzer_only and (args.run_single_phase or args.seq):
        parser.error(
            "--fuzzer-only cannot be combined with --run-single-phase or --seq")

    if args.mount_namespace and (not args.generate_binradar or args.run_single_phase):
        parser.error("--mount-namespace requires fresh --generate-binradar, without --run-single-phase")

    if args.replay_server:
        if not args.generate_binradar:
            parser.error("--replay-server requires --generate-binradar")
        if args.run_single_phase and args.run_single_phase != "binradar":
            parser.error("--replay-server supports only single-phase binradar")

    if args.generate_binradar:
        if args.fuzzer_only or args.disable_binradar:
            parser.error("--generate-binradar cannot disable BINRADAR or use --fuzzer-only")
        if args.run_single_phase:
            try:
                _require_binradar_generation_phase(phase_from_name(args.run_single_phase))
            except ValueError as exc:
                parser.error(str(exc))
        elif not args.output and args.run_id not in ("n", "new"):
            parser.error("--generate-binradar requires --run-single-phase to reuse a run")

    if args.generate_concrete:
        if args.fuzzer_only:
            parser.error("--generate-concrete cannot be combined with --fuzzer-only")
        if args.run_single_phase:
            try:
                _require_original_phase(phase_from_name(args.run_single_phase))
            except ValueError as exc:
                parser.error(str(exc))
        elif not args.output and args.run_id not in ("n", "new"):
            parser.error("--generate-concrete requires --run-single-phase to reuse a run")

    workdir = os.path.realpath(args.workdir)
    if not os.path.exists(workdir):
        sys.exit(f"ERROR: workdir {workdir} does not exist.")

    env_name = ("generate-binradar.env" if args.generate_binradar else
                "generate-concrete.env" if args.generate_concrete else "binradar.env")
    env = binradar_utils.load_env(os.path.join(workdir, env_name))
    if args.generate_binradar:
        patch_kind = env.get("BINRADAR_PATCH_KIND", "")
        if not patch_kind:
            parser.error("generate-binradar.env is missing BINRADAR_PATCH_KIND metadata")
        if patch_kind not in ("generic-erm", "CWE805-erm"):
            if args.mount_namespace:
                parser.error("--mount-namespace requires a supported ERM generation artifact")
            if args.replay_server:
                parser.error("--replay-server requires a supported ERM generation artifact")
            if not env.get("BINRADAR_GENERATION_PATCH_FORMAT", "").strip():
                parser.error("generate-binradar.env is missing patch-format metadata")
            return
        if env.get("BINRADAR_DISABLE_BINRADAR", "0") == "1":
            parser.error("--generate-binradar requires the BINRADAR phase")
    env["BINRADAR_GENERATE_BINRADAR"] = "1" if args.generate_binradar else "0"
    env["BINRADAR_REPLAY_SERVER"] = "1" if args.replay_server else "0"
    env["BINRADAR_GENERATE_CONCRETE"] = "1" if args.generate_concrete else "0"
    env["BINRADAR_CONCRETE_INPUT_SCHEDULE"] = \
        binradar_config.resolve_concrete_input_schedule(
            args.concrete_input_schedule, env)
    if args.generate_concrete:
        try:
            binradar_config.validate_original_baseline(
                env["BINRADAR_CONCRETE_INPUT_SCHEDULE"],
                args.feedback_mode or env.get("BINRADAR_FEEDBACK_MODE", "0") == "1")
        except ValueError as exc:
            parser.error(str(exc))
    env["BINRADAR_TIMEOUT"] = str(args.timeout)
    env["BINRADAR_FUZZY"] = "1" if args.fuzzy else "0"
    env["BINRADAR_REVERSE_DIRECTED"] = "1" if args.reverse_directed else "0"
    env["BINRADAR_DISABLE_BINRADAR"] = "1" if (
        args.disable_binradar or args.fuzzer_only or args.generate_concrete) else "0"
    env["BINRADAR_LESS_STRICT"] = "1" if args.less_strict else "0"
    env["BINRADAR_FEEDBACK_MODE"] = "1" if (
        args.generate_binradar or args.feedback_mode) else "0"
    # The advisor is independent of feedback: enabling one never enables the
    # other.  Precedence is CLI flag, then binradar.env, then the off default,
    # so a rollout can pin a subject in binradar.env without a flag and a flag
    # still overrides it.
    env["BINRADAR_SYMBOLIC_MUTATION_MODE"] = \
        binradar_config.validate_symbolic_mutation_mode(
            args.symbolic_mutation_mode
            if args.symbolic_mutation_mode is not None
            else env.get(
                "BINRADAR_SYMBOLIC_MUTATION_MODE",
                binradar_config.SYMBOLIC_MUTATION_MODE_DEFAULT))
    # The scheduling policy resolves with the same precedence as the mode, so
    # a rollout can pin it in binradar.env and a flag still overrides it.
    env["BINRADAR_SYMBOLIC_SCHEDULE"] = \
        binradar_config.validate_symbolic_schedule(
            args.symbolic_schedule
            if args.symbolic_schedule is not None
            else env.get(
                "BINRADAR_SYMBOLIC_SCHEDULE",
                binradar_config.SYMBOLIC_SCHEDULE_DEFAULT))
    env["BINRADAR_MUTATION_PORTFOLIO"] = \
        binradar_config.validate_mutation_portfolio(
            args.mutation_portfolio
            if args.mutation_portfolio is not None
            else env.get(
                "BINRADAR_MUTATION_PORTFOLIO",
                binradar_config.MUTATION_PORTFOLIO_DEFAULT))
    representative_budget = binradar_config.parse_bounded_unsigned_decimal(
        "BINRADAR_REPRESENTATIVE_BUDGET",
        args.representative_budget
        if args.representative_budget is not None
        else env.get("BINRADAR_REPRESENTATIVE_BUDGET",
                     binradar_config.REPRESENTATIVE_BUDGET_DEFAULT),
        binradar_config.REPRESENTATIVE_BUDGET_MAX)
    env["BINRADAR_REPRESENTATIVE_BUDGET"] = str(representative_budget)
    if env["BINRADAR_MUTATION_PORTFOLIO"] == "mixed":
        if env["BINRADAR_SYMBOLIC_MUTATION_MODE"] != "boundary":
            parser.error("--mutation-portfolio mixed requires "
                         "--symbolic-mutation-mode boundary")
        if env["BINRADAR_SYMBOLIC_SCHEDULE"] != \
                binradar_config.SYMBOLIC_SCHEDULE_DEFAULT:
            parser.error("--mutation-portfolio mixed requires "
                         "--symbolic-schedule existing")
        if representative_budget == 0:
            parser.error("--mutation-portfolio mixed requires a nonzero "
                         "--binradar-representative-budget")
    # Budgets resolve once, here, with CLI > binradar.env > default
    # precedence.  The resolved values are written back so every phase
    # environment and the settings row agree on one effective configuration.
    budgets = binradar_config.resolve_symbolic_budgets({
        "symbolic_max_work": args.symbolic_max_work,
        "symbolic_max_bytes": args.symbolic_max_bytes,
        "symbolic_deadline_ms": args.symbolic_deadline_ms,
    }, env)
    env.update(binradar_config.SymbolicBudgets.from_mapping(budgets)
               .environment())
    if args.forkserver_child_timeout is not None:
        env["BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP"] = str(args.forkserver_child_timeout)
    env["BINRADAR_INVOCATION"] = shlex.join(sys.argv)
    if args.generate_binradar:
        candidate_set = binradar_artifacts.CandidateSet(
            "none", 0, 0, 0, "not-applicable", "patch-0 mutation feedback generation")
    elif args.generate_concrete:
        candidate_set = binradar_artifacts.CandidateSet(
            "none", 0, 0, 0, "not-applicable", "original-only concrete generation")
    else:
        candidate_set = binradar_artifacts.resolve_candidate_set(
            workdir, env, args.target_patches)
    env.update(candidate_set.environment())
    if candidate_set.status == "all-clamped":
        logger.warning(
            f"--target-patches all: only the top "
            f"{candidate_set.compiled_total} setup-filter survivors are "
            f"compiled into the binaries "
            f"(FILTER_TOTAL_PATCHES={candidate_set.filtered_total}); "
            f"candidates past the compiled cap cannot be run "
            f"({candidate_set.reason})")
    elif candidate_set.status == "all-expanded":
        logger.info(
            f"--target-patches all: the .brcached artifact and "
            f"{RUNTIME_MANIFEST_NAME} cover all {candidate_set.filtered_total} "
            f"setup-filter survivors; running the full set (the .brpatched "
            f"artifact compiles only the top "
            f"{candidate_set.compiled_total})")
    outdir = os.path.abspath(os.path.join(workdir, "out")) 
    if args.output != "":
        outdir = os.path.abspath(args.output)
    env["BINRADAR_OUTDIR"] = outdir
    if args.mount_namespace:
        from . import _mount_namespace
        try:
            workdir = _mount_namespace.enter(workdir, outdir, env)
        except (OSError, ValueError) as exc:
            parser.error(f"--mount-namespace: {exc}")
    env["BINRADAR_WORKDIR"] = workdir
    os.chdir(workdir)

    if args.output:
        executor = BinRadarExecutor.from_env(workdir, env, exact_output=True)
    else:
        executor = BinRadarExecutor.from_env(workdir, env)
    if args.run_single_phase:
        executor.run_single_phase(args.run_prefix, args.run_id, phase_from_name(args.run_single_phase))
    elif args.generate_binradar:
        executor.run_generate_binradar(args.run_prefix)
    elif args.generate_concrete:
        executor.run_generate_concrete(args.run_prefix, sequential=args.seq)
    elif args.fuzzer_only:
        executor.run_fuzzer_only(args.run_prefix)
    elif args.seq:
        executor.run_sequential(args.run_prefix)
    else:
        executor.run_multithreaded(args.run_prefix)


if __name__ == "__main__":
    main()
