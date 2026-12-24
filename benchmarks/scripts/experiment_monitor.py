"""Read-only status, watch, and pinned logs for local and combined campaigns."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any


_SUCCESS = frozenset({"ok", "skipped"})
_ACTIVE_CAMPAIGN = frozenset({"running", "draining", "interrupting"})
_CAMPAIGN_TERMINAL = frozenset({"completed", "failed", "interrupted"})
_TERMINAL_PHASES = frozenset({"finished", "failed", "interrupted", "timed-out"})
_STATUS_ORDER = ("running", "queued", "blocked", "ok", "failed", "skipped", "cancelled", "missing", "unknown")
_ARMS = frozenset({"post-patch-no-llm", "post-patch-llm"})
_LABELS = {
    "taosc-init": "INIT",
    "br-gen-con": "GEN",
    "binradar-select-patch": "SELECT",
    "post-patch-plan": "PLAN",
    "post-patch-no-llm": "NO-LLM",
    "post-patch-llm": "LLM",
    "post-patch-paired": "PAIRED",
}


class _MonitorError(Exception):
    pass


def _campaign(run: str) -> Path:
    candidate = Path(run)
    if run == "latest" or (not candidate.is_absolute() and len(candidate.parts) == 1 and not candidate.is_dir()):
        candidate = Path("logs/experiment-taosc-llm") / run
    try:
        campaign = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise _MonitorError(
            f"Campaign not found: {candidate}. Pass an existing campaign run ID or directory."
        ) from exc
    if not campaign.is_dir():
        raise _MonitorError(f"Not a campaign directory: {campaign}")
    return campaign


def _read_json(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as source:
            value = json.load(source)
    except FileNotFoundError as exc:
        raise _MonitorError(f"Campaign file missing: {path}") from exc
    except (OSError, ValueError) as exc:
        raise _MonitorError(f"Cannot read campaign file {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise _MonitorError(f"Invalid campaign file {path}: expected a JSON object")
    return value


def _progress(cell: dict[str, Any], stage: str) -> str | None:
    """Read a running job's diagnostic phase; never treat a sidecar as completion."""
    path = cell.get("progress_file")
    if not path:
        return None
    try:
        with Path(path).open(encoding="utf-8") as source:
            progress = json.load(source)
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(progress, dict):
        return None
    phase = progress.get("phase")
    status = progress.get("status")
    if not isinstance(phase, str) or not isinstance(status, str):
        return None
    if status in _TERMINAL_PHASES or phase in _TERMINAL_PHASES:
        return None
    if phase in {"wait_llm", "llm", "no_llm"}:
        return phase.upper()
    mode, sep, operation = phase.partition(":")
    if sep and mode and operation:
        if stage == "post-patch-paired" and mode in {"no-llm", "llm"}:
            return f"{mode.upper()}:{operation.upper()}"
        return operation.upper()
    return None


def _plan_fallback(campaign: Path, subject: str) -> str | None:
    """Annotate saved runner evidence, never reinterpret the scheduler's status."""
    try:
        record = _read_json(_log_paths(campaign, subject, "post-patch-plan")[0])
    except _MonitorError:
        return None
    plan = record.get("observation_plan")
    sources = record.get("sources")
    flagged = isinstance(plan, dict) and plan.get("k0_fallback") is True
    skipped = (isinstance(sources, dict)
               and sources.get("binradar_skipped_reason") == "observation-k0-fallback")
    if not (flagged or skipped):
        return None
    status = plan.get("analysis_status") if isinstance(plan, dict) else None
    return f"K0 FALLBACK: {status}" if isinstance(status, str) else "K0 FALLBACK: unknown"


def _elapsed(seconds: float) -> str:
    total = max(0, int(seconds))
    hours, remainder = divmod(total, 3600)
    minutes, seconds = divmod(remainder, 60)
    return f"{hours:d}:{minutes:02d}:{seconds:02d}"


def _owner_dead(state: dict[str, Any]) -> str | None:
    if state.get("status") not in _ACTIVE_CAMPAIGN:
        return None
    pid = state.get("pid")
    if not isinstance(pid, int) or pid <= 0:
        return "owner PID unavailable"
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return f"owner not alive (PID {pid})"
    except PermissionError:
        pass
    return None


def _snapshot(campaign: Path, manifest: dict[str, Any], state: dict[str, Any],
              default_stages: tuple[str, ...]) -> tuple[str, bool]:
    stages = tuple(manifest.get("stages") or default_stages)
    subjects: list[str] = manifest.get("subjects") or []
    if not subjects:
        raise _MonitorError("Campaign manifest has no subjects")
    now = time.time()
    owner_problem = _owner_dead(state)
    saved_status = str(state.get("status", "unknown"))
    all_cells = state.get("subjects", {})
    counts = {stage: {status: 0 for status in _STATUS_ORDER} for stage in stages}
    phases: dict[str, dict[str, int]] = {stage: {} for stage in stages}
    rows = []
    completed = failed = cancelled = 0
    finished_times: list[float] = []
    failures: list[str] = []

    for index, subject in enumerate(subjects):
        cells = all_cells.get(subject, {})
        statuses = [
            s if (s := cells.get(stage, {}).get("status", "missing")) in _STATUS_ORDER else "unknown"
            for stage in stages
        ]
        subject_failed = "failed" in statuses
        failed += subject_failed
        completed += bool(statuses) and all(status in _SUCCESS for status in statuses)
        cancelled += "cancelled" in statuses and not subject_failed
        starts: list[float] = []
        rendered: list[str] = []
        for stage, status in zip(stages, statuses):
            cell = cells.get(stage, {})
            start = cell.get("started")
            finish = cell.get("finished")
            if isinstance(finish, (int, float)):
                finished_times.append(float(finish))
            shown = "unknown" if owner_problem and status == "running" else status
            counts[stage][shown] += 1
            label = shown.upper()
            if status == "running" and not owner_problem and saved_status not in _CAMPAIGN_TERMINAL:
                phase = _progress(cell, stage)
                if phase is not None:
                    label = phase
                    key = phase.lower()
                    phases[stage][key] = phases[stage].get(key, 0) + 1
            if stage == "post-patch-plan" and status in {"ok", "failed"}:
                annotation = _plan_fallback(campaign, subject)
                if annotation is not None:
                    label += f" [{annotation}]"
            if status == "failed":
                details = [f"{k}={cell[k]}" for k in ("exit", "signal") if cell.get(k) is not None]
                if cell.get("error"):
                    error = " ".join(str(cell["error"]).split())
                    details.append(error if len(error) <= 240 else error[:237] + "...")
                if details:
                    failures.append(f"  {subject} | {stage}: {'; '.join(details)}")
            if status == "running":
                if isinstance(start, (int, float)):
                    starts.append(float(start))
                    label += f" ({_elapsed(now - float(start))})"
                else:
                    label += " (elapsed unknown)"
            rendered.append(label)
        active = "running" in statuses
        key = (0, min(starts) if starts else now, index) if active else (1 if subject_failed else 2, 0, index)
        rows.append((key, [subject, *rendered]))

    overall = f"UNKNOWN — {owner_problem}" if owner_problem else saved_status.upper()
    start = state.get("created") or manifest.get("created")
    end = now
    if saved_status in _CAMPAIGN_TERMINAL:
        end = state.get("finished") or state.get("updated") or max(finished_times, default=now)
    elapsed = _elapsed(float(end) - float(start)) if isinstance(start, (int, float)) else "unknown"
    pending = len(subjects) - completed - failed - cancelled
    lines = [
        f"Campaign: {campaign}",
        f"Status: {overall} | Elapsed: {elapsed}",
        f"Subjects: completed {completed}/{len(subjects)} | failed {failed}/{len(subjects)}"
        f" | cancelled {cancelled}/{len(subjects)} | pending {pending}/{len(subjects)}",
        "Stages:",
    ]
    for stage in stages:
        parts = []
        for status in _STATUS_ORDER:
            if not counts[stage][status]:
                continue
            part = f"{status}={counts[stage][status]}"
            if status == "running" and phases[stage]:
                detail = ", ".join(f"{p}={n}" for p, n in sorted(phases[stage].items()))
                part += f" ({detail})"
            parts.append(part)
        lines.append(f"  {stage}: {', '.join(parts)}")
    if failures:
        lines.extend(("Failures:", *failures))
    headers = ["Subject", *(_LABELS.get(stage, stage) for stage in stages)]
    table = [headers, *(row for _, row in sorted(rows, key=lambda item: item[0]))]
    widths = [max(len(row[col]) for row in table) for col in range(len(headers))]
    lines.extend(("", "  ".join(t.ljust(w) for t, w in zip(headers, widths)).rstrip()))
    lines.append("  ".join("-" * w for w in widths))
    lines.extend("  ".join(t.ljust(w) for t, w in zip(row, widths)).rstrip() for row in table[1:])
    return "\n".join(lines), saved_status in _CAMPAIGN_TERMINAL or owner_problem is not None


def display(run: str, stages: tuple[str, ...], *, watch: bool = False) -> int:
    """Display one campaign snapshot, or refresh that pinned campaign until final."""
    try:
        campaign = _campaign(run)
        manifest = _read_json(campaign / "manifest.json")
        tty = watch and sys.stdout.isatty()
        first = True
        while True:
            state = _read_json(campaign / "state.json")
            snapshot, terminal = _snapshot(campaign, manifest, state, stages)
            if tty:
                sys.stdout.write("\033[H\033[2J")
            elif not first:
                print()
            print(snapshot, flush=True)
            if not watch or terminal:
                return 0
            first = False
            time.sleep(1)
    except KeyboardInterrupt:
        return 0
    except _MonitorError as exc:
        print(f"experiment: {exc}", file=sys.stderr)
        return 1


def _log_paths(campaign: Path, subject: str, stage: str) -> tuple[Path, Path]:
    stdout = campaign / stage / subject.replace("/", "_")
    return stdout, stdout.with_name(stdout.name + ".err")


def log(subject: str, stage: str, run: str, stages: tuple[str, ...]) -> int:
    """Follow both stdout and stderr logs for a subject without moving latest links."""
    try:
        campaign = _campaign(run)
        manifest = _read_json(campaign / "manifest.json")
        stages = tuple(manifest.get("stages") or stages)
        subjects: list[str] = manifest.get("subjects") or []
        if subject not in subjects:
            normalized = str(Path(subject))
            matches = [entry for entry in subjects if str(Path(entry)) == normalized]
            if not matches and manifest.get("cohorts"):
                matches = [entry for entry in subjects if entry.partition("/")[2] == normalized]
                if len(matches) > 1:
                    raise _MonitorError(f"Ambiguous subject {subject!r}; choose one of: {', '.join(matches)}")
            if len(matches) != 1:
                raise _MonitorError(f"Subject {subject!r} is not in campaign {campaign}")
            subject = matches[0]
        if stage and stage not in stages:
            raise _MonitorError(f"Unknown stage {stage!r}; choose one of: {', '.join(stages)}")
        state = _read_json(campaign / "state.json")
        cells = state.get("subjects", {}).get(subject, {})
        if stage:
            selected = [stage]
        else:
            selected = [name for name in stages if cells.get(name, {}).get("status") == "running"]
            if not selected:
                admitted = [
                    name for name in stages
                    if cells.get(name, {}).get("started") is not None
                    or cells.get(name, {}).get("status") in {"ok", "failed", "cancelled"}
                    or any(path.is_file() for path in _log_paths(campaign, subject, name))
                ]
                if admitted:
                    latest = admitted[-1]
                    selected = [name for name in admitted if name in _ARMS] if latest in _ARMS else [latest]
        paths = [path for name in selected for path in _log_paths(campaign, subject, name)]
        if not paths or not any(path.is_file() for path in paths):
            target = f" at stage {stage}" if stage else ""
            raise _MonitorError(
                f"No logs yet for {subject}{target} in campaign {campaign}. Choose an admitted stage with logs."
            )
        command = ["tail", "-n", "30", "-F", "--", *(str(path.resolve()) for path in paths)]
        try:
            return subprocess.call(command)
        except FileNotFoundError as exc:
            raise _MonitorError("Cannot follow logs: GNU tail is not available on PATH") from exc
    except KeyboardInterrupt:
        return 0
    except _MonitorError as exc:
        print(f"experiment: {exc}", file=sys.stderr)
        return 1
