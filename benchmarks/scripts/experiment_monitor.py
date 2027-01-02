"""Read-only status, watch, and pinned logs for local and combined campaigns."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import time
import threading
from typing import Any, NamedTuple
from unicodedata import combining, east_asian_width


_SUCCESS = frozenset({"ok", "skipped"})
_ACTIVE_CAMPAIGN = frozenset({"running", "draining", "interrupting"})
_CAMPAIGN_TERMINAL = frozenset({"completed", "failed", "interrupted"})
_TERMINAL_PHASES = frozenset({"finished", "failed", "interrupted", "timed-out"})
_STATUS_ORDER = ("running", "queued", "blocked", "ok", "failed", "skipped", "cancelled", "missing", "unknown")
_ARMS = frozenset({"post-patch-no-llm", "post-patch-llm", "gpe-no-llm", "gpe-llm"})
_LABELS = {
    "taosc-init": "INIT",
    "br-gen-con": "GEN",
    "binradar-select-patch": "SELECT",
    "post-patch-single": "MUT",
    "post-patch-plan": "PLAN",
    "post-patch-no-llm": "NO-LLM",
    "post-patch-llm": "LLM",
    "post-patch-paired": "PAIRED",
    "gpe-prepare": "PREPARE",
    "gpe-no-llm": "GPE-NL",
    "gpe-llm": "GPE-LLM",
    "gpe-paired": "GPE-PR",
    "gpe-verify": "VERIFY",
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
    if not isinstance(phase, str):
        return None
    if isinstance(status, str) and (status in _TERMINAL_PHASES or phase in _TERMINAL_PHASES):
        return None
    if phase.lower() in {"done", *_TERMINAL_PHASES}:
        return None
    if phase.lower() in {"wait_llm", "llm", "no_llm", "prepare", "warm", "reconcile"}:
        return phase.upper()
    if not isinstance(status, str):
        return None
    mode, sep, operation = phase.partition(":")
    if sep and mode and operation:
        if stage in ("post-patch-paired", "gpe-paired") and mode in {"no-llm", "llm"}:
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
    return status if isinstance(status, str) and status else "unknown"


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


_SHORT = {"failed": "FAIL", "queued": "Q", "blocked": "·", "skipped": "-",
          "cancelled": "CANC", "missing": "MISS", "unknown": "?"}
_PREFIX = {"WAIT_LLM": "W:", "NO_LLM": "N:", "LLM": "L:"}


class _Cell(NamedTuple):
    status: str
    phase: str | None
    elapsed: float | None
    fallback: str | None
    selection: str | None
    verification: str | None = None

    def label(self, width: int = 0) -> str:
        if self.verification:
            if not width:
                return self.verification.upper()
            return {"not_rejected": "NO-RJ", "rejected": "REJ", "unavailable": "GAP"}[self.verification]
        if not width:
            value = self.phase or self.status.upper()
            if self.status in ("running", "unknown") and self.elapsed is not None:
                value += f" ({_elapsed(self.elapsed)})"
            elif self.status == "running":
                value += " (elapsed unknown)"
        elif self.status == "running":
            prefix = _PREFIX.get(self.phase or "", "")
            value = prefix + "RUN"
            if self.elapsed is not None:
                elapsed = _elapsed(self.elapsed).removeprefix("0:")
                if len(prefix + elapsed) > width:
                    hours, minutes = divmod(int(self.elapsed) // 60, 60)
                    elapsed = f"{hours}h{minutes:02}" if hours else f"{minutes}m"
                    if len(prefix + elapsed) > width:
                        elapsed = f"{hours}h"
                value = prefix + elapsed
        else:
            value = _SHORT.get(self.status, self.status.upper())
        return value + ("*" if self.fallback else "")


class _Row(NamedTuple):
    subject: str
    cells: list[_Cell]
    failures: list[str]
    active: bool
    fallback: str | None
    elapsed: int | None
    gpe: dict[str, Any] | None = None  # Saved metadata, never a scheduler verdict.


class _Snapshot(NamedTuple):
    campaign: Path | None  # A merged web view has no single campaign directory.
    stages: tuple[str, ...]
    rows: list[_Row]
    status: str
    elapsed: str
    terminal: bool
    completed: int
    failed: int
    cancelled: int

    @property
    def pending(self) -> int:
        return sum(row.gpe is None or any(cell.status != 'absent' for cell in row.cells)
                   for row in self.rows) - self.completed - self.failed - self.cancelled


def _snapshot(campaign: Path, manifest: dict[str, Any], state: dict[str, Any],
              default_stages: tuple[str, ...], fallbacks: dict[str, str | None]) -> _Snapshot:
    stages = tuple(manifest.get("stages") or default_stages)
    subjects: list[str] = manifest.get("subjects") or []
    if not subjects:
        raise _MonitorError("Campaign manifest has no subjects")
    now = time.time()
    owner_problem = _owner_dead(state)
    saved_status = str(state.get("status", "unknown"))
    terminal = saved_status in _CAMPAIGN_TERMINAL or owner_problem is not None
    all_cells = state.get("subjects", {})
    rows = []
    completed = failed = cancelled = 0
    last_finish = None
    for subject in subjects:
        cells = all_cells.get(subject, {})
        rendered = []
        failures = []
        first_start = now
        row_start = row_finish = None
        for stage in stages:
            cell = cells.get(stage, {})
            status = cell.get("status", "missing")
            if status not in _STATUS_ORDER:
                status = "unknown"
            start = cell.get("started")
            finish = cell.get("finished")
            if isinstance(start, (int, float)):
                row_start = start if row_start is None else min(row_start, start)
            if isinstance(finish, (int, float)):
                row_finish = finish if row_finish is None else max(row_finish, finish)
            elapsed = phase = fallback = None
            if status == "running":
                if isinstance(start, (int, float)):
                    first_start = min(first_start, start)
                    elapsed = max(0, now - start)
                if owner_problem:
                    status = "unknown"
                elif not terminal:
                    phase = _progress(cell, stage)
            elif (status in {"ok", "failed", "cancelled"} and isinstance(start, (int, float))
                  and isinstance(finish, (int, float))):
                elapsed = max(0, finish - start)
            if stage == "post-patch-plan" and status in {"ok", "failed"}:
                # Completed jobs have closed their stdout in this pinned run.
                if subject not in fallbacks:
                    fallbacks[subject] = _plan_fallback(campaign, subject)
                fallback = fallbacks[subject]
            if status == "failed":
                details = [f"{k}={cell[k]}" for k in ("exit", "signal") if cell.get(k) is not None]
                if cell.get("error"):
                    error = " ".join(str(cell["error"]).split())
                    details.append(error if len(error) <= 240 else error[:237] + "...")
                failures.append(f"{stage}: {'; '.join(details)}" if details else stage)
            selection = None
            if stage == "binradar-select-patch":
                if status in ("ok", "skipped") and cell.get("selection") in ("single", "erm"):
                    selection = cell["selection"]
                elif status == "skipped" and any(
                    name.startswith("post-patch-") and job.get("status") == "skipped"
                    and job.get("reason") == "selected Single; no synthesis or FINAL"
                    for name, job in cells.items()
                ):
                    # Downstream-only reruns record the decision on the skipped arm, not SELECT.
                    selection = "single"
            verdict = cell.get("verification") if stage in ("post-patch-single", "gpe-verify") and status == "ok" else None
            if verdict not in ("not_rejected", "rejected", "unavailable"):
                verdict = None
            rendered.append(_Cell(status, phase, elapsed, fallback, selection, verdict))
        statuses = {cell.status for cell in rendered}
        active = "running" in statuses
        failed += bool(failures)
        completed += statuses <= _SUCCESS
        cancelled += int("cancelled" in statuses and not failures)
        if row_finish is not None:
            last_finish = row_finish if last_finish is None else max(last_finish, row_finish)
        # Parallel arms overlap. Measure the subject's span, not the sum of its jobs.
        end = now if active and not terminal else row_finish
        duration = max(0, int(end - row_start)) if row_start is not None and end is not None else None
        row = _Row(subject, rendered, failures, active, fallbacks.get(subject), duration)
        key = (0, first_start) if active else (1 if failures else 2, 0)
        rows.append((key, row))

    overall = f"UNKNOWN — {owner_problem}" if owner_problem else saved_status.upper()
    start = state.get("created") or manifest.get("created")
    end = now
    if saved_status in _CAMPAIGN_TERMINAL:
        end = state.get("finished") or state.get("updated") or last_finish or now
    elapsed = _elapsed(float(end) - float(start)) if isinstance(start, (int, float)) else "unknown"
    return _Snapshot(campaign, stages, [row for _, row in sorted(rows, key=lambda item: item[0])],
                     overall, elapsed, terminal, completed, failed, cancelled)


def _char_width(char: str) -> int:
    return 0 if combining(char) else 1 + (east_asian_width(char) in "WF")


def _width(text: str) -> int:
    return len(text) if text.isascii() else sum(map(_char_width, text))


def _fit(text: str, width: int) -> str:
    """Pad or clip to terminal columns without wrapping wide subject names."""
    if not text.isprintable():
        text = ''.join(c if c.isprintable() else ' ' for c in text)
    if text.isascii():
        if len(text) <= width:
            return text.ljust(width)
        # The last digits distinguish many subjects with the same project prefix.
        tail = min(10, width // 3)
        return text[:width - tail - 1] + "~" + text[len(text) - tail:]
    used = 0
    for index, char in enumerate(text):
        size = _char_width(char)
        if used + size > width:
            return text[:index] + " " * (width - used)
        used += size
    return text + " " * (width - used)


def _gpe_fields(saved: dict[str, Any]) -> dict[str, Any]:
    """Display saved synthesis or independent verification metadata accurately."""
    is_final = saved.get('format') == 'gpe-verification-v1'
    frozen = saved.get('frozen_inputs') or {}
    cutoff = frozen.get('cutoff_ms')
    if 'cutoff_ms' in frozen and cutoff is None:
        cutoff = 'all'
    return {
        'Saved file': saved.get('saved_file'), 'Saved status': saved.get('synthesis_status'),
        'Workflow': saved.get('workflow'), 'Preparation status': saved.get('preparation_status'),
        'Input mode': saved.get('input_mode'), 'Budget scope': saved.get('budget_scope'),
        'Frozen source': (saved.get('frozen_inputs') or {}).get('source'),
        'Requested cut ms': cutoff,
        'Time basis': (saved.get('frozen_inputs') or {}).get('time_basis'),
        'Offered SYSTEM': (saved.get('frozen_inputs') or {}).get('offered_count'),
        'Excluded by cut': (saved.get('frozen_inputs') or {}).get('excluded_count'),
        'Frozen inputs': saved.get('frozen_inputs'), 'Frozen view': saved.get('frozen_view'),
        'Source cost': saved.get('source_cost') or (saved.get('frozen_inputs') or {}).get('source_cost'),
        'Used SYSTEM scope': saved.get('system_scope'), 'FUNCTION scope': saved.get('function_scope'),
        'Input supply': saved.get('input_supply'), 'Input scope': saved.get('input_scope'),
        'Timing': saved.get('timing'),
        'Frozen tail': {key: value for key, value in (saved.get('frozen_tail') or {}).items() if key != 'cases'} or None,
        'Collection receipt': saved.get('collection_receipt'), 'Collection status': saved.get('collection_status'),
        'Source collection': saved.get('frozen_corpus'),
        'Campaign': saved.get('campaign_id'), 'Attempt': saved.get('attempt_id'),
        'Source attempt': saved.get('source_attempt_id'), 'Arm': saved.get('arm'),
        'Verification attempt': saved.get('verification_attempt_id'),
        'Verification identity': saved.get('verification_id'), 'Corpus identity': saved.get('corpus_identity'),
        'FINAL contract': saved.get('verification_contract'), 'Required domains': saved.get('required_domains'),
        'Disabled domains': saved.get('disabled_domains'),
        'Held-out identity': saved.get('held_out_identity'),
        'Identity status': saved.get('identity_status'), 'Historical recorded verdict': saved.get('recorded_verdict'),
        'Evidence stage': saved.get('evidence_stage'), 'Pairing basis': saved.get('pairing_basis'),
        'Pairing error': saved.get('pairing_error'), 'Execution policy': saved.get('execution_policy'),
        'Schedule': saved.get('schedule'), 'Deadlines': saved.get('deadlines'),
        'Fallback': saved.get('fallback') or saved.get('observation_plan'),
        'Slot wait seconds': saved.get('llm_slot_wait_seconds'), 'Resource usage': saved.get('resource_usage'),
        'Named arms': list(saved.get('named_arms', {})) or None,
        'Publication': saved.get('publication_status'), 'Candidate role': saved.get('candidate_role'),
        'Candidate': saved.get('candidate_id'), 'Statement': saved.get('candidate_statement'),
        'Origin': saved.get('candidate_origin'), 'Origins': saved.get('candidate_origins'),
        'Checkpoint candidate': saved.get('checkpoint_candidate_id'),
        'Checkpoint statement': saved.get('checkpoint_statement'),
        'Checkpoint epoch': saved.get('checkpoint_epoch_id'),
        'Checkpoint origin': saved.get('checkpoint_candidate_origin'),
        'Artifact path (metadata only)': saved.get('artifact_path'),
        'Artifact SHA-256 (metadata only)': saved.get('artifact_sha256'),
        'Generation': saved.get('generation_id'), 'Context': saved.get('context'),
        'Epoch': saved.get('epoch_id'), 'Final epoch': saved.get('final_epoch'),
        'Last completed epoch': saved.get('last_completed_epoch'), 'Scope digest': saved.get('scope_digest'),
        'Descriptor': saved.get('descriptor'), 'Coverage': saved.get('coverage'),
        'Matched': saved.get('matched'),
        'Reconciled': saved.get('reconciled'), 'Closure': saved.get('closure'),
        'GPE summary': saved.get('gpe_summary'),
        'Checkpoint summary': saved.get('gpe_checkpoint_summary'),
        'Concrete engine': saved.get('concrete_engine'), 'Concrete status': saved.get('concrete_status'),
        'Concrete counts': saved.get('concrete_counts'), 'Mutation counts': saved.get('mutation_counts'),
        'Held-out': {key: value for key, value in (saved.get('held_out') or {}).items() if key != 'cases'} or None,
        'Budget': saved.get('budget'),
        'Cleanup gaps': saved.get('cleanup_gaps'), 'Elapsed seconds': saved.get('elapsed_seconds'),
        'Stop reason': saved.get('termination'), 'Run error': saved.get('run_error'),
        'Verified': bool(saved.get('verified', False)) if is_final else False,
        'Verification': saved.get('verification_status', 'not_run') if is_final else 'not_run',
        'BinRadar': saved.get('binradar_verification', 'not_run') if is_final else 'not_run',
        'Collection error': saved.get('collection_error'),
    }


def _saved_value(value: Any) -> str:
    if isinstance(value, str):
        return value if value.isprintable() else value.encode('unicode_escape').decode('ascii')
    return json.dumps(value, sort_keys=True) if isinstance(value, (dict, list, bool)) else str(value)


def _columns(stages: tuple[str, ...], width: int) -> tuple[list[str], int, int]:
    if not stages:
        return [], width, 0
    cell = min(10, max(5, (width - 28) // len(stages) - 1))
    name = width - len(stages) * (cell + 1)
    labels = [_LABELS.get(stage, stage) for stage in stages]
    if cell < 6:
        short = {"SELECT": "SEL", "PAIRED": "PAIR", "NO-LLM": "NO-L"}
        labels = [short.get(label, label) for label in labels]
    return labels, name, cell


def _text(frame: _Snapshot, width: int = 0) -> str:
    rows = frame.rows
    total = sum(row.gpe is None or any(cell.status != 'absent' for cell in row.cells) for row in rows)
    if not frame.stages and rows and all(row.gpe is not None for row in rows):
        final = any(item.get('evidence_stage') == 'final' or item.get('format') == 'gpe-verification-v1'
                    for row in rows for arm in (row.gpe.get('named_arms') or {'gpe': row.gpe}).values()
                    for item in arm.get('evidence_rows', [arm]))
        lines = [f'Saved directory: {frame.campaign}',
                 'Saved GPE independent FINAL verification' if final else
                 'Saved GPE synthesis · unverified · not_run · not FINAL; independent FINAL separate',
                 'Diagnostic metadata only; no scheduler lifecycle or success inferred.']
        for row in rows:
            lines.append(f'GPE: {row.subject}')
            lines.extend(f'  {key}: {_saved_value(value)}' for key, value in _gpe_fields(row.gpe).items()
                         if value is not None)
            lines.extend(_gpe_lines(row))
        return '\n'.join(lines)
    lines = [
        f"Campaign: {frame.campaign}",
        f"Status: {frame.status} | Elapsed: {frame.elapsed}",
        f"Subjects: completed {frame.completed}/{total} | failed {frame.failed}/{total}"
        f" | cancelled {frame.cancelled}/{total} | pending {frame.pending}/{total}",
        "Stages:",
    ]
    for index, stage in enumerate(frame.stages):
        counts = dict.fromkeys(_STATUS_ORDER, 0)
        phases: dict[str, int] = {}
        for row in rows:
            cell = row.cells[index]
            counts[cell.status] += 1
            if cell.phase:
                key = cell.phase.lower()
                phases[key] = phases.get(key, 0) + 1
        parts = []
        for status, count in counts.items():
            if count:
                part = f"{status}={count}"
                if status == "running" and phases:
                    detail = ", ".join(f"{p}={n}" for p, n in sorted(phases.items()))
                    part += f" ({detail})"
                parts.append(part)
        lines.append(f"  {stage}: {', '.join(parts)}")
    labels, name_width, cell_width = _columns(frame.stages, width)
    compact = name_width >= 10
    if not compact:
        labels = [_LABELS.get(stage, stage) for stage in frame.stages]
        cell_width = 0
    table = [["Subject", *labels], *([r.subject, *(c.label(cell_width) for c in r.cells)] for r in rows)]
    if compact:
        widths = [name_width] + [cell_width] * len(labels)
    else:
        widths = [max(_width(row[col]) for row in table) for col in range(len(labels) + 1)]
    gap = " " if compact else "  "
    lines.append("")
    for index, row in enumerate(table):
        lines.append(gap.join(_fit(value, size) for value, size in zip(row, widths)).rstrip())
        if index == 0:
            lines.append(gap.join("-" * w for w in widths))
    if any(r.fallback for r in rows):
        lines.append("K0 FALLBACK (*):")
        lines.extend(f"  {r.subject}: {r.fallback}" for r in rows if r.fallback)
    if frame.failed:
        lines.append("Failures:")
        lines.extend(f"  {r.subject} | {failure}" for r in rows for failure in r.failures)
    for row in rows:
        lines.extend(_gpe_lines(row))
    return "\n".join(lines)


def _gpe_lines(row):
    if row.gpe and row.gpe.get('input_mode') == 'collection':
        yield f'Collection {row.subject}: stage status only; no synthesis or FINAL'
        yield from (f'  {key}: {_saved_value(value)}' for key, value in _gpe_fields(row.gpe).items()
                    if value is not None)
    if row.gpe and row.gpe.get('preparation_status'):
        yield f'GPE {row.subject} / preparation: {row.gpe["preparation_status"]}'
    for name, arm in (row.gpe or {}).get('named_arms', {}).items():
        for evidence in arm.get('evidence_rows', [arm]):
            yield f'GPE {row.subject} / {name} / {evidence.get("evidence_stage", "saved")}:'
            yield from (f'  {key}: {_saved_value(value)}' for key, value in _gpe_fields(evidence).items()
                        if value is not None)
    if row.gpe and row.gpe.get('collection_error'):
        yield f'GPE {row.subject}: {row.gpe["collection_error"]}'


class Monitor:
    """Read one pinned campaign; saved evidence is projected by a bounded worker cache."""

    def __init__(self, campaign: Path, stages: tuple[str, ...], *, relocation=None, cache=None):
        self.campaign = campaign
        self.relocation = relocation
        self.saved_file = None
        if not (campaign / 'manifest.json').exists():
            self.saved_file = next(
                (name for name in ('attempt.json', 'summary.json', 'gpe-final.json', 'paired-result.json', 'result.json', 'candidate.json')
                 if (campaign / name).exists()),
                None,
            )
        if self.saved_file:
            self.manifest = {'subjects': [campaign.name], 'stages': [], 'workdir': str(campaign)}
            self.stages = ()
        else:
            self.manifest = _read_json(campaign / "manifest.json")
            self.stages = tuple(self.manifest.get("stages") or stages)
        self.fallbacks: dict[str, str | None] = {}
        self._state_lock = threading.Lock()
        self._manifest_stamp = None
        self._state_stamp = None
        self._state_value = None
        if cache is None:
            from functools import partial
            from experiment_patch_cache import PatchCache
            from experiment_patch_data import read_stage
            cache = PatchCache(partial(read_stage, relocation=relocation))
            self._owns_cache = True
        else:
            self._owns_cache = False
        self.cache = cache

    @staticmethod
    def _stage_version(stage, jobs):
        fields = ('status', 'attempt_id', 'attempt_receipt', 'attempt_receipt_sha256',
                  'verification_summary', 'verification_summary_sha256',
                  'collection_receipt', 'collection_receipt_sha256')
        selected = [(stage, jobs.get(stage, {}))]
        if stage == 'gpe-verify' and not selected[0][1].get('attempt_receipt'):
            attempt = selected[0][1].get('attempt_id')
            selected.extend((name, job) for name, job in jobs.items()
                            if name != stage and name.startswith('gpe-') and attempt
                            and job.get('attempt_id') == attempt and job.get('attempt_receipt'))
        return tuple((name, tuple(job.get(field) for field in fields)) for name, job in selected)

    def _manifest(self):
        if self.saved_file:
            return self.manifest
        from experiment_patch_cache import _stamp
        path = self.campaign / 'manifest.json'
        with self._state_lock:
            stamp = _stamp(path)
            if self._manifest_stamp is None or stamp != self._manifest_stamp:
                self.manifest = _read_json(path)
                self._manifest_stamp = stamp
            return self.manifest

    def _state(self):
        from experiment_patch_cache import _stamp
        path = self.campaign / 'state.json'
        with self._state_lock:
            stamp = _stamp(path)
            if self._state_value is None or stamp != self._state_stamp:
                self._state_value = _read_json(path)
                self._state_stamp = stamp
            return self._state_value

    def _saved_stage(self, subject, stage, jobs, detail='', probes=None):
        return self.cache.lookup((self.campaign, subject, stage, detail),
                                 priority=bool(detail), version=self._stage_version(stage, jobs),
                                 probes=probes)

    def _saved_detail(self, subject, stage, detail):
        if self.saved_file:
            return self.cache.lookup((self.campaign, self.saved_file, 'saved-gpe', detail), priority=True)
        jobs = self._state().get('subjects', {}).get(subject, {})
        return self._saved_stage(subject, stage, jobs, detail)

    def close(self):
        if self._owns_cache:
            self.cache.close()

    def wait_snapshot(self, subjects=None):
        """Await one output frame, not a permanently resident campaign cache."""
        frame = self.snapshot(subjects)
        pending = [row.subject for row in frame.rows if (row.gpe or {}).get('loading')]
        resolved = {}
        while pending:
            self.cache.wait_for_change(0.1)
            update = self.snapshot(pending)
            pending = []
            for row in update.rows:
                if (row.gpe or {}).get('loading'):
                    pending.append(row.subject)
                else:
                    resolved[row.subject] = row.gpe
        return frame._replace(rows=[row._replace(gpe=resolved[row.subject]) if row.subject in resolved else row
                                    for row in frame.rows])

    def snapshot(self, subjects: list[str] | None = None, *, include_evidence: bool = True) -> _Snapshot:
        if self.saved_file:
            saved = self.cache.lookup((self.campaign, self.saved_file, 'saved-gpe', ''))
            if saved is None:
                saved = {'mode': 'gpe', 'loading': True, 'synthesis_status': 'loading'}
            elif 'error' in saved:
                saved = {'mode': 'gpe', 'collection_error': saved['error'], 'verified': False}
            row = _Row(self.campaign.name, [], [], False, None, None, saved)
            # A saved coordinator status is not a scheduler job or campaign exit.
            return _Snapshot(self.campaign, (), [row], 'SAVED GPE', 'unknown', True, 0, 0, 0)
        state = self._state()
        current_manifest = self._manifest()
        manifest = current_manifest if subjects is None else {**current_manifest, 'subjects': subjects}
        frame = _snapshot(self.campaign, manifest, state, self.stages, self.fallbacks)
        if not include_evidence:
            return frame
        if current_manifest.get('collect_only'):
            rows = []
            for row in frame.rows:
                jobs = state.get('subjects', {}).get(row.subject, {})
                data = self._saved_stage(row.subject, 'br-gen-con', jobs)
                saved = {'mode': 'collection', 'workflow': 'gpe-collection',
                         'input_mode': 'collection', 'evidence_stage': 'collection',
                         'collection_status': jobs.get('br-gen-con', {}).get('status', 'missing'),
                         'candidate_role': 'none', 'verified': False, 'final_observed': False,
                         'verification_status': 'not_run', 'matched': False,
                         'loading': data is None}
                if data is not None:
                    if 'error' in data:
                        saved['collection_error'] = data['error']
                    else:
                        saved.update(data)
                rows.append(row._replace(gpe=saved))
            return frame._replace(rows=rows)
        if not any(stage.startswith('gpe-') for stage in self.stages):
            return frame
        rows = []
        probes = {}
        for row in frame.rows:
            jobs = state.get('subjects', {}).get(row.subject, {})
            selected = [(stage, cell) for stage, cell in zip(self.stages, row.cells)
                        if stage in ('gpe-no-llm', 'gpe-llm', 'gpe-paired', 'gpe-verify')
                        and (cell.status in ('ok', 'failed', 'cancelled')
                            or cell.status == 'running' and (jobs.get(stage, {}).get('attempt_receipt')
                                                            or jobs.get(stage, {}).get('verification_summary')))]
            pinned = [(stage, jobs.get(stage, {})) for stage, _ in selected if jobs.get(stage, {}).get('attempt_id')]
            if len({job['attempt_id'] for _, job in pinned}) > 1:
                focus = max(pinned, key=lambda item: (item[1].get('started') or 0, self.stages.index(item[0])))[1]['attempt_id']
                selected = [(stage, cell) for stage, cell in selected if jobs.get(stage, {}).get('attempt_id') == focus]
            if any(stage == 'gpe-verify' for stage, _ in selected):
                selected = [(stage, cell) for stage, cell in selected if stage == 'gpe-verify']
            arms = {}
            errors = []
            loading = False
            for stage, cell in selected:
                data = self._saved_stage(row.subject, stage, jobs, probes=probes)
                if data is None:
                    loading = True
                elif 'error' in data:
                    error = f'{stage}: {data["error"]}'
                    errors.append(error)
                    names = ('no-llm',) if stage == 'gpe-no-llm' else ('llm',) if stage == 'gpe-llm' else ('gpe',)
                    frozen_summary = (current_manifest.get('frozen_inputs') or {}).get(row.subject)
                    extra = ({'input_mode': 'frozen', 'frozen_inputs': frozen_summary}
                             if isinstance(frozen_summary, dict)
                             else ({'input_mode': current_manifest['input_mode']}
                                   if current_manifest.get('input_mode') == 'frozen' else {}))
                    arms.update({name: {'mode': 'gpe', 'collection_error': error,
                        'source_stage': stage, 'scheduler_status': cell.status,
                        'verified': False, 'coverage': 'unavailable', **extra} for name in names})
                else:
                    arms.update({name: {**arm, 'source_stage': stage, 'scheduler_status': cell.status}
                                 for name, arm in data.get('arms', {}).items()})
            statuses = [cell.status for stage, cell in zip(self.stages, row.cells) if stage.startswith('gpe-')]
            order = ('failed', 'cancelled', 'running', 'queued', 'blocked', 'missing', 'unknown', 'ok', 'skipped')
            status = next((value for value in order if value in statuses), 'missing')
            if any(item.get('lifecycle') == 'failed' or item.get('synthesis_status') in
                   ('error', 'infrastructure_error', 'failed')
                   for arm in arms.values() for item in arm.get('evidence_rows', [arm])):
                status = 'failed'
            preparing = not arms and not selected and 'gpe-prepare' in jobs
            rows.append(row._replace(gpe={'mode': 'gpe', 'named_arms': arms,
                'preparation_status': jobs['gpe-prepare'].get('status') if preparing else None,
                'workflow': 'gpe-preparation' if preparing else 'gpe-campaign',
                'evidence_stage': 'preparation' if preparing else None,
                'source_stage': 'gpe-prepare' if preparing else None,
                'synthesis_status': status, 'scheduler_status': status,
                'collection_error': '; '.join(errors) or None, 'loading': loading,
                'matched': bool(arms) and all(arm.get('matched') for arm in arms.values())}))
        return frame._replace(rows=rows)


def display(run: str, stages: tuple[str, ...], *, watch: bool = False) -> int:
    """Print once or follow one resolved campaign, never a moving latest link."""
    monitor = None
    try:
        monitor = Monitor(_campaign(run), stages)
        snapshot = monitor.wait_snapshot

        tty = sys.stdout.isatty()
        if watch and tty and sys.stdin.isatty() and os.environ.get("TERM") not in (None, "", "dumb"):
            from experiment_watch import interactive
            return interactive(monitor.snapshot)
        while True:
            frame = snapshot()
            print(_text(frame, shutil.get_terminal_size().columns if tty else 0), flush=True)
            if not watch or frame.terminal:
                return 0
            time.sleep(1)
            print()
    except KeyboardInterrupt:
        return 0
    except _MonitorError as exc:
        print(f"experiment: {exc}", file=sys.stderr)
        return 1
    finally:
        if monitor is not None:
            monitor.close()


def _log_paths(campaign: Path, subject: str, stage: str) -> tuple[Path, Path]:
    stdout = campaign / stage / subject.replace("/", "_")
    return stdout, stdout.with_name(stdout.name + ".err")


def log(subject: str, stage: str, run: str, stages: tuple[str, ...]) -> int:
    """Follow both stdout and stderr logs for a subject without moving latest links."""
    monitor = None
    try:
        campaign = _campaign(run)
        monitor = Monitor(campaign, stages)
        manifest, stages = monitor.manifest, monitor.stages
        if monitor.saved_file:
            raise _MonitorError('Saved GPE metadata has no campaign stage logs; use status, watch or web.')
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
    finally:
        if monitor is not None:
            monitor.close()
