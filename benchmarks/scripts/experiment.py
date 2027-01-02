#!/usr/bin/env python3
"""Subject-local benchmark pipeline scheduler."""
from __future__ import annotations

import argparse
import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime
import fcntl
from ipaddress import IPv4Address
from itertools import chain, zip_longest
import json
import math
import os
from pathlib import Path
import resource
import shlex
import signal
import sys
import time
from zoneinfo import ZoneInfo

from experiment_monitor import display, log
from gpe_campaign import (SubjectClock, _atomic, _frozen_receipt, _load_attempt, _new_attempt,
                          _record_result, _reference, _referenced, _verify as _verify_attempt)

GPE_PREPARE = "gpe-prepare"


UPSTREAM = ("taosc-init", "br-gen-con", "binradar-select-patch")
SINGLE = "post-patch-single"
PLAN = "post-patch-plan"
ARMS = ("post-patch-no-llm", "post-patch-llm")
STAGES = (*UPSTREAM, SINGLE, PLAN, *ARMS)

GPE_ARMS = ("gpe-no-llm", "gpe-llm")
GPE_PAIRED = "gpe-paired"
GPE_VERIFY = "gpe-verify"
GPE_STAGES = ("taosc-init", *GPE_ARMS, GPE_VERIFY)
GPE_PAIRED_STAGES = ("taosc-init", GPE_PAIRED, GPE_VERIFY)
ALL_FROM_STAGES = (
    *STAGES, "post-patch-synthesis", "post-patch-paired",
    *GPE_ARMS, GPE_PAIRED, GPE_PREPARE, "gpe-synthesis", GPE_VERIFY,
)
HEADER = "Seq\tHost\tStarttime\tJobRuntime\tSend\tReceive\tExitval\tSignal\tCommand\n"


def positive(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a positive integer") from None
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def positive_seconds(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("timeout must be a positive number") from None
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("timeout must be a positive number")
    return number


def relative(value: str) -> str:
    path = Path(value)
    if not value.strip() or path.is_absolute() or ".." in path.parts or path == Path("."):
        raise ValueError(f"Expected a nonempty subject-relative path: {value!r}")
    return str(path)


def link(path: Path, target: Path) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(os.path.relpath(target, path.parent))
    temporary.replace(path)


def _read_subjects(path: Path) -> list[str]:
    subjects = list(dict.fromkeys(
        relative(line.strip()) for line in path.read_text().splitlines() if line.strip()
    ))
    if not subjects:
        raise ValueError(f"{path}: contains no subjects")
    names = {subject.replace("/", "_") for subject in subjects}
    if len(names) != len(subjects) or any(f"{name}.err" in names for name in names):
        raise ValueError("Subject names collide in log filenames")
    return subjects


def _inventories(combined: bool, exp_list: Path | None) -> dict[str, list[str]]:
    # The empty scope is the launch directory. Local views never include a cohort prefix.
    if not combined:
        return {"": _read_subjects(exp_list or Path("exp.list"))}
    cohorts = ("loftix", "arvo")
    if exp_list is not None:
        subjects = _read_subjects(exp_list)
        groups: dict[str, list[str]] = {}
        for subject in subjects:
            cohort, _, name = subject.partition("/")
            if cohort not in cohorts or not name:
                raise ValueError(f"{exp_list}: expected loftix/SUBJECT or arvo/SUBJECT, got {subject!r}")
            groups.setdefault(cohort, []).append(name)
    else:
        groups = {cohort: _read_subjects(Path(cohort) / "exp.list") for cohort in cohorts}
        # Interleave initial admissions so a small job budget starts both cohorts.
        subjects = [f"{cohort}/{name}" for row in zip_longest(*groups.values())
                    for cohort, name in zip(cohorts, row) if name is not None]
    return {"": subjects, **groups}


def _reserve_runs(inventories: dict[str, list[str]], stages: tuple[str, ...]) -> dict[str, Path]:
    bases = {scope: Path(scope) / "logs/experiment-taosc-llm" for scope in inventories}
    for base in bases.values():
        base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(ZoneInfo("Asia/Seoul")).strftime("%Y-%m-%d_%H-%M-%S")
    suffix = 0
    while True:
        run_id = stamp + (f"_{suffix:02d}" if suffix else "")
        suffix += 1
        if any((base.parent / stage / name).exists() for base in bases.values()
               for stage in stages for name in (run_id, f"{run_id}.tsv")):
            continue
        reserved = {}
        try:
            for scope, base in bases.items():
                root = base / run_id
                root.mkdir()
                reserved[scope] = root
            return reserved
        except FileExistsError:
            # A standalone campaign can reserve a local ID at the same time.
            for root in reserved.values():
                root.rmdir()


class _JobLog:
    def __init__(self, view: _RunLog, name: str, stage: str, command: list[str]):
        self.seq, results, self.joblog = view.admit(stage)
        self.command = command
        flat = name.replace("/", "_")
        self.stdout = results / flat
        self.stderr = results / f"{flat}.err"
        self.progress = None
        if ((stage.startswith("post-patch-") and stage != "post-patch-plan")
                or stage in (*GPE_ARMS, GPE_PAIRED)):
            self.progress = view.root / "progress" / stage / f"{flat}.json"
            self.progress.parent.mkdir(parents=True, exist_ok=True)

    def link_to(self, local: _JobLog) -> None:
        # Follow atomic sidecar replacements, never a moving `latest` link.
        link(self.stdout, local.stdout)
        link(self.stderr, local.stderr)
        if self.progress is not None and local.progress is not None:
            link(self.progress, local.progress)

    def record(self, outcome: str) -> None:
        with self.joblog.open("a", encoding="utf-8") as stream:
            stream.write(f"{self.seq}{outcome}{shlex.join(self.command)}\n")


class _RunLog:
    """One independently readable campaign view, using paths relative to its scope."""

    def __init__(self, root: Path, subjects: list[str], source: Path | None, **manifest):
        self.root = root
        self.run_id = root.name
        inventory = root / "subjects.list"
        inventory.write_text("\n".join(subjects) + "\n")
        manifest.update(subjects=subjects, exp_list=os.path.abspath(source or inventory))
        self.manifest = manifest
        _atomic(root / "manifest.json", manifest)
        self.state: dict = dict(pid=os.getpid(), created=manifest["created"], workdir=manifest["workdir"],
                          status="running", subjects={
            subject: {stage: {"status": "blocked"} for stage in manifest["stages"]} for subject in subjects
        })
        self.events = (root / "events.jsonl").open("a", buffering=1)
        self._pending_events: list[dict] = []
        self._persist_task: asyncio.Task | None = None
        self._dirty = False
        self._manifest_dirty = False
        self.counts = {stage: 0 for stage in manifest["stages"]}
        self.failed = False
        self.save()
        link(root.parent / "latest", root)

    def save(self, **changes) -> None:
        self.state.update(updated=time.time(), **changes)
        self._dirty = True
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._persist_snapshot(self.state, self._pending_events,
                                   self.manifest if self._manifest_dirty else None)
            self._pending_events = []
            self._dirty = self._manifest_dirty = False
        else:
            if self._persist_task is None:
                self._persist_task = loop.create_task(self._persist())

    def save_manifest(self) -> None:
        self._manifest_dirty = True
        self.save()

    def _persist_snapshot(self, state: dict, events: list[dict], manifest: dict | None = None) -> None:
        if manifest is not None:
            _atomic(self.root / 'manifest.json', manifest)
        if events:
            self.events.write(''.join(json.dumps(event) + '\n' for event in events))
        temporary = self.root / "state.json.tmp"
        temporary.write_text(json.dumps(state) + "\n")
        temporary.replace(self.root / "state.json")

    async def _persist(self) -> None:
        while self._dirty:
            # Coalesce transitions produced in one scheduler turn. Only this
            # worker writes a view, so an older snapshot cannot win a race.
            await asyncio.sleep(0)
            state = copy.deepcopy(self.state)
            events, self._pending_events = self._pending_events, []
            manifest = copy.deepcopy(self.manifest) if self._manifest_dirty else None
            self._dirty = self._manifest_dirty = False
            await asyncio.to_thread(self._persist_snapshot, state, events, manifest)
        self._persist_task = None

    async def flush(self) -> None:
        while self._persist_task is not None:
            await self._persist_task

    def transition(self, subject: str, stage: str, status: str, when: float, details: dict, *, save=True) -> None:
        entry = self.state["subjects"][subject][stage]
        entry.update(status=status, **details)
        self.failed |= status == "failed"
        self._pending_events.append(dict(time=when, subject=subject, stage=stage, **entry))
        if save:
            self.save()

    def finish(self, interrupted: bool, resource_summary: dict | None = None) -> None:
        # While running, each admitted subject has its own durable receipt. Fold
        # those settings into the campaign index once, including on interruption.
        if self.manifest["workflow"] == "gpe":
            allowances = {s["subject_timeout"] for s in self.manifest.get("subject_schedules", {}).values()}
            if allowances:
                self.manifest["subject_timeout"] = next(iter(allowances)) if len(allowances) == 1 else None
            self._manifest_dirty = True
        status = "interrupted" if interrupted else "failed" if self.failed else "completed"
        finished = time.time()
        self.save(status=status, finished=finished)
        if resource_summary is not None:
            payload = self._build_resources(finished, resource_summary)
            temporary = self.root / "resources.json.tmp"
            temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            temporary.replace(self.root / "resources.json")

    def _build_resources(self, finished: float, child_ru: dict) -> dict:
        subjects = self.state.get("subjects") or {}
        completed = failed = cancelled = 0
        spans: list[float] = []
        stage_runtimes: dict[str, list[float]] = {}
        verifications: dict[str, int] = {"not_rejected": 0, "rejected": 0, "unavailable": 0, "not_run": 0}
        for cells in subjects.values():
            statuses = {c.get("status") for c in cells.values()}
            if "failed" in statuses:
                failed += 1
            elif "cancelled" in statuses:
                cancelled += 1
            elif statuses <= {"ok", "skipped"}:
                completed += 1
            starts = [c["started"] for c in cells.values() if isinstance(c.get("started"), (int, float))]
            finishes = [c["finished"] for c in cells.values() if isinstance(c.get("finished"), (int, float))]
            if starts and finishes:
                spans.append(max(0.0, max(finishes) - min(starts)))
            for sname, cell in cells.items():
                if isinstance(cell.get("started"), (int, float)) and isinstance(cell.get("finished"), (int, float)):
                    stage_runtimes.setdefault(sname, []).append(max(0.0, cell["finished"] - cell["started"]))
            vcell = cells.get(GPE_VERIFY) or cells.get(SINGLE)
            verdict = vcell.get("verification") if isinstance(vcell, dict) and vcell.get("status") == "ok" else None
            if verdict in ("not_rejected", "rejected", "unavailable"):
                verifications[verdict] += 1
            else:
                verifications["not_run"] += 1

        def quantiles(values: list[float]) -> dict | None:
            if not values:
                return None
            ordered = sorted(values)
            n = len(ordered)
            return {
                "count": n,
                "min": ordered[0],
                "median": ordered[n // 2],
                "p90": ordered[min(n - 1, int(0.9 * (n - 1)))],
                "max": ordered[-1],
                "total": sum(ordered),
            }

        created = float(self.state.get("created") or finished)
        return {
            "format": "binradar-campaign-resources-v1",
            "schema_version": 1,
            "wall_seconds": max(0.0, finished - created),
            "child_rusage": child_ru,
            "subjects": {
                "total": len(subjects),
                "completed": completed,
                "failed": failed,
                "cancelled": cancelled,
            },
            "subject_elapsed_seconds": quantiles(spans),
            "stage_wall_seconds": {k: quantiles(v) for k, v in sorted(stage_runtimes.items())},
            "verification": verifications,
        }

    def admit(self, stage: str) -> tuple[int, Path, Path]:
        directory = self.root.parent.parent / stage
        results = directory / self.run_id
        joblog = directory / f"{self.run_id}.tsv"
        if not self.counts[stage]:
            directory.mkdir(parents=True, exist_ok=True)
            results.mkdir()
            joblog.write_text(HEADER)
            link(directory / "latest", results)
            link(directory / "latest.tsv", joblog)
            link(self.root / stage, results)
            link(self.root / f"{stage}.tsv", joblog)
        self.counts[stage] += 1
        return self.counts[stage], results, joblog


class Campaign:
    def __init__(self, args: argparse.Namespace):
        self.workflow = getattr(args, "workflow", "staged")
        self.collect_only = bool(getattr(args, "collect_only", False))
        requested_collect_timeout = getattr(args, "collect_timeout", None)
        self.collect_timeout = requested_collect_timeout or 7200
        source = getattr(args, "frozen_from", None)
        self.frozen_from = relative(source) if source is not None else None
        self.freeze_at = getattr(args, "freeze_at", None)
        self.cutoff_ms = None
        if self.freeze_at is not None:
            from binradar.frozen_corpus import parse_cutoff
            self.cutoff_ms = parse_cutoff(self.freeze_at)
        self.requested_verify_frozen_tail = getattr(args, "verify_frozen_tail", None)
        self.verify_frozen_tail = bool(self.requested_verify_frozen_tail)
        if (self.collect_only or self.frozen_from is not None or self.freeze_at is not None
                or self.verify_frozen_tail or requested_collect_timeout is not None) and self.workflow != "gpe":
            raise ValueError("collection and frozen input controls require --workflow gpe")
        if requested_collect_timeout is not None and not self.collect_only:
            raise ValueError("--collect-timeout requires --collect-only")
        if self.freeze_at is not None and self.frozen_from is None and not getattr(args, 'resume_attempt', None):
            raise ValueError("--freeze-at requires --frozen-from or a saved frozen resume")
        if self.collect_only and self.frozen_from is not None:
            raise ValueError("--collect-only cannot consume --frozen-from")
        if (self.collect_only or self.frozen_from is not None) and args.paired:
            raise ValueError("collection and frozen input modes cannot be paired")
        if self.collect_only and (args.from_stage not in ("taosc-init", "br-gen-con")
                or any(getattr(args, name, None) for name in (
                    "shared_original", "prepare_only", "source_attempt", "reuse_attempt", "resume_attempt",
                    "no_llm", "fixed_only", "session_feedback", "gpe_verify", "gpe_final_cap", "held_out_input"))):
            raise ValueError("--collect-only runs only taosc-init then br-gen-con, without GPE controls")
        if self.frozen_from is not None and (args.from_stage in ("br-gen-con", GPE_PREPARE, GPE_VERIFY)
                or any(getattr(args, name, None) for name in (
                    "shared_original", "prepare_only", "reuse_attempt", "source_attempt"))):
            raise ValueError("--frozen-from conflicts with live/shared preparation or verification-only source selection")
        if self.verify_frozen_tail and (getattr(args, "no_gpe_verify", False)
                or self.frozen_from is None and not (getattr(args, "resume_attempt", None)
                                                   or getattr(args, "source_attempt", None))):
            raise ValueError("--verify-frozen-tail requires a timed frozen view and enabled FINAL")
        if self.verify_frozen_tail and self.frozen_from is not None and self.cutoff_ms is None and not getattr(args, 'resume_attempt', None):
            raise ValueError("--verify-frozen-tail requires --freeze-at")
        self.work = relative(args.workdir)
        self.patch = relative(args.patchdir if args.patchdir is not None else f"{self.work}-patch")
        self.plan = relative(args.plan if args.plan is not None else f"{self.patch}/out/observations")
        if self.workflow == "staged":
            if Path(self.patch) == Path(self.work) or Path(self.work) in Path(self.patch).parents:
                raise ValueError("patchdir must be outside workdir")
        else:
            self.gpe_dir = relative(args.patchdir if args.patchdir is not None else f"{self.work}-gpe")
            self.verify_dir = relative(args.plan if args.plan is not None else f"{self.gpe_dir}/verify")
            self.verification_base = relative(args.plan) if args.plan is not None else None
            if Path(self.gpe_dir) == Path(self.work) or Path(self.work) in Path(self.gpe_dir).parents:
                raise ValueError("gpe output directory must be outside workdir")
        inventories = _inventories(args.combined, args.exp_list)
        self.subjects = inventories[""]
        self.jobs, self.llm_jobs = args.jobs, args.llm_jobs
        self.llm_slots = args.llm_slots
        self.grace_seconds = args.graceful_timeout
        self.paired = args.paired
        self.no_gpe_verify = bool(getattr(args, "no_gpe_verify", False))
        self.requested_subject_timeout = getattr(args, "subject_timeout", None)
        if not self.collect_only and self.requested_subject_timeout is None and os.environ.get('BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT'):
            try:
                self.requested_subject_timeout = positive_seconds(os.environ['BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT'])
            except argparse.ArgumentTypeError as error:
                raise ValueError(str(error)) from error
        self.subject_timeout: float | None = self.requested_subject_timeout
        if self.workflow == "gpe" and not self.collect_only and self.subject_timeout is None:
            self.subject_timeout = 7200.0
        self.cpu_cap: float | None = getattr(args, "cpu_cap", None)
        self.memory_cap_bytes: int | None = getattr(args, "memory_cap_bytes", None)
        self.disk_cap_bytes: int | None = getattr(args, "disk_cap_bytes", None)
        self.requested_final_cap = getattr(args, "gpe_final_cap", None)
        self.final_cap = self.requested_final_cap or 1800.0
        self.shared_original = bool(getattr(args, "shared_original", False))
        self.prepare_only = bool(getattr(args, "prepare_only", False))
        self.source_attempt = getattr(args, "source_attempt", None)
        self.reuse_attempt = getattr(args, "reuse_attempt", None)
        self.resume_attempt = getattr(args, "resume_attempt", None)
        self.held_out_inputs = tuple(getattr(args, "held_out_input", ()))
        self.max_destinations = getattr(args, "max_destinations", "16")
        self.fixed_only = bool(getattr(args, "fixed_only", False))
        self.no_llm = bool(getattr(args, "no_llm", False))
        feedback = getattr(args, 'session_feedback', None)
        self.session_feedback = (feedback if feedback is not None else
            self.workflow == 'gpe' and not (self.no_llm or self.fixed_only or self.collect_only or self.prepare_only)
            and args.from_stage not in ('gpe-no-llm', GPE_VERIFY))
        if self.no_llm and self.session_feedback:
            raise ValueError("--no-llm is incompatible with --session-feedback")
        if self.no_llm and self.workflow != "gpe":
            raise ValueError("--no-llm requires --workflow gpe")
        paired_verification_only = args.from_stage == GPE_VERIFY and self.source_attempt is not None
        if self.no_llm and (self.paired and not paired_verification_only
                            or args.from_stage in ("gpe-llm", GPE_PAIRED)):
            raise ValueError("--no-llm is incompatible with LLM or paired mode")
        if self.fixed_only and (self.paired or args.from_stage == "gpe-llm"):
            raise ValueError("fixed-only diagnostic uses only the no-LLM arm, not LLM or paired mode")
        self.policy_options = {name: getattr(args, name, None) for name in (
            "case_timeout", "memory_mb", "concrete_child_timeout", "planner_timeout",
            "warm_timeout", "mount_namespace", "capture_max_bytes", "lifetime_source",
            "child_timeout", "replay_child_timeout", "replay_no_observation_limit", "qemu_rand_seed", "e9patch")}
        if self.prepare_only or args.from_stage == GPE_PREPARE:
            self.shared_original = True
        if self.prepare_only or self.fixed_only and not getattr(args, 'gpe_verify', False) and args.from_stage != GPE_VERIFY:
            self.no_gpe_verify = True
        if sum(value is not None for value in (self.source_attempt, self.reuse_attempt, self.resume_attempt)) > 1:
            raise ValueError("select only one of --source-attempt, --reuse-attempt or --resume-attempt")
        if self.source_attempt is not None and (self.workflow != "gpe" or args.from_stage != GPE_VERIFY):
            raise ValueError("--source-attempt requires --from-stage gpe-verify; use --reuse-attempt for fresh synthesis")
        if self.workflow == "gpe":
            if args.from_stage == GPE_VERIFY and not (self.source_attempt or self.resume_attempt):
                raise ValueError("gpe-verify requires --source-attempt or --resume-attempt; directories are never searched")
            self.arms = () if self.collect_only else (GPE_PAIRED,) if self.paired else GPE_ARMS
            self.stages = UPSTREAM[:2] if self.collect_only else ("taosc-init", GPE_PREPARE, *self.arms, GPE_VERIFY)
            valid_from = self.stages if self.collect_only else (*self.stages, "gpe-synthesis")
        else:
            self.arms = ("post-patch-paired",) if self.paired else ARMS
            self.stages = (*UPSTREAM, SINGLE, PLAN, *self.arms)
            valid_from = (*self.stages, "post-patch-synthesis")
        self.from_stage = args.from_stage
        if self.from_stage not in valid_from:
            raise ValueError(
                f"{self.from_stage} is incompatible with {self.workflow} "
                f"{'paired' if self.paired else 'independent'} mode"
            )
        if self.verify_frozen_tail and self.no_gpe_verify:
            raise ValueError("--verify-frozen-tail requires enabled FINAL")
        # Resolve names per subject, never relative to a campaign log or cohort.
        # Only inexpensive existence/shape checks belong on the dispatch thread.
        for subject in self.subjects:
            work = Path(subject) / self.work
            if self.frozen_from is not None:
                source_work = (Path(subject) / self.frozen_from).resolve()
                for output in (work.resolve(), (Path(subject) / self.gpe_dir).resolve(),
                               (Path(subject) / self.verification_base).resolve() if self.verification_base else None):
                    if output is not None and (output == source_work or output.is_relative_to(source_work)
                                               or source_work.is_relative_to(output)):
                        raise ValueError("frozen consumer output overlaps source evidence; use a fresh workdir")
        self.llm_slot_dir = (args.llm_slot_dir or Path(f"/tmp/binradar-llm-slots-{os.getuid()}")).resolve()
        roots = _reserve_runs(inventories, self.stages)
        manifest: dict = dict(
            schema_version=1, workflow=self.workflow, created=time.time(),
            from_stage=self.from_stage, workdir=self.work,
            patchdir=self.gpe_dir if self.workflow == "gpe" else self.patch,
            plan=self.verification_base if self.workflow == "gpe" else self.plan,
            jobs=self.jobs, llm_jobs=self.llm_jobs, llm_slots=self.llm_slots,
            mode="paired" if self.paired else "independent", stages=self.stages,
            llm_slot_dir=str(self.llm_slot_dir),
            no_llm=self.no_llm, fixed_only=self.fixed_only, prepare_only=self.prepare_only,
            shared_original=self.shared_original, max_destinations=self.max_destinations,
        )
        manifest.update(collect_only=self.collect_only, input_mode="collection" if self.collect_only else
                        "frozen" if self.frozen_from is not None else "live",
                        frozen_from=self.frozen_from, cutoff_ms=self.cutoff_ms,
                        verify_frozen_tail=self.verify_frozen_tail)
        if self.collect_only:
            manifest["collect_timeout"] = self.collect_timeout
        if self.subject_timeout is not None:
            manifest["budget_scope"] = "frozen-consumer" if self.frozen_from is not None else "subject-end-to-end"
            manifest["subject_timeout"] = self.subject_timeout
        if self.workflow == "gpe" and not self.collect_only:
            manifest.update(attempt_format="gpe-campaign-attempt-v1", shared_original=self.shared_original,
                            job_accounting={
                                'ordinary_foreground_stage_slots': self.jobs,
                                'admitted_subject_limit': self.jobs,
                                'shared_preparation_owner_limit': self.jobs,
                                'shared_preparation_owners': 'one-per-admitted-subject-not-an-additional-foreground-slot'},
                            prepare_only=self.prepare_only, source_attempt=self.source_attempt,
                            reuse_attempt=self.reuse_attempt, resume_attempt=self.resume_attempt,
                            verification_reservation={
                                "fraction": (SubjectClock.FROZEN_FINAL_FRACTION if self.frozen_from is not None
                                             else SubjectClock.LIVE_FINAL_FRACTION),
                                "cap_seconds": self.final_cap, "enabled": not self.no_gpe_verify},
                            requested_execution_policy={key: value for key, value in self.policy_options.items()
                                                        if value is not None},
                            max_destinations=self.max_destinations, fixed_only=self.fixed_only,
                            no_llm=self.no_llm,
                            session_feedback=self.session_feedback)
        manifest["resource_cap_enforcement"] = {
            "cpu": "declared-only", "memory_bytes": "declared-only", "disk_bytes": "declared-only",
            "subject_timeout": "process-group-watchdog" if self.subject_timeout else "not-configured",
            "case_limits": "per-execution-policy" if self.workflow == "gpe" else "legacy"}
        if any(v is not None for v in (self.cpu_cap, self.memory_cap_bytes, self.disk_cap_bytes)):
            manifest["resource_caps"] = {
                "scope": "campaign",
                "cpu": self.cpu_cap,
                "memory_bytes": self.memory_cap_bytes,
                "disk_bytes": self.disk_cap_bytes,
            }
        self.cohorts: dict[str, _RunLog] = {}
        source = args.exp_list
        if args.combined:
            for scope, names in inventories.items():
                if scope:
                    local = None if source else Path(scope) / "exp.list"
                    self.cohorts[scope] = _RunLog(roots[scope], names, local, cohort=scope, **manifest)
            manifest["cohorts"] = list(self.cohorts)
        else:
            source = source or Path("exp.list")
        self.output = _RunLog(roots[""], self.subjects, source, **manifest)
        self._batch_transitions = False
        self.ready: deque[tuple[str, str]] = deque()
        self.active: dict[asyncio.Task, tuple[str, str]] = {}
        self.processes: set[asyncio.subprocess.Process] = set()
        self.subject_deadlines: dict[str, float] = {}
        self.clocks: dict[str, SubjectClock] = {}
        self.attempts: dict[str, Path] = {}
        self.attempt_locks: dict[str, object] = {}
        self.collection_locks: dict[str, object] = {}
        self.collection_supervisors: dict[str, object] = {}
        self.collection_cleanup: dict[str, dict] = {}
        self.collection_settings: dict[str, dict] = {}
        self.collection_consumer_settings: dict[str, dict[str, str]] = {}
        self.collection_policy_paths: dict[str, Path] = {}
        self.collection_evidence: dict[str, dict] = {}
        self.collection_executor = ThreadPoolExecutor(max_workers=self.jobs, thread_name_prefix='collection') if self.collect_only else None
        self.collection_limits: dict[str, int] = {}
        self.collection_started: dict[str, float] = {}
        self.collection_settled: set[str] = set()
        self.frozen_views: dict[str, Path] = {}
        self.frozen_summaries: dict[str, dict] = {}
        self.frozen_pending: dict[str, tuple[str, ...]] = {}
        self.fanout_wakeup: asyncio.Future | None = None
        self.preparations: dict[str, Path] = {}
        self.preparation_tasks: dict[str, asyncio.Task] = {}
        self.dispatch: dict[str, dict] = {}
        self.verification_outputs: dict[str, Path] = {}
        self.admitted_subjects: set[str] = set()
        self.completed_resumes: set[str] = set()
        self.attempt_errors: dict[str, str] = {}
        self.stop_signal: int | None = None
        self.force_kill = False
        self._escalate_task: asyncio.Task | None = None
        self._rusage_start = resource.getrusage(resource.RUSAGE_CHILDREN)

    def _named_attempt(self, subject: str, name: str) -> Path:
        path = Path(name)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("attempt must be an ID or subject-relative receipt path")
        return (Path(subject) / (path if path.suffix == ".json" else Path(self.gpe_dir) / "attempts" / path / "attempt.json")).resolve(strict=True)

    def _ensure_attempt(self, subject: str) -> None:
        if subject in self.attempt_errors:
            raise ValueError(self.attempt_errors[subject])
        if subject in self.attempts or self.workflow != "gpe":
            return
        source_name = self.source_attempt or self.reuse_attempt or self.resume_attempt
        source = self._named_attempt(subject, source_name) if source_name else None
        previous = _load_attempt(source) if source else None
        if previous and previous.get('input_mode') == 'frozen':
            if self.shared_original or self.prepare_only or self.reuse_attempt or self.paired:
                raise ValueError('frozen attempt cannot use live/shared or paired preparation')
            if previous.get('frozen_view'):
                view_path, frozen = _frozen_receipt(previous, source.parent)
                saved_source = (view_path.parent / frozen['source']).resolve()
                saved_cutoff = previous['frozen_inputs']['cutoff_ms']
                prior = previous.get('dispatch', {})
                # Older verify-only attempts saved null CLI defaults instead of
                # the inherited cut. Only that absent declaration is recoverable.
                inherited = (prior.get('from_stage') == GPE_VERIFY and prior.get('frozen_from') is None
                             and prior.get('cutoff_ms') is None)
                if (self.resume_attempt and not inherited and not isinstance(prior.get('frozen_from'), str)
                        or prior.get('frozen_from') is not None
                        and (Path(subject) / prior['frozen_from']).resolve() != saved_source
                        or not inherited and 'cutoff_ms' in prior and prior['cutoff_ms'] != saved_cutoff):
                    raise ValueError('saved frozen dispatch differs from its committed view')
                tail = previous.get('verify_frozen_tail', False)
                if self.source_attempt and self.requested_verify_frozen_tail is not None:
                    tail = self.requested_verify_frozen_tail
                if self.source_attempt or inherited:
                    self.dispatch[subject].update(frozen_from=os.path.relpath(saved_source, Path(subject).resolve()),
                                                 cutoff_ms=saved_cutoff, verify_frozen_tail=tail)
                elif prior.get('verify_frozen_tail', False) != tail:
                    raise ValueError('saved frozen dispatch differs from its committed tail policy')
            elif self.resume_attempt and self.from_stage != GPE_VERIFY:
                pending = previous.get('dispatch', {})
                if not isinstance(pending.get('frozen_from'), str):
                    raise ValueError('pending frozen attempt has no saved source request')
                saved_source = (Path(subject) / pending['frozen_from']).resolve()
                saved_cutoff = pending.get('cutoff_ms')
            else:
                raise ValueError('verification requires a committed frozen view')
            if self.frozen_from is not None and (Path(subject) / self.frozen_from).resolve() != saved_source:
                raise ValueError('named resume cannot change frozen source')
            if self.freeze_at is not None and self.cutoff_ms != saved_cutoff:
                raise ValueError('named resume cannot change frozen cutoff')
            if self.verify_frozen_tail and saved_cutoff is None:
                raise ValueError('--verify-frozen-tail requires a timed frozen view')
            if (self.resume_attempt and self.requested_verify_frozen_tail is not None
                    and self.requested_verify_frozen_tail != previous.get('verify_frozen_tail', False)):
                raise ValueError('named resume cannot change frozen tail policy; use a fresh verification attempt')
        elif previous and (self.frozen_from is not None or self.freeze_at is not None or self.verify_frozen_tail):
            raise ValueError('named attempt does not contain frozen input evidence')
        requested_arms = (("no-llm",) if self.from_stage == "gpe-no-llm" or self.fixed_only or self.no_llm else ("llm",)
                          if self.from_stage == "gpe-llm" else ("no-llm", "llm"))
        if self.source_attempt and previous and not (self.no_llm or self.fixed_only):
            requested_arms = tuple(previous["arms"])
        if self.resume_attempt:
            receipt_path = source
            requested = previous["schedule"]["requested"]
            clock = SubjectClock(self.requested_subject_timeout or requested["subject_timeout"],
                                 verify=False if self.no_gpe_verify else requested["verification_enabled"],
                                 final_cap=self.requested_final_cap or requested["final_cap"], saved=previous["schedule"],
                                 extend_budget=self.requested_subject_timeout is not None)
            if previous["mode"] != ("paired" if self.paired else "independent"):
                raise ValueError("named resume cannot change attempt mode")
            if any(value is not None for value in self.policy_options.values()):
                raise ValueError("named resume uses its saved execution policy")
            data = previous
        else:
            clock = SubjectClock(self.subject_timeout, verify=not self.no_gpe_verify, final_cap=self.final_cap,
                                 frozen=self.dispatch[subject].get('frozen_from') is not None)
            from binradar.gpe_policy import resolve_execution_policy
            receipt_path = (Path(subject) / self.gpe_dir / "attempts" / self.output.run_id / "attempt.json").resolve()
            source_work = ((view_path.parent / frozen['source']).resolve() if previous and previous.get('input_mode') == 'frozen'
                           else Path(subject) / (self.frozen_from or self.work))
            if receipt_path.parent.is_relative_to(source_work.resolve()) or source is not None and receipt_path.parent.is_relative_to(source.parent):
                raise ValueError("fresh attempt output overlaps immutable source evidence")
            policy_source = (source_work if (source_work / "config.env").is_file() else
                             Path(subject) if (Path(subject) / "config.env").is_file() else source_work)
            if self.source_attempt or self.reuse_attempt:
                policy = {**previous["execution_policy"], **{key: dict(previous["execution_policy"][key])
                          for key in ("requested", "effective", "origins")}}
                if any(value is not None for value in self.policy_options.values()):
                    overrides = resolve_execution_policy(None, options=self.policy_options, environ={})
                    for field, value in self.policy_options.items():
                        if value is not None:
                            for key in ("requested", "effective", "origins"):
                                policy[key][field] = overrides[key][field]
            elif self.frozen_from is not None:
                if not (source_work / 'out/br-gen-con').is_dir():
                    raise ValueError(f'missing frozen concrete source: {source_work / "out/br-gen-con"}')
                from binradar.gpe_policy import resolve_frozen_policy
                policy = resolve_frozen_policy(source_work, self.policy_options)
            else:
                policy = resolve_execution_policy(policy_source, options=self.policy_options)
            if self.reuse_attempt:
                from binradar.gpe_policy import execution_identity
                reference = previous.get('preparation')
                if reference is None:
                    raise ValueError('named source attempt has no shared preparation')
                preparation = _referenced(reference, source.parent)
                prepared = json.loads(preparation.read_bytes())
                if prepared.get('format') != 'gpe-shared-preparation-v2':
                    raise ValueError('--reuse-attempt requires gpe-shared-preparation-v2; create a fresh preparation')
                requested_identity = execution_identity(policy)
                if (requested_identity != execution_identity(previous['execution_policy']) or
                        requested_identity != execution_identity(prepared['execution_policy'])):
                    raise ValueError('shared preparation execution semantics differ; create a fresh preparation instead of --reuse-attempt')
            data = _new_attempt(receipt_path, attempt_id=self.output.run_id,
                                mode="paired" if self.paired else "independent", requested_arms=requested_arms,
                                policy=policy, schedule=clock.snapshot(), source=source,
                                reuse_publications=bool(self.source_attempt))
        lock = (receipt_path.parent / "campaign.lock").open("a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock.close()
            raise ValueError("named attempt already has an active campaign writer") from None
        self.attempt_locks[subject] = lock
        if self.resume_attempt and clock.requested != previous['schedule']['requested']:
            if previous.get('status') == 'completed':
                raise ValueError('completed named attempt cannot extend its subject budget')
            data['schedule'] = clock.snapshot()
            _atomic(receipt_path, data)
        self.attempts[subject], self.clocks[subject] = receipt_path, clock
        if data.get('frozen_view'):
            self.frozen_views[subject] = _referenced(data['frozen_view'], receipt_path.parent)
            self.frozen_summaries[subject] = data['frozen_inputs']
        elif self.frozen_from is not None:
            data.update(input_mode='frozen', verify_frozen_tail=self.verify_frozen_tail)
        if not self.resume_attempt and data.get('input_mode') == 'frozen':
            data['verify_frozen_tail'] = self.dispatch[subject].get('verify_frozen_tail', False)
        if not self.resume_attempt:
            data["dispatch"] = self.dispatch[subject]
            if self.reuse_attempt:
                self.preparations[subject] = preparation
                data['preparation'] = {**reference, 'path': os.path.relpath(preparation, receipt_path.parent)}
            if self.held_out_inputs and clock.requested['verification_enabled']:
                # Resolve once per attempt. A changed or missing control is a
                # verification gap, not a reason to suppress synthesis.
                controls = []
                for requested in self.held_out_inputs:
                    path = Path(subject) / requested
                    try:
                        controls.append(_reference(path, receipt_path.parent))
                    except OSError as error:
                        controls.append({'path': os.path.relpath(path, receipt_path.parent), 'error': str(error)})
                data['held_out'] = controls
            _atomic(receipt_path, data)
        for view, name in self._views(subject):
            manifest = view.manifest
            manifest.setdefault("execution_policies", {})[name] = data["execution_policy"]
            manifest.setdefault("subject_schedules", {})[name] = clock.requested
            manifest.setdefault('requested_arms', {})[name] = list(data['arms'])
            manifest.setdefault('subject_dispatch', {})[name] = dict(self.dispatch[subject])
            if data.get('input_mode') == 'frozen':
                manifest.update(input_mode='frozen', budget_scope='frozen-consumer')
            if subject in self.frozen_summaries:
                summary = self.frozen_summaries[subject]
                manifest.setdefault('frozen_inputs', {})[name] = summary
                cutoffs = {entry.get('cutoff_ms') for entry in manifest['frozen_inputs'].values()}
                tails = {bool(entry.get('verify_frozen_tail', False))
                         for entry in manifest.get('subject_dispatch', {}).values()}
                manifest.update(input_mode='frozen', budget_scope='frozen-consumer',
                                cutoff_ms=next(iter(cutoffs)) if len(cutoffs) == 1 else None,
                                verify_frozen_tail=next(iter(tails)) if len(tails) == 1 else None)
            if self.resume_attempt or self.source_attempt:
                manifest["verification_reservation"] = {"fraction": clock.requested["final_fraction"],
                    "cap_seconds": clock.requested["final_cap"], "enabled": clock.requested["verification_enabled"]}
            view.save_manifest()
        policy_path = receipt_path.parent / "execution-policy.json"
        if policy_path.exists():
            if json.loads(policy_path.read_bytes()) != data["execution_policy"]:
                raise ValueError("saved attempt execution policy changed")
        else:
            _atomic(policy_path, data["execution_policy"])
        if self.resume_attempt and data.get("status") == "completed":
            self.completed_resumes.add(subject)
        if self.resume_attempt and "preparation" in data:
            self.preparations[subject] = _referenced(data["preparation"], receipt_path.parent)
        verification_root = ((Path(subject) / self.verification_base).resolve() / receipt_path.parent.name
                             if self.verification_base else receipt_path.parent / "verification")
        input_root = (saved_source if data.get('input_mode') == 'frozen' and previous else
                      (Path(subject) / (self.frozen_from or self.work)).resolve())
        input_roots = [input_root]
        if data.get('input_mode') == 'frozen':
            input_roots.append((view_path.parent / frozen['concrete_run']).resolve()
                               if previous and previous.get('frozen_view') else
                               (input_root / 'out/br-gen-con').resolve())
        if (any(verification_root.is_relative_to(root) or root.is_relative_to(verification_root)
                for root in input_roots)
                or source is not None and not self.resume_attempt and verification_root.is_relative_to(source.parent)):
            raise ValueError("verification output overlaps immutable source evidence")
        self.verification_outputs[subject] = verification_root / (self.output.run_id + "-" + str(time.time_ns()))

    def _save_attempt(self, subject: str, **changes) -> None:
        path = self.attempts.get(subject)
        if path is not None and subject not in self.completed_resumes:
            data = _load_attempt(path)
            data.update(changes, schedule=self.clocks[subject].snapshot())
            _atomic(path, data)

    def _attach_verification(self, subject: str, summary_path: Path, record: dict | None = None) -> None:
        record = json.loads(summary_path.read_bytes()) if record is None else record
        receipt_path = self.attempts[subject]
        receipt = _load_attempt(receipt_path)
        receipt["verification_summary"] = _reference(summary_path, receipt_path.parent)
        for name, arm in receipt["arms"].items():
            final = record.get("arms", {}).get(name, {})
            arm["verification"] = {key: final.get(key) for key in ("status", "verdict", "verified", "coverage", "reason") if key in final}
            if isinstance(final.get("verification"), dict):
                ref = final["verification"]
                arm["verification"].update(ref, path=os.path.relpath(summary_path.parent / ref["path"], receipt_path.parent))
        _atomic(receipt_path, receipt)

    def _pin_attempt_snapshot(self, subject: str) -> None:
        receipt_path = self.attempts[subject]
        original = _load_attempt(receipt_path)
        verification_output = self.verification_outputs.get(subject)
        if verification_output is not None:
            summary_path = verification_output / "summary.json"
            if summary_path.is_file() and "verification_summary" not in original:
                self._attach_verification(subject, summary_path)
                original = _load_attempt(receipt_path)
        for view, name in self._views(subject):
            snapshot = copy.deepcopy(original)
            path = view.root.resolve() / "receipts" / (name.replace("/", "_") + ".json")
            for key in ("source", "preparation", "frozen_view", "paired_result", "verification_summary"):
                if isinstance(snapshot.get(key), dict) and "path" in snapshot[key]:
                    snapshot[key]["path"] = os.path.relpath(receipt_path.parent / snapshot[key]["path"], path.parent)
            for control in snapshot.get('held_out', ()):
                control['path'] = os.path.relpath(receipt_path.parent / control['path'], path.parent)
            for arm in snapshot["arms"].values():
                for key in ("result", "publication", "verification"):
                    if isinstance(arm.get(key), dict) and "path" in arm[key]:
                        arm[key]["path"] = os.path.relpath(receipt_path.parent / arm[key]["path"], path.parent)
            _atomic(path, snapshot)
            reference = _reference(path, view.root.resolve())
            for stage, cell in view.state["subjects"][name].items():
                details = {"attempt_receipt": reference["path"], "attempt_receipt_sha256": reference["sha256"],
                           "attempt_id": original["attempt_id"]}
                if stage == GPE_VERIFY and "verification_summary" in original:
                    summary = original["verification_summary"]
                    details.update(verification_summary=os.path.relpath(receipt_path.parent / summary["path"], view.root.resolve()),
                                   verification_summary_sha256=summary["sha256"])
                view.transition(name, stage, cell["status"], time.time(), details, save=False)
            view.save()

    def _views(self, subject: str):
        if self.cohorts:
            cohort, _, name = subject.partition("/")
            yield self.cohorts[cohort], name
        yield self.output, subject

    def transition(self, subject: str, stage: str, status: str, **details) -> None:
        when = time.time()
        receipt = self.attempts.get(subject)
        if receipt is not None:
            if status in ("failed", "cancelled") and stage in self.arms and subject not in self.completed_resumes:
                data = _load_attempt(receipt)
                names = tuple(data["arms"]) if stage == GPE_PAIRED else (stage.removeprefix("gpe-"),)
                for arm in names:
                    committed = data['arms'][arm]
                    if committed.get('result') and (committed.get('publication') or committed['status'] == 'no_candidate'):
                        details['gpe_has_candidate'] = bool(details.get('gpe_has_candidate') or committed.get('publication'))
                        continue  # A later dispatch failure cannot withdraw committed evidence.
                    data["arms"][arm].update(status="error" if status == "failed" else "interrupted",
                                             reason=details.get("error", details.get("reason", status)))
                    data["arms"][arm].pop("publication", None)
                _atomic(receipt, data)
        for view, name in self._views(subject):
            pinned = dict(details)
            if subject in self.frozen_summaries:
                pinned['input_mode'] = 'frozen'
            if receipt is not None:
                pinned.update(attempt_receipt=os.path.relpath(receipt, view.root.resolve()),
                              attempt_id=receipt.parent.name)
                if stage == GPE_VERIFY and status in ('running', 'ok') and subject in self.verification_outputs:
                    pinned["verification_summary"] = os.path.relpath(self.verification_outputs[subject] / "summary.json", view.root.resolve())
            view.transition(name, stage, status, when, pinned, save=not self._batch_transitions)

    async def _flush_logs(self) -> None:
        await asyncio.gather(*(view.flush() for view in (self.output, *self.cohorts.values())))

    def enqueue(self, subject: str, stage: str) -> None:
        if self.stop_signal is not None:
            return
        self.transition(subject, stage, "queued", queued_at=time.time(), queued_monotonic=time.monotonic())
        # Once admitted, service successors before starting more subject clocks.
        if self.workflow == "gpe" and subject in self.admitted_subjects:
            self.ready.appendleft((subject, stage))
        else:
            self.ready.append((subject, stage))

    def selection_kind(self, subject: str) -> str:
        marker = Path(subject) / self.patch / "patch-selection.json"
        selection = json.loads(marker.read_text())
        if not isinstance(selection, dict) or selection.get("status") != "selected" or selection.get("selection") not in ("erm", "single"):
            raise ValueError(f"{marker}: not a published ERM or Single selection")
        return selection["selection"]

    def start_subject(self, subject: str) -> None:
        if self.collect_only:
            if self.from_stage == 'br-gen-con':
                self.transition(subject, 'taosc-init', 'skipped', reason='explicit existing init')
            self.enqueue(subject, self.from_stage)
            return
        if self.workflow == "gpe":
            self._start_gpe_subject(subject)
            return
        reason = f"not rerun (--from-stage {self.from_stage})"
        for stage in UPSTREAM:
            if stage == self.from_stage:
                self.enqueue(subject, stage)
                return
            if stage != UPSTREAM[-1]:
                self.transition(subject, stage, "skipped", reason=reason)
        try:
            selection = self.selection_kind(subject)
        except (OSError, ValueError) as exc:
            self.transition(subject, UPSTREAM[-1], "skipped", reason=reason)
            initial = self.arms if self.from_stage == "post-patch-synthesis" else (self.from_stage,)
            for stage in initial:
                self.transition(subject, stage, "failed", finished=time.time(), error=str(exc))
            return
        self.transition(subject, UPSTREAM[-1], "skipped", reason=reason, selection=selection)
        self._post_selection(subject, selection)

    def _start_gpe_subject(self, subject: str) -> None:
        reason = f"not rerun (--from-stage {self.from_stage})"
        saved = None
        dispatch = {"shared_original": self.shared_original, "prepare_only": self.prepare_only,
                    "max_destinations": self.max_destinations, "fixed_only": self.fixed_only,
                    "session_feedback": self.session_feedback, "from_stage": self.from_stage,
                    "no_llm": self.no_llm, "frozen_from": self.frozen_from,
                    "cutoff_ms": self.cutoff_ms, "verify_frozen_tail": self.verify_frozen_tail,
                    "held_out_inputs": [str(path) for path in self.held_out_inputs]}
        if self.resume_attempt:
            saved = _load_attempt(self._named_attempt(subject, self.resume_attempt))
            if self.no_llm and "llm" in saved["arms"]:
                raise ValueError("--no-llm cannot resume an attempt with an LLM arm; start a fresh attempt")
            prior = saved.get("dispatch", {})
            if (self.held_out_inputs and "held_out_inputs" in prior
                    and prior["held_out_inputs"] != dispatch["held_out_inputs"]):
                raise ValueError("named resume cannot change held-out inputs; use a fresh verification attempt")
            dispatch.update(prior)
        self.dispatch[subject] = dispatch
        frozen_mode = dispatch.get('frozen_from') is not None or saved is not None and saved.get('input_mode') == 'frozen'
        if frozen_mode and self.from_stage != GPE_VERIFY and dispatch['from_stage'] != GPE_VERIFY:
            self.transition(subject, 'taosc-init', 'skipped', reason='immutable frozen source')
            self.transition(subject, GPE_PREPARE, 'skipped', reason='immutable frozen source; no live preparation')
            requested = (tuple(stage for stage in GPE_ARMS if stage.removeprefix('gpe-') in saved['arms']) if saved else
                         ('gpe-no-llm',) if self.no_llm or self.fixed_only else
                         (self.from_stage,) if self.from_stage in GPE_ARMS else GPE_ARMS)
            # Admission belongs to the first actual arm slot. In particular an
            # LLM-only batch must not start clocks in a CPU pre-stage queue.
            self.frozen_pending[subject] = tuple(requested[1:])
            self.enqueue(subject, requested[0])
            for arm in self.arms:
                if arm not in requested:
                    self.transition(subject, arm, 'skipped', reason='arm not requested')
            return
        if self.from_stage == "taosc-init" and not self.reuse_attempt and (
                saved is None or dispatch['from_stage'] == 'taosc-init'
                and saved.get("status") != "completed" and not saved.get("init_completed")):
            self.enqueue(subject, "taosc-init")
            return
        self.transition(subject, "taosc-init", "skipped", reason=reason)
        if saved is not None and (dispatch["prepare_only"] or saved.get("status") != "completed"
                and dispatch["shared_original"] and "preparation" not in saved):
            self.enqueue(subject, GPE_PREPARE)
            return
        if self.from_stage == GPE_VERIFY or dispatch['from_stage'] == GPE_VERIFY:
            self.transition(subject, GPE_PREPARE, "skipped", reason=reason)
            for arm in self.arms:
                self.transition(subject, arm, "skipped", reason=reason)
            self.enqueue(subject, GPE_VERIFY)
            return
        if (self.shared_original or self.from_stage == GPE_PREPARE) and not (self.reuse_attempt or self.resume_attempt):
            self.enqueue(subject, GPE_PREPARE)
            return
        self.transition(subject, GPE_PREPARE, "skipped", reason="named prepared evidence" if self.reuse_attempt else "per-arm preparation")
        self._enqueue_gpe_arms(subject)

    def _enqueue_gpe_arms(self, subject: str) -> None:
        reason = f"not rerun (--from-stage {self.from_stage})"
        if self.dispatch[subject]['prepare_only']:
            receipt_path = self.attempts.get(subject)
            if receipt_path is not None:
                receipt = _load_attempt(receipt_path)
                for arm in receipt["arms"].values():
                    arm.update(status="not_run", reason="preparation-only attempt")
                _atomic(receipt_path, receipt)
            for arm in self.arms:
                self.transition(subject, arm, "skipped", reason="preparation-only attempt")
            self._save_attempt(subject, verification={"status": "skipped", "reason": "preparation-only attempt"})
            self.transition(subject, GPE_VERIFY, "skipped", reason="preparation-only attempt")
            return
        requested = self.arms if self.from_stage in ("taosc-init", GPE_PREPARE, "gpe-synthesis") else (self.from_stage,)
        if self.resume_attempt:
            saved = _load_attempt(self._named_attempt(subject, self.resume_attempt))
            requested = (GPE_PAIRED,) if self.paired else tuple("gpe-" + name for name in saved["arms"])
        elif self.fixed_only or self.no_llm:
            requested = ("gpe-no-llm",)
        if self.dispatch[subject].get("no_llm", False):
            reason = "not requested (--no-llm)"
        for arm in self.arms:
            if arm in requested:
                self.enqueue(subject, arm)
            else:
                self.transition(subject, arm, "skipped", reason=reason)

    def _maybe_enqueue_gpe_verify(self, subject: str) -> None:
        if self.stop_signal is not None:
            return
        cells = self.output.state["subjects"][subject]
        if cells[GPE_VERIFY]["status"] != "blocked":
            return
        arm_statuses = [cells[arm]["status"] for arm in self.arms]
        if any(st in ("blocked", "queued", "running") for st in arm_statuses):
            return
        if subject not in self.clocks:
            self.transition(subject, GPE_VERIFY, "skipped", reason="subject execution policy or named attempt unavailable")
            return
        if not self.clocks[subject].requested["verification_enabled"]:
            self._save_attempt(subject, verification={"status": "skipped", "reason": "verification disabled"})
            self.transition(subject, GPE_VERIFY, "skipped", reason="verification disabled")
            return
        has_candidate = any(cells[arm].get("gpe_has_candidate") is True for arm in self.arms)
        if not has_candidate:
            self._save_attempt(subject, verification={"status": "skipped", "reason": "no published GPE candidate to verify"})
            self.transition(subject, GPE_VERIFY, "skipped", reason="no published GPE candidate to verify")
            return
        owner = self.preparation_tasks.get(subject)
        if owner is not None and not owner.done():
            self.transition(subject, GPE_VERIFY, 'blocked', waiting_for='shared original final boundary',
                            preparation_wait_monotonic=time.monotonic())
            return
        self.enqueue(subject, GPE_VERIFY)

    def _post_selection(self, subject: str, selection: str) -> None:
        # Single verification and ERM preparation are siblings, not prerequisites
        # of each other. A targeted rerun must never launch the other branch.
        if self.from_stage in UPSTREAM:
            requested = (SINGLE, PLAN)
        elif self.from_stage == "post-patch-synthesis":
            requested = self.arms
        else:
            requested = (self.from_stage,)
        for stage in (SINGLE, PLAN, *self.arms):
            if (stage == SINGLE) != (selection == "single"):
                self.transition(subject, stage, "skipped", reason=f"selected {selection}; not applicable")
            elif stage in requested:
                self.enqueue(subject, stage)
            elif stage not in self.arms or PLAN not in requested:
                self.transition(subject, stage, "skipped", reason=f"not rerun (--from-stage {self.from_stage})")

    def _signal_process(self, process: asyncio.subprocess.Process, signum: int) -> None:
        if process.returncode is not None:
            return
        try:
            os.killpg(process.pid, signum)
        except ProcessLookupError:
            pass

    def _signal_all(self, signum: int) -> None:
        for process in tuple(self.processes):
            self._signal_process(process, signum)

    async def _escalate(self) -> None:
        await asyncio.sleep(self.grace_seconds)
        if self.processes and not self.force_kill:
            print(f"Escalating SIGTERM to {len(self.processes)} active job(s)...", flush=True)
            self._signal_all(signal.SIGTERM)
            await asyncio.sleep(min(self.grace_seconds, 5.0))
        if self.processes:
            print(f"Force-killing {len(self.processes)} remaining job(s)...", flush=True)
            self.force_kill = True
            self._signal_all(signal.SIGKILL)

    def stop(self, signum: int) -> None:
        for supervisor in tuple(self.collection_supervisors.values()):
            supervisor.request_stop(signum)
        if self.stop_signal is None:
            self.stop_signal = signum
            self.ready.clear()
            for view in (self.output, *self.cohorts.values()):
                if view.state["status"] == "running":
                    view.save(status="interrupting")
            count = len(self.processes)
            if count:
                print(f"Interrupted; sending {signal.Signals(signum).name} to {count} active job(s) "
                      f"(press Ctrl-C again to force kill)...", flush=True)
                self._signal_all(signum)
            else:
                print("Interrupted; stopping campaign.", flush=True)
            self._escalate_task = asyncio.create_task(self._escalate())
        else:
            self.force_kill = True
            count = len(self.processes)
            if count:
                print(f"Force-killing {count} remaining job(s)...", flush=True)
                self._signal_all(signal.SIGKILL)

    def command(self, subject: str, stage: str) -> list[str]:
        command = ["just", "--justfile", f"{subject}/Justfile"]
        if stage in UPSTREAM[:-1]:
            if self.collect_only and stage == 'br-gen-con':
                limit = self.collect_timeout
                remaining = self._subject_remaining(subject, stage)
                if remaining is not None:
                    limit = min(limit, math.floor(max(0.0, remaining - self._signal_grace(remaining))))
                    if limit < 1:
                        raise ValueError('subject budget exhausted before positive collection allowance')
                self.collection_limits[subject] = limit
                return command + [stage, self.work, str(limit)]
            return command + [stage, self.work]
        if stage == UPSTREAM[-1]:
            return command + [stage, self.work, f"{self.work}/out/br-gen-con", "--output", self.patch]
        if stage in (*GPE_ARMS, GPE_PAIRED, GPE_PREPARE):
            root = self.attempts[subject].parent
            dispatch = self.dispatch[subject]
            options = ["--execution-policy", str(root / "execution-policy.json"),
                       "--max-destinations", str(dispatch['max_destinations']), "--allow-k0-fallback"]
            if stage == GPE_PREPARE:
                return command + ["gpe-prepare", self.work, str(root / "preparation"), *options]
            mode = stage.removeprefix("gpe-")
            if self.resume_attempt and self.clocks[subject].amendments:
                options.append('--extend-budget')
            if dispatch['fixed_only']:
                options.append("--fixed-only")
            if mode in ("llm", "paired"):
                options.append("--session-feedback" if dispatch['session_feedback'] else "--no-session-feedback")
            if subject in self.preparations:
                options += ["--preparation", str(self.preparations[subject])]
            if subject in self.frozen_views:
                options += ['--frozen-view', str(self.frozen_views[subject])]
            return command + ["gpe-run", mode, self.work, str(root / mode), *options]
        if stage == GPE_VERIFY:
            mode = "--paired" if self.paired else "--independent"
            options = []
            options.append('--verify-frozen-tail' if self.dispatch[subject].get('verify_frozen_tail')
                           else '--no-verify-frozen-tail')
            for path in self.dispatch[subject]['held_out_inputs']:
                options += ["--held-out-input", str((Path(subject) / path).resolve())]
            return command + ["gpe-verify", self.work, str(self.attempts[subject]),
                              str(self.verification_outputs[subject]), mode, *options]
        return command + ["post-patch", stage.removeprefix("post-patch-"), self.patch, self.plan]

    def _subject_remaining(self, subject: str, stage: str | None = None) -> float | None:
        if subject in self.clocks:
            phase = "verification_end" if stage == GPE_VERIFY else "coordinator_end"
            return self.clocks[subject].remaining(phase)
        if self.subject_timeout is None:
            return None
        deadline = self.subject_deadlines.get(subject)
        if deadline is None:
            deadline = time.monotonic() + self.subject_timeout
            self.subject_deadlines[subject] = deadline
        return max(0.0, deadline - time.monotonic())

    def _signal_grace(self, remaining: float) -> float:
        return min(self.grace_seconds, remaining / 120, 60.0)

    async def _bounded_wait(self, process: asyncio.subprocess.Process, remaining: float | None) -> tuple[int, bool]:
        if remaining is None:
            return await process.wait(), False
        # Signal grace is reserved *inside* the bound, never extra guest time.
        grace = self._signal_grace(remaining)
        try:
            return await asyncio.wait_for(process.wait(), max(0, remaining - grace)), False
        except asyncio.TimeoutError:
            self._signal_process(process, signal.SIGTERM)
            try:
                return await asyncio.wait_for(process.wait(), grace), True
            except asyncio.TimeoutError:
                self._signal_process(process, signal.SIGKILL)
                return await process.wait(), True

    @staticmethod
    def _log_outcome(logs, started, started_mono, code):
        runtime = max(0.0, time.monotonic() - started_mono)
        exitval, sig = max(0, code), max(0, -code)
        stdout = logs[0].stdout
        receive = stdout.stat().st_size if stdout.exists() else 0
        outcome = f"\t:\t{started:.3f}\t{runtime:10.3f}\t0\t{receive}\t{exitval}\t{sig}\t"
        for job in logs:
            job.record(outcome)
        return {"finished": time.time(), "exit": exitval, "signal": sig}

    async def _preparation_owner(self, subject, process, manifest, logs, started, started_mono):
        # Readiness only permits consuming committed prefixes. Settle the stage
        # and its joblog exactly once, after the owner has drained its writer.
        try:
            code, timed_out = await self._bounded_wait(process, self._subject_remaining(subject, GPE_PREPARE))
        finally:
            self.processes.discard(process)
        cleanup = {"exit": code, "budget_stop": timed_out, "reaped": True}
        status = None
        reference = None
        try:
            prepared = json.loads(manifest.read_bytes())
            if not isinstance(prepared, dict):
                raise ValueError('invalid preparation receipt')
            status = prepared.get('status')
            reference = _reference(manifest, self.attempts[subject].parent)
        except (OSError, ValueError) as exc:
            cleanup['error'] = str(exc)
        success = not code and not timed_out and status in ('completed', 'closed') and 'error' not in cleanup
        details = self._log_outcome(logs, started, started_mono, code if code or success else 1)
        details.update(preparation_status=status, budget_stop=timed_out)
        cleanup.update(status='completed' if success else 'partial', preparation_status=status)
        self._save_attempt(subject, preparation_cleanup=cleanup,
                           **({'preparation': reference} if reference is not None else {}))
        if not success:
            details['error'] = cleanup.get('error') or ('preparation owner exceeded deadline' if timed_out else
                f'preparation owner exited {code}, final boundary: {status}')
        terminal = 'ok' if success else 'cancelled' if self.stop_signal is not None else 'failed'
        self.transition(subject, GPE_PREPARE, terminal, **details)
        return success

    async def _collection_stage(self, subject, stage, command, environment, stdout, stderr):
        from binradar.process_supervisor import RunnerInterrupted, RunnerTimeout, Supervisor
        remaining = self._subject_remaining(subject, stage)
        grace = self.grace_seconds if remaining is None else max(.001, self._signal_grace(remaining) / 2)
        supervisor = Supervisor(grace, held_fds=(self.collection_locks[subject].fileno(),))
        self.collection_supervisors[subject] = supervisor

        def run_owned():
            # Use the dedicated Linux subreaper even on successful command exit:
            # Guix, nested launchers and producers may own separate sessions.
            result = None
            try:
                with supervisor:
                    job = supervisor.start(command, name=stage, env=environment, stdout=stdout, stderr=stderr)
                    if remaining is None:
                        result = supervisor.wait(job), False
                    else:
                        allowance = self.subject_deadlines[subject] - time.monotonic() - 2 * grace
                        result = ((124, True) if allowance <= 0 else
                                  (supervisor.wait(job, timeout=allowance), False))
                return result
            except RunnerTimeout:
                return 124, True
            except RunnerInterrupted as error:
                return -error.signum, False
            except RuntimeError as error:
                if result is not None and supervisor.cleanup_error:
                    return result
                raise ValueError(str(error)) from error

        try:
            return await asyncio.get_running_loop().run_in_executor(self.collection_executor, run_owned)
        finally:
            self.collection_supervisors.pop(subject, None)
            self.collection_cleanup[subject] = {
                'status': 'failed' if supervisor.cleanup_error else 'complete',
                'owned_processes_reaped': not bool(supervisor.cleanup_error),
                'error': supervisor.cleanup_error, 'survivors': supervisor.survivors}

    def _ensure_collection(self, subject: str) -> None:
        if subject in self.collection_locks:
            return
        work = Path(subject) / self.work
        work.parent.mkdir(parents=True, exist_ok=True)
        owner = work.resolve()
        lock = owner.with_name(owner.name + '.source.lock').open('a')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self.from_stage == 'taosc-init' and (work.exists() or work.is_symlink()):
                raise ValueError(f'Init workdir already exists: {work}')
            if self.from_stage == 'br-gen-con':
                for name in ('args', 'poc', 'weakness', 'patch-location', 'destinations', 'patch-format', 'trace/qasan.log'):
                    path = work / name
                    if not path.is_file() or not path.stat().st_size:
                        raise ValueError(f'Incomplete taosc-init: {path}')
            for path in (work / 'out/br-gen-con', work / 'frozen-corpus.json',
                         owner.with_name(owner.name + '.frozen-pins.json')):
                if path.exists() or path.is_symlink():
                    raise ValueError('collection output already exists; use a fresh source workdir')
            from binradar.binradar_utils import load_env
            from binradar.gpe_policy import resolve_execution_policy
            config = work if (work / 'config.env').is_file() else Path(subject)
            policy = resolve_execution_policy(config, options=self.policy_options)
            settings = load_env(str(config / 'config.env')) if (config / 'config.env').is_file() else {}
            consumer = {key: str(value) for key, value in settings.items() if key.startswith('BINRADAR_OBS_')}
            consumer.update({key: value for key, value in os.environ.items() if key.startswith('BINRADAR_OBS_')})
            consumer.update(BRCACHE_MAX_CAPTURE_BYTES=str(policy['effective']['capture_max_bytes']),
                            TAOSC_LLM_MOUNT_NAMESPACE='1' if policy['effective']['mount_namespace'] else '0')
            policy_path = self.output.root.resolve() / 'collection-policies' / (subject + '.json')
            _atomic(policy_path, policy)
            self.collection_settings[subject] = policy
            self.collection_consumer_settings[subject] = consumer
            self.collection_policy_paths[subject] = policy_path
        except BaseException:
            lock.close()
            raise
        self.collection_locks[subject] = lock
        self.collection_started[subject] = time.monotonic()

    @staticmethod
    def _inspect_collection(work: Path, policy: dict, deadline: float | None = None) -> dict:
        """Check the committed boundary and PoC, not a second full payload audit."""
        from binradar.concrete_stream import stream_metadata
        from binradar.frozen_corpus import check_collection
        facts = {'producer_identity': None, 'boundary': None, 'producer_execution': None,
                 'corpus_status': 'unusable', 'usable': False, 'diagnostics': []}
        try:
            run = work / 'out/br-gen-con'
            metadata = stream_metadata(run)
            if metadata is None:
                raise ValueError('collection has no committed concrete boundary')
            identity, boundary = metadata
            facts.update(producer_identity=identity, boundary=boundary,
                         producer_execution=boundary.get('execution'))
            if boundary.get('terminal_detail'):
                raise ValueError(str(boundary['terminal_detail']))
            check_collection(run, identity, boundary, deadline_monotonic=deadline)
            execution = boundary.get('execution')
            if execution is not None:
                settings = execution.get('settings', {})
                expected = policy['effective']
                if (settings.get('timeout') != expected['case_timeout']
                        or settings.get('memory_mb') != expected['memory_mb']):
                    raise ValueError('producer execution differs from requested collection policy')
                environment = settings.get('environment', {})
                if environment.get('QEMU_RAND_SEED', '1') != expected['qemu_rand_seed']:
                    raise ValueError('producer random seed differs from collection policy')
            complete = boundary['terminal_reason'] in ('done', 'wall-time-reached')
            facts.update(corpus_status='complete' if complete else 'partial', usable=True)
        except TimeoutError:
            facts.update(corpus_status='partial', budget_stop=True)
            facts['diagnostics'].append('collection inspection deadline reached')
        except (OSError, ValueError) as error:
            facts['diagnostics'].append(str(error))
        return facts

    def _settle_collection(self, subject: str) -> None:
        if subject in self.collection_settled:
            return
        cells = self.output.state['subjects'][subject]
        if any(cell['status'] in ('queued', 'running') for cell in cells.values()):
            return
        for stage, cell in cells.items():
            if cell['status'] == 'blocked':
                self.transition(subject, stage, 'cancelled' if self.stop_signal else 'skipped',
                                reason='collection interrupted' if self.stop_signal else 'upstream collection stage failed')
        if subject not in self.collection_locks:
            self.collection_settled.add(subject)
            self.admitted_subjects.discard(subject)
            return
        work = Path(subject) / self.work
        work.mkdir(exist_ok=True)
        if work.is_dir():
            facts = self.collection_evidence.get(subject, {
                'producer_identity': None, 'boundary': None, 'producer_execution': None,
                'corpus_status': 'unusable', 'usable': False,
                'diagnostics': ['concrete collection did not start']})
            boundary, identity = facts['boundary'], facts['producer_identity']
            stages = {name: {key: value for key, value in cell.items()
                            if key in ('status', 'started', 'finished', 'exit', 'signal', 'error', 'reason', 'budget_stop')}
                      for name, cell in cells.items()}
            failed = any(cell['status'] == 'failed' for cell in cells.values())
            interrupted = self.stop_signal is not None or any(cell['status'] == 'cancelled' for cell in cells.values())
            process_status = ('interrupted' if interrupted else 'completed' if
                              all(cell.get('exit') == 0 and not cell.get('signal') and not cell.get('budget_stop')
                                  for cell in cells.values() if cell['status'] != 'skipped') else 'failed')
            cleanup = self.collection_cleanup.get(subject, {'status': 'not_started'})
            complete = (not failed and process_status == 'completed' and facts['corpus_status'] == 'complete'
                        and cleanup.get('owned_processes_reaped') is True)
            status = 'interrupted' if interrupted else 'completed' if complete else 'failed'
            receipt = {'format': 'gpe-frozen-corpus-v1', 'subject': subject, 'status': status,
                       'process_status': process_status, 'corpus_status': facts['corpus_status'],
                       'usable': facts['usable'], 'producer_execution': facts['producer_execution'],
                       'consumer_settings': self.collection_consumer_settings[subject],
                       'locators': {'init': '.', 'concrete_run': 'out/br-gen-con'},
                       'init': {'retained': [name for name in ('args', 'poc', 'weakness', 'patch-location',
                           'destinations', 'patch-format', 'trace/qasan.log', 'config.env', 'generate-concrete.env')
                           if (work / name).is_file()]},
                       'producer_identity': identity, 'boundary': boundary,
                       'execution_policy': self.collection_settings[subject],
                       'limits': {'collect_timeout_requested': self.collect_timeout,
                                  'collect_timeout_effective': self.collection_limits.get(subject),
                                  'subject_timeout': self.requested_subject_timeout},
                       'elapsed_seconds': max(0.0, time.monotonic() - self.collection_started[subject]),
                       'stage_elapsed_seconds': {name: max(0.0, cell['finished'] - cell['started'])
                           for name, cell in cells.items() if 'started' in cell and 'finished' in cell},
                       'retained_counts': {'committed': boundary['sequence'] if boundary else None},
                       'terminal_reason': boundary['terminal_reason'] if boundary else None,
                       'parent_complete': complete,
                       'run_id': boundary.get('run_id') if boundary else None,
                       'stages': stages, 'cleanup': cleanup,
                       'diagnostics': facts['diagnostics']}
            receipt['durations'] = {'elapsed_seconds': receipt['elapsed_seconds'],
                                    'stage_seconds': receipt['stage_elapsed_seconds']}
            receipt['outcome'] = {'status': status, 'process_status': process_status,
                                  'corpus_status': facts['corpus_status'], 'usable': facts['usable'],
                                  'terminal_reason': receipt['terminal_reason'],
                                  'parent_complete': receipt['parent_complete'], 'cleanup': receipt['cleanup']}
            path = work / 'frozen-corpus.json'
            if path.exists() or path.is_symlink():
                raise ValueError('collection receipt already exists; refusing to replace source evidence')
            _atomic(path, receipt)
            summary = {key: receipt[key] for key in ('format', 'subject', 'status', 'process_status',
                       'corpus_status', 'usable', 'limits', 'elapsed_seconds', 'retained_counts',
                       'terminal_reason', 'parent_complete', 'cleanup', 'diagnostics')}
            for view, name in self._views(subject):
                reference = _reference(path, view.root.resolve())
                for stage, cell in view.state['subjects'][name].items():
                    view.transition(name, stage, cell['status'], time.time(),
                        {'collection_receipt': reference['path'], 'collection_receipt_sha256': reference['sha256'],
                         'frozen_corpus': summary}, save=False)
                view.save()
        self.collection_settled.add(subject)
        self.admitted_subjects.discard(subject)
        self.collection_locks.pop(subject).close()

    async def _admit_frozen(self, subject: str) -> None:
        root = self.attempts[subject].parent
        dispatch = self.dispatch[subject]
        receipt = self.frozen_views.get(subject, root / 'frozen-view.json')
        command = [sys.executable, str(Path(__file__).with_name('gpe_campaign.py').resolve()),
                   'frozen-view', str(receipt), '--subject', subject]
        if subject not in self.frozen_views:
            source = (Path(subject) / dispatch['frozen_from']).resolve(strict=True)
            command += ['--source', str(source)]
            if self.resume_attempt:
                command.append('--resume')
            if dispatch.get('cutoff_ms') is not None:
                command += ['--cutoff-ms', str(dispatch['cutoff_ms'])]
        if receipt.is_file():
            # This receipt was already published after admission. Restore its
            # metadata, not a second payload audit or a new native worker.
            from binradar.frozen_corpus import load_view
            if subject in self.frozen_views:
                attempt = _load_attempt(self.attempts[subject])
                view_path, view_data = _frozen_receipt(attempt, root)
                admitted = {'reference': attempt['frozen_view'], 'summary': attempt['frozen_inputs']}
            else:
                view = await asyncio.to_thread(load_view, receipt, verify_inputs=False)
                view_path, view_data = view.path, view._data
                admitted = {'reference': view.reference(root), 'summary': view.summary}
            if ((view_path.parent / view_data['source']).resolve()
                    != (Path(subject) / dispatch['frozen_from']).resolve()
                    or view_data['selection']['cutoff_ms'] != dispatch.get('cutoff_ms')
                    or view_data.get('subject') not in (None, subject)):
                raise ValueError('saved frozen dispatch differs from its committed view')
            self._complete_frozen_admission(subject, admitted)
            return
        record_name = 'frozen-admission' + ('-' + self.output.run_id if self.resume_attempt else '')
        output, errors = root / (record_name + '.json'), root / (record_name + '.log')
        started = time.monotonic()
        remaining = self._subject_remaining(subject)
        if remaining is not None and remaining <= 0:
            raise ValueError('subject phase budget exhausted before frozen admission')
        with output.open('wb') as stdout, errors.open('wb') as stderr:
            process = await asyncio.create_subprocess_exec(*command, stdout=stdout, stderr=stderr,
                stdin=asyncio.subprocess.DEVNULL, start_new_session=True)
        self.processes.add(process)
        if self.stop_signal is not None:
            self._signal_process(process, signal.SIGKILL if self.force_kill else self.stop_signal)
        try:
            code, expired = await self._bounded_wait(process, self._subject_remaining(subject))
        finally:
            self.processes.discard(process)
        if self.stop_signal is not None:
            raise InterruptedError('frozen source admission cancelled by campaign interruption')
        if code or expired:
            raise ValueError('frozen source admission failed: ' + errors.read_text()[:4096])
        admitted = json.loads(output.read_bytes())
        self._complete_frozen_admission(subject, admitted,
            frozen_admission_seconds=max(0.0, time.monotonic() - started))

    def _complete_frozen_admission(self, subject: str, admitted: dict, **details) -> None:
        root = self.attempts[subject].parent
        dispatch = self.dispatch[subject]
        self.frozen_views[subject] = _referenced(admitted['reference'], root)
        self.frozen_summaries[subject] = admitted['summary']
        self._save_attempt(subject, input_mode='frozen', frozen_view=admitted['reference'],
                           frozen_inputs=admitted['summary'],
                           verify_frozen_tail=dispatch.get('verify_frozen_tail', False), **details)
        for view, name in self._views(subject):
            view.manifest.update(input_mode='frozen', budget_scope='frozen-consumer')
            view.manifest.setdefault('frozen_inputs', {})[name] = admitted['summary']
            view.save_manifest()
        for following in self.frozen_pending.pop(subject, ()):
            self.enqueue(subject, following)
            if self.fanout_wakeup is not None and not self.fanout_wakeup.done():
                self.fanout_wakeup.set_result(None)

    async def execute(self, subject: str, stage: str) -> None:
        if self.stop_signal is not None:
            return
        dispatched_at = time.monotonic()
        first_dispatch = subject not in self.attempts and subject not in self.collection_locks
        try:
            if self.collect_only:
                self._ensure_collection(subject)
            else:
                self._ensure_attempt(subject)
        except (OSError, ValueError) as exc:
            self.attempt_errors[subject] = str(exc)
            raise
        if subject in self.completed_resumes:
            self.frozen_pending.pop(subject, None)
            for name, cell in self.output.state["subjects"][subject].items():
                if cell["status"] in ("blocked", "queued"):
                    self.transition(subject, name, "skipped", reason="named attempt already completed; no new work dispatched")
            self.ready = deque((name, item) for name, item in self.ready if name != subject)
            return
        if not self.collect_only and stage != GPE_VERIFY and subject in self.frozen_pending:
            saved = _load_attempt(self.attempts[subject]) if self.resume_attempt else None
            if saved and all(arm.get('result') and (arm.get('publication') or arm['status'] == 'no_candidate')
                             for arm in saved['arms'].values()):
                for following in self.frozen_pending.pop(subject):
                    self.enqueue(subject, following)
            else:
                self.transition(subject, stage, 'running', started=time.time(),
                                admission_started=time.time(), admission_status='running')
                await self._flush_logs()
                try:
                    await self._admit_frozen(subject)
                except (OSError, ValueError) as exc:
                    for following in self.frozen_pending.pop(subject, ()):
                        if self.output.state['subjects'][subject][following]['status'] in ('blocked', 'queued'):
                            self.transition(subject, following,
                                            'cancelled' if self.stop_signal is not None else 'skipped',
                                            reason=str(exc))
                    raise
                self.transition(subject, stage, 'running', admission_finished=time.time(), admission_status='completed')
        preparation_wait = 0.0
        if stage == GPE_VERIFY:
            if not self.clocks[subject].requested["verification_enabled"]:
                self._save_attempt(subject, verification={"status": "skipped", "reason": "verification disabled"})
                self.transition(subject, stage, "skipped", reason="verification disabled")
                return
            owner = self.preparation_tasks.get(subject)
            if owner is not None and not owner.done():
                self.transition(subject, stage, 'blocked', waiting_for='shared original final boundary',
                                preparation_wait_monotonic=time.monotonic())
                return
            if self.stop_signal is not None:
                self.transition(subject, stage, "cancelled", reason="campaign interrupted before FINAL")
                return
        command = self.command(subject, stage)
        logs = [_JobLog(view, name, stage, [*command[:2], f'{name}/Justfile', *command[3:]])
                for view, name in self._views(subject)]
        local, launch = logs[0], logs[-1]
        if launch is not local:
            launch.link_to(local)
        stdout_path, stderr_path = local.stdout, local.stderr
        environment = os.environ.copy()
        if self.workflow == 'gpe' and stage == 'taosc-init' and self.resume_attempt:
            environment['BINRADAR_TAOSC_INIT_RETRY_PARTIAL'] = '1'
        for key in ("BINRADAR_EXPERIMENT_PROGRESS", "BINRADAR_EXPERIMENT_LLM_SLOTS",
                    "BINRADAR_EXPERIMENT_LLM_SLOT_DIR", "BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT",
                    "BINRADAR_EXPERIMENT_REMAINING_TIMEOUT", "BINRADAR_EXPERIMENT_VERIFICATION_DEADLINE",
                    "BINRADAR_EXPERIMENT_COORDINATOR_DEADLINE", "BINRADAR_EXPERIMENT_WARM_CLOCK"):
            environment.pop(key, None)
        environment.pop('BINRADAR_COLLECTION_OWNS_SOURCE', None)
        environment.pop('BINRADAR_COLLECTION_EXECUTION_POLICY', None)
        if self.collect_only:
            environment['BINRADAR_COLLECTION_OWNS_SOURCE'] = '1'
            environment['BINRADAR_COLLECTION_EXECUTION_POLICY'] = str(self.collection_policy_paths[subject])
            policy = self.collection_settings[subject]['effective']
            for field, key in (('case_timeout', 'BINRADAR_QEMU_EXEC_TIMEOUT'),
                               ('memory_mb', 'BINRADAR_QEMU_MEMORY_MB'),
                               ('concrete_child_timeout', 'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP'),
                               ('child_timeout', 'BINRADAR_FORKSERVER_CHILD_TIMEOUT'),
                               ('qemu_rand_seed', 'QEMU_RAND_SEED')):
                environment[key] = str(policy[field])
        cell = self.output.state["subjects"][subject][stage]
        details: dict[str, object] = {"queue_seconds": max(0, dispatched_at - cell.get("queued_monotonic", dispatched_at) - preparation_wait),
                                      "queue_charged_to_subject": not first_dispatch,
                                      "preparation_wait_seconds": preparation_wait}
        # A resume may already be inside the FINAL reservation. Reading a
        # committed result is not a new synthesis admission.
        saved_result = None
        if self.resume_attempt and stage in self.arms:
            saved = _load_attempt(self.attempts[subject])
            if stage == GPE_PAIRED:
                if saved.get('paired_result') and all(
                        arm.get('publication') or arm.get('status') == 'no_candidate'
                        for arm in saved['arms'].values()):
                    saved_result = _referenced(saved['paired_result'], self.attempts[subject].parent)
            else:
                arm = saved['arms'][stage.removeprefix('gpe-')]
                if arm.get('result') and (arm.get('publication') or arm.get('status') == 'no_candidate'):
                    saved_result = _referenced(arm['result'], self.attempts[subject].parent)
        remaining = self._subject_remaining(subject, stage)
        if remaining is not None and saved_result is None:
            if remaining <= 0:
                if stage == GPE_VERIFY:
                    summary_path = self.verification_outputs[subject] / "summary.json"
                    summary = _verify_attempt(Path(subject) / self.work, self.attempts[subject],
                                              summary_path.parent, deadline_monotonic=time.monotonic())
                    self._attach_verification(subject, summary_path, summary)
                self.transition(subject, stage, "failed", finished=time.time(),
                                error="subject end-to-end phase budget exhausted", budget_stop=True)
                if self.workflow == "gpe" and stage in self.arms:
                    self._maybe_enqueue_gpe_verify(subject)
                return
            requested = self.clocks[subject].bounds["coordinator_end"] if subject in self.clocks else self.subject_timeout
            environment["BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT"] = str(requested)
            environment["BINRADAR_EXPERIMENT_REMAINING_TIMEOUT"] = str(remaining)
            if self.workflow == 'gpe' and not self.collect_only and stage != 'taosc-init':
                # Guix, setup and CLI startup all consume this window. Give the
                # consumer the watchdog's TERM boundary, not a fresh duration.
                final = stage == GPE_VERIFY
                key = 'VERIFICATION' if final else 'COORDINATOR'
                phase = 'verification_end' if final else 'coordinator_end'
                end = self.clocks[subject].snapshot()['effective_deadlines'][phase]
                environment[f'BINRADAR_EXPERIMENT_{key}_DEADLINE'] = str(end - self._signal_grace(remaining))
        if local.progress is not None:
            progress = str(local.progress.resolve())
            environment["BINRADAR_EXPERIMENT_PROGRESS"] = progress
            details["progress_file"] = progress
            if stage in ("post-patch-llm", "post-patch-paired", "gpe-llm", GPE_PAIRED):
                environment["BINRADAR_EXPERIMENT_LLM_SLOTS"] = str(self.llm_slots)
                environment["BINRADAR_EXPERIMENT_LLM_SLOT_DIR"] = str(self.llm_slot_dir)
        cmd = launch.command
        operation_started = time.time()
        started = cell.get('admission_started', operation_started)
        started_mono = dispatched_at if 'admission_started' in cell else time.monotonic()
        self.transition(subject, stage, "running", started=started, operation_started=operation_started, **details)
        if self.workflow == 'gpe' and not self.collect_only:
            self._save_attempt(subject)
        await self._flush_logs()
        if stage in self.arms and subject in self.preparations:
            environment['BINRADAR_EXPERIMENT_WARM_CLOCK'] = str(self.attempts[subject].parent / 'warm-clock.json')
        timed_out = False
        if saved_result is not None:
            stdout_path.write_bytes(saved_result.read_bytes())
            stderr_path.write_text("Named resume retained completed result; no new work dispatched.\n")
            code = 0
        elif self.collect_only:
            code, timed_out = await self._collection_stage(subject, stage, cmd, environment, stdout_path, stderr_path)
        else:
            with stdout_path.open("wb") as out_stream, stderr_path.open("wb") as err_stream:
                process = await asyncio.create_subprocess_exec(
                    *cmd, stdin=asyncio.subprocess.DEVNULL, stdout=out_stream, stderr=err_stream,
                    start_new_session=True, env=environment)
            self.processes.add(process)
            if self.stop_signal is not None:
                self._signal_process(process, signal.SIGKILL if self.force_kill else self.stop_signal)
            if stage == GPE_PREPARE:
                manifest = self.attempts[subject].parent / "preparation/preparation.json"
                owner = asyncio.create_task(self._preparation_owner(subject, process, manifest, logs, started, started_mono))
                self.preparation_tasks[subject] = owner
                while not owner.done() and self.stop_signal is None:
                    if manifest.is_file():
                        prepared = json.loads(manifest.read_bytes())
                        if prepared.get('status') == 'ready':
                            self._save_attempt(subject, preparation=_reference(manifest, self.attempts[subject].parent))
                            self.transition(subject, stage, 'running', preparation_status='ready')
                            break
                        # A terminal manifest does not establish a successful exit.
                        await owner
                        break
                    await asyncio.sleep(.2)
                if self.stop_signal is None and (not owner.done() or owner.result()):
                    self.preparations[subject] = manifest
                    self._enqueue_gpe_arms(subject)
                return
            try:
                code, timed_out = await self._bounded_wait(process, self._subject_remaining(subject, stage))
            finally:
                self.processes.discard(process)
        details = self._log_outcome(logs, started, started_mono, code)
        exitval, sig = details['exit'], details['signal']
        if self.collect_only and stage == 'br-gen-con':
            facts = await asyncio.get_running_loop().run_in_executor(self.collection_executor,
                self._inspect_collection, Path(subject) / self.work, self.collection_settings[subject],
                self.subject_deadlines.get(subject))
            timed_out = timed_out or facts.get('budget_stop', False)
            self.collection_evidence[subject] = facts
            details.update(corpus_status=facts['corpus_status'], usable=facts['usable'])
            details['finished'] = time.time()
            if not code and not timed_out and facts['corpus_status'] != 'complete':
                self.transition(subject, stage, 'failed', **details,
                                error='; '.join(facts['diagnostics']) or 'collection corpus is partial')
                return
        if self.collect_only and self.collection_cleanup[subject].get('owned_processes_reaped') is not True:
            self.transition(subject, stage, 'failed', **details,
                            error='collection process cleanup failed', cleanup=self.collection_cleanup[subject])
            return
        if (self.workflow == 'gpe' and stage in self.arms and saved_result is None and not timed_out
                and (code == 0 or stage == GPE_PAIRED and code == 1 and self.stop_signal is None)):
            root = self.attempts[subject].parent
            paths = ({name: root / "paired/arms" / name / "result.json" for name in ("no-llm", "llm")}
                     if stage == GPE_PAIRED else {stage.removeprefix("gpe-"): root / stage.removeprefix("gpe-") / "result.json"})
            receipt = _record_result(self.attempts[subject], paths,
                                     paired_path=root / "paired/paired-result.json" if stage == GPE_PAIRED else None,
                                     failed_pair=bool(code))
            if code:
                details['gpe_has_candidate'] = any(arm.get('publication') for arm in receipt['arms'].values())
        if timed_out:
            self.transition(subject, stage, "failed", **details, budget_stop=True,
                            error=f"subject phase deadline reached ({self.clocks[subject].requested['subject_timeout'] if subject in self.clocks else self.subject_timeout}s subject allowance)")
            if self.workflow == "gpe" and stage in self.arms:
                self._maybe_enqueue_gpe_verify(subject)
            return
        if code:
            if self.stop_signal is not None:
                self.transition(subject, stage, "cancelled", **details, reason="campaign interrupted")
            else:
                self.transition(subject, stage, "failed", **details,
                                error=f"exit {exitval}, signal {sig}; stderr: {stderr_path.absolute()}")
            if self.workflow == "gpe" and stage in self.arms:
                self._maybe_enqueue_gpe_verify(subject)
            return
        try:
            if stage == UPSTREAM[-1]:
                details["selection"] = self.selection_kind(subject)
            elif stage == SINGLE:
                record = json.loads(stdout_path.read_bytes())
                verification = record.get("verification") if isinstance(record, dict) else None
                if (not isinstance(verification, dict) or record.get("mode") != "single"
                        or record.get("status") != "finished" or record.get("exit_code") != 0
                        or verification.get("kind") != "mutation" or record.get("verified") is not False
                        or verification.get("final_observed") is not False
                        or verification.get("status") not in ("not_rejected", "rejected", "unavailable")
                        or verification["status"] != record.get("binradar_verification")):
                    raise ValueError("missing completed Single mutation result")
                details["verification"] = verification["status"]
            elif stage in (*GPE_ARMS, GPE_PAIRED):
                record = json.loads(stdout_path.read_bytes())
                if not isinstance(record, dict) or record.get("verified") is not False:
                    raise ValueError(f"invalid GPE result from {stage}")
                fmt = record.get("format")
                if stage == GPE_PAIRED:
                    if fmt != "gpe-paired-result-v1" or not isinstance(record.get("arms"), dict):
                        raise ValueError("expected gpe-paired-result-v1 output")
                    details["gpe_status"] = record.get("status")
                    details["matched"] = bool(record.get("matched"))
                    details["gpe_has_candidate"] = any(
                        isinstance(a, dict) and a.get("status") == "evaluated" and a.get("reconciled") is True
                        for a in record["arms"].values()
                    )
                else:
                    if fmt != "gpe-subject-result-v1":
                        raise ValueError("expected gpe-subject-result-v1 output")
                    details["gpe_status"] = record.get("status")
                    details["gpe_has_candidate"] = (
                        record.get("status") == "evaluated" and record.get("reconciled") is True
                    )
                if saved_result is None:
                    names = tuple(receipt["arms"]) if stage == GPE_PAIRED else (stage.removeprefix("gpe-"),)
                    details["gpe_has_candidate"] = any(receipt["arms"][name].get("publication") for name in names)
            elif stage == GPE_VERIFY:
                record = json.loads(stdout_path.read_bytes())
                if (not isinstance(record, dict)
                        or record.get("verdict") not in ("not_rejected", "rejected", "unavailable")):
                    raise ValueError("missing completed GPE verification result")
                details["verification"] = record["verdict"]
                details["verified"] = bool(record.get("verified"))
                details["coverage"] = record.get("coverage")
                summary_path = self.verification_outputs[subject] / "summary.json"
                if not summary_path.is_file():
                    raise ValueError("verification did not save an immutable summary")
                self._attach_verification(subject, summary_path, record)
            if self.workflow == 'gpe' and stage == 'taosc-init':
                self._save_attempt(subject, init_completed=True)
            self.transition(subject, stage, "ok", **details)
            if self.stop_signal is not None:
                return
            if self.collect_only:
                if stage == 'taosc-init':
                    self.enqueue(subject, 'br-gen-con')
            elif self.workflow == "gpe":
                if stage == "taosc-init":
                    if self.dispatch[subject]['shared_original']:
                        self.enqueue(subject, GPE_PREPARE)
                    else:
                        self.transition(subject, GPE_PREPARE, "skipped", reason="per-arm preparation")
                        self._enqueue_gpe_arms(subject)
                elif stage in self.arms:
                    self._maybe_enqueue_gpe_verify(subject)
            elif stage == UPSTREAM[-1]:
                self._post_selection(subject, details["selection"])
            elif stage == PLAN:
                for following in self.arms:
                    self.enqueue(subject, following)
            elif stage in UPSTREAM:
                self.enqueue(subject, UPSTREAM[UPSTREAM.index(stage) + 1])
        except (OSError, ValueError) as exc:
            self.transition(subject, stage, "failed", **details, error=str(exc))
            if self.workflow == "gpe" and stage in self.arms:
                self._maybe_enqueue_gpe_verify(subject)

    def _settle_subjects(self) -> None:
        if self.collect_only:
            for subject in tuple(self.admitted_subjects):
                try:
                    self._settle_collection(subject)
                except (OSError, ValueError) as error:
                    cells = self.output.state['subjects'][subject]
                    stage = 'br-gen-con' if cells['br-gen-con']['status'] != 'blocked' else 'taosc-init'
                    self.transition(subject, stage, 'failed', finished=time.time(), error=str(error))
                    for name, cell in cells.items():
                        if cell['status'] == 'blocked':
                            self.transition(subject, name, 'skipped', reason='subject collection filesystem unavailable')
                    lock = self.collection_locks.pop(subject, None)
                    if lock is not None:
                        lock.close()
                    self.collection_settled.add(subject)
                    self.admitted_subjects.discard(subject)
            return
        if self.workflow != "gpe" or self.stop_signal is not None:
            return
        for subject in tuple(self.admitted_subjects):
            cells = self.output.state["subjects"][subject]
            if any(cell["status"] in ("running", "queued") for cell in cells.values()):
                continue
            if subject in self.frozen_pending and subject in self.attempt_errors:
                self.frozen_pending.pop(subject)
                for stage in self.arms:
                    if cells[stage]['status'] == 'blocked':
                        self.transition(subject, stage, 'skipped', reason='frozen source admission failed')
                receipt_path = self.attempts.get(subject)
                if receipt_path:
                    receipt = _load_attempt(receipt_path)
                    for arm in receipt['arms'].values():
                        if arm['status'] == 'pending':
                            arm.update(status='unavailable', reason='frozen source admission failed')
                    _atomic(receipt_path, receipt)
            if any(cells[stage]["status"] == "failed" for stage in ("taosc-init", GPE_PREPARE)):
                for stage in self.arms:
                    if cells[stage]['status'] == 'blocked':
                        self.transition(subject, stage, "skipped", reason="subject preparation failed")
                receipt_path = self.attempts.get(subject)
                if receipt_path:
                    receipt = _load_attempt(receipt_path)
                    for arm in receipt["arms"].values():
                        if arm["status"] == "pending":
                            arm.update(status="unavailable", reason="subject preparation failed")
                    _atomic(receipt_path, receipt)
            if cells[GPE_VERIFY]["status"] == "blocked":
                self._maybe_enqueue_gpe_verify(subject)
                if cells[GPE_VERIFY]["status"] == "queued":
                    continue
            owner = self.preparation_tasks.get(subject)
            if owner is not None:
                if not owner.done():
                    continue
                owner.result()
                del self.preparation_tasks[subject]
            if any(cell["status"] == "blocked" for cell in cells.values()):
                continue
            status = ("interrupted" if any(cell["status"] == "cancelled" for cell in cells.values())
                      else "failed" if any(cell["status"] == "failed" for cell in cells.values()) else "completed")
            self._save_attempt(subject, status=status, cleanup={"status": "complete", "owned_processes_reaped": True,
                               "remaining_seconds": self.clocks[subject].remaining("subject_end")} if subject in self.clocks else {})
            if subject in self.attempts:
                self._pin_attempt_snapshot(subject)
            self.admitted_subjects.remove(subject)
            lock = self.attempt_locks.pop(subject, None)
            if lock is not None:
                lock.close()

    async def run(self) -> int:
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(signum, self.stop, signum)
        print(f"Campaign: {self.output.root}\nMonitor: just experiment-watch {self.output.run_id}", flush=True)
        try:
            self._batch_transitions = True
            for subject in self.subjects:
                try:
                    self.start_subject(subject)
                except (OSError, ValueError) as exc:
                    failed_stage = self.from_stage if self.from_stage in self.stages else self.arms[0]
                    self.transition(subject, failed_stage, "failed", error=str(exc), finished=time.time())
                    for stage, cell in self.output.state["subjects"][subject].items():
                        if cell["status"] == "blocked":
                            self.transition(subject, stage, "skipped", reason="named subject evidence unavailable")
            self._batch_transitions = False
            for view in (self.output, *self.cohorts.values()):
                view.save()
            while True:
                self._settle_subjects()
                if self.stop_signal is not None:
                    self.ready.clear()
                elif self.cohorts:
                    # Check only between dispatches, after all successor jobs have been queued.
                    pending = {subject.partition("/")[0] for subject, _ in chain(self.ready, self.active.values())}
                    pending.update(subject.partition("/")[0] for subject in self.preparation_tasks)
                    for cohort, view in self.cohorts.items():
                        if cohort not in pending and view.state["status"] == "running":
                            view.finish(interrupted=False, resource_summary={
                                "scope": "shared-campaign-not-attributable-to-cohort",
                                "measurement": "unavailable",
                            })
                slots = {False: self.jobs, True: self.llm_jobs}
                for _, stage in self.active.values():
                    slots[stage in ("post-patch-llm", "gpe-llm")] -= 1
                for _ in range(len(self.ready)):
                    subject, stage = self.ready.popleft()
                    llm = stage in ("post-patch-llm", "gpe-llm")
                    admitted = self.workflow != 'gpe' or subject in self.admitted_subjects
                    if not admitted:
                        admitted = len(self.admitted_subjects) < self.jobs
                    if slots[llm] > 0 and admitted:
                        self.admitted_subjects.add(subject)
                        task = asyncio.create_task(self.execute(subject, stage))
                        self.active[task] = (subject, stage)
                        slots[llm] -= 1
                    else:
                        self.ready.append((subject, stage))
                waiting = set(self.active) | {task for task in self.preparation_tasks.values() if not task.done()}
                if not waiting:
                    self._settle_subjects()
                    if self.ready:
                        continue
                    break
                if self.frozen_pending:
                    self.fanout_wakeup = loop.create_future()
                    waiting.add(self.fanout_wakeup)
                done, _ = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
                if self.fanout_wakeup is not None:
                    done.discard(self.fanout_wakeup)
                    self.fanout_wakeup.cancel()
                    self.fanout_wakeup = None
                for task in done:
                    if task not in self.active:
                        task.result()
                        continue
                    subject, stage = self.active.pop(task)
                    try:
                        task.result()
                    except (OSError, ValueError) as exc:
                        self.transition(subject, stage, 'cancelled' if self.stop_signal is not None else 'failed',
                                        finished=time.time(), error=str(exc))
                        if self.workflow == "gpe" and stage in self.arms:
                            self._maybe_enqueue_gpe_verify(subject)
            ru_end = resource.getrusage(resource.RUSAGE_CHILDREN)
            child_ru = {
                "scope": "campaign-all-reaped-descendants",
                "rss_metric": "largest-reaped-child-high-water-mark-not-simultaneous-memory",
                "rss_scope": "process-lifetime-rusage-children-not-subtractable",
                "user_seconds": max(0.0, ru_end.ru_utime - self._rusage_start.ru_utime),
                "system_seconds": max(0.0, ru_end.ru_stime - self._rusage_start.ru_stime),
                "maximum_child_rss_kib_not_simultaneous_peak": ru_end.ru_maxrss,
            }
            if self.stop_signal is not None:
                for subject, cells in self.output.state["subjects"].items():
                    if self.cohorts and self.cohorts[subject.partition("/")[0]].state["status"] != "interrupting":
                        continue
                    for stage, cell in cells.items():
                        if cell["status"] in ("blocked", "queued"):
                            self.transition(subject, stage, "cancelled", reason="campaign interrupted")
                for view in self.cohorts.values():
                    if view.state["status"] == "interrupting":
                        view.finish(interrupted=True, resource_summary={"scope": "shared-campaign-not-attributable-to-cohort", "measurement": "unavailable"})
                for subject, path in self.attempts.items():
                    if subject not in self.admitted_subjects or subject in self.completed_resumes:
                        continue
                    receipt = _load_attempt(path)
                    for arm in receipt["arms"].values():
                        if arm["status"] == "pending":
                            arm.update(status="interrupted", reason="campaign interrupted before arm completion")
                    _atomic(path, receipt)
                    self._save_attempt(subject, status="interrupted", cleanup={"status": "complete", "owned_processes_reaped": True})
                    self._pin_attempt_snapshot(subject)
            if self.collect_only:
                self._settle_subjects()
            self.output.finish(interrupted=self.stop_signal is not None, resource_summary=child_ru)
            await self._flush_logs()
            display(str(self.output.root), self.stages)
            return 128 + self.stop_signal if self.stop_signal is not None else int(self.output.failed)
        finally:
            if self._escalate_task is not None and not self._escalate_task.done():
                self._escalate_task.cancel()
                await asyncio.gather(self._escalate_task, return_exceptions=True)
            if self.collection_executor is not None:
                self.collection_executor.shutdown(wait=True)
            for lock in chain(self.attempt_locks.values(), self.collection_locks.values()):
                lock.close()
            try:
                await self._flush_logs()
            finally:
                for view in (self.output, *self.cohorts.values()):
                    view.events.close()
            for signum in (signal.SIGINT, signal.SIGTERM):
                loop.remove_signal_handler(signum)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="new campaign, optionally starting from existing upstream artifacts; authorizes provider calls")
    run.add_argument("workdir", nargs="?", default="workdir",
                     help="init workdir relative to each subject (default workdir)")
    run.add_argument("patchdir", nargs="?", default=None,
                     help="selection output directory (default WORKDIR-patch)")
    run.add_argument("plan", nargs="?", default=None,
                     help="fresh preparation output, or existing prepared run for synthesis (default PATCHDIR/out/observations)")
    run.add_argument("--workflow", choices=("staged", "gpe"), default="staged",
                     help="staged (current default) or incremental gpe workflow")
    run.add_argument("--combined", action="store_true",
                     help="from benchmarks/, share slots across loftix/exp.list and arvo/exp.list")
    run.add_argument("--exp-list", type=Path,
                     help="replace the default list(s); paths relative to cwd, prefixed with loftix/ or arvo/ in combined mode")
    run.add_argument("--from-stage",
                     choices=ALL_FROM_STAGES,
                     default=STAGES[0],
                     help="start stage for the selected workflow (default taosc-init)")
    run.add_argument("--paired", action="store_true", help="share one resident across no-LLM then gated LLM synthesis")
    run.add_argument("--no-llm", action="store_true",
                     help="for --workflow gpe, run only no-LLM synthesis without skipping init or independent verification")
    verification = run.add_mutually_exclusive_group()
    verification.add_argument("--no-gpe-verify", action="store_true",
                              help="for --workflow gpe, skip independent gpe-verify stage")
    verification.add_argument('--gpe-verify', action='store_true',
                              help='explicitly enable independent FINAL, including fixed-only diagnostics')
    run.add_argument("--gpe-final-cap", type=positive_seconds, default=None,
                     help="FINAL reservation cap inside the subject clock (frozen: one third; live: 15%%)")
    run.add_argument("--collect-only", action="store_true", help="collect original SYSTEM inputs with exactly init then br-gen-con")
    run.add_argument("--collect-timeout", type=positive, default=None, help="producer timeout in collection-only mode (default 7200 seconds)")
    run.add_argument("--frozen-from", help="subject-relative existing source init workdir; never launches a producer")
    run.add_argument("--freeze-at", help="inclusive minimizer-result seconds, exact to milliseconds; omit for all inputs")
    run.add_argument("--verify-frozen-tail", action=argparse.BooleanOptionalAction, default=None,
                     help="verify excluded temporal suffix separately after selected-scope FINAL; fresh verification inherits unless explicitly disabled")
    run.add_argument("--shared-original", action="store_true", help="one producer/planner owner, private arm consumers")
    run.add_argument("--prepare-only", action="store_true", help="publish shared preparation without running arms")
    run.add_argument("--source-attempt", help="named attempt ID or subject-relative attempt.json for verification-only")
    run.add_argument("--reuse-attempt", help="named attempt whose authenticated shared preparation is reused in a fresh attempt")
    run.add_argument("--resume-attempt", help="named attempt to resume; an explicit larger --subject-timeout durably extends its spent clock")
    run.add_argument("--held-out-input", action="append", type=Path, default=[], help="subject-relative held-out FINAL input; repeatable")
    run.add_argument("--max-destinations", default="16", help="ordered admitted action limit, or all for parity")
    run.add_argument("--session-feedback", action=argparse.BooleanOptionalAction, default=None,
                     help="tool-free review for GPE LLM/paired runs (default on; may incur one provider call)")
    run.add_argument("--fixed-only", action="store_true", help="provider-free no-LLM fixed-guard diagnostic, not FINAL")
    run.add_argument("--case-timeout", type=positive_seconds, default=None)
    run.add_argument("--memory-mb", type=positive, default=None)
    run.add_argument("--concrete-child-timeout", type=positive, default=None)
    run.add_argument('--child-timeout', type=positive, default=None)
    run.add_argument('--replay-child-timeout', type=positive, default=None)
    run.add_argument('--replay-no-observation-limit', type=int, default=None)
    run.add_argument('--qemu-rand-seed', default=None)
    run.add_argument('--e9patch', default=None)
    run.add_argument("--planner-timeout", type=positive_seconds, default=None)
    run.add_argument("--warm-timeout", type=float, default=None, help="soft warm-admission seconds; 0 disables only this cap")
    run.add_argument("--mount-namespace", action=argparse.BooleanOptionalAction, default=None)
    run.add_argument("--capture-max-bytes", type=positive, default=None)
    run.add_argument("--lifetime-source", choices=("plt", "qasan"), default=None)
    run.add_argument("--subject-timeout", type=positive_seconds, default=None,
                     help="subject wall-clock seconds (default 7200 for GPE search; collection only if explicit)")
    run.add_argument("--cpu-cap", type=positive_seconds,
                     default=os.environ.get("BINRADAR_EXPERIMENT_CPU_CAP") or None,
                     help="declared campaign CPU allowance for equal-budget comparison")
    run.add_argument("--memory-cap-bytes", type=positive,
                     default=os.environ.get("BINRADAR_EXPERIMENT_MEMORY_CAP_BYTES") or None,
                     help="declared campaign memory cap in bytes for equal-budget comparison")
    run.add_argument("--disk-cap-bytes", type=positive,
                     default=os.environ.get("BINRADAR_EXPERIMENT_DISK_CAP_BYTES") or None,
                     help="declared campaign disk cap in bytes for equal-budget comparison")
    run.add_argument("--llm-slot-dir", type=Path, default=os.environ.get("BINRADAR_EXPERIMENT_LLM_SLOT_DIR") or None,
                     help="shared local LLM slot pool; default /tmp/binradar-llm-slots-UID")
    run.add_argument("--jobs", type=positive, default=os.environ.get("BINRADAR_EXPERIMENT_JOBS") or "50",
                     help="ordinary foreground stage slots and GPE admitted-subject limit; one shared owner per admitted subject, not an extra foreground slot (default 50)")
    run.add_argument("--llm-jobs", type=positive, default=os.environ.get("BINRADAR_EXPERIMENT_LLM_JOBS") or "10",
                     help="independent LLM stage slots only; init, preparation, no-LLM and FINAL use --jobs (default 10)")
    run.add_argument("--llm-slots", type=positive, default=os.environ.get("BINRADAR_EXPERIMENT_LLM_SLOTS") or "3",
                     help="concurrent provider operations per shared slot directory, independent or paired (default 3)")
    run.add_argument("--graceful-timeout", type=positive_seconds,
                     default=os.environ.get("BINRADAR_EXPERIMENT_GRACE_SECONDS") or "15",
                     help="seconds after SIGINT/SIGTERM before escalating to SIGTERM/SIGKILL")
    comparison = commands.add_parser("compare", help="compare declared budgets in two saved campaigns; no execution or cutover")
    comparison.add_argument("baseline")
    comparison.add_argument("candidate")
    for name in ("status", "watch"):
        command = commands.add_parser(name, help="read existing campaign state")
        command.add_argument("run", nargs="?", default="latest")
    web = commands.add_parser("web", help="view campaigns and preserve local archives (default 127.0.0.1:8080)")
    web.add_argument("run", nargs="?", default="latest", help="campaign ID, campaign or extracted archive directory (default latest)")
    web.add_argument("--bind", type=IPv4Address, default="127.0.0.1", metavar="ADDRESS",
                     help="IPv4 address (default 127.0.0.1; 0.0.0.0 exposes logs on all interfaces without authentication)")
    web.add_argument("--port", type=int, default=8080, help="local port (default 8080, 0 for automatic)")
    command = commands.add_parser("log", help="follow retained stdout and stderr")
    command.add_argument("subject")
    command.add_argument("stage", nargs="?", default="")
    command.add_argument("run", nargs="?", default="latest")
    args = parser.parse_args()
    try:
        if args.command == "run":
            return asyncio.run(Campaign(args).run())
        if args.command == "compare":
            from experiment_compare import compare
            from experiment_monitor import _MonitorError
            try:
                report = compare(args.baseline, args.candidate)
            except _MonitorError as exc:
                raise ValueError(str(exc)) from exc
            print(json.dumps(report, indent=2, allow_nan=False))
            return int(report['configured_parity'] != 'equal')
        if args.command in ("status", "watch"):
            return display(args.run, STAGES, watch=args.command == "watch")
        if args.command == "web":
            from experiment_web import serve
            if not 0 <= args.port <= 65535:
                parser.error("--port must be between 0 and 65535")
            return serve(args.run, STAGES, args.bind, args.port)
        return log(args.subject, args.stage, args.run, STAGES)
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
