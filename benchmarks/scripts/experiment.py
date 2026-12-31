#!/usr/bin/env python3
"""Subject-local benchmark pipeline scheduler."""
from __future__ import annotations

import argparse
import asyncio
from collections import deque
from datetime import datetime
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
    *GPE_ARMS, GPE_PAIRED, "gpe-synthesis", GPE_VERIFY,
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
        (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        self.state: dict = dict(pid=os.getpid(), created=manifest["created"], workdir=manifest["workdir"],
                          status="running", subjects={
            subject: {stage: {"status": "blocked"} for stage in manifest["stages"]} for subject in subjects
        })
        self.events = (root / "events.jsonl").open("a", buffering=1)
        self.counts = {stage: 0 for stage in manifest["stages"]}
        self.failed = False
        self.save()
        link(root.parent / "latest", root)

    def save(self, **changes) -> None:
        self.state.update(updated=time.time(), **changes)
        temporary = self.root / "state.json.tmp"
        temporary.write_text(json.dumps(self.state) + "\n")
        temporary.replace(self.root / "state.json")

    def transition(self, subject: str, stage: str, status: str, when: float, details: dict) -> None:
        entry = self.state["subjects"][subject][stage]
        entry.update(status=status, **details)
        self.failed |= status == "failed"
        self.events.write(json.dumps(dict(time=when, subject=subject, stage=stage, **entry)) + "\n")
        self.save()

    def finish(self, interrupted: bool, resource_summary: dict | None = None) -> None:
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
        self.work = relative(args.workdir)
        self.patch = relative(args.patchdir if args.patchdir is not None else f"{self.work}-patch")
        self.plan = relative(args.plan if args.plan is not None else f"{self.patch}/out/observations")
        if self.workflow == "staged":
            if Path(self.patch) == Path(self.work) or Path(self.work) in Path(self.patch).parents:
                raise ValueError("patchdir must be outside workdir")
        else:
            self.gpe_dir = relative(args.patchdir if args.patchdir is not None else f"{self.work}-gpe")
            self.verify_dir = relative(args.plan if args.plan is not None else f"{self.gpe_dir}/verify")
            if Path(self.gpe_dir) == Path(self.work) or Path(self.work) in Path(self.gpe_dir).parents:
                raise ValueError("gpe output directory must be outside workdir")
        inventories = _inventories(args.combined, args.exp_list)
        self.subjects = inventories[""]
        self.jobs, self.llm_jobs = args.jobs, args.llm_jobs
        self.llm_slots = args.llm_slots
        self.grace_seconds = args.graceful_timeout
        self.paired = args.paired
        self.no_gpe_verify = bool(getattr(args, "no_gpe_verify", False))
        self.subject_timeout: float | None = getattr(args, "subject_timeout", None)
        if self.workflow == "gpe" and self.subject_timeout is None:
            self.subject_timeout = 7200.0
        self.cpu_cap: float | None = getattr(args, "cpu_cap", None)
        self.memory_cap_bytes: int | None = getattr(args, "memory_cap_bytes", None)
        self.disk_cap_bytes: int | None = getattr(args, "disk_cap_bytes", None)
        if self.workflow == "gpe":
            self.arms = (GPE_PAIRED,) if self.paired else GPE_ARMS
            self.stages = ("taosc-init", *self.arms, GPE_VERIFY)
            valid_from = (*self.stages, "gpe-synthesis")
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
        self.llm_slot_dir = (args.llm_slot_dir or Path(f"/tmp/binradar-llm-slots-{os.getuid()}")).resolve()
        roots = _reserve_runs(inventories, self.stages)
        manifest: dict = dict(
            schema_version=1, workflow=self.workflow, created=time.time(),
            from_stage=self.from_stage, workdir=self.work,
            patchdir=self.gpe_dir if self.workflow == "gpe" else self.patch,
            plan=self.verify_dir if self.workflow == "gpe" else self.plan,
            jobs=self.jobs, llm_jobs=self.llm_jobs, llm_slots=self.llm_slots,
            mode="paired" if self.paired else "independent", stages=self.stages,
            llm_slot_dir=str(self.llm_slot_dir),
        )
        if self.subject_timeout is not None:
            manifest["budget_scope"] = "subject-end-to-end"
            manifest["subject_timeout"] = self.subject_timeout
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
        self.ready: deque[tuple[str, str]] = deque()
        self.active: dict[asyncio.Task, tuple[str, str]] = {}
        self.processes: set[asyncio.subprocess.Process] = set()
        self.subject_deadlines: dict[str, float] = {}
        self.stop_signal: int | None = None
        self.force_kill = False
        self._escalate_task: asyncio.Task | None = None
        self._rusage_start = resource.getrusage(resource.RUSAGE_CHILDREN)

    def _views(self, subject: str):
        if self.cohorts:
            cohort, _, name = subject.partition("/")
            yield self.cohorts[cohort], name
        yield self.output, subject

    def transition(self, subject: str, stage: str, status: str, **details) -> None:
        when = time.time()
        for view, name in self._views(subject):
            view.transition(name, stage, status, when, details)

    def enqueue(self, subject: str, stage: str) -> None:
        self.transition(subject, stage, "queued")
        self.ready.append((subject, stage))

    def selection_kind(self, subject: str) -> str:
        marker = Path(subject) / self.patch / "patch-selection.json"
        selection = json.loads(marker.read_text())
        if not isinstance(selection, dict) or selection.get("status") != "selected" or selection.get("selection") not in ("erm", "single"):
            raise ValueError(f"{marker}: not a published ERM or Single selection")
        return selection["selection"]

    def start_subject(self, subject: str) -> None:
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
        if self.from_stage == "taosc-init":
            self.enqueue(subject, "taosc-init")
            return
        self.transition(subject, "taosc-init", "skipped", reason=reason)
        if self.from_stage == GPE_VERIFY:
            for arm in self.arms:
                self.transition(subject, arm, "skipped", reason=reason)
            if self.no_gpe_verify:
                self.transition(subject, GPE_VERIFY, "skipped", reason="verification disabled")
            else:
                self.enqueue(subject, GPE_VERIFY)
            return
        requested = self.arms if self.from_stage == "gpe-synthesis" else (self.from_stage,)
        for arm in self.arms:
            if arm in requested:
                self.enqueue(subject, arm)
            else:
                self.transition(subject, arm, "skipped", reason=reason)

    def _maybe_enqueue_gpe_verify(self, subject: str) -> None:
        cells = self.output.state["subjects"][subject]
        if cells[GPE_VERIFY]["status"] != "blocked":
            return
        arm_statuses = [cells[arm]["status"] for arm in self.arms]
        if any(st in ("blocked", "queued", "running") for st in arm_statuses):
            return
        if self.no_gpe_verify:
            self.transition(subject, GPE_VERIFY, "skipped", reason="verification disabled")
            return
        has_candidate = any(
            cells[arm].get("status") == "ok" and cells[arm].get("gpe_has_candidate") is True
            for arm in self.arms
        )
        if not has_candidate:
            self.transition(subject, GPE_VERIFY, "skipped", reason="no published GPE candidate to verify")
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
            return command + [stage, self.work]
        if stage == UPSTREAM[-1]:
            return command + [stage, self.work, f"{self.work}/out/br-gen-con", "--output", self.patch]
        if stage in (*GPE_ARMS, GPE_PAIRED):
            mode = stage.removeprefix("gpe-")
            return command + ["gpe-run", mode, self.work, f"{self.gpe_dir}/{mode}"]
        if stage == GPE_VERIFY:
            mode = "--paired" if self.paired else "--independent"
            return command + ["gpe-verify", self.work, self.gpe_dir, self.verify_dir, mode]
        return command + ["post-patch", stage.removeprefix("post-patch-"), self.patch, self.plan]

    def _subject_remaining(self, subject: str) -> float | None:
        if self.subject_timeout is None:
            return None
        deadline = self.subject_deadlines.get(subject)
        if deadline is None:
            deadline = time.monotonic() + self.subject_timeout
            self.subject_deadlines[subject] = deadline
        return max(0.0, deadline - time.monotonic())

    async def execute(self, subject: str, stage: str) -> None:
        if self.stop_signal is not None:
            return
        logs = [_JobLog(view, name, stage, self.command(name, stage)) for view, name in self._views(subject)]
        local, launch = logs[0], logs[-1]
        if launch is not local:
            launch.link_to(local)
        stdout_path, stderr_path = local.stdout, local.stderr
        environment = os.environ.copy()
        for key in ("BINRADAR_EXPERIMENT_PROGRESS", "BINRADAR_EXPERIMENT_LLM_SLOTS",
                    "BINRADAR_EXPERIMENT_LLM_SLOT_DIR", "BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT"):
            environment.pop(key, None)
        details: dict[str, object] = {}
        remaining = self._subject_remaining(subject)
        if remaining is not None:
            if remaining <= 0 and stage != GPE_VERIFY:
                self.transition(subject, stage, "failed", finished=time.time(),
                                error="subject end-to-end budget exhausted")
                if self.workflow == "gpe" and stage in self.arms:
                    self._maybe_enqueue_gpe_verify(subject)
                return
            environment["BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT"] = f"{remaining:.3f}"
        if local.progress is not None:
            progress = str(local.progress.resolve())
            environment["BINRADAR_EXPERIMENT_PROGRESS"] = progress
            details["progress_file"] = progress
            if stage in ("post-patch-llm", "post-patch-paired", "gpe-llm", GPE_PAIRED):
                environment["BINRADAR_EXPERIMENT_LLM_SLOTS"] = str(self.llm_slots)
                environment["BINRADAR_EXPERIMENT_LLM_SLOT_DIR"] = str(self.llm_slot_dir)
        cmd = launch.command
        started = time.time()
        started_mono = time.monotonic()
        self.transition(subject, stage, "running", started=started, **details)
        with stdout_path.open("wb") as out_stream, stderr_path.open("wb") as err_stream:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.DEVNULL, stdout=out_stream, stderr=err_stream,
                start_new_session=True, env=environment,
            )
        self.processes.add(process)
        if self.stop_signal is not None:
            self._signal_process(process, signal.SIGKILL if self.force_kill else self.stop_signal)
        timed_out = False
        try:
            if remaining is not None and stage != GPE_VERIFY:
                # Allow a small cleanup margin beyond the subject budget before signalling.
                try:
                    code = await asyncio.wait_for(process.wait(), timeout=remaining + 30.0)
                except asyncio.TimeoutError:
                    timed_out = True
                    self._signal_process(process, signal.SIGTERM)
                    try:
                        code = await asyncio.wait_for(process.wait(), timeout=min(self.grace_seconds, 10.0))
                    except asyncio.TimeoutError:
                        self._signal_process(process, signal.SIGKILL)
                        code = await process.wait()
            else:
                code = await process.wait()
        finally:
            self.processes.discard(process)
        finished = time.time()
        runtime = max(0.0, time.monotonic() - started_mono)
        exitval = code if code >= 0 else 0
        sig = -code if code < 0 else 0
        receive = stdout_path.stat().st_size if stdout_path.exists() else 0
        outcome = f"\t:\t{started:.3f}\t{runtime:10.3f}\t0\t{receive}\t{exitval}\t{sig}\t"
        for job in logs:
            job.record(outcome)
        details = {"finished": finished, "exit": exitval, "signal": sig}
        if timed_out:
            self.transition(subject, stage, "failed", **details,
                            error=f"subject timeout exceeded ({self.subject_timeout}s)")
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
            elif stage == GPE_VERIFY:
                record = json.loads(stdout_path.read_bytes())
                if (not isinstance(record, dict)
                        or record.get("verdict") not in ("not_rejected", "rejected", "unavailable")):
                    raise ValueError("missing completed GPE verification result")
                details["verification"] = record["verdict"]
                details["verified"] = bool(record.get("verified"))
                details["coverage"] = record.get("coverage")
            self.transition(subject, stage, "ok", **details)
            if self.stop_signal is not None:
                return
            if self.workflow == "gpe":
                if stage == "taosc-init":
                    for arm in self.arms:
                        self.enqueue(subject, arm)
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

    async def run(self) -> int:
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(signum, self.stop, signum)
        print(f"Campaign: {self.output.root}\nMonitor: just experiment-watch {self.output.run_id}", flush=True)
        try:
            for subject in self.subjects:
                self.start_subject(subject)
            while True:
                if self.stop_signal is not None:
                    self.ready.clear()
                elif self.cohorts:
                    # Check only between dispatches, after all successor jobs have been queued.
                    pending = {subject.partition("/")[0] for subject, _ in chain(self.ready, self.active.values())}
                    for cohort, view in self.cohorts.items():
                        if cohort not in pending and view.state["status"] == "running":
                            ru_now = resource.getrusage(resource.RUSAGE_CHILDREN)
                            view.finish(interrupted=False, resource_summary={
                                "user_seconds": max(0.0, ru_now.ru_utime - self._rusage_start.ru_utime),
                                "system_seconds": max(0.0, ru_now.ru_stime - self._rusage_start.ru_stime),
                                "max_rss_kb": ru_now.ru_maxrss,
                            })
                slots = {False: self.jobs, True: self.llm_jobs}
                for _, stage in self.active.values():
                    slots[stage in ("post-patch-llm", "gpe-llm")] -= 1
                for _ in range(len(self.ready)):
                    subject, stage = self.ready.popleft()
                    llm = stage in ("post-patch-llm", "gpe-llm")
                    if slots[llm]:
                        task = asyncio.create_task(self.execute(subject, stage))
                        self.active[task] = (subject, stage)
                        slots[llm] -= 1
                    else:
                        self.ready.append((subject, stage))
                if not self.active:
                    break
                done, _ = await asyncio.wait(self.active, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    subject, stage = self.active.pop(task)
                    try:
                        task.result()
                    except (OSError, ValueError) as exc:
                        self.transition(subject, stage, "failed", finished=time.time(), error=str(exc))
            ru_end = resource.getrusage(resource.RUSAGE_CHILDREN)
            child_ru = {
                "user_seconds": max(0.0, ru_end.ru_utime - self._rusage_start.ru_utime),
                "system_seconds": max(0.0, ru_end.ru_stime - self._rusage_start.ru_stime),
                "max_rss_kb": ru_end.ru_maxrss,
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
                        view.finish(interrupted=True, resource_summary=child_ru)
            self.output.finish(interrupted=self.stop_signal is not None, resource_summary=child_ru)
            display(str(self.output.root), self.stages)
            return 128 + self.stop_signal if self.stop_signal is not None else int(self.output.failed)
        finally:
            if self._escalate_task is not None and not self._escalate_task.done():
                self._escalate_task.cancel()
                await asyncio.gather(self._escalate_task, return_exceptions=True)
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
    run.add_argument("--no-gpe-verify", action="store_true",
                     help="for --workflow gpe, skip independent gpe-verify stage")
    run.add_argument("--subject-timeout", type=positive_seconds,
                     default=os.environ.get("BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT") or None,
                     help="end-to-end subject wall-clock budget in seconds (default 7200 for gpe)")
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
                     help="active ordinary jobs, including entire paired runs (default 50)")
    run.add_argument("--llm-jobs", type=positive, default=os.environ.get("BINRADAR_EXPERIMENT_LLM_JOBS") or "10",
                     help="active independent LLM runners, including preparation and slot waits (default 10)")
    run.add_argument("--llm-slots", type=positive, default=os.environ.get("BINRADAR_EXPERIMENT_LLM_SLOTS") or "3",
                     help="concurrent LLM syntheses per shared slot directory, independent or paired (default 3)")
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
