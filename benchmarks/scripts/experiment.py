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
        if stage.startswith("post-patch-") and stage != "post-patch-plan":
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

    def finish(self, interrupted: bool) -> None:
        status = "interrupted" if interrupted else "failed" if self.failed else "completed"
        self.save(status=status, finished=time.time())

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
        self.work = relative(args.workdir)
        self.patch = relative(args.patchdir if args.patchdir is not None else f"{self.work}-patch")
        self.plan = relative(args.plan if args.plan is not None else f"{self.patch}/out/observations")
        if Path(self.patch) == Path(self.work) or Path(self.work) in Path(self.patch).parents:
            raise ValueError("patchdir must be outside workdir")
        inventories = _inventories(args.combined, args.exp_list)
        self.subjects = inventories[""]
        self.jobs, self.llm_jobs = args.jobs, args.llm_jobs
        self.llm_slots = args.llm_slots
        self.grace_seconds = args.graceful_timeout
        self.paired = args.paired
        self.arms = ("post-patch-paired",) if self.paired else ARMS
        self.stages = (*UPSTREAM, SINGLE, PLAN, *self.arms)
        self.from_stage = args.from_stage
        if self.from_stage not in (*self.stages, "post-patch-synthesis"):
            raise ValueError(f"{self.from_stage} is incompatible with {'paired' if self.paired else 'independent'} mode")
        self.llm_slot_dir = (args.llm_slot_dir or Path(f"/tmp/binradar-llm-slots-{os.getuid()}")).resolve()
        roots = _reserve_runs(inventories, self.stages)
        manifest: dict = dict(schema_version=1, created=time.time(), from_stage=self.from_stage,
                        workdir=self.work, patchdir=self.patch, plan=self.plan,
                        jobs=self.jobs, llm_jobs=self.llm_jobs, llm_slots=self.llm_slots,
                        mode="paired" if self.paired else "independent", stages=self.stages,
                        llm_slot_dir=str(self.llm_slot_dir))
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
        self.stop_signal: int | None = None
        self.force_kill = False
        self._escalate_task: asyncio.Task | None = None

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
        return command + ["post-patch", stage.removeprefix("post-patch-"), self.patch, self.plan]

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
                    "BINRADAR_EXPERIMENT_LLM_SLOT_DIR"):
            environment.pop(key, None)
        details: dict[str, object] = {}
        if local.progress is not None:
            progress = str(local.progress.resolve())
            environment["BINRADAR_EXPERIMENT_PROGRESS"] = progress
            details["progress_file"] = progress
            if stage in ("post-patch-llm", "post-patch-paired"):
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
        try:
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
        if code:
            if self.stop_signal is not None:
                self.transition(subject, stage, "cancelled", **details, reason="campaign interrupted")
            else:
                self.transition(subject, stage, "failed", **details,
                                error=f"exit {exitval}, signal {sig}; stderr: {stderr_path.absolute()}")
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
            self.transition(subject, stage, "ok", **details)
            if self.stop_signal is not None:
                return
            if stage == UPSTREAM[-1]:
                self._post_selection(subject, details["selection"])
            elif stage == PLAN:
                for following in self.arms:
                    self.enqueue(subject, following)
            elif stage in UPSTREAM:
                self.enqueue(subject, UPSTREAM[UPSTREAM.index(stage) + 1])
        except (OSError, ValueError) as exc:
            self.transition(subject, stage, "failed", **details, error=str(exc))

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
                            view.finish(interrupted=False)
                slots = {False: self.jobs, True: self.llm_jobs}
                for _, stage in self.active.values():
                    slots[stage == "post-patch-llm"] -= 1
                for _ in range(len(self.ready)):
                    subject, stage = self.ready.popleft()
                    llm = stage == "post-patch-llm"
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
            if self.stop_signal is not None:
                for subject, cells in self.output.state["subjects"].items():
                    if self.cohorts and self.cohorts[subject.partition("/")[0]].state["status"] != "interrupting":
                        continue
                    for stage, cell in cells.items():
                        if cell["status"] in ("blocked", "queued"):
                            self.transition(subject, stage, "cancelled", reason="campaign interrupted")
                for view in self.cohorts.values():
                    if view.state["status"] == "interrupting":
                        view.finish(interrupted=True)
            self.output.finish(interrupted=self.stop_signal is not None)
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
    run.add_argument("--combined", action="store_true",
                     help="from benchmarks/, share slots across loftix/exp.list and arvo/exp.list")
    run.add_argument("--exp-list", type=Path,
                     help="replace the default list(s); paths relative to cwd, prefixed with loftix/ or arvo/ in combined mode")
    run.add_argument("--from-stage",
                     choices=(*STAGES, "post-patch-synthesis", "post-patch-paired"),
                     default=STAGES[0],
                     help="post-patch-single checks selected Singles only, without synthesis or providers; "
                          "post-patch-no-llm/llm/paired run only that arm, "
                          "post-patch-synthesis runs all synthesis arms for the mode (default taosc-init)")
    run.add_argument("--paired", action="store_true", help="share one resident across no-LLM then gated LLM synthesis")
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
