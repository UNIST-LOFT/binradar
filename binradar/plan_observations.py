"""Offline observation planning; never enters an ordinary BinRadar run.

Only local original artifacts and immutable input copies are executed. Workers
run directly under the caller's container permissions and inherited limits.
The output is analysis evidence, not a repair verdict or runtime slot ABI.
"""
from __future__ import annotations

import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import hashlib
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time

import sbsv
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from . import binradar_verifier as verifier, paths
from .observation_analysis import plan_observations

_MAX_TRACE_BYTES = 256 * 1024 * 1024
_MAX_INPUT_BYTES = 64 * 1024 * 1024


class AnalysisError(ValueError):
    """No slot may be admitted from this execution/evidence."""


class _SharedFailure(AnalysisError):
    """Identity/storage failures invalidate the invocation, not just a case."""


class PlanningTimeout(Exception):
    """The invocation exhausted its shared wall-time budget."""


class _Budget:
    def __init__(self, seconds: float):
        self.seconds = seconds
        self.expires = time.monotonic() + seconds
        # One shared budget: keep a bounded final portion for analyzing completed
        # pairs rather than letting the last guest consume the entire allowance.
        self.analysis_reserve = min(60.0, seconds / 4)
        self.phase = "preparation"

    def _expire(self, *_):
        raise PlanningTimeout(f"planning exceeded {self.seconds:g} seconds during {self.phase}")

    def remaining(self) -> float:
        remaining = self.expires - time.monotonic()
        if remaining <= 0:
            self._expire()
        return remaining

    def collection_remaining(self) -> float:
        return max(0.0, self.remaining() - self.analysis_reserve)

    def __enter__(self):
        remaining = self.remaining()
        self.handler = signal.signal(signal.SIGALRM, self._expire)
        signal.setitimer(signal.ITIMER_REAL, remaining)
        return self

    def __exit__(self, *_):
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, self.handler)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_frozen(source: Path, destination: Path) -> str:
    if source.is_symlink() or not source.is_file():
        raise AnalysisError(f"not a regular immutable input: {source}")
    before = source.stat()
    shutil.copyfile(source, destination)
    after = source.stat()
    identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    digest = _sha256(destination)
    if identity(before) != identity(after) or digest != _sha256(source):
        raise AnalysisError(f"input changed during capture: {source}")
    return digest


def _address(text: str) -> int:
    try:
        value = int(text, 16)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected an ELF hexadecimal address") from error
    if not 0 < value < 2**64:
        raise argparse.ArgumentTypeError("ELF address is zero or out of range")
    return value


def _concrete_source(run: Path) -> dict[str, str]:
    result = {}
    for field, name in (("identity_sha256", "original-identity.json"), ("minimizer_sha256", "minimizer.sbsv")):
        path = run / name
        if path.is_symlink() or not path.is_file():
            raise AnalysisError(f"missing regular concrete producer file: {name}")
        result[field] = _sha256(path)
    return result


def _corpus(run: Path, digest: str, location: int) -> tuple[list[dict], list[str]]:
    """Read the existing original-only producer contract, not a new corpus ABI."""
    identity_path = run / "original-identity.json"
    if identity_path.is_symlink():
        raise AnalysisError("symlinked concrete identity")
    identity = json.loads(identity_path.read_text())
    invocation = identity.get("invocation")
    if (identity.get("schema_version") != 1
            or identity.get("kind") != "original-only-minimizer"
            or identity.get("original_sha256") != digest
            or int(str(identity.get("patch_location")), 16) != location
            or not isinstance(invocation, list)
            or any(not isinstance(arg, str) for arg in invocation)):
        raise AnalysisError("concrete producer artifact/site/invocation identity mismatch")
    poc = identity.get("poc")
    if not isinstance(poc, dict) or not isinstance(poc.get("sha256"), str):
        raise AnalysisError("concrete producer lacks representative PoC identity")
    manifest = run / "minimizer.sbsv"
    if manifest.is_symlink():
        raise AnalysisError("symlinked concrete manifest")
    parser = sbsv.parser()
    parser.add_schema("[testcase] [original-result] [id: int] [file: str] [input-sha256: str] "
                      + verifier.PROBE_RESULT_SCHEMA_V4.removeprefix("[probe-info] ")
                      + " [time: int]")
    cases, seen, terminal = [], set(), False
    with manifest.open() as stream:
        if stream.readline() != "[minimizer] [baseline] [version 1] [baseline original]\n":
            raise AnalysisError("concrete corpus is not an original-only v1 baseline")
        for line in stream:
            if not line.endswith("\n"):
                raise AnalysisError("incomplete concrete manifest")
            if "[minimizer] [done]" in line or "[minimizer] [stopped] [reason wall-time-reached]" in line:
                terminal = True
            elif "[original-result" in line:
                if terminal:
                    raise AnalysisError("concrete row follows terminal marker")
                row = parser.parse_line_detached(line)
                if row is None:
                    raise AnalysisError("malformed concrete observation")
                data = dict(row.data)
                case_id, filename = data.get("id"), data.get("file")
                if (type(case_id) is not int or case_id < 0 or case_id in seen
                        or not isinstance(filename, str) or Path(filename).name != filename
                        or filename in ("", ".", "..")
                        or data.get("version") != verifier.CURRENT_PROBE_RESULT_VERSION
                        or data.get("concrete-oracle") != verifier.CONCRETE_ORACLE
                        or data.get("patch-loc") != location
                        or type(data.get("patch-hit")) is not int or data["patch-hit"] <= 0):
                    raise AnalysisError("invalid concrete observation identity")
                source = run / "minimized" / filename
                if source.is_symlink() or not source.is_file() or _sha256(source) != data.get("input-sha256"):
                    raise AnalysisError("concrete input identity changed")
                fault = None
                if data.get("exit") == "crash":
                    fault = verifier.concrete_fault_addr_from_row(data)
                    if not fault:
                        raise AnalysisError("concrete crash lacks current QASAN fault identity")
                    outcome = "crash"
                elif (data.get("exit") == "ok" and data.get("concrete-fault-valid") is False
                      and data.get("fault-addr") == 0):
                    outcome = "normal"
                else:
                    raise AnalysisError("unknown concrete outcome")
                seen.add(case_id)
                cases.append({"case_id": f"corpus:{case_id}", "path": source,
                              "sha256": data["input-sha256"], "outcome": outcome, "fault": fault,
                              "representative": data["input-sha256"] == poc["sha256"]})
    if not terminal:
        raise AnalysisError("concrete corpus lacks completed minimizer marker")
    faults = {case["fault"] for case in cases if case["representative"]}
    if len(faults) != 1 or None in faults:
        raise AnalysisError("representative PoC lacks a consistent concrete target crash")
    target = faults.pop()
    for case in cases:
        if case["outcome"] == "crash":
            case["outcome"] = "target_crash" if case["fault"] == target else "other_crash"
    return cases, invocation


def _environment(scratch: Path, perturb: int) -> dict[str, str]:
    # Do not inherit preload hooks, credentials, symbolic/replay modes or E9 state.
    return {
        "PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C",
        "HOME": str(scratch), "TMPDIR": str(scratch),
        # Decimal, never zero-padded: glibc parses MALLOC_PERTURB_ with
        # strtol(..., 0), so "085" is invalid octal and silently disables
        # perturbation instead of producing the 85 seed.
        "MALLOC_PERTURB_": str(perturb),
        "BINRADAR_OBS_ANALYSIS": "1",
        "BINRADAR_FORKSERVER_ENABLE": "0", "BINRADAR_REPLAY_SERVER": "0",
        "BINRADAR_MEMCHECK_ENABLE": "1", "BINRADAR_MEMCHECK_POLICY": verifier.MEMCHECK_POLICY,
        "BINRADAR_TRACE_FILE": "none", "BINRADAR_OSPREY_ENABLE": "0",
    }


_worker_context = threading.local()


class _WorkerPool:
    """Only the main thread owns alarms; cancellation drains every process group."""

    def __init__(self, workers: int, scratches: list[Path]):
        self.executor = ThreadPoolExecutor(max_workers=workers)
        self.lock = threading.Lock()
        self.processes = set()
        self.stopped = False
        self.available = list(scratches)

    def _invoke(self, function, args):
        with self.lock:
            if self.stopped:
                return None
            scratch = self.available.pop()
        _worker_context.pool = self
        try:
            return function(scratch, *args)
        finally:
            _worker_context.pool = None
            with self.lock:
                self.available.append(scratch)

    def submit(self, function, *args):
        return self.executor.submit(self._invoke, function, args)

    def __enter__(self):
        return self

    def stop(self):
        with self.lock:
            self.stopped = True
            for process in self.processes:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def __exit__(self, *_):
        self.stop()
        self.executor.shutdown(wait=True, cancel_futures=True)


class _TraceBudget:
    def __init__(self, scratches: list[Path]):
        self.scratches = scratches
        self.retained = 0
        self.exhausted = False
        self.lock = threading.Lock()

    def retain(self, source: Path, destination: Path):
        with self.lock:
            if source.is_file() and not source.is_symlink():
                size = source.stat().st_size
                if self.retained + size > _MAX_TRACE_BYTES:
                    self.exhausted = True
                    source.unlink()
                    return False
                shutil.copyfile(source, destination)
                self.retained += size
                source.unlink()
            return True

    def check(self):
        with self.lock:
            size = self.retained
            for scratch in self.scratches:
                try:
                    size += (scratch / "trace.jsonl").stat().st_size
                except FileNotFoundError:
                    pass
            if size > _MAX_TRACE_BYTES:
                self.exhausted = True
            return not self.exhausted


def _await_workers(futures, budget: _Budget, traces: _TraceBudget, pool: _WorkerPool):
    pending = set(futures)
    while pending:
        budget.remaining()
        if not traces.check():
            pool.stop()
            for future in pending:
                future.cancel()
        done, pending = wait(pending, timeout=min(.02, budget.remaining()), return_when=FIRST_COMPLETED)
        for future in done:
            if future.cancelled():
                continue
            # Keep completed results after capacity cancellation. Real shared
            # identity/storage errors still invalidate the invocation.
            result = future.result()
            if result is not None:
                yield result


def _run_worker(command: list[str], scratch: Path, environment: dict[str, str],
                timeout: float, log_prefix: Path) -> int:
    """Execute directly under the caller's container policy and a host deadline."""
    with log_prefix.with_suffix(".stdout").open("wb") as output, log_prefix.with_suffix(".stderr").open("wb") as errors:
        process = subprocess.Popen(command, cwd=scratch, env=environment,
                                   stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                                   start_new_session=True)
        pool = getattr(_worker_context, "pool", None)
        try:
            if pool is not None:
                with pool.lock:
                    pool.processes.add(process)
                    if pool.stopped:
                        os.killpg(process.pid, signal.SIGKILL)
            result = process.wait(timeout=timeout)
        finally:
            # A successful leader may still have children using the private cwd.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            if pool is not None:
                with pool.lock:
                    pool.processes.discard(process)
    return result


def _read_trace(path: Path, remaining: int) -> tuple[list[dict], int]:
    if not path.is_file() or path.is_symlink():
        raise AnalysisError("tracer did not publish analysis trace")
    size = path.stat().st_size
    if size > remaining:
        raise _SharedFailure("analysis trace byte budget exceeded")
    records = []
    with path.open() as stream:
        for line in stream:
            if not line.endswith("\n"):
                raise AnalysisError("truncated trace record")
            record = json.loads(line)
            if not isinstance(record, dict):
                raise AnalysisError("invalid trace record")
            records.append(record)
    if (not records or records[0] != {"kind": "header", "schema_version": 2}
            or records[-1].get("kind") != "end"):
        raise AnalysisError("incomplete/unsupported native analysis trace")
    return records, remaining - size


def _replay_fault(records: list[dict], result: int, patch_location: int) -> dict | None:
    patches = [index for index, record in enumerate(records)
               if record.get("kind") == "patch" and record.get("pc") == patch_location]
    if not patches:
        raise AnalysisError("input did not reach patch location")
    faults = [record for record in records[patches[0] + 1:] if record.get("kind") == "fault"]
    if any(type(record.get("pc")) is not int or not isinstance(record.get("fault_kind"), str)
           for record in faults):
        raise AnalysisError("invalid native fault identity")
    signals = [record for record in faults if record["fault_kind"].startswith("signal-")]
    for record in signals:
        try:
            number = int(record["fault_kind"].removeprefix("signal-"))
        except ValueError as error:
            raise AnalysisError("invalid native signal identity") from error
        if not 1 <= number < signal.NSIG or result not in (-number, 128 + number):
            raise AnalysisError("native signal and process outcome disagree")
    if result < 0 and not signals:
        raise AnalysisError(f"worker terminated by signal {-result} without native signal identity")
    # Positive 128+N is also an ordinary guest exit status. Only native signal
    # evidence (or a negative process result above) establishes termination.
    return signals[-1] if signals else faults[-1] if faults else None


def _collect(args, output: Path, plan: dict, budget: _Budget) -> None:
    original = args.binary.absolute()
    frozen = output / "artifact.orig"
    digest = _copy_frozen(original, frozen)
    plan["artifact_orig_sha256"] = digest
    with frozen.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 64 or elf.get_machine_arch() != "x64" or not elf.little_endian:
            raise AnalysisError("observation analysis requires little-endian x86-64 ELF")
        dynamic = any(segment["p_type"] == "PT_INTERP" for segment in elf.iter_segments())
        executable_ranges = [(segment["p_vaddr"], segment["p_vaddr"] + segment["p_memsz"])
                             for segment in elf.iter_segments()
                             if segment["p_type"] == "PT_LOAD" and segment["p_flags"] & 1]
        if not all(any(start <= pc < end for start, end in executable_ranges)
                   for pc in (args.patch_location, args.fault_reference)):
            raise AnalysisError("patch/fault reference must belong to original main executable text")
    if args.concrete_run:
        run = args.concrete_run.absolute()
        source_identity = _concrete_source(run)
        plan["concrete_source"] = source_identity
        cases, invocation = _corpus(run, digest, args.patch_location)
        if args.test_cmd is not None and shlex.split(args.test_cmd) != invocation:
            raise AnalysisError("command disagrees with concrete producer invocation")
    else:
        invocation = shlex.split(args.test_cmd if args.test_cmd is not None else "@@")
        cases: list[dict] = [{"case_id": f"{outcome}:{index}", "path": path.absolute(), "outcome": outcome}
                 for outcome, inputs in (("target_crash", args.crash_input), ("normal", args.normal_input))
                 for index, path in enumerate(inputs)]
    plan["invocation"] = invocation
    # Alternate outcomes so a slow target tail cannot starve every normal case.
    groups = [sorted((case for case in cases if case["outcome"] == outcome),
                     key=lambda case: (not case.get("representative"), int(case["case_id"].split(":")[1])))[:32]
              for outcome in ("target_crash", "normal")]
    selected = [group[index] for index in range(max(map(len, groups)))
                for group in groups if index < len(group)]
    counts = plan["corpus_counts"] = {"available": len(cases), "selected": len(selected), "completed": 0}
    states = plan["collection"]["cases"] = [
        {"case_id": case["case_id"], "outcome": case["outcome"], "status": "pending", "attempts": []}
        for case in selected]
    if not all(groups):
        plan["diagnostics"].append({"code": "missing_outcome",
                                    "outcomes": [outcome for outcome, group in zip(("target_crash", "normal"), groups)
                                                 if not group]})
        if not groups[0]:
            plan["analysis_status"] = "missing_target_crash"
            return
    inputs = output / "inputs"
    traces = output / "traces"
    inputs.mkdir()
    traces.mkdir()
    plan["inputs"] = []
    for index, case in enumerate(selected):
        source = case["path"]
        if source.stat().st_size > _MAX_INPUT_BYTES:
            raise AnalysisError("input byte budget exceeded")
        destination = inputs / f"{index:04d}.input"
        copied = _copy_frozen(source, destination)
        if case.get("sha256", copied) != copied:
            raise AnalysisError("corpus input changed during snapshot")
        case.update(path=destination, sha256=copied)
        plan["inputs"].append({"case_id": case["case_id"], "outcome": case["outcome"],
                               "sha256": copied, "path": str(destination.relative_to(output))})
    tracer = str(Path(paths.TRACER_BIN).resolve(strict=True))
    runs, capture_failures = [], []
    collection = plan["collection"]
    collection["status"] = "collecting"
    with tempfile.TemporaryDirectory(prefix="binradar-observations-") as temporary:
        root = Path(temporary)
        # All worker paths have equal byte length, including the probe's path.
        # Scratch contents are reset between replays, never shared concurrently.
        workers = min(args.workers, len(selected))
        width = max(2, len(str(workers - 1)))
        scratches = [root / f"run-{index:0{width}d}" for index in range(workers)]
        for scratch in scratches:
            scratch.mkdir(mode=0o700)
        scratch = scratches[0]
        shutil.copyfile(frozen, scratch / "subject.orig")
        os.chmod(scratch / "subject.orig", 0o700)
        plt = scratch / "plt_info.txt"
        if dynamic:
            budget.phase = "models"
            environment = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C",
                           "HOME": str(scratch), "TMPDIR": str(scratch)}
            result = _run_worker(paths.find_models_command("subject.orig", "plt_info.txt", isolated=True),
                                 scratch, environment, budget.remaining(), output / "models")
            if result != 0 or not plt.is_file():
                raise AnalysisError("allocator/model metadata generation failed; see models.stderr")
        else:
            plt.write_text("")
        plt_bytes = plt.read_bytes()
        (output / "plt_info.txt").write_bytes(plt_bytes)
        trace_budget = _TraceBudget(scratches)
        arguments = [arg.replace("@@", "input") for arg in invocation]

        def replay(scratch, case, perturb, prefix, attempt, allowance, reference):
            shutil.rmtree(scratch)
            scratch.mkdir(mode=0o700)
            shutil.copyfile(frozen, scratch / "subject.orig")
            os.chmod(scratch / "subject.orig", 0o500)
            shutil.copyfile(case["path"], scratch / "input")
            plt = scratch / "plt_info.txt"
            plt.write_bytes(plt_bytes)
            environment = _environment(scratch, perturb)
            stability_only = reference is not None and perturb == 170
            mode = "oracle" if reference is None else "snapshot" if stability_only or case["outcome"] == "normal" else "full"
            environment.update(BINRADAR_OBS_PATCH_LOC=hex(args.patch_location),
                               BINRADAR_OBS_TRACE_FILE=str(scratch / "trace.jsonl"),
                               BINRADAR_OBS_MAX_EVENTS=str(args.max_events),
                               BINRADAR_OBS_MODE=mode,
                               # Equal byte lengths preserve the initial guest stack layout.
                               BINRADAR_OBS_PADDING="0" * (8 - len(mode)),
                               PLT_INFO_FILE=str(plt))
            if reference is not None:
                environment["BINRADAR_OBS_FAULT_PC"] = hex(reference)
            result = None
            started = time.monotonic()
            attempt["started_seconds"] = started - (budget.expires - budget.seconds)
            attempt["allowance_seconds"] = allowance
            try:
                result = _run_worker([tracer, "-d", "page", "subject.orig", *arguments],
                                     scratch, environment, allowance, prefix)
                attempt["returncode"] = result
            finally:
                attempt["elapsed_seconds"] = time.monotonic() - started
                retained = trace_budget.retain(scratch / "trace.jsonl", prefix.with_suffix(".jsonl"))
                if (_sha256(scratch / "subject.orig") != digest
                        or _sha256(scratch / "input") != case["sha256"]):
                    raise _SharedFailure("guest modified original/input during analysis")
                if not retained:
                    raise AnalysisError("aggregate trace capacity exhausted; attempt trace not retained")
            records, _ = _read_trace(prefix.with_suffix(".jsonl"), _MAX_TRACE_BYTES)
            status = records[-1].get("status")
            if status != "ok":
                attempt["capture_status"] = str(status or "incomplete_capture")
                raise AnalysisError(f"native capture is incomplete: {attempt['capture_status']}")
            fault = _replay_fault(records, result, args.patch_location)
            attempt["fault_reference"] = hex(fault["pc"]) if fault is not None else None
            attempt["fault_kind"] = fault["fault_kind"] if fault is not None else None
            attempt["stability_only"] = stability_only
            if stability_only:
                # A perturbation checks patch-site value stability, not a second
                # fault oracle. Preserve its real exit/fault above and raw trace;
                # never promote an unrelated signal to normal evidence.
                pass
            elif reference is None:
                if fault is None or not any(start <= fault["pc"] < end for start, end in executable_ranges):
                    raise AnalysisError("representative PoC lacks post-patch native main-image fault identity")
            elif fault is not None and fault["fault_kind"].startswith("signal-") and fault["pc"] != reference:
                raise AnalysisError(f"non-target signal ignored: expected {hex(reference)}, observed {hex(fault['pc'])}")
            elif case["outcome"] == "target_crash":
                if fault is None or fault["pc"] != reference:
                    actual = hex(fault["pc"]) if fault else None
                    raise AnalysisError(f"target input fault reference mismatch: expected {hex(reference)}, observed {actual}")
            elif fault is not None and fault["pc"] == reference:
                raise AnalysisError(f"normal input reproduced target fault {hex(reference)}")
            # Preserve the original retained trace for diagnostics. The analyzer
            # receives only the authoritative signal/target fault, never ignored
            # deferred findings on an otherwise normal execution.
            records = [record for record in records if record.get("kind") != "fault" or
                       (not stability_only and case["outcome"] == "target_crash" and record is fault)]
            attempt["status"] = "complete"
            return records, fault

        def failure(attempt, error):
            attempt.update(status="timeout" if isinstance(error, subprocess.TimeoutExpired) else "unavailable",
                           detail=str(error))

        budget.phase = "native_probe"
        representative = groups[0][0]
        probe = collection["representative_probe"] = {
            "case_id": representative["case_id"], "perturb": 85, "status": "running"}

        def probe_worker(scratch):
            try:
                allowance = budget.collection_remaining()
                if args.case_timeout is not None:
                    allowance = min(allowance, args.case_timeout)
                if allowance <= 0:
                    raise subprocess.TimeoutExpired("native representative probe", 0)
                return replay(scratch, representative, 85, traces / "probe-085", probe, allowance, None)
            except _SharedFailure:
                raise
            except (ValueError, subprocess.TimeoutExpired) as error:
                failure(probe, error)
                return None

        with _WorkerPool(workers, scratches) as pool:
            probed = next(_await_workers([pool.submit(probe_worker)], budget, trace_budget, pool), None)
            if probed is None:
                plan["analysis_status"] = probe.get("capture_status", "native_reference_unavailable")
                collection["status"] = "native_reference_unavailable"
                plan["diagnostics"].append({"code": "native_reference_unavailable", **probe})
                if _sha256(original) != digest:
                    raise AnalysisError("original artifact changed during analysis")
                if args.concrete_run and _concrete_source(run) != source_identity:
                    raise AnalysisError("concrete producer changed during observation planning")
                return
            _, native_fault = probed
            reference = native_fault["pc"]
            plan["native_fault_reference"] = plan["fault_reference"] = hex(reference)
            probe["fault_reference"] = hex(reference)
            if reference != args.fault_reference:
                plan["diagnostics"].append({"code": "native_fault_reference_mismatch",
                                            "supplied": hex(args.fault_reference), "native": hex(reference),
                                            "case_id": representative["case_id"]})
            budget.phase = "collection"
            # The total deadline is authoritative. Dividing it by corpus size
            # made a successful representative impossible to replay twice in a
            # small diagnostic budget. Only an explicit option adds a case cap.
            # Seed 170 is never attempted after an unsuccessful seed 85.

            def case_worker(scratch, index):
                case, state = selected[index], states[index]
                started = time.monotonic()
                deadline = budget.expires - budget.analysis_reserve
                if args.case_timeout is not None:
                    deadline = min(deadline, started + args.case_timeout)
                state["started_seconds"] = started - (budget.expires - budget.seconds)
                case_runs, diagnostics = [], []
                for perturb in (85, 170):
                    if trace_budget.exhausted:
                        state["status"] = "excluded"
                        diagnostics.append({"code": "trace_capacity_exhausted", "case_id": case["case_id"],
                                            "perturb": perturb})
                        break
                    allowance = deadline - time.monotonic()
                    if allowance <= 0:
                        state["status"] = "excluded"
                        diagnostics.append({"code": "worker_timeout", "case_id": case["case_id"],
                                            "perturb": perturb, "detail": "case/collection budget exhausted"})
                        break
                    state["status"] = "running"
                    attempt = {"perturb": perturb, "status": "running"}
                    state["attempts"].append(attempt)
                    try:
                        records, _ = replay(scratch, case, perturb, traces / f"{index:04d}-{perturb:03d}",
                                            attempt, allowance, reference)

                    except _SharedFailure:
                        raise
                    except (ValueError, subprocess.TimeoutExpired) as error:
                        failure(attempt, error)
                        state["status"] = "excluded"
                        diagnostics.append({"code": "worker_timeout" if attempt["status"] == "timeout" else "case_unavailable",
                                            "case_id": case["case_id"], "perturb": perturb, "detail": str(error)})
                        break
                    case_runs.append({"case_id": case["case_id"], "outcome": case["outcome"],
                                      "perturb": perturb, "stability_only": perturb == 170,
                                      "records": records})
                state["elapsed_seconds"] = time.monotonic() - started
                if len(case_runs) == 2:
                    state["status"] = "complete"
                return index, case_runs if len(case_runs) == 2 else [], diagnostics

            futures = [pool.submit(case_worker, index) for index in range(len(selected))]
            for index, case_runs, diagnostics in _await_workers(futures, budget, trace_budget, pool):
                runs.extend(case_runs)
                counts["completed"] += bool(case_runs)
                plan["diagnostics"].extend(diagnostics)
                capture_failures.extend(attempt["capture_status"] for attempt in states[index]["attempts"]
                                        if "capture_status" in attempt)
            if trace_budget.exhausted:
                collection["status"] = "trace_capacity_exhausted"
                for state in states:
                    if state["status"] == "pending":
                        state.update(status="excluded", reason="trace_capacity_exhausted")
                plan["diagnostics"].append({"code": "collection_trace_capacity_exhausted",
                                            "completed_cases": counts["completed"],
                                            "retained_bytes": trace_budget.retained,
                                            "limit_bytes": _MAX_TRACE_BYTES})
            else:
                collection["status"] = "budget_exhausted" if budget.collection_remaining() <= 0 else "complete"
    if collection["status"] == "budget_exhausted":
        plan["diagnostics"].append({"code": "collection_budget_exhausted", "phase": "collection",
                                    "completed_cases": counts["completed"]})
    budget.phase = "identity"
    if _sha256(original) != digest:
        raise AnalysisError("original artifact changed during analysis")
    if args.concrete_run and _concrete_source(run) != source_identity:
        raise AnalysisError("concrete producer changed during observation planning")
    budget.phase = "analysis"
    if not any(run["outcome"] == "target_crash" for run in runs):
        plan["analysis_status"] = capture_failures[0] if capture_failures else "missing_target_crash"
        plan["diagnostics"].append({"code": "insufficient_complete_cases"})
    else:
        from .observation_plan import _allocator_calls

        allocator_returns = {ret for _, ret, kind in _allocator_calls(frozen) if kind != 3}
        diagnostics = plan["diagnostics"]
        collection["analysis_started_seconds"] = time.monotonic() - (budget.expires - budget.seconds)

        def checkpoint(analysis):
            # The analyzer publishes only complete candidate-value checks. A
            # later hard deadline must not erase these already useful slots.
            plan.update({key: list(value) if isinstance(value, list) else value
                         for key, value in analysis.items()},
                        diagnostics=diagnostics + analysis["diagnostics"])
            if collection["status"] == "trace_capacity_exhausted":
                plan.update(analysis_completeness="partial", discovery_complete=False)

        analysis = plan_observations(runs, artifact_orig_sha256=digest,
                                     patch_location=args.patch_location, fault_reference=reference,
                                     max_slots=args.max_slots, allocator_returns=allocator_returns,
                                     deadline=budget.expires - min(.1, budget.seconds / 100),
                                     checkpoint=checkpoint)
        checkpoint(analysis)
    budget.remaining()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline opt-in fault-to-patch observation planning (no patch execution).")
    parser.add_argument("--binary", type=Path, required=True, help="local original x86-64 ELF")
    parser.add_argument("--patch-location", type=_address, required=True, help="original ELF hexadecimal PC")
    parser.add_argument("--fault-reference", type=_address, required=True,
                        help="supplied/QASAN main-image fault PC; representative replay freezes native identity")
    parser.add_argument("--concrete-run", type=Path, help="completed br-gen-con original-only run")
    parser.add_argument("--crash-input", type=Path, action="append", default=[])
    parser.add_argument("--normal-input", type=Path, action="append", default=[])
    parser.add_argument("--test-cmd", help="shell-quoted argv, not a shell command; @@ substitutes the input")
    parser.add_argument("--output-dir", type=Path, default=Path("observation-analysis"), help="new private output directory")
    parser.add_argument("--timeout", type=float, default=900,
                        help="total planning wall-time budget in seconds (default: 900; maximum: 3600); "
                             "collection reserves min(60, timeout/4) seconds for analysis")
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1),
                        help="parallel replay workers (default: up to 4 CPUs)")
    parser.add_argument("--case-timeout", type=float,
                        help="seconds per input shared by both seeds, within the total budget; "
                             "default uses the shared remaining collection budget; "
                             "an explicit value also bounds the representative probe")
    parser.add_argument("--max-events", type=int, default=2000000)
    parser.add_argument("--max-slots", type=int, default=64)
    args = parser.parse_args(argv)
    if args.concrete_run and (args.crash_input or args.normal_input):
        parser.error("use a concrete run or explicit inputs, not both")
    if not args.concrete_run and not args.crash_input:
        parser.error("at least one crash input is required")
    if (not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 3600
            or (args.case_timeout is not None and
                (not math.isfinite(args.case_timeout) or args.case_timeout <= 0))
            or args.workers < 1
            or not 1 <= args.max_events <= 2000000 or not 1 <= args.max_slots <= 64):
        parser.error("invalid timeout/worker/event/slot budget")
    output = args.output_dir.absolute()
    try:
        output.mkdir(parents=True, mode=0o700, exist_ok=False)
    except OSError as error:
        parser.error(f"output directory must be new: {error}")
    failed = False
    plan = {"schema_version": 1, "artifact_orig_sha256": None,
            "patch_location": hex(args.patch_location), "fault_reference": hex(args.fault_reference),
            "supplied_fault_reference": hex(args.fault_reference), "native_fault_reference": None,
            "analysis_status": "execution_error", "unobservable_reason": None,
            "diagnostics": [], "rejected_candidates": [],
            "alloc_hooks": [], "slots": [], "cooccurrence_groups": [],
            "collection": {"timeout_seconds": args.timeout, "workers": args.workers,
                           "case_timeout_seconds": args.case_timeout, "cases": []}}
    budget = _Budget(args.timeout)
    plan["collection"].update(status="not_started", analysis_reserve_seconds=budget.analysis_reserve,
                              budget_seconds=args.timeout - budget.analysis_reserve)
    try:
        with budget:
            _collect(args, output, plan, budget)
    except (PlanningTimeout, subprocess.TimeoutExpired) as error:
        plan["collection"]["status"] = "total_budget_exhausted"
        if budget.phase == "analysis" and plan["analysis_status"] in ("ok", "no_additional_separating_slot"):
            plan.update(analysis_completeness="partial", discovery_complete=False)
        else:
            plan.update(analysis_status="timeout", unobservable_reason=None,
                        alloc_hooks=[], slots=[], cooccurrence_groups=[])
        plan["diagnostics"].append({"code": "planning_timeout", "phase": budget.phase, "detail": str(error)})
    except (OSError, ValueError, TypeError, KeyError, ELFError, subprocess.SubprocessError) as error:
        failed = True
        plan["collection"]["status"] = "failed"
        plan.update(analysis_status="execution_error", unobservable_reason=None,
                    alloc_hooks=[], slots=[], cooccurrence_groups=[])
        plan["diagnostics"].append({"reason": type(error).__name__, "detail": str(error)})
    for state in plan["collection"]["cases"]:
        if state["status"] == "running":
            state["status"] = "excluded"
            for attempt in state["attempts"]:
                if attempt["status"] == "running":
                    attempt["status"] = "interrupted"
    plan["collection"]["elapsed_seconds"] = time.monotonic() - (budget.expires - budget.seconds)
    if "analysis_started_seconds" in plan["collection"]:
        plan["collection"]["analysis_elapsed_seconds"] = (plan["collection"]["elapsed_seconds"]
                                                        - plan["collection"]["analysis_started_seconds"])
    temporary = output / "observation-plan.json.part"
    temporary.write_text(json.dumps(plan, sort_keys=True, indent=2) + "\n")
    temporary.replace(output / "observation-plan.json")
    print(json.dumps({"analysis_status": plan["analysis_status"], "slots": len(plan["slots"]),
                      "plan": str(output / "observation-plan.json")}, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
