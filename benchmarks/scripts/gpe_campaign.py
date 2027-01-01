#!/usr/bin/env python3
"""Run-owned GPE policy, subject clocks and explicit publication receipts."""
from __future__ import annotations

import argparse
import copy
from contextlib import contextmanager
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import threading
import sys
import tempfile
import time

ATTEMPT_FORMAT = "gpe-campaign-attempt-v1"
ARM_NAMES = ("no-llm", "llm")


def _atomic(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, prefix=".receipt-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(data, stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n")
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    temporary.replace(path)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _reference(path: Path, base: Path) -> dict:
    return {"path": os.path.relpath(path.resolve(), base.resolve()), "sha256": _sha256(path)}


def _referenced(reference: dict, base: Path) -> Path:
    if (not isinstance(reference, dict) or not isinstance(reference.get("path"), str)
            or Path(reference["path"]).is_absolute()):
        raise ValueError("expected an explicit relative saved evidence reference")
    path = (base / reference["path"]).resolve(strict=True)
    if _sha256(path) != reference.get("sha256"):
        raise ValueError(f"saved evidence SHA-256 mismatch: {path}")
    return path


def _host_binding() -> dict:
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot = None
    return {"host": os.uname().nodename, "boot": boot}


class SubjectClock:
    """One charged clock, including downtime, queueing, FINAL and cleanup."""

    def __init__(self, requested: float, *, verify: bool = True, final_cap: float = 1800,
                 saved: dict | None = None, extend_budget: bool = False,
                 clock=time.monotonic, wall_clock=time.time,
                 host: dict | None = None):
        if not math.isfinite(requested) or requested <= 0 or not math.isfinite(final_cap) or final_cap <= 0:
            raise ValueError("subject timeout and FINAL cap must be positive finite seconds")
        self._clock, self._wall_clock = clock, wall_clock
        self.host = _host_binding() if host is None else host
        reserve = min(requested * .15, final_cap) if verify else 0.0
        cleanup = min(60.0, requested / 120)
        self.requested = {"subject_timeout": requested, "verification_enabled": verify,
                          "final_fraction": .15, "final_cap": final_cap}
        self.bounds = {"coordinator_end": requested - reserve - cleanup,
                       "verification_end": requested - cleanup, "subject_end": requested,
                       "final_reserve": reserve, "cleanup_reserve": cleanup}
        now, wall = self._now()
        self.anchor = {"host": self.host, "monotonic": now, "wall": wall, "elapsed": 0.0}
        self.amendments = copy.deepcopy(saved.get('amendments', [])) if saved is not None else []
        if saved is not None:
            previous = saved.get('requested')
            extended = previous != self.requested
            if extended and not (extend_budget and isinstance(previous, dict)
                    and requested > previous['subject_timeout']
                    and all(previous.get(key) == value for key, value in self.requested.items()
                            if key != 'subject_timeout')):
                raise ValueError("named resume cannot change the requested subject schedule without an explicit budget extension")
            old = saved["clock"]
            same_boot = self.host.get("boot") is not None and self.host == old["host"]
            delta = now - old["monotonic"] if same_boot else wall - old["wall"]
            if delta < 0:
                raise ValueError("clock regression prevents safe subject resume")
            self.anchor["elapsed"] = old["elapsed"] + delta
            if extended:
                self.amendments.append({'previous_requested': copy.deepcopy(previous),
                    'requested': dict(self.requested), 'previous_bounds': copy.deepcopy(saved['bounds']),
                    'bounds': dict(self.bounds), 'elapsed_seconds': self.anchor['elapsed'],
                    'wall': wall, 'reason': 'explicit named-resume subject budget extension'})
            else:
                self.bounds = {key: min(value, saved["bounds"][key]) for key, value in self.bounds.items()}
        self._last = now

    def _now(self):
        now, wall = self._clock(), self._wall_clock()
        if any(not math.isfinite(value) or value < 0 for value in (now, wall)):
            raise ValueError("invalid subject clock")
        return now, wall

    def snapshot(self) -> dict:
        now, wall = self._now()
        if now < self._last:
            raise ValueError("monotonic clock regression prevents safe subject accounting")
        self._last = now
        elapsed = self.anchor["elapsed"] + now - self.anchor["monotonic"]
        return {"requested": self.requested, "bounds": self.bounds, "amendments": self.amendments,
                "elapsed_charges": {"subject_seconds": elapsed, "includes_downtime_and_admitted_queue": True},
                "clock": {"host": self.host, "monotonic": now, "wall": wall, "elapsed": elapsed},
                "effective_deadlines": {key: self.anchor["monotonic"] + self.bounds[key] - self.anchor["elapsed"]
                                        for key in ("coordinator_end", "verification_end", "subject_end")}}

    def remaining(self, phase: str = "subject_end") -> float:
        return max(0.0, self.bounds[phase] - self.snapshot()["clock"]["elapsed"])


def _load_attempt(path: Path) -> dict:
    data = json.loads(path.read_bytes())
    if (not isinstance(data, dict) or data.get("format") != ATTEMPT_FORMAT
            or not isinstance(data.get("attempt_id"), str)
            or data.get("mode") not in ("independent", "paired")
            or not isinstance(data.get("arms"), dict)
            or not isinstance(data.get("execution_policy"), dict)
            or not isinstance(data.get("schedule"), dict)
            or not all(isinstance(data["schedule"].get(key), dict) for key in ("requested", "clock", "bounds"))
            or not data["arms"] or any(name not in ARM_NAMES or not isinstance(arm, dict)
                                      or not isinstance(arm.get("status"), str) for name, arm in data["arms"].items())):
        raise ValueError(f"{path}: not a named GPE campaign attempt")
    return data


def _new_attempt(path: Path, *, attempt_id: str, mode: str, requested_arms: tuple[str, ...],
                 policy: dict, schedule: dict, source: Path | None = None,
                 reuse_publications: bool = False) -> dict:
    if path.exists() or path.is_symlink():
        raise ValueError(f"attempt already exists; use an explicit named resume: {path}")
    data = {"format": ATTEMPT_FORMAT, "attempt_id": attempt_id, "mode": mode,
            "source": None, "execution_policy": policy, "schedule": schedule,
            "status": "running", "arms": {name: {"status": "pending"} for name in requested_arms}}
    if source is not None:
        previous = _load_attempt(source)
        data["source"] = _reference(source, path.parent)
        data["source_attempt_id"] = previous["attempt_id"]
        data['source_status'] = previous.get('status')
        if policy != previous["execution_policy"]:
            data["source_execution_policy"] = previous["execution_policy"]
        if reuse_publications:
            if previous["mode"] != mode:
                raise ValueError("source attempt mode does not match requested mode")
            if previous.get('preparation_cleanup'):
                data['preparation_cleanup'] = copy.deepcopy(previous['preparation_cleanup'])
            if previous.get("preparation"):
                ref = previous["preparation"]
                data["preparation"] = {**ref, "path": os.path.relpath(source.parent / ref["path"], path.parent)}
            for name in requested_arms:
                arm = previous["arms"].get(name)
                if arm is None:
                    data["arms"][name] = {"status": "missing", "reason": "arm not requested by source attempt"}
                    continue
                arm = copy.deepcopy(arm)
                arm.pop("verification", None)
                for key in ("result", "publication"):
                    if key in arm:
                        arm[key]["path"] = os.path.relpath(source.parent / arm[key]["path"], path.parent)
                data["arms"][name] = arm
            if "paired_result" in previous:
                data["paired_result"] = {**previous["paired_result"], "path": os.path.relpath(source.parent / previous["paired_result"]["path"], path.parent)}
    _atomic(path, data)
    return data


def _record_result(receipt_path: Path, paths: dict[str, Path], *, paired_path: Path | None = None,
                   failed_pair: bool = False) -> dict:
    data = _load_attempt(receipt_path)
    pair = None
    if paired_path is not None:
        data.pop('paired_result', None)
        if paired_path.is_file():
            pair = json.loads(paired_path.read_bytes())
            if (not isinstance(pair, dict) or pair.get('format') != 'gpe-paired-result-v1'
                    or pair.get('verified') is not False or not isinstance(pair.get('arms'), dict)
                    or set(pair['arms']) != set(paths)):
                raise ValueError('invalid saved paired result')
            if failed_pair and (pair.get('status') != 'infrastructure_error' or not any(
                    isinstance(item, dict) and item.get('status') == 'infrastructure_error'
                    for item in pair['arms'].values())):
                raise ValueError('failed pair has no committed arm failure')
            data["paired_result"] = _reference(paired_path, receipt_path.parent)
    for name, path in paths.items():
        if name not in data['arms']:
            raise ValueError(f"arm {name} was not requested by this attempt")
        arm = data['arms'][name] = {}
        if not path.is_file():
            arm.update(status="missing", reason="requested arm did not save a result")
            continue
        arm.update(result=_reference(path, receipt_path.parent))
        try:
            record = json.loads(path.read_bytes())
            if not isinstance(record, dict):
                raise ValueError("saved arm result is not an object")
            if paired_path is not None and (pair is None or pair['arms'][name] != record):
                raise ValueError('arm differs from committed paired result')
        except (ValueError, UnicodeError) as exc:
            arm.update(status="invalid", reason=str(exc))
            continue
        arm.update(status=record.get("status", "invalid"))
        if (record.get("format") == "gpe-subject-result-v1" and record.get("status") == "evaluated"
                and record.get("reconciled") is True and record.get("verified") is False
                and isinstance(record.get("candidate"), dict)):
            pub = record["candidate"]
            admission = record.get('plan_admission') or {}
            if admission.get('k0_fallback') is True:
                arm['plan_admission'] = {'k0_fallback': True, 'scope': 'SYSTEM', 'reason': admission.get('reason')}
            artifact = pub.get("artifact") or {}
            descriptor = pub.get("descriptor")
            arm["publication"] = {**arm["result"], "generation_id": pub.get("generation_id"),
                "artifact_id": artifact.get("sha256"), "descriptor_id": descriptor,
                "scope_digest": pub.get("scope_digest"), "corpus_digest": pub.get("corpus_digest"),
                "context": pub.get("context"), "epoch_id": pub.get("epoch_id"),
                "candidate_id": (pub.get("candidate") or {}).get("id")}
    _atomic(receipt_path, data)
    return data


def _policy_source(work: Path) -> Path:
    if (work / 'config.env').is_file():
        return work
    if (Path.cwd() / 'config.env').is_file():
        return Path.cwd()
    return work


@contextmanager
def _verification_interrupts():
    """Unwind verifier-owned children and save pending arms on SIGTERM."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    def interrupted(*_):
        raise KeyboardInterrupt
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _setup(work: Path, policy_path: Path | None = None) -> None:
    work = work.resolve(strict=True)
    with (work.parent / f".{work.name}.gpe-setup.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # Freeze settings before concrete-only setup strips cached-only fields.
        if policy_path is not None:
            from binradar.gpe_policy import resolve_execution_policy
            policy = resolve_execution_policy(_policy_source(work))
            if policy_path.exists():
                if json.loads(policy_path.read_bytes()) != policy:
                    raise ValueError("run-owned execution policy changed")
            else:
                _atomic(policy_path, policy)
        if not (work / "generate-concrete.env").is_file():
            subprocess.run(["binradar-setup", "-c", str(_policy_source(work)),
                            "-w", str(work), "--generate-concrete"],
                           stdout=sys.stderr, check=True)


@_verification_interrupts()
def _verify(work: Path, receipt_path: Path, out: Path, *, mode: str | None = None,
            native: bool = False, disable_binradar: bool = False,
            deadline_monotonic: float | None = None, held_out_inputs=()) -> dict:
    verify_published = None
    work, receipt_path, out = work.resolve(), receipt_path.resolve(strict=True), out.resolve()
    receipt = _load_attempt(receipt_path)
    if mode is not None and receipt["mode"] != mode:
        raise ValueError("requested verification mode differs from named attempt")
    if receipt.get("preparation"):
        manifest = _referenced(receipt["preparation"], receipt_path.parent)
        prepared = json.loads(manifest.read_bytes())
        # FINAL reads the original source; it never builds another action.
        if prepared.get('format') not in ('gpe-shared-preparation-v1', 'gpe-shared-preparation-v2'):
            raise ValueError('unsupported shared preparation for verification')
        work = (manifest.parent / prepared['workdir']).resolve(strict=True)
    if out.exists():
        raise ValueError(f"verification output must be fresh: {out}")
    if deadline_monotonic is None:
        saved = receipt.get("schedule")
        if not saved:
            raise ValueError("named attempt has no subject schedule")
        requested = saved["requested"]
        clock = SubjectClock(requested["subject_timeout"], verify=requested["verification_enabled"],
                             final_cap=requested["final_cap"], saved=saved)
        deadline_monotonic = time.monotonic() + clock.remaining("verification_end")
    if not math.isfinite(deadline_monotonic):
        raise ValueError("verification deadline must be finite")
    out.mkdir(parents=True)
    verification_id = out.name
    arms = {name: {"status": "pending", "verdict": "unavailable", "verified": False,
                   "coverage": "unavailable"} for name in ARM_NAMES if name in receipt["arms"]}
    snapshot = copy.deepcopy(receipt)
    snapshot.pop("verification_summary", None)
    snapshot.pop("verification", None)
    for source_arm in snapshot["arms"].values():
        source_arm.pop("verification", None)
        for key in ("result", "publication"):
            if key in source_arm:
                source_arm[key]["path"] = os.path.relpath(receipt_path.parent / source_arm[key]["path"], out)
    for key in ("source", "preparation", "paired_result"):
        if isinstance(snapshot.get(key), dict) and "path" in snapshot[key]:
            snapshot[key]["path"] = os.path.relpath(receipt_path.parent / snapshot[key]["path"], out)
    for control in snapshot.get('held_out', ()):
        control['path'] = os.path.relpath(receipt_path.parent / control['path'], out)
    _atomic(out / "source-attempt.json", snapshot)
    summary = {"format": "gpe-verification-summary-v1", "mode": receipt["mode"],
               "attempt_id": receipt["attempt_id"], "source_attempt_id": receipt.get("source_attempt_id", receipt["attempt_id"]),
               "verification_attempt_id": verification_id, "source": _reference(out / "source-attempt.json", out),
               "execution_policy": receipt["execution_policy"], "arms": arms}
    if receipt.get('preparation_cleanup') or 'source_status' in receipt:
        summary['upstream_source'] = copy.deepcopy(receipt.get('preparation_cleanup', {}))
        if 'source_status' in receipt:
            summary['upstream_source']['attempt_status'] = receipt['source_status']

    def save():
        verdicts = [arm["verdict"] for arm in arms.values()]
        complete = all(arm["verified"] for arm in arms.values())
        overall = "rejected" if "rejected" in verdicts else "not_rejected" if complete else "unavailable"
        coverages = [arm["coverage"] for arm in arms.values()]
        summary.update(verdict=overall, verified=overall in ("rejected", "not_rejected"),
                       coverage="complete" if all(value == "complete" for value in coverages)
                       else "unavailable" if all(value == "unavailable" for value in coverages) else "partial")
        _atomic(out / "summary.json", summary)

    save()
    pending = list(arms)
    controls = tuple(Path(value).resolve() for value in held_out_inputs)
    controls_checked = False
    try:
        for name in list(arms):
            arm, source_arm = arms[name], receipt["arms"][name]
            publication = source_arm.get("publication")
            if not receipt.get("schedule", {}).get("requested", {}).get("verification_enabled", True):
                arm.update(status="unavailable", reason="verification disabled in named subject schedule")
                pending.remove(name)
                save()
                continue
            if publication is None:
                arm.update(status="unavailable", reason=source_arm.get("reason", "no reconciled published candidate"))
                pending.remove(name)
                save()
                continue
            remaining = max(0.0, deadline_monotonic - time.monotonic())
            eligible_pending = sum(bool(receipt["arms"][key].get("publication")) for key in pending)
            if remaining <= 0:
                arm.update(status="unavailable", reason="common subject verification deadline exhausted")
                pending.remove(name)
                save()
                continue
            summary_publication = {**publication, "path": os.path.relpath(receipt_path.parent / publication["path"], out)}
            arm.update(status="running", publication=summary_publication)
            save()
            allocation = remaining / eligible_pending
            grace = min(60.0, allocation / 120)
            allocation_end = min(deadline_monotonic, time.monotonic() + allocation)
            arm_deadline = allocation_end - grace
            arm['budget'] = {'allocation_seconds': allocation, 'teardown_save_grace_seconds': grace,
                             'execution_deadline_monotonic': arm_deadline,
                             'allocation_deadline_monotonic': allocation_end}
            try:
                path = _referenced(publication, receipt_path.parent)
                if not controls_checked and 'held_out' in receipt:
                    pinned = tuple(_referenced(ref, receipt_path.parent) for ref in receipt['held_out'])
                    if controls and controls != pinned:
                        raise ValueError('held-out inputs differ from named attempt')
                    controls, controls_checked = pinned, True
                if verify_published is None:
                    from binradar.gpe_verification import verify_published
                fallback = source_arm.get('plan_admission', {}).get('k0_fallback') is True
                arm_timeout = arm_deadline - time.monotonic()
                if arm_timeout <= 0:
                    raise TimeoutError('arm verification deadline exhausted before verifier launch')
                rec = verify_published(path, out / name, source=work,
                    concrete_engine="native" if native else "qasan", disable_binradar=disable_binradar or fallback,
                    overwrite=False, execution_policy=receipt["execution_policy"],
                    expected_publication_sha256=publication["sha256"],
                    timeout=arm_timeout, mutation_timeout=arm_timeout,
                    deadline_monotonic=arm_deadline, held_out_inputs=controls)
                final = out / name / "gpe-final.json"
                if final.is_file():
                    committed = json.loads(final.read_bytes())
                    if (not isinstance(committed, dict) or committed.get('format') != 'gpe-verification-v1' or
                            any(committed.get(key) != rec.get(key) for key in ('verdict', 'verified', 'coverage'))):
                        raise ValueError('verifier response differs from committed independent FINAL evidence')
                    arm.update(status='completed', verdict=committed['verdict'],
                               verified=committed['verified'], coverage=committed['coverage'])
                    arm["verification"] = {**_reference(final, out), "attempt_id": verification_id}
                    _atomic(final.parent / '.gpe-final.pinned', {
                        'receipt': os.path.relpath(receipt_path, final.parent),
                        'verification_attempt_id': verification_id,
                        'final_sha256': arm['verification']['sha256']})
                    arm['budget']['return_overrun_seconds'] = max(0.0, time.monotonic() - allocation_end)
                else:
                    arm.update(status="unavailable", verdict="unavailable", verified=False,
                               coverage="unavailable", reason="verifier did not save independent FINAL evidence")
            except (OSError, ValueError, KeyError, RuntimeError, ImportError, subprocess.SubprocessError) as exc:
                arm.update(status="error", verdict="unavailable", verified=False,
                           coverage="unavailable", reason=str(exc))
            pending.remove(name)
            save()
    except BaseException:
        for name in pending:
            arms[name].update(status="interrupted", reason="verification interrupted before completion")
        save()
        raise
    return summary


def _launch(work: Path, out: Path, project: Path, subcommand: str, arguments: list[str]) -> None:
    """Freeze subject settings before setup, then hand only typed policy to consumers."""
    from binradar.gpe_policy import load_execution_policy, resolve_execution_policy
    policy_parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    policy_parser.add_argument("--execution-policy", type=Path)
    policy_parser.add_argument("--preparation", type=Path)
    policy_parser.add_argument('--overwrite', action='store_true')
    for name, kind in (("case-timeout", float), ("memory-mb", int), ("concrete-child-timeout", int),
                       ("planner-timeout", float), ("warm-timeout", float), ("capture-max-bytes", int),
                       ('child-timeout', int), ('replay-child-timeout', int),
                       ('replay-no-observation-limit', int), ('qemu-rand-seed', str), ('e9patch', str)):
        policy_parser.add_argument("--" + name, type=kind)
    policy_parser.add_argument("--mount-namespace", action=argparse.BooleanOptionalAction, default=None)
    policy_parser.add_argument("--lifetime-source", choices=("plt", "qasan"))
    options, remaining = policy_parser.parse_known_args(arguments)
    supplied = vars(options)
    existing = supplied.pop("execution_policy")
    preparation = supplied.pop("preparation")
    overwrite = supplied.pop('overwrite')
    if overwrite:
        remaining.append('--overwrite')
    if existing is not None and any(value is not None for value in supplied.values()):
        raise ValueError("frozen execution policy cannot be combined with policy overrides")
    forwarded = []
    for field, value in supplied.items():
        if value is not None:
            if field == 'mount_namespace':
                forwarded.append('--mount-namespace' if value else '--no-mount-namespace')
            else:
                forwarded += ['--' + field.replace('_', '-'), str(value)]
    if preparation is not None:
        remaining += forwarded
    policy_path = None
    if existing is not None:
        policy_path = existing.resolve(strict=True)
        load_execution_policy(policy_path)
    elif preparation is None:
        journal = out / ('arms/no-llm/coordinator.sqlite3' if subcommand == 'coordinate-paired' else 'coordinator.sqlite3')
        if journal.is_file() and not overwrite:
            # The consumer owns journal resume identity, including an earlier
            # explicit replacement. Never reinterpret the current environment.
            remaining += forwarded
        else:
            policy_path = out.resolve() / 'execution-policy.json'
            if policy_path.is_file() and not overwrite:
                policy = load_execution_policy(policy_path)
                overrides = resolve_execution_policy(None, options=supplied, environ={})
                if any(policy['effective'][field] != overrides['effective'][field]
                       for field, value in supplied.items() if value is not None):
                    raise ValueError('explicit execution policy contradicts named resume; use --overwrite or a fresh output')
            else:
                policy = resolve_execution_policy(_policy_source(work.resolve(strict=True)), options=supplied)
                if overwrite:
                    identity = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()
                    policy_path = out.resolve() / 'execution-policies' / (identity + '.json')
                if not policy_path.exists():
                    _atomic(policy_path, policy)
    command = ["uv", "run", "--project", str(project.resolve(strict=True)), "taosc-llm-gpe", subcommand,
               "--output", str(out.resolve())]
    if preparation is None:
        for name in ("args", "poc", "weakness", "patch-location", "destinations", "patch-format", "trace/qasan.log"):
            path = work / name
            if not path.is_file() or path.is_symlink() or not path.stat().st_size:
                raise ValueError(f"Incomplete taosc-init: {path}")
        _setup(work)
        command += ["--source", str(work.resolve(strict=True))]
    else:
        command += ["--preparation", str(preparation.resolve(strict=True))]
    if policy_path is not None:
        command += ["--execution-policy", str(policy_path)]
    command += remaining
    os.execvpe(command[0], command, os.environ)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("setup")
    setup.add_argument("work", type=Path)
    setup.add_argument("--policy-output", type=Path)
    launch = commands.add_parser("launch")
    launch.add_argument("work", type=Path)
    launch.add_argument("out", type=Path)
    launch.add_argument("project", type=Path)
    launch.add_argument("subcommand", choices=("prepare", "coordinate", "coordinate-paired"))
    launch.add_argument("arguments", nargs=argparse.REMAINDER)
    verify = commands.add_parser("verify")
    verify.add_argument("work", type=Path)
    verify.add_argument("receipt", type=Path, help="named attempt.json; directories are never searched")
    verify.add_argument("out", type=Path, help="fresh verification attempt output")
    modes = verify.add_mutually_exclusive_group()
    modes.add_argument("--paired", dest="mode", action="store_const", const="paired")
    modes.add_argument("--independent", dest="mode", action="store_const", const="independent")
    verify.add_argument("--native", action="store_true")
    verify.add_argument("--disable-binradar", action="store_true")
    verify.add_argument("--deadline-monotonic", type=float,
                        default=os.environ.get("BINRADAR_EXPERIMENT_VERIFICATION_DEADLINE"))
    verify.add_argument("--held-out-input", action="append", type=Path, default=[])
    args = parser.parse_args()
    try:
        if args.command == "setup":
            _setup(args.work, args.policy_output)
        elif args.command == "launch":
            _launch(args.work, args.out, args.project, args.subcommand, args.arguments)
        else:
            print(json.dumps(_verify(args.work, args.receipt, args.out, mode=args.mode,
                native=args.native, disable_binradar=args.disable_binradar,
                deadline_monotonic=args.deadline_monotonic, held_out_inputs=args.held_out_input), sort_keys=True))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
