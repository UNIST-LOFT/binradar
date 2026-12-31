#!/usr/bin/env python3
"""Shared setup and publication selection for subject-local GPE recipes."""
from __future__ import annotations

import argparse
import fcntl
import json
from pathlib import Path
import subprocess
import sys


def _setup(work: Path) -> None:
    work = work.resolve(strict=True)
    # All arms lock before testing the atomic setup handoff. Keep the lock
    # outside the immutable init snapshot and release it before coordination.
    with (work.parent / f".{work.name}.gpe-setup.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not (work / "generate-concrete.env").is_file():
            subprocess.run(
                ["binradar-setup", "-w", str(work), "--generate-concrete"],
                stdout=sys.stderr, check=True,
            )


def _verify(work: Path, gpe_dir: Path, out: Path, *, mode: str | None,
            native: bool, disable_binradar: bool) -> dict:
    from binradar.gpe_verification import verify_published

    work, gpe_dir, out = work.resolve(), gpe_dir.resolve(), out.resolve()
    independent = {name: gpe_dir / name / "result.json" for name in ("no-llm", "llm")}
    paired = {name: gpe_dir / "paired" / "arms" / name / "result.json"
              for name in ("no-llm", "llm")}
    if mode is None:
        has_independent = any(path.is_file() for path in independent.values())
        has_paired = any(path.is_file() for path in paired.values())
        if has_independent and has_paired:
            raise ValueError("Both independent and paired GPE results exist; select --independent or --paired")
        mode = "paired" if has_paired else "independent"
    candidates = paired if mode == "paired" else independent
    arms = {}
    for arm_name, path in candidates.items():
        if not path.is_file():
            continue
        data = json.loads(path.read_bytes())
        if (data.get("format") == "gpe-subject-result-v1"
                and data.get("status") == "evaluated" and data.get("reconciled") is True):
            rec = verify_published(
                path, out / arm_name, source=work,
                concrete_engine="native" if native else "qasan",
                disable_binradar=disable_binradar, overwrite=True,
            )
            arms[arm_name] = {
                "verdict": rec["verdict"], "verified": rec["verified"],
                "coverage": rec["coverage"], "output": str(out / arm_name),
            }
    if not arms:
        raise ValueError(f"No reconciled published GPE candidate found for {mode} under {gpe_dir}")
    verdicts = [arm["verdict"] for arm in arms.values()]
    overall = ("rejected" if "rejected" in verdicts else "not_rejected"
               if "not_rejected" in verdicts else "unavailable")
    coverages = [arm["coverage"] for arm in arms.values()]
    coverage = ("unavailable" if all(value == "unavailable" for value in coverages)
                else "complete" if all(value == "complete" for value in coverages) else "partial")
    summary = {
        "format": "gpe-verification-summary-v1", "mode": mode,
        "verdict": overall, "verified": overall in ("not_rejected", "rejected"),
        "coverage": coverage, "output": str(out), "arms": arms,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("setup")
    setup.add_argument("work", type=Path)
    verify = commands.add_parser("verify")
    verify.add_argument("work", type=Path)
    verify.add_argument("gpe_dir", type=Path)
    verify.add_argument("out", type=Path)
    modes = verify.add_mutually_exclusive_group()
    modes.add_argument("--paired", dest="mode", action="store_const", const="paired")
    modes.add_argument("--independent", dest="mode", action="store_const", const="independent")
    verify.add_argument("--native", action="store_true")
    verify.add_argument("--disable-binradar", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "setup":
            _setup(args.work)
        else:
            print(json.dumps(_verify(args.work, args.gpe_dir, args.out, mode=args.mode,
                                     native=args.native, disable_binradar=args.disable_binradar),
                             sort_keys=True))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
