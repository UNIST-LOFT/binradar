"""Synthesizer-independent Single-first patch selection from prepared artifacts.

``binradar-select-patch`` consumes ``taosc-init`` output and a completed
original-only concrete run. It uses the upstream-selected site, format and ordered
destinations; accepted Single artifacts come from ``taosc-guard``. Otherwise
upstream helpers prepare a supported ERM family for a downstream synthesizer,
without running synthesis.

Available target observations must become normal with a fired repair branch,
and available normal controls must stay normal without repair activation.
At least one target must be reproduced and repaired. Case-local drift and
execution gaps remain unavailable, not passing evidence. Single failures cannot
prevent ERM preparation. Source identity changes still fail publication.

The source preparation and concrete run stay immutable. The caller names a
fresh output workdir; the selector copies only common inputs under a private
staging root and publishes atomically. Trials and their observations remain
under ``trials/``; ``patch-selection.json`` binds the selected artifacts, the
concrete corpus and the trial verdict by SHA-256. ``verified`` stays false:
acceptance here is corpus observation, never BinRadar FINAL.
"""
from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import sys
import tempfile
from threading import Lock
from time import monotonic

from .binradar_taosc_predicates import RUNTIME_MANIFEST_NAME
from .native_exec import ExecutionUnavailable, cached_sha256
from .patch_execution import observe
from .process_supervisor import RunnerInterrupted, RunnerTimeout, Supervisor
from .qasan_execution import MEMORY_KEY


SINGLE_FORMATS = ("Single CWE-617", "Single CWE-369", "Single CWE-823", "Single CWE-805")
ERM_FORMATS = ("ERM generic", "ERM CWE-805")
FORMATS = SINGLE_FORMATS + ERM_FORMATS
_COMMON_FILES = (
    "args", "poc", "weakness", "patch-format", "patch-location", "destinations",
    "generate-concrete.env",
)
_ENVIRONMENT_FILES = ("generate-concrete.env",)
_SELECTION = "patch-selection.json"
_ACCEPTANCE_POLICY = "target-normal-v2"
_DIAGNOSTIC_LIMIT = 1024 * 1024
_PUBLISHED_SINGLE = ("patched", "brpatched", "brpatched.json",
                     "brpatched.e9map.json", "brpatched.brobs.json")


class SelectionError(RuntimeError):
    """A required selector input, trial or publication failed."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def _reference(root: Path, path: Path) -> dict:
    return {"path": str(path.relative_to(root)), "sha256": _sha256(path)}


def _atomic_json(path: Path, value) -> None:
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _read_json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise SelectionError(f"required regular file unavailable: {path}")
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise SelectionError(f"unreadable JSON: {path}: {error}") from error
    if not isinstance(value, dict):
        raise SelectionError(f"expected a JSON object: {path}")
    return value


def _read_hex(path: Path, *, allow_zero: bool = False) -> tuple[int, str]:
    if path.is_symlink() or not path.is_file():
        raise SelectionError(f"required regular file unavailable: {path.name}")
    text = path.read_text().strip().lower().removeprefix("0x")
    if not re.fullmatch(r"[0-9a-f]{1,16}", text):
        raise SelectionError(f"invalid hexadecimal address: {path.name}")
    number = int(text, 16)
    if number < (0 if allow_zero else 1):
        raise SelectionError(f"invalid zero address: {path.name}")
    return number, f"0x{number:x}"


def _parse_hex(value: object, *, allow_zero: bool = False) -> tuple[int, str]:
    if not isinstance(value, str):
        raise SelectionError("invalid hexadecimal address")
    text = value.strip().lower().removeprefix("0x")
    if not re.fullmatch(r"[0-9a-f]{1,16}", text):
        raise SelectionError("invalid hexadecimal address")
    number = int(text, 16)
    if number < (0 if allow_zero else 1):
        raise SelectionError("invalid zero address")
    return number, f"0x{number:x}"


def _destinations(path: Path) -> list[int]:
    result = []
    for line in path.read_text().splitlines():
        value = line.strip()
        if not value:
            continue
        number = _parse_hex(value, allow_zero=True)[0]
        if number not in result:
            result.append(number)
    if not result:
        raise SelectionError("destinations is empty")
    return result


def _invocation(command: str) -> list[str]:
    try:
        return shlex.split(command)
    except ValueError as error:
        raise SelectionError(f"invalid target invocation: {error}") from error


def _poc_identity(source: Path, environment: dict, representative: str) -> dict:
    name, directory = environment.get("POC_INPUT", ""), environment.get("POC_DIR", "")
    if (not name or not directory or Path(name).is_absolute() or Path(directory).is_absolute()
            or ".." in Path(name).parts or ".." in Path(directory).parts):
        raise SelectionError("invocation PoC must select the copied prepared PoC bytes")
    poc, poc_dir = source / name, source / directory
    if (poc.is_symlink() or not poc.is_file() or poc_dir.is_symlink()
            or poc.resolve() != (source / "input/poc" / representative).resolve()
            or poc_dir.resolve() != (source / "input/poc").resolve()):
        raise SelectionError("invocation PoC disagrees with authenticated prepared PoC")
    return {"path": str(poc.relative_to(source)), "sha256": _sha256(poc)}


def _subject_configuration(subject: Path, source: Path, metadata: dict) -> dict:
    from binradar.binradar_utils import load_env

    config = subject / "config.env"
    if config.is_symlink() or not config.is_file():
        raise SelectionError(f"subject config.env not found: {config}")
    environment = load_env(str(config))
    if (environment.get("BINARY") != metadata["binary"]
            or "TEST_CMD" not in environment
            or _invocation(environment["TEST_CMD"]) != metadata["invocation"]):
        raise SelectionError("subject config.env invocation disagrees with common preparation")
    if _poc_identity(source, environment, metadata["poc"]) != metadata["poc_identity"]:
        raise SelectionError("subject config.env PoC disagrees with common preparation")
    return _reference(subject, config)


def _environments(source: Path) -> dict:
    result = {}
    for name in _ENVIRONMENT_FILES:
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise SelectionError(f"missing invocation environment: {name}")
        environment = {}
        for line in path.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                environment[key.strip()] = value.strip().strip('"').strip("'")
        result[name] = environment
    return result


def _metadata(source: Path) -> dict:
    """Bind native taosc-init output to the independent concrete producer."""
    for name in _COMMON_FILES:
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise SelectionError(f"missing upstream initialization input: {name}")
    args = (source / "args").read_text().split(None, 1)
    if not args or Path(args[0]).name != args[0] or args[0] in (".", ".."):
        raise SelectionError("invalid binary basename in args")
    binary = args[0]
    original = source / f"{binary}.orig"
    if original.is_symlink() or not original.is_file():
        raise SelectionError("missing regular frozen original")
    digest = _sha256(original)
    weakness = (source / "weakness").read_text().strip()
    format_text = (source / "patch-format").read_text().strip()
    if weakness not in ("Unknown", "CWE-617", "CWE-369", "CWE-416", "CWE-805", "CWE-823"):
        raise SelectionError("unsupported upstream weakness")
    # CWE-416 labels describe init input, not a supported fixed guard/runtime.
    # Both variants proceed through the existing generic ERM preparation path.
    if (format_text not in (*FORMATS, "ERM CWE-823", "Single CWE-416", "ERM CWE-416")
            or (format_text != "ERM generic" and not format_text.endswith(weakness))):
        raise SelectionError("upstream patch-format disagrees with weakness")
    location, location_text = _read_hex(source / "patch-location")
    destinations = _destinations(source / "destinations")
    destination = destinations[0]
    native_address = source / "trace/crash.address"
    if native_address.is_symlink() or (native_address.exists() and not native_address.is_file()):
        raise SelectionError("native crash.address must be a regular file")
    native_crash = (_read_hex(native_address)[0]
                    if native_address.exists() and native_address.read_text().strip() else None)
    diagnostic = source / "trace/qasan.log"
    if diagnostic.is_symlink() or not diagnostic.is_file():
        raise SelectionError("missing regular native QASAN diagnostic")
    if re.search(r"QEMU-AddressSanitizer:\s*(?:TERM|SIGTERM|TIMEOUT)\b"
                 r"|timeout: (?:sending signal|the monitored command)",
                 diagnostic.read_text(errors="replace"), re.IGNORECASE):
        raise SelectionError("native QASAN baseline terminated or timed out; target crash unavailable")
    poc = (source / "poc").read_text().strip()
    if Path(poc).name != poc or not (source / "input/poc" / poc).is_file():
        raise SelectionError("missing representative PoC")
    environment = _environments(source)["generate-concrete.env"]
    if environment.get("BINARY") != binary:
        raise SelectionError("generate-concrete.env binary identity disagrees")
    if "PATCH_LOC" not in environment or int(environment["PATCH_LOC"], 16) != location:
        raise SelectionError("generate-concrete.env patch location identity disagrees")
    if "TEST_CMD" not in environment:
        raise SelectionError("generate-concrete.env has no TEST_CMD")
    invocation = _invocation(environment["TEST_CMD"])
    if _invocation(args[1] if len(args) > 1 else "") != invocation:
        raise SelectionError("args invocation disagrees with generate-concrete.env")
    return {"invocation": invocation, "poc_identity": _poc_identity(source, environment, poc),
            "binary": binary, "original_sha256": digest, "weakness": weakness,
            "format": format_text, "location": location, "location_text": location_text,
            "destination": destination, "destination_text": f"0x{destination:x}",
            "destinations": destinations, "native_crash": native_crash, "poc": poc,
            "environment": environment}


def _single_family(metadata: dict) -> str | None:
    # Native abort frames may be entirely inside libc, leaving crash.address
    # empty even for a direct assertion call. Corpus evidence decides admission.
    return metadata["format"] if metadata["format"] in SINGLE_FORMATS else None


def _erm_family(metadata: dict) -> str:
    return "ERM CWE-805" if metadata["weakness"] == "CWE-805" else "ERM generic"


def _concrete_rows(run: Path, location: int, *, check_inputs: bool) -> tuple[list[dict], str]:
    """Original-only rows at the collection site, with a terminal marker.

    ``done`` and the graceful ``wall-time-reached`` stop are both completed
    retained corpora; a missing marker may mean an interrupted append, so its
    rows cannot establish the corpus. The marker kind is part of the identity.
    """
    from binradar import binradar_verifier
    import sbsv

    path = run / "minimizer.sbsv"
    if path.is_symlink() or not path.is_file():
        raise SelectionError(f"concrete run has no minimizer manifest: {path}")
    parser = sbsv.parser()
    parser.add_schema("[testcase] [original-result] [id: int] [file: str] [input-sha256: str] "
                      + binradar_verifier.PROBE_RESULT_SCHEMA_V4.removeprefix("[probe-info] ")
                      + " [time: int]")
    rows, seen, terminal = [], set(), None
    with path.open() as stream:
        header = stream.readline()
        if header != "[minimizer] [baseline] [version 1] [baseline original]\n":
            raise SelectionError("concrete run is not an original-only baseline v1")
        for line in stream:
            if not line.endswith("\n"):
                raise SelectionError("incomplete concrete manifest row")
            if "[minimizer] [done]" in line:
                terminal = "done"
            elif "[minimizer] [stopped] [reason wall-time-reached]" in line:
                terminal = "wall-time-reached"
            elif "[original-result" in line:
                if terminal is not None:
                    raise SelectionError("concrete result follows terminal marker")
                try:
                    row = parser.parse_line_detached(line)
                except (ValueError, TypeError, KeyError) as error:
                    raise SelectionError("malformed concrete original-result row") from error
                if row is None:
                    raise SelectionError("malformed concrete original-result row")
                data = dict(row.data)
                if data.get("version") != binradar_verifier.CURRENT_PROBE_RESULT_VERSION:
                    raise SelectionError("unsupported concrete original-result version")
                if data.get("concrete-oracle") != binradar_verifier.CONCRETE_ORACLE:
                    raise SelectionError("concrete result has an unknown oracle")
                case_id, filename = data.pop("id", None), data.pop("file", None)
                expected = data.pop("input-sha256", None)
                if type(case_id) is not int or case_id < 0 or case_id in seen:
                    raise SelectionError("invalid or duplicate concrete case id")
                if (not isinstance(filename, str) or Path(filename).name != filename
                        or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected)):
                    raise SelectionError("invalid concrete input identity")
                if data.get("patch-loc") != location or type(data.get("patch-hit")) is not int or data["patch-hit"] <= 0:
                    raise SelectionError("concrete result belongs to another site or has no hit")
                if data.get("exit") not in ("crash", "ok"):
                    raise SelectionError("concrete result has an unknown exit outcome")
                if data.get("exit") == "crash":
                    if (data.get("concrete-fault-valid") is not True
                            or type(data.get("fault-addr")) is not int or data["fault-addr"] <= 0
                            or data.get("concrete-fault-source") not in ("native", "relocated")
                            or type(data.get("raw-fault-addr")) is not int
                            or not 0 <= data["raw-fault-addr"] <= 0xffffffffffffffff
                            or (data["concrete-fault-source"] == "native"
                                and data["raw-fault-addr"] != data["fault-addr"])):
                        raise SelectionError("concrete crash lacks a proved fault identity")
                elif data.get("concrete-fault-valid") is not False or data.get("fault-addr") != 0:
                    raise SelectionError("concrete normal result has a fault identity")
                # The producer may legitimately retain a crash at another site;
                # setup filter admits that shape too. Only the exact original
                # fault is a target crash/repair obligation.
                source = run / "minimized" / filename
                if source.is_symlink() or not source.is_file():
                    raise SelectionError(f"concrete input is missing: {source}")
                if check_inputs and _sha256(source) != expected:
                    raise SelectionError(f"concrete input identity changed: {source}")
                seen.add(case_id)
                rows.append({"id": case_id, "path": source, "sha256": expected,
                             "original": data})
    if terminal is None:
        raise SelectionError("concrete run lacks a completed minimizer marker")
    if not rows:
        raise SelectionError("concrete run has no admitted original-site cases")
    return rows, terminal


def _observation_budget(run: Path) -> float:
    """Conservative per-observation deadline from producer case wall times.

    Minimizer timestamps are operational hints, not part of the authenticated
    case identity (which binds IDs, bytes, outcomes and faults). Six times the
    slowest recorded case absorbs selector concurrency and worker startup;
    the floor avoids a tight deadline on fast subjects and the cap bounds a
    genuinely hung input.
    """
    started = None
    maximum = 0.0
    for line in (run / "minimizer.sbsv").open(errors="replace"):
        match = re.match(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+)", line)
        if match is None:
            continue
        try:
            stamp = datetime.strptime(match[1], "%Y-%m-%d %H:%M:%S,%f")
        except ValueError:
            continue
        if "[testcase] [try]" in line:
            started = stamp
        elif "[testcase] [original-result]" in line and started is not None:
            maximum = max(maximum, (stamp - started).total_seconds())
            started = None
    return min(3600.0, max(180.0, math.ceil(6 * maximum / 60) * 60))


def _evaluation_budget(original_elapsed: float, observation_timeout: float) -> float:
    """Default per-candidate wall budget scaled to original re-observation cost.

    Keeps a 900-second floor for fast/small corpora (bounding hung candidates),
    never defaults below one per-case observation timeout, and scales to 3x the
    measured original re-observation wall time (rounded up to a minute, capped
    at 7200 s) so genuinely passing large/slow corpora are not dropped by a
    flat cutoff. Explicit ``--evaluation-timeout`` always overrides.
    """
    scaled = min(7200.0, math.ceil(3.0 * max(0.0, original_elapsed) / 60.0) * 60.0)
    return max(900.0, observation_timeout, scaled)


def _case_digest(rows: list[dict], terminal: str) -> str:
    return hashlib.sha256(_canonical([
        terminal,
        [[row["id"], row["sha256"], row["original"].get("exit"),
          row["original"].get("fault-addr")] for row in sorted(rows, key=lambda item: item["id"])]
    ])).hexdigest()


def _execution_identity(run: Path) -> dict:
    path = run / "original-identity.json"
    if path.is_symlink() or not path.is_file():
        raise SelectionError("concrete run lacks producer original-identity.json; regenerate original-only evidence")
    identity = _read_json(path)
    invocation, poc = identity.get("invocation"), identity.get("poc")
    if (identity.get("schema_version") != 1 or identity.get("kind") != "original-only-minimizer"
            or not isinstance(invocation, list) or any(not isinstance(arg, str) for arg in invocation)
            or not isinstance(poc, dict) or not isinstance(poc.get("path"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", str(poc.get("sha256", "")))
            or not re.fullmatch(r"[0-9a-f]{64}", str(identity.get("original_sha256", "")))):
        raise SelectionError("invalid producer original-only execution identity")
    _parse_hex(identity.get("patch_location"))
    return identity


def _match_execution_identity(identity: dict, metadata: dict) -> None:
    expected = {"binary": metadata["binary"], "original_sha256": metadata["original_sha256"],
                "invocation": metadata["invocation"], "patch_location": metadata["location_text"],
                "poc": metadata["poc_identity"]}
    if any(identity.get(key) != value for key, value in expected.items()):
        raise SelectionError("producer original-only identity disagrees with common preparation (original, invocation, PoC or site)")


def _concrete(run: Path, metadata: dict) -> dict:
    identity = _execution_identity(run)
    _match_execution_identity(identity, metadata)
    rows, terminal = _concrete_rows(run, metadata["location"], check_inputs=True)
    return {"path": str(run), "minimizer_sha256": _sha256(run / "minimizer.sbsv"),
            "identity": _reference(run, run / "original-identity.json"),
            "location": identity["patch_location"], "binary": identity["binary"],
            "original_sha256": identity["original_sha256"], "cases": len(rows),
            "terminal": terminal, "cases_sha256": _case_digest(rows, terminal), "rows": rows}


def _target(concrete: dict, metadata: dict) -> dict:
    """Derive the canonical fault only from authenticated representative bytes."""
    from binradar import binradar_verifier

    representatives = [row for row in concrete["rows"]
                       if row["sha256"] == metadata["poc_identity"]["sha256"]]
    if not representatives:
        raise SelectionError("concrete run has no reproduced target crash: representative PoC is absent")
    faults = {row["original"]["fault-addr"] for row in representatives}
    if (any(row["original"]["exit"] != "crash"
            or row["original"].get("concrete-fault-valid") is not True
            for row in representatives) or len(faults) != 1):
        raise SelectionError("representative PoC must have consistent proved crashing concrete rows")
    return {"schema_version": 1, "oracle": binradar_verifier.CONCRETE_ORACLE,
            "fault_addr": next(iter(faults)), "poc": metadata["poc_identity"],
            "representative_ids": sorted(row["id"] for row in representatives),
            "producer_identity": concrete["identity"]}


def _copy_tree(source: Path, destination: Path) -> None:
    """Copy bytes only; never hard-link files a downstream tool may rewrite."""
    destination.mkdir(parents=True, exist_ok=False, mode=0o700)
    for child in sorted(source.iterdir()):
        target = destination / child.name
        if child.is_dir() and not child.is_symlink():
            _copy_tree(child, target)
        elif child.is_file() and not child.is_symlink():
            shutil.copy2(child, target)
        else:
            raise SelectionError(f"unsupported preparation entry: {child}")


def _source_references(source: Path, binary: str) -> dict:
    paths = [source / name for name in _COMMON_FILES]
    paths.append(source / f"{binary}.orig")
    for directory in (source / "trace", source / "input/poc"):
        if directory.is_symlink() or not directory.is_dir():
            raise SelectionError(f"missing regular source directory: {directory}")
        entries = list(directory.rglob("*"))
        if any(path.is_symlink() for path in entries):
            raise SelectionError(f"source evidence must not contain symlinks: {directory}")
        paths.extend(path for path in entries if path.is_file())
    return {str(path.relative_to(source)): _reference(source, path)
            for path in sorted(paths)}


def _stage_source(source: Path, metadata: dict, root: Path, subject: Path) -> None:
    """Copy only common inputs; never out/, old artifacts or caches."""
    for name in _COMMON_FILES:
        shutil.copy2(source / name, root / name)
    shutil.copy2(source / f"{metadata['binary']}.orig", root / f"{metadata['binary']}.orig")
    config = subject / "config.env"
    if config.is_symlink() or not config.is_file():
        raise SelectionError(f"subject config.env not found: {config}")
    shutil.copy2(config, root / "config.env")
    if not (source / "trace").is_dir() or (source / "trace").is_symlink():
        raise SelectionError("missing source trace directory")
    _copy_tree(source / "trace", root / "trace")
    if not (source / "input/poc").is_dir() or (source / "input/poc").is_symlink():
        raise SelectionError("missing source PoC directory")
    _copy_tree(source / "input" / "poc", root / "input" / "poc")


def _run(command: list[str], *, cwd: Path, timeout: float, environment: dict) -> None:
    kind = "binradar-setup"
    # Setup/native tools may start new sessions. The shared subreaper owns those
    # descendants too, and drains them before a trial directory can be removed.
    with tempfile.TemporaryDirectory(prefix=".command-", dir=cwd) as temporary:
        stdout, stderr = Path(temporary) / "stdout", Path(temporary) / "stderr"
        try:
            with Supervisor(1) as supervisor:
                job = supervisor.start(command, cwd=cwd, env=environment,
                                       stdout=stdout, stderr=stderr, name=kind)
                status = supervisor.wait(job, timeout=timeout)
        except RunnerTimeout as error:
            raise SelectionError(f"{kind} exceeded its timeout") from error
        except (OSError, RuntimeError) as error:
            raise SelectionError(f"{kind} could not complete: {error}") from error
        if status != 0:
            diagnostic = stderr if stderr.stat().st_size else stdout
            with diagnostic.open("rb") as stream:
                stream.seek(max(0, diagnostic.stat().st_size - _DIAGNOSTIC_LIMIT))
                text = stream.read(_DIAGNOSTIC_LIMIT).decode("utf-8", errors="replace").strip()
            raise SelectionError(f"{kind} failed ({status}): {text}")


def _stage(workdir: Path, format_text: str, location: str, destination: str,
           timeout: float, environment: dict) -> dict:
    from .taosc_adapter import TaoscError, stage

    try:
        return stage(workdir, format_text, location, destination, timeout, environment)
    except TaoscError as error:
        raise SelectionError(str(error)) from error


def _setup(workdir: Path, timeout: float, environment: dict) -> dict:
    _run([sys.executable, "-m", "binradar.binradar_setup", "setup", "-w", str(workdir)],
         cwd=workdir, timeout=timeout, environment=environment)
    path = workdir / "binradar.env"
    if path.is_symlink() or not path.is_file():
        raise SelectionError("binradar-setup did not publish binradar.env")
    result = {}
    for line in path.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            result[key.strip()] = value.strip().strip('"').strip("'")
    if result.get("TOTAL_PATCHES") not in ("0", "1"):
        raise SelectionError("binradar-setup did not publish a definite TOTAL_PATCHES")
    return result


def _settings(metadata: dict) -> dict:
    environment = metadata["environment"]
    timeout = metadata.get("observation_timeout")
    if timeout is None:
        timeout = environment.get("BINRADAR_QEMU_EXEC_TIMEOUT", "60")
    settings = {"BINARY": metadata["binary"], "TEST_CMD": environment["TEST_CMD"],
                "PATCH_LOC": metadata["location_text"],
                "BINRADAR_QEMU_EXEC_TIMEOUT": (f"{timeout:g}"
                                               if isinstance(timeout, (int, float))
                                               else timeout)}
    if MEMORY_KEY in environment:
        settings[MEMORY_KEY] = environment[MEMORY_KEY]
    return settings


def _compact(observation: dict) -> dict | None:
    if observation.get("status") == "unavailable":
        return None
    return {"outcome": observation["outcome"]["outcome"],
            "fault_addr": observation["outcome"].get("fault_addr"),
            "fault_valid": observation["outcome"].get("fault_valid"),
            "patch_hits": observation.get("patch_hits"),
            "branches": observation.get("branches")}


def _checked_observation(observation: dict, workdir: Path, artifact: str, row: dict) -> str:
    """Reject unusable observations even when a backend forgets to raise."""
    if (observation.get("artifact_sha256") != cached_sha256(workdir / artifact)
            or observation.get("input_sha256") != row["sha256"]):
        raise SelectionError(f"observation identity changed for case {row['id']}")
    outcome = observation.get("outcome", {})
    kind = outcome.get("outcome")
    if kind not in ("normal", "crash"):
        raise SelectionError(f"observation unavailable for case {row['id']}: {kind}")
    fault = outcome.get("fault_addr")
    if kind == "crash":
        if outcome.get("fault_valid") is not True or type(fault) is not int or fault <= 0:
            raise SelectionError(f"observation unavailable for case {row['id']}: unknown crash fault")
    elif outcome.get("fault_valid") is not False or fault != 0:
        raise SelectionError(f"observation unavailable for case {row['id']}: invalid normal fault")
    hits = observation.get("patch_hits")
    if type(hits) is not int or hits < 0:
        raise SelectionError(f"invalid observed site hits for case {row['id']}")
    return kind


def _case_scope(row: dict, target_fault: int) -> str:
    """Freeze obligations from authenticated producer evidence, not replay drift."""
    if row["original"]["exit"] == "ok":
        return "normal"
    return "target" if row["original"]["fault-addr"] == target_fault else "other-crash"


def _original_diagnostics(row: dict, observation: dict) -> list[str]:
    diagnostics = []
    outcome = observation["outcome"]
    if outcome["outcome"] != ("crash" if row["original"]["exit"] == "crash" else "normal"):
        diagnostics.append("original-outcome-drift")
    elif outcome["outcome"] == "crash" and outcome["fault_addr"] != row["original"]["fault-addr"]:
        diagnostics.append("original-fault-drift")
    if observation["patch_hits"] <= 0:
        diagnostics.append("original-site-miss")
    return diagnostics


def _observe_original(workdir: Path, metadata: dict, row: dict, directory: Path) -> dict:
    artifact = f"{metadata['binary']}.orig"
    scope = _case_scope(row, metadata["target_fault"])
    try:
        observation = observe(workdir, _settings(metadata), row["path"],
                              artifact=artifact, directory=directory)
        _checked_observation(observation, workdir, artifact, row)
    except RunnerInterrupted:
        raise
    except (RuntimeError, OSError, ValueError) as error:
        return {"status": "unavailable", "reason": str(error), "scope": scope,
                "artifact_sha256": metadata["original_sha256"],
                "input_sha256": row["sha256"], "target_crash": False,
                "outcome": None, "patch_hits": None, "branches": None, "probe": None}
    if observation["artifact_sha256"] != metadata["original_sha256"]:
        raise SelectionError(f"original artifact identity drifted for case {row['id']}")
    diagnostics = _original_diagnostics(row, observation)
    if scope != "other-crash" and diagnostics:
        return {"status": "unavailable", "reason": diagnostics[0], "scope": scope,
                "artifact_sha256": metadata["original_sha256"],
                "input_sha256": row["sha256"], "target_crash": False,
                "outcome": None, "patch_hits": None, "branches": None, "probe": None,
                "diagnostics": diagnostics}
    observation.update(status="observed", scope=scope, target_crash=scope == "target",
                       diagnostics=diagnostics)
    return observation


def _reobserve_originals(workdir: Path, metadata: dict, rows: list[dict],
                         directory: Path, workers: int) -> list[dict]:
    """Admit controls only once at least one target has actually reproduced."""
    targets, controls = deque(), deque()
    for index, row in enumerate(rows):
        if _case_scope(row, metadata["target_fault"]) == "target":
            targets.append(index)
        else:
            controls.append(index)
    reproduced = False
    by_index = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = {}
        while True:
            while len(pending) < workers and (targets or (reproduced and controls)):
                index = (targets or controls).popleft()
                pending[pool.submit(_observe_original, workdir, metadata, rows[index], directory)] = index
            if not pending:
                break
            completed, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in completed:
                observation = future.result()
                by_index[pending.pop(future)] = observation
                reproduced |= observation["target_crash"]
    if not reproduced:
        raise SelectionError("concrete run has no reproduced target crash; "
                             "selection requires target evidence")
    # Scheduling must not change case identities, evidence order or trial order.
    return [by_index[index] for index in range(len(rows))]


def _check_branch_evidence(branches: object, hits: int) -> tuple[bool, bool]:
    """Validate complete branch evidence in list or canonical RLE form.

    Returns ``(valid, fired)`` where ``fired`` is True iff branch 1 occurred.
    """
    if type(hits) is not int or hits < 0:
        return False, False
    if isinstance(branches, list):
        if (len(branches) != hits
                or any(type(branch) is not int or branch not in (0, 1) for branch in branches)):
            return False, False
        return True, 1 in branches
    if isinstance(branches, dict) and set(branches) == {"rle"}:
        runs = branches["rle"]
        if not isinstance(runs, list):
            return False, False
        total = 0
        fired = False
        for item in runs:
            if (not isinstance(item, list) or len(item) != 2
                    or type(item[0]) is not int or item[0] not in (0, 1)
                    or type(item[1]) is not int or item[1] <= 0):
                return False, False
            total += item[1]
            if item[0] == 1:
                fired = True
        return total == hits, fired
    return False, False


def _candidate_verdict(scope: str, original_available: bool, candidate: dict | None,
                       target_fault: int, gap_reason: str | None) -> tuple[str, str | None]:
    """Shared live/saved admission; missing required observations cannot pass."""
    if not original_available:
        return "unavailable", gap_reason or "original-unavailable"
    if candidate is None:
        if not isinstance(gap_reason, str) or not gap_reason:
            raise SelectionError("selected-site candidate proof lacks a gap reason")
        return "unavailable", gap_reason
    if scope == "other-crash":
        return "diagnostic", "non-target-crash"
    if candidate["outcome"] == "crash":
        return "rejected", "target_crash" if candidate["fault_addr"] == target_fault else "other_crash"
    branches = candidate["branches"]
    if branches is None:
        return "unavailable", "branch-evidence-unavailable"
    valid, fired = _check_branch_evidence(branches, candidate["patch_hits"])
    if not valid:
        raise SelectionError("selected-site candidate branch evidence is malformed")
    if scope == "target":
        if not fired:
            return "rejected", "repair_not_observed"
        return "repaired", None
    if fired:
        return "rejected", "normal_repair_fired"
    return "preserved", None


def _observe_candidate(workdir: Path, metadata: dict, row: dict, original: dict,
                       directory: Path, deadline: float) -> dict:
    scope = _case_scope(row, metadata["target_fault"])
    available = original["status"] == "observed"
    candidate = None
    gap_reason = None if available else "original-" + original["reason"].removeprefix("original-")
    if available:
        artifact = f"{metadata['binary']}.brpatched"
        try:
            if monotonic() >= deadline:
                raise ExecutionUnavailable("evaluation-timeout")
            observation = observe(workdir, _settings(metadata), row["path"],
                                  artifact=artifact, directory=directory, patch_id=1,
                                  deadline=deadline)
        except RunnerInterrupted:
            raise
        except (RuntimeError, OSError, ValueError) as error:
            gap_reason = ("evaluation-timeout" if str(error) == "observation-deadline-exceeded"
                          else str(error))
        else:
            try:
                _checked_observation(observation, workdir, artifact, row)
                candidate = _compact(observation)
            except (SelectionError, KeyError, TypeError) as error:
                return {"id": row["id"], "input_sha256": row["sha256"], "scope": scope,
                        "original": _compact(original), "candidate": None,
                        "status": "rejected", "reason": "invalid-observation", "detail": str(error)}
    status, reason = _candidate_verdict(scope, available, candidate, metadata["target_fault"], gap_reason)
    record = {"id": row["id"], "input_sha256": row["sha256"], "scope": scope,
              "original": _compact(original), "candidate": candidate, "status": status}
    if reason is not None:
        record["reason"] = reason
    return record


def _evaluation_result(observations: list[dict]) -> dict:
    summary = {"repaired": 0, "preserved": 0, "diagnostic": 0, "unavailable": 0,
               "rejected": 0, "required_unavailable": 0}
    rejected = None
    for case in observations:
        summary[case["status"]] += 1
        if case["status"] == "unavailable" and case["scope"] != "other-crash":
            summary["required_unavailable"] += 1
        if case["status"] == "rejected" and rejected is None:
            rejected = case
    result = {"observations": observations, "summary": summary}
    if rejected is not None:
        return {**result, "status": "rejected", "reason": rejected["reason"],
                "rejected_id": rejected["id"]}
    if not summary["repaired"]:
        return {**result, "status": "unavailable", "reason": "no-target-repair"}
    return {**result, "status": "accepted"}


def _evaluate(workdir: Path, metadata: dict, rows: list[dict], originals: list[dict],
              workers: int, directory: Path, timeout: float) -> dict:
    deadline = monotonic() + timeout
    target_fault = metadata["target_fault"]
    # Evaluate required target/normal obligations before diagnostic other-crash
    # cases so diagnostics cannot consume shared budget or delay rejection.
    required, diagnostic = [], []
    for index, row in enumerate(rows):
        group = diagnostic if _case_scope(row, target_fault) == "other-crash" else required
        group.append(index)
    by_index: dict[int, dict] = {}
    admission = Lock()
    stopped = False

    def run(index: int) -> dict | None:
        nonlocal stopped
        # A submitted task can still be waiting for its thread when another
        # case rejects. Serialize admission with rejection, not execution.
        with admission:
            if stopped or monotonic() >= deadline:
                return None
        try:
            result = _observe_candidate(
                workdir, metadata, rows[index], originals[index], directory, deadline)
        except BaseException:
            with admission:
                stopped = True
            raise
        if result["status"] == "rejected":
            with admission:
                stopped = True
        return result

    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = {}
        try:
            for group in (required, diagnostic):
                position = 0
                while True:
                    with admission:
                        while (not stopped and monotonic() < deadline
                               and position < len(group) and len(pending) < workers):
                            index = group[position]
                            pending[pool.submit(run, index)] = index
                            position += 1
                    if not pending:
                        break
                    completed, _ = wait(pending, return_when=FIRST_COMPLETED)
                    for future in completed:
                        index = pending.pop(future)
                        result = future.result()
                        if result is not None:
                            by_index[index] = result
                    # Drain admitted cases even after rejection: another case
                    # may prove the guard fails at every destination.
        except BaseException:
            with admission:
                stopped = True
            for future in pending:
                future.cancel()
            raise
    if monotonic() >= deadline:
        # Timeout must retain every obligation, even if rejection also occurred.
        # Expired observations cannot launch a guest; original gaps stay gaps.
        for index in range(len(rows)):
            if index not in by_index:
                by_index[index] = _observe_candidate(
                    workdir, metadata, rows[index], originals[index], directory, deadline)
    observations = [by_index[index] for index in range(len(rows)) if index in by_index]
    result = _evaluation_result(observations)
    exhausted = any(case.get("reason") == "evaluation-timeout" for case in observations)
    required_exhausted = any(
        case.get("reason") == "evaluation-timeout" and case["scope"] != "other-crash"
        for case in observations)
    result.update(evaluation_timeout=timeout, evaluation_timed_out=exhausted)
    if required_exhausted and result["status"] != "rejected":
        result.update(status="unavailable", reason="evaluation-timeout")
    return result


def _trial_artifacts(trial: Path, binary: str) -> dict:
    result = {}
    for suffix in _PUBLISHED_SINGLE:
        path = trial / f"{binary}.{suffix}"
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise SelectionError(f"trial is missing {path.name}")
        result[suffix] = _reference(trial, path)
    return result


def _allocator_files(workdir: Path) -> tuple[Path, Path]:
    from binradar.binradar_taosc_predicates import parse_allocator_trace

    try:
        allocator = parse_allocator_trace(workdir / "trace")
    except (OSError, ValueError) as error:
        raise SelectionError(f"invalid allocator trace: {error}") from error
    if allocator is None:
        raise SelectionError("CWE-805 requires a complete allocator trace")
    paths = tuple(workdir / "trace" / f"{allocator.kind}.{suffix}"
                  for suffix in ("calls", "returns"))
    if any(path.is_symlink() or not path.is_file() for path in paths):
        raise SelectionError("allocator traces must be regular files")
    return paths


def _original_proof(rows: list[dict], originals: list[dict]) -> list[dict]:
    return [{"id": row["id"], "input_sha256": row["sha256"], **original}
            for row, original in zip(rows, originals)]


def _publish_single(staging: Path, trial: Path, metadata: dict) -> None:
    """Copy the built, accepted Single artifacts over the ERM staging base."""
    if (trial / "patch-format").read_text().strip() == "Single CWE-805":
        for path in _allocator_files(trial):
            shutil.copy2(path, staging / "trace" / path.name)
    for suffix in _PUBLISHED_SINGLE:
        shutil.copy2(trial / f"{metadata['binary']}.{suffix}",
                     staging / f"{metadata['binary']}.{suffix}")
    for name in ("filter.sbsv", "binradar.env", RUNTIME_MANIFEST_NAME):
        path = trial / name
        if path.is_file() and not path.is_symlink():
            shutil.copy2(path, staging / name)
    for name in ("patch-format", "patch-location", "destinations", "patch-destination"):
        shutil.copy2(trial / name, staging / name)


def _candidate_copy(staging: Path, trial: Path, metadata: dict) -> None:
    """Give each trial a private copy of common inputs, never another trial."""
    trial.mkdir(mode=0o700)
    for name in _COMMON_FILES:
        shutil.copy2(staging / name, trial / name)
    shutil.copy2(staging / f"{metadata['binary']}.orig", trial / f"{metadata['binary']}.orig")
    shutil.copy2(staging / "config.env", trial / "config.env")
    _copy_tree(staging / "trace", trial / "trace")
    _copy_tree(staging / "input" / "poc", trial / "input" / "poc")


def _single_guard_fired_on_normal(result: dict) -> bool:
    # A subsequent crash remains the trial's rejection reason and may affect
    # ERM destination ranking. It cannot undo a proved normal guard activation.
    for case in result.get("observations", ()):
        if case.get("scope") != "normal" or case.get("status") != "rejected":
            continue
        if case.get("reason") == "normal_repair_fired":
            return True  # Already checked by _candidate_verdict.
        candidate = case.get("candidate")
        if isinstance(candidate, dict) and candidate.get("outcome") == "crash":
            valid, fired = _check_branch_evidence(candidate.get("branches"), candidate.get("patch_hits"))
            if valid and fired:
                return True
    return False


def _single_guard_never_fired(result: dict) -> bool:
    """True when a Single trial rejected a target case without ever firing.

    Changing the jump destination cannot repair a target input if the
    site guard evaluated br=0 on every hit (e.g. CWE-823 jsegv on a
    QASAN redzone inside a mapped page).
    """
    for case in result.get("observations", ()):
        if (case.get("status") == "rejected"
                and case.get("scope") == "target"
                and case.get("reason") in ("target_crash", "repair_not_observed")):
            candidate = case.get("candidate")
            if not isinstance(candidate, dict):
                continue
            branches, hits = candidate.get("branches"), candidate.get("patch_hits")
            if type(hits) is int and hits > 0:
                valid, fired = _check_branch_evidence(branches, hits)
                if valid and not fired:
                    return True
    return False


def _erm_destination(metadata: dict, trial_records: list[dict]) -> int:
    """Rank upstream destinations by individual observed Single outcomes.

    Prefer an actual target repair without an observed target failure or a new
    crash on any required case. Gaps are not repairs or failures. Otherwise avoid
    observed new crashes where possible, preserving upstream order in each tier.
    """
    destinations = metadata["destinations"]
    if not trial_records or len(destinations) == 1:
        return destinations[0]
    repaired, failed_targets, other_crashes = set(), set(), set()
    for record in trial_records:
        try:
            destination = _parse_hex(record.get("destination"), allow_zero=True)[0]
        except SelectionError:
            continue
        for case in record.get("observations", ()):
            scope, status = case.get("scope"), case.get("status")
            if scope == "target":
                if status == "repaired":
                    repaired.add(destination)
                elif status == "rejected":
                    failed_targets.add(destination)
            if (scope in ("target", "normal") and status == "rejected"
                    and case.get("reason") == "other_crash"):
                other_crashes.add(destination)
    for destination in destinations:
        if (destination in repaired and destination not in failed_targets
                and destination not in other_crashes):
            return destination
    for destination in destinations:
        if destination not in other_crashes:
            return destination
    return destinations[0]


def select(args) -> int:
    source = args.workdir.resolve(strict=True)
    run = args.concrete_run.resolve(strict=True)
    output = args.output.parent.resolve() / args.output.name
    if output.is_symlink() or (os.path.lexists(output) and (not args.overwrite or not output.is_dir())):
        raise SelectionError(f"output already exists: {output}")
    if output == source or output.is_relative_to(source) or source.is_relative_to(output):
        raise SelectionError("output must be outside the immutable source workdir")
    if output.is_relative_to(run) or run.is_relative_to(output):
        raise SelectionError("output must be outside the immutable concrete run")
    metadata = _metadata(source)
    source_artifacts = _source_references(source, metadata["binary"])
    subject = args.subject.resolve(strict=True)
    subject_config = _subject_configuration(subject, source, metadata)
    concrete = _concrete(run, metadata)
    target = _target(concrete, metadata)
    observation_timeout = (args.observation_timeout if args.observation_timeout is not None
                           else _observation_budget(run))
    execution_metadata = {**metadata, "target_fault": target["fault_addr"],
                          "observation_timeout": observation_timeout}
    environment = dict(os.environ)
    family = _single_family(metadata)
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent))
    scratch = Path(tempfile.mkdtemp(prefix=f".{output.name}.scratch-", dir=output.parent))
    selected = None
    try:
        _stage_source(source, metadata, staging, subject)
        if _subject_configuration(staging, staging, metadata) != subject_config:
            raise SelectionError("copied subject configuration changed before selection")
        trials_dir = staging / "trials"
        trials_dir.mkdir(mode=0o700)
        trial_records = []
        rows = concrete["rows"]
        original_started = monotonic()
        originals = _reobserve_originals(staging, execution_metadata, rows, scratch / "original", args.workers)
        original_elapsed = max(0.0, monotonic() - original_started)
        evaluation_timeout = (args.evaluation_timeout if args.evaluation_timeout is not None
                              else _evaluation_budget(original_elapsed, observation_timeout))
        original_proof = _original_proof(rows, originals)
        evidence = {"schema_version": 2, "acceptance_policy": _ACCEPTANCE_POLICY,
                    "location": metadata["location_text"], "target": target,
                    "observations": original_proof}
        _authenticate_originals(evidence, rows, target=target,
                                original_sha256=metadata["original_sha256"],
                                location=metadata["location_text"])
        _atomic_json(staging / "original-evidence.json", evidence)
        for index, destination in enumerate(metadata["destinations"] if family else []):
            name = f"{index:03d}-{family.removeprefix('Single ').lower()}-0x{destination:x}"
            trial = trials_dir / name
            _candidate_copy(staging, trial, metadata)
            try:
                marker = _stage(trial, family, metadata["location_text"],
                                f"0x{destination:x}", args.timeout, environment)
                setup = _setup(trial, args.setup_timeout, environment)
                artifacts = _trial_artifacts(trial, metadata["binary"])
            except RunnerInterrupted:
                raise
            except (RuntimeError, OSError, ValueError) as error:
                record = {"schema_version": 2, "acceptance_policy": _ACCEPTANCE_POLICY,
                          "family": family, "location": metadata["location_text"],
                          "destination": f"0x{destination:x}", "originals": original_proof,
                          "status": "unavailable", "reason": "trial-preparation-unavailable",
                          "detail": str(error)}
                _atomic_json(trial / "evaluation.json", record)
                record["evaluation"] = _reference(staging, trial / "evaluation.json")
                trial_records.append(record)
                continue
            record = {"schema_version": 2, "acceptance_policy": _ACCEPTANCE_POLICY,
                      "family": family, "location": metadata["location_text"],
                      "destination": f"0x{destination:x}", "originals": original_proof,
                      "artifacts": artifacts, "stage": marker,
                      "setup": {"TOTAL_PATCHES": setup["TOTAL_PATCHES"]}}
            # Zero survivors alone can mean the repair fired but jumped to
            # a bad destination. Only a proven non-firing site rules out all.
            site_rejected = False
            if setup["TOTAL_PATCHES"] == "0":
                result = {"status": "rejected", "reason": "setup_rejected"}
                if (family == "Single CWE-805"
                        and setup.get("BRPATCHED_CWE805_SITE") == "direct-jump"):
                    site_rejected = True
                    record["setup"].update(site="direct-jump", rejection_scope="site",
                                           skipped_destinations=len(metadata["destinations"]) - index - 1)
            else:
                try:
                    result = _evaluate(trial, execution_metadata, rows, originals,
                                       args.workers, scratch / name, evaluation_timeout)
                except RunnerInterrupted:
                    raise
                except (RuntimeError, OSError, ValueError) as error:
                    result = {"status": "rejected", "reason": "trial-observation-invalid",
                              "detail": str(error)}
            if _single_guard_fired_on_normal(result):
                site_rejected = True
                record["setup"].update(rejection_scope="site",
                                       skipped_destinations=len(metadata["destinations"]) - index - 1)
            elif _single_guard_never_fired(result):
                site_rejected = True
                record["setup"].update(site="repair-not-fired", rejection_scope="site",
                                       skipped_destinations=len(metadata["destinations"]) - index - 1)
            record.update(result)
            _atomic_json(trial / "evaluation.json", record)
            record["evaluation"] = _reference(staging, trial / "evaluation.json")
            trial_records.append(record)
            if site_rejected:
                break
            if result["status"] == "accepted":
                selected = {"trial": trial, "record": record, "destination": destination,
                            "format": family, "marker": marker, "artifacts": artifacts}
                break
        source_concrete = {key: value for key, value in concrete.items() if key != "rows"}
        if selected is None:
            format_text = _erm_family(metadata)
            destination = _erm_destination(metadata, trial_records)
            marker = _stage(staging, format_text, metadata["location_text"],
                            f"0x{destination:x}", args.timeout, environment)
            if marker.get("status") != "prepared":
                raise SelectionError("upstream ERM preparation did not complete")
        else:
            _publish_single(staging, selected["trial"], metadata)
            for suffix, reference in selected["artifacts"].items():
                if _sha256(staging / f"{metadata['binary']}.{suffix}") != reference["sha256"]:
                    raise SelectionError("accepted artifact changed during publication")
            format_text = selected["format"]
            destination = selected["destination"]
            marker = selected["marker"]
        if (staging / "patch-format").read_text().strip() != format_text:
            raise SelectionError("published patch-format disagrees with the selection")
        if _read_hex(staging / "patch-location")[1] != metadata["location_text"]:
            raise SelectionError("published patch-location disagrees with the selection")
        if _read_hex(staging / "patch-destination", allow_zero=True)[1] != f"0x{destination:x}":
            raise SelectionError("published patch-destination disagrees with the selection")
        artifacts = {}
        for path in sorted(staging.rglob("*")):
            if path.is_file() and not path.is_symlink():
                relative = path.relative_to(staging)
                if relative.parts[0] == "trials":
                    continue
                artifacts[str(relative)] = _reference(staging, path)
        selection = {
            "schema_version": 5, "acceptance_policy": _ACCEPTANCE_POLICY,
            "normal_controls": sum(row["original"]["exit"] == "ok" for row in rows),
            "kind": "single-first-selection", "status": "selected",
            "selection": "single" if selected is not None else "erm",
            "binary": metadata["binary"], "patch_format": format_text,
            "patch_location": metadata["location_text"], "patch_destination": f"0x{destination:x}",
            "concrete_run": concrete["path"], "concrete": source_concrete,
            "source_concrete": source_concrete, "stage": marker, "target": target,
            "original_evidence": artifacts["original-evidence.json"],
            "source": {"workdir": str(source), "original_sha256": metadata["original_sha256"],
                       "weakness": metadata["weakness"], "patch_format": metadata["format"],
                       "native_crash": metadata["native_crash"],
                       "configuration": {"subject": str(subject), "artifact": subject_config},
                       "artifacts": source_artifacts},
            "trials": [{"family": record["family"], "location": record["location"],
                        "destination": record["destination"], "status": record["status"],
                        "reason": record.get("reason"), "evaluation": record["evaluation"]}
                       for record in trial_records],
            "artifacts": artifacts, "verified": False, "binradar_verification": "not_run",
        }
        if selected is not None:
            evaluation = staging / "evaluation.json"
            _atomic_json(evaluation, {"binary": metadata["binary"],
                                      "patch_format": format_text,
                                      "patch_location": metadata["location_text"],
                                      "patch_destination": f"0x{destination:x}",
                                      **selected["record"], "verified": False,
                                      "binradar_verification": "not_run"})
            artifacts["evaluation.json"] = _reference(staging, evaluation)
            selection["evaluation"] = artifacts["evaluation.json"]
            selection["publication"] = {
                "kind": "single-patch", "status": "published",
                "artifact": artifacts[f"{metadata['binary']}.brpatched"],
                "patch_format": format_text, "patch_location": metadata["location_text"],
                "patch_destination": f"0x{destination:x}",
                "verified": False, "binradar_verification": "not_run",
            }
        _atomic_json(staging / _SELECTION, selection)
        if _sha256(staging / f"{metadata['binary']}.orig") != metadata["original_sha256"]:
            raise SelectionError("staged original changed during selection")
        if (_metadata(source) != metadata
                or _source_references(source, metadata["binary"]) != source_artifacts):
            raise SelectionError("source preparation changed during selection")
        if _subject_configuration(subject, source, metadata) != subject_config:
            raise SelectionError("subject configuration changed during selection")
        current = _concrete(run, metadata)
        if {key: value for key, value in current.items() if key != "rows"} != source_concrete:
            raise SelectionError("source concrete evidence changed during selection")
        _publish_directory(staging, output, overwrite=args.overwrite)
        print(json.dumps({"selection": selection["selection"], "output": str(output),
                          "patch_format": format_text, "patch_destination": f"0x{destination:x}",
                          "observation_timeout": f"{observation_timeout:g}",
                          "evaluation_timeout": f"{evaluation_timeout:g}",
                          "normal_controls": selection["normal_controls"],
                          "warnings": ([] if selection["normal_controls"] else ["no-normal-controls"]),
                          "trials": selection["trials"]}, sort_keys=True))
        return 0
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _publish_directory(staging: Path, output: Path, *, overwrite=False) -> None:
    """Publish a completed selection, retaining the old result until replacement."""
    if overwrite and output.exists():
        backup = Path(tempfile.mkdtemp(prefix=f".{output.name}.previous-", dir=output.parent))
        backup.rmdir()
        output.replace(backup)
        try:
            staging.replace(output)
        except BaseException:
            backup.replace(output)
            raise
        shutil.rmtree(backup)
        return
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(-100, os.fsencode(staging), -100, os.fsencode(output), 1) != 0:
        error = ctypes.get_errno()
        raise SelectionError(f"cannot publish fresh output {output}: {os.strerror(error)}")


def _selected_reference(root: Path, reference: object) -> Path:
    if not isinstance(reference, dict) or not isinstance(reference.get("path"), str):
        raise SelectionError("artifact reference requires a relative path and checksum")
    relative = Path(reference["path"])
    if relative.is_absolute() or not relative.parts or any(part in (".", "..") for part in relative.parts):
        raise SelectionError("unsafe selected artifact path")
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise SelectionError("selected artifact path must not contain symlinks")
    if not path.is_file() or _sha256(path) != reference.get("sha256"):
        raise SelectionError(f"selected artifact checksum mismatch: {path}")
    return path


def _authenticate_corpus(concrete: dict, run: Path, binary: str) -> list[dict]:
    if not run.is_absolute() or not run.is_dir() or run.is_symlink():
        raise SelectionError("selected concrete run must be an immutable absolute directory")
    location = _parse_hex(concrete.get("location"))[0]
    if concrete.get("binary") != binary:
        raise SelectionError("concrete binary disagrees with the selection")
    reference = concrete.get("identity")
    if not isinstance(reference, dict) or reference.get("path") != "original-identity.json":
        raise SelectionError("selection lacks required producer original-only identity")
    _selected_reference(run, reference)
    identity = _execution_identity(run)
    if (identity.get("binary") != binary or identity.get("patch_location") != concrete.get("location")
            or identity.get("original_sha256") != concrete.get("original_sha256")):
        raise SelectionError("producer original-only identity disagrees with selected corpus")
    rows, terminal = _concrete_rows(run, location, check_inputs=True)
    if (concrete.get("terminal") != terminal or concrete.get("cases") != len(rows)
            or concrete.get("cases_sha256") != _case_digest(rows, terminal)):
        raise SelectionError("concrete corpus identity changed since selection")
    if concrete.get("minimizer_sha256") != _sha256(run / "minimizer.sbsv"):
        raise SelectionError("concrete minimizer changed since selection")
    return rows


def _authenticate_originals(evidence: dict, rows: list[dict], *, target: dict,
                            original_sha256: str, location: str,
                            policy: str = _ACCEPTANCE_POLICY) -> list[dict]:
    """Check saved originals, including explicit gaps, against producer scope."""
    from binradar import binradar_verifier
    import sbsv

    originals = evidence.get("observations")
    if (evidence.get("schema_version") != 2
            or evidence.get("acceptance_policy") != policy
            or evidence.get("location") != location or evidence.get("target") != target
            or not isinstance(originals, list) or len(originals) != len(rows)):
        raise SelectionError("selected-site original evidence lacks complete target observations")
    parser = sbsv.parser()
    parser.add_schema(binradar_verifier.PROBE_RESULT_SCHEMA_V4)
    targets = 0
    for row, original in zip(rows, originals):
        scope = _case_scope(row, target["fault_addr"])
        if (not isinstance(original, dict) or type(original.get("id")) is not int
                or original.get("id") != row["id"] or original.get("scope") != scope
                or original.get("input_sha256") != row["sha256"]
                or original.get("artifact_sha256") != original_sha256):
            raise SelectionError("selected-site original evidence input or artifact identity disagrees")
        if original.get("status") == "unavailable":
            if (not isinstance(original.get("reason"), str) or not original["reason"]
                    or original.get("target_crash") is not False
                    or any(key not in original or original[key] is not None for key in
                           ("outcome", "patch_hits", "branches", "probe"))):
                raise SelectionError("selected-site unavailable original evidence contains an outcome")
            continue
        if original.get("status") != "observed":
            raise SelectionError("selected-site original evidence has an unknown status")
        try:
            probe = parser.parse_line_detached("[probe-info] " + original["probe"])
            data = dict(probe.data)
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise SelectionError("selected-site original evidence lacks an authenticated probe") from error
        outcome = original.get("outcome")
        if not isinstance(outcome, dict):
            raise SelectionError("selected-site original evidence lacks an outcome")
        crash = data.get("exit") == "crash"
        fault = data.get("fault-addr")
        raw_fault = data.get("raw-fault-addr")
        source = data.get("concrete-fault-source")
        if (data.get("version") != binradar_verifier.CURRENT_PROBE_RESULT_VERSION
                or data.get("concrete-oracle") != target["oracle"]
                or data.get("patch-loc") != _parse_hex(location)[0]
                or type(original.get("patch_hits")) is not int or original["patch_hits"] < 0
                or data.get("patch-hit") != original["patch_hits"]
                or data.get("exit") not in ("ok", "crash")
                or data.get("concrete-fault-valid") is not crash
                or outcome.get("outcome") != ("crash" if crash else "normal")
                or type(outcome.get("fault_addr")) is not int
                or outcome.get("fault_addr") != fault or outcome.get("fault_valid") is not crash
                or (crash and (type(fault) is not int or fault <= 0
                               or source not in ("native", "relocated")
                               or type(raw_fault) is not int or not 0 <= raw_fault <= 0xffffffffffffffff
                               or (source == "native" and raw_fault != fault)))
                or (not crash and fault != 0)):
            raise SelectionError("selected-site original evidence probe identity disagrees")
        diagnostics = _original_diagnostics(row, original)
        if original.get("diagnostics") != diagnostics or (scope != "other-crash" and diagnostics):
            raise SelectionError("selected-site original evidence drift disagrees with producer scope")
        is_target = scope == "target"
        if original.get("target_crash") is not is_target:
            raise SelectionError("selected-site original evidence target identity disagrees")
        targets += is_target
    if not targets:
        raise SelectionError("selected-site original evidence has no reproduced target crash")
    return originals


def _authenticate_reobservation(value: dict, evaluation: dict, rows: list[dict],
                                originals: list[dict]) -> None:
    observations = evaluation.get("observations")
    if (evaluation.get("schema_version") != 2
            or evaluation.get("acceptance_policy") != _ACCEPTANCE_POLICY
            or evaluation.get("status") != "accepted" or evaluation.get("originals") != originals
            or not isinstance(observations, list) or len(observations) != len(rows)):
        raise SelectionError("selected-site proof does not evaluate every source input")
    for row, original, case in zip(rows, originals, observations):
        scope = _case_scope(row, value["target"]["fault_addr"])
        if (not isinstance(case, dict) or type(case.get("id")) is not int
                or case.get("id") != row["id"] or case.get("input_sha256") != row["sha256"]
                or case.get("scope") != scope or "candidate" not in case
                or case.get("original") != _compact(original)):
            raise SelectionError("selected-site proof input or artifact identity disagrees")
        available = original["status"] == "observed"
        patched = case["candidate"]
        if patched is not None:
            if not available or not isinstance(patched, dict):
                raise SelectionError("selected-site candidate proof has an unknown identity")
            kind, fault = patched.get("outcome"), patched.get("fault_addr")
            hits, branches = patched.get("patch_hits"), patched.get("branches")
            if (kind not in ("normal", "crash") or type(fault) is not int
                    or type(hits) is not int or hits < 0
                    or (kind == "crash" and (patched.get("fault_valid") is not True or fault <= 0))
                    or (kind == "normal" and (patched.get("fault_valid") is not False or fault != 0))
                    or (branches is not None and not _check_branch_evidence(branches, hits)[0])):
                raise SelectionError("selected-site candidate proof has an unknown identity")
        status, reason = _candidate_verdict(
            scope, available, patched, value["target"]["fault_addr"], case.get("reason"))
        if case.get("status") != status or case.get("reason") != reason:
            raise SelectionError("selected-site candidate proof verdict disagrees with its observations")
    if any(case.get("reason") == "evaluation-timeout" and case["scope"] != "other-crash"
           for case in observations):
        raise SelectionError("selected-site proof exhausted its evaluation budget on required cases")
    expected_timed_out = any(case.get("reason") == "evaluation-timeout" for case in observations)
    if ("evaluation_timed_out" in evaluation
            and evaluation["evaluation_timed_out"] is not expected_timed_out):
        raise SelectionError("selected-site proof timeout flag disagrees with its observations")
    result = _evaluation_result(observations)
    summary = evaluation.get("summary")
    if (result["status"] != "accepted" or not isinstance(summary, dict)
            or any(type(count) is not int for count in summary.values())
            or summary != result["summary"]):
        raise SelectionError("selected-site proof lacks a target repair or has inconsistent totals")


def load_patch_selection(workdir: Path, *, strict_verify: bool = False) -> dict:
    """Load an owned selection; explicitly opt into whole-source authentication."""
    path = Path(workdir) / _SELECTION
    value = _read_json(path)
    schema, policy = value.get("schema_version"), value.get("acceptance_policy")
    # V1's acceptance defect concerned selected Singles, not ERM preparation.
    # Authenticate legacy ERM evidence under its recorded policy, never relabel it.
    compatible = ((schema, policy) == (5, _ACCEPTANCE_POLICY)
                  or ((schema, policy) == (4, "target-normal-v1") and value.get("selection") == "erm"))
    if (not compatible or value.get("kind") != "single-first-selection"
            or value.get("status") != "selected" or value.get("selection") not in ("single", "erm")):
        raise SelectionError("invalid saved patch selection")
    binary = value.get("binary")
    if not isinstance(binary, str) or Path(binary).name != binary or binary in (".", ".."):
        raise SelectionError("invalid selected binary")
    format_text = value.get("patch_format")
    if format_text not in FORMATS:
        raise SelectionError("unsupported selected patch format")
    if value["selection"] == "single" and format_text not in SINGLE_FORMATS:
        raise SelectionError("single selection has an ERM format")
    if value["selection"] == "erm" and format_text not in ERM_FORMATS:
        raise SelectionError("ERM selection has a Single format")
    _parse_hex(value.get("patch_location"))
    _parse_hex(value.get("patch_destination"), allow_zero=True)
    concrete = value.get("concrete")
    if not isinstance(concrete, dict):
        raise SelectionError("selection lacks concrete corpus identity")
    if concrete.get("path") != value.get("concrete_run"):
        raise SelectionError("concrete path disagrees with concrete_run")
    run = Path(str(value.get("concrete_run", "")))
    if not strict_verify:
        artifacts = value.get("artifacts")
        if (not isinstance(artifacts, dict) or not isinstance(value.get("source"), dict)
                or value.get("source_concrete") != concrete or not run.is_absolute()
                or value.get("verified") is not False or value.get("binradar_verification") != "not_run"):
            raise SelectionError("selection lacks source identities or claims verification")
        required = {f"{binary}.orig", "config.env", "patch-format", "patch-location",
                    "patch-destination", "generate-concrete.env", "original-evidence.json"}
        if value["selection"] == "single":
            required.update((f"{binary}.brpatched", f"{binary}.brpatched.json", "evaluation.json"))
            publication = value.get("publication", {})
            if (not isinstance(publication, dict) or publication.get("kind") != "single-patch"
                    or publication.get("status") != "published" or publication.get("verified") is not False
                    or publication.get("artifact") != artifacts.get(f"{binary}.brpatched")):
                raise SelectionError("single selection lacks a fixed publication")
        else:
            required.add("stack-size")
        for name in required:
            reference = artifacts.get(name)
            if not isinstance(reference, dict) or reference.get("path") != name:
                raise SelectionError(f"selection lacks required artifact: {name}")
            if not (Path(workdir) / name).is_file():
                raise SelectionError(f"selected artifact is missing: {name}")
        if format_text in ("Single CWE-805", "ERM CWE-805"):
            _allocator_files(Path(workdir))
        if not isinstance(value.get("trials"), list):
            raise SelectionError("selection lacks trial verdicts")
        if value["selection"] == "erm":
            size = int((Path(workdir) / "stack-size").read_text().strip(), 0)
            if not 0 <= size <= 1048576:
                raise SelectionError("invalid selected stack-size")
        return value
    rows = _authenticate_corpus(concrete, run, binary)
    if ((schema == 5 or "normal_controls" in value)
            and (type(value.get("normal_controls")) is not int
                 or value["normal_controls"] != sum(row["original"]["exit"] == "ok" for row in rows))):
        raise SelectionError("selection normal-control count disagrees with producer evidence")
    if _parse_hex(concrete.get("location"))[0] != _parse_hex(value["patch_location"])[0]:
        raise SelectionError("selected concrete site disagrees with the selection")
    source_concrete = value.get("source_concrete")
    if not isinstance(source_concrete, dict):
        raise SelectionError("selection lacks required source concrete identity; incomplete selections must be regenerated")
    if source_concrete != concrete:
        raise SelectionError("selected corpus must retain the upstream initialization site and producer identity")
    source = value.get("source")
    if not isinstance(source, dict):
        raise SelectionError("selection lacks source preparation identities")
    if source.get("original_sha256") != concrete.get("original_sha256"):
        raise SelectionError("source original identity disagrees with the selection")
    source_root = Path(str(source.get("workdir", "")))
    references = source.get("artifacts")
    if not source_root.is_absolute() or not isinstance(references, dict) or not references:
        raise SelectionError("selection lacks source preparation identities; incomplete selections must be regenerated")
    for name, reference in references.items():
        if not isinstance(reference, dict) or reference.get("path") != name:
            raise SelectionError("invalid source preparation reference")
        _selected_reference(source_root, reference)
    if _source_references(source_root, binary) != references:
        raise SelectionError("source preparation identity set is incomplete or changed")
    source_metadata = _metadata(source_root)
    if value["selection"] == "single" and _single_family(source_metadata) != format_text:
        raise SelectionError("selected Single is ineligible at the authenticated source site")
    _match_execution_identity(_execution_identity(Path(source_concrete["path"])), source_metadata)
    if (source_metadata["location_text"] != value["patch_location"]
            or _parse_hex(value["patch_destination"], allow_zero=True)[0] not in source_metadata["destinations"]):
        raise SelectionError("selected site/action is absent from upstream initialization")
    target = _target({**concrete, "rows": rows}, source_metadata)
    if value.get("target") != target or source.get("native_crash") != source_metadata["native_crash"]:
        raise SelectionError("saved target proof disagrees with authenticated representative PoC")
    stage = value.get("stage")
    if (not isinstance(stage, dict) or stage.get("kind") != "upstream-taosc-stage"
            or stage.get("status") != ("built" if value["selection"] == "single" else "prepared")
            or stage.get("original_sha256") != source_metadata["original_sha256"]
            or any(stage.get(key) != value[key] for key in
                   ("binary", "patch_format", "patch_location", "patch_destination"))
            or (value["selection"] == "single"
                and (type(stage.get("guard_status")) is not int
                     or stage["guard_status"] not in (0, 1)))):
        raise SelectionError("selection lacks matching upstream stage evidence")
    configuration = source.get("configuration")
    if not isinstance(configuration, dict) or not isinstance(configuration.get("subject"), str):
        raise SelectionError("selection lacks source configuration identity")
    subject = Path(configuration["subject"])
    if not subject.is_absolute() or _subject_configuration(subject, source_root, source_metadata) != configuration.get("artifact"):
        raise SelectionError("source configuration identity changed since selection")
    trials = value.get("trials")
    if not isinstance(trials, list):
        raise SelectionError("selection lacks trial verdicts")
    for trial in trials:
        if (not isinstance(trial, dict) or trial.get("family") not in SINGLE_FORMATS
                or trial.get("status") not in ("accepted", "rejected", "unavailable")
                or trial.get("location") != value["patch_location"]
                or not isinstance(trial.get("destination"), str)):
            raise SelectionError("invalid saved trial verdict")
        _parse_hex(trial["destination"], allow_zero=True)
        record = _read_json(_selected_reference(Path(workdir), trial.get("evaluation")))
        if (record.get("schema_version") != 2
                or record.get("acceptance_policy") != policy
                or any(record.get(key) != trial.get(key) for key in
                       ("family", "location", "destination", "status", "reason"))):
            raise SelectionError("saved trial verdict disagrees with evaluation evidence")
    artifacts = value.get("artifacts")
    if not isinstance(artifacts, dict) or not artifacts:
        raise SelectionError("selection has no authenticated artifacts")
    for name, reference in artifacts.items():
        if not isinstance(name, str) or not isinstance(reference, dict) or reference.get("path") != name:
            raise SelectionError("invalid artifact name")
        _selected_reference(Path(workdir), reference)
    original = artifacts.get(f"{binary}.orig")
    if original is None or original.get("sha256") != concrete.get("original_sha256"):
        raise SelectionError("selected original artifact identity disagrees")
    if _environments(Path(workdir))["generate-concrete.env"].get("PATCH_LOC") != value["patch_location"]:
        raise SelectionError("selected generation environment has the wrong site")
    if format_text in ("Single CWE-805", "ERM CWE-805"):
        for trace in _allocator_files(Path(workdir)):
            name = str(trace.relative_to(workdir))
            if name not in artifacts:
                raise SelectionError("allocator dependency is absent from authenticated artifacts")
    evidence_reference = value.get("original_evidence")
    if (not isinstance(evidence_reference, dict)
            or evidence_reference.get("path") != "original-evidence.json"
            or artifacts.get("original-evidence.json") != evidence_reference):
        raise SelectionError("selection lacks authenticated original re-observation evidence")
    evidence = _read_json(_selected_reference(Path(workdir), evidence_reference))
    originals = _authenticate_originals(evidence, rows, target=target,
                                        original_sha256=concrete["original_sha256"],
                                        location=value["patch_location"], policy=policy)
    if value["selection"] == "single":
        publication = value.get("publication")
        if (not isinstance(publication, dict) or publication.get("kind") != "single-patch"
                or publication.get("status") != "published" or publication.get("verified") is not False):
            raise SelectionError("single selection lacks a fixed publication")
        artifact = publication.get("artifact")
        reference = artifacts.get(artifact.get("path")) if isinstance(artifact, dict) else None
        if reference is None or reference.get("sha256") != artifact.get("sha256"):
            raise SelectionError("publication artifact is absent from authenticated artifacts")
        evaluation_path = _selected_reference(Path(workdir), value.get("evaluation"))
        if artifact.get("path") != f"{binary}.brpatched":
            raise SelectionError("publication does not bind the selected .brpatched")
        evaluation = _read_json(evaluation_path)
        if evaluation.get("originals") != originals:
            raise SelectionError("selected-site proof differs from authenticated original evidence")
        _authenticate_reobservation(value, evaluation, rows, originals)
    else:
        stack = artifacts.get("stack-size")
        if stack is None:
            raise SelectionError("ERM selection lacks stack-size")
        size = int(_selected_reference(Path(workdir), stack).read_text().strip(), 0)
        if not 0 <= size <= 1048576:
            raise SelectionError("invalid selected stack-size")
    if value.get("verified") is not False or value.get("binradar_verification") != "not_run":
        raise SelectionError("selection cannot claim verification")
    return value


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="binradar-select-patch", allow_abbrev=False,
        description="Select a fixed Single patch or clean ERM preparation from common Taosc artifacts.")
    parser.add_argument("--subject", type=Path,
                        help="subject directory containing config.env; defaults to cwd")
    parser.add_argument("--workdir", type=Path, required=True,
                        help="completed upstream taosc-init workdir")
    parser.add_argument("--concrete-run", type=Path,
                        help="completed original-only br-gen-con producer (required for selection)")
    parser.add_argument("--strict-verify", action="store_true",
                        help="verify an existing --workdir selection and all source/corpus hashes, without execution")
    parser.add_argument("--overwrite", action="store_true", help="replace the explicit or default selected output")
    parser.add_argument("--output", type=Path,
                        help="fresh output workdir; default sibling <WORKDIR>-patch")
    parser.add_argument("--timeout", type=float, default=900,
                        help="per upstream guard/preparation wall seconds (default 900)")
    parser.add_argument("--setup-timeout", type=float, default=3600,
                        help="per binradar-setup wall seconds (default 3600)")
    parser.add_argument("--observation-timeout", type=float,
                        help="per-input QASAN observation seconds; default derives six times the "
                             "producer's slowest recorded case (floor 180, cap 3600)")
    parser.add_argument("--evaluation-timeout", type=float,
                        help="total concrete evaluation seconds per Single candidate, shared by "
                             "all inputs/workers; excludes preparation/setup (default scales to "
                             "3x original re-observation time rounded up to a minute, floor 900 "
                             "and at least observation timeout, cap 7200)")
    parser.add_argument("--workers", type=int, default=4,
                        help="parallel concrete observations, 1..32 (default 4)")
    args = parser.parse_args(argv)
    cwd = Path(os.getcwd())
    args.subject = Path(os.path.abspath(args.subject.expanduser() if args.subject else cwd))
    args.workdir = Path(os.path.abspath(args.workdir.expanduser()))
    if not args.strict_verify and args.concrete_run is None:
        parser.error("--concrete-run is required for selection")
    if args.strict_verify and args.overwrite:
        parser.error("--strict-verify cannot overwrite a selection")
    if args.concrete_run is not None:
        args.concrete_run = Path(os.path.abspath(args.concrete_run.expanduser()))
    args.output = (Path(os.path.abspath(args.output.expanduser())) if args.output is not None
                   else args.workdir.with_name(args.workdir.name + "-patch"))
    if not 1 <= args.workers <= 32:
        parser.error("--workers must be between 1 and 32")
    if not (0 < args.timeout and args.timeout != float("inf")):
        parser.error("--timeout must be positive finite seconds")
    if not (0 < args.setup_timeout and args.setup_timeout != float("inf")):
        parser.error("--setup-timeout must be positive finite seconds")
    if args.observation_timeout is not None and not (
            0 < args.observation_timeout < float("inf")):
        parser.error("--observation-timeout must be positive finite seconds")
    if args.evaluation_timeout is not None and not (
            0 < args.evaluation_timeout < float("inf")):
        parser.error("--evaluation-timeout must be positive finite seconds")
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        if args.strict_verify:
            value = load_patch_selection(args.workdir, strict_verify=True)
            print(json.dumps({"selection": value["selection"], "status": "selection_valid", "verified": False}))
            return 0
        return select(args)
    except RunnerInterrupted as error:
        print(f"binradar-select-patch: {error}", file=sys.stderr)
        return 128 + error.signum
    except SelectionError as error:
        print(f"binradar-select-patch: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError) as error:
        print(f"binradar-select-patch: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
