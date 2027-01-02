"""Independent verification and FINAL reporting for published GPE/1 selections.

Never mutates synthesis publications (``candidate.json`` / ``result.json``),
never rebuilds ``.brgpatched``, and never reuses synthesis host caches as proof.
Outputs use a separate format (``gpe-verification-v1`` and ``gpe-final.sbsv``).
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from contextvars import copy_context
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from typing import TYPE_CHECKING, Any, Sequence

if TYPE_CHECKING:
    from .frozen_corpus import FrozenView

from . import (
    binradar_baseline as baseline,
    binradar_evidence as evidence,
    binradar_verifier as verifier,
    concrete_stream as concrete,
    gpe_capture as codec,
    gpe_evaluation as evaluation,
    gpe_generation as generation_mod,
    gpe_replay as replay,
)
from .general_patch import compile_patch
from .gpe_qasan import GpeQasan
from ._gpe_system_worker import runtime_policy
from .native_exec import cached_sha256, digest_scope, safe_input_suffix, sha256

FORMAT = "gpe-verification-v1"
SCHEMA_VERSION = 1
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_EVEN = re.compile(r"^(?:[0-9a-f]{2})+$")


def _atomic(path: Path, data: bytes) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=f".{path.name}.", delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(data)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _canonical_json(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


@dataclass(frozen=True, slots=True)
class PublishedSelection:
    source_path: Path
    source_format: str
    publication: dict
    generation_dir: Path
    generation: generation_mod.Generation
    candidate_id: str
    statement: str
    descriptor: bytes
    origin: str
    origins: tuple[str, ...]
    artifact_sha256: str
    source_sha256: str = ""
    frozen_view: FrozenView | None = None


def _publication_view(publication: dict, generation: generation_mod.Generation, anchor: Path) -> FrozenView | None:
    """Authenticate both owning-file-relative references, never a physical-run fallback."""
    from .frozen_corpus import load_view

    manifest = generation.manifest
    generation_ref = manifest.get("frozen_view")
    publication_ref = publication.get("frozen_view")
    frozen_mode = any(owner.get("input_mode") == "frozen" or owner.get("frozen_inputs") is not None
                      for owner in (manifest, publication))
    if generation_ref is None and publication_ref is None and not frozen_mode:
        return None
    if not isinstance(generation_ref, dict) or not isinstance(publication_ref, dict):
        raise ValueError("frozen publication and generation require pinned frozen_view references")
    if publication.get("input_mode") not in (None, "frozen"):
        raise ValueError("frozen publication has a contradictory input_mode")
    admitted = generation_mod.generation_frozen_view(generation.artifact.parent, manifest)
    reference = publication_ref
    if (not isinstance(reference.get("path"), str) or not reference["path"]
            or not isinstance(reference.get("sha256"), str)
            or _HEX64.fullmatch(reference["sha256"]) is None):
        raise ValueError("invalid frozen_view reference")
    receipt = _relative_path(reference["path"], anchor).resolve(strict=True)
    if cached_sha256(receipt) != reference["sha256"]:
        raise ValueError("frozen_view receipt SHA-256 mismatch")
    view = admitted if receipt == admitted.path else load_view(receipt, verify_inputs=False)
    if any(reference.get(key) != view.binding[key] for key in ("view_id", "input_digest")):
        raise ValueError("frozen_view reference binding mismatch")
    if view.binding != admitted.binding:
        raise ValueError("publication and generation frozen views differ")
    if view.run_binding != manifest["run"]:
        raise ValueError("frozen_view physical run differs from generation")
    summary = publication.get("frozen_inputs")
    if summary is not None and (not isinstance(summary, dict)
            or any(summary.get(key) != value for key, value in view.binding.items())):
        raise ValueError("frozen_inputs binding differs from frozen_view")
    return view


def _load_generation_standalone(generation_dir: Path) -> generation_mod.Generation:
    """Authenticate a frozen generation directory without requiring a live concrete run."""
    output = generation_dir.resolve(strict=True)
    manifest = json.loads((output / generation_mod._MANIFEST).read_bytes())
    generation_id = manifest.pop("generation_id", None)
    if (
        generation_id != generation_mod._digest(manifest)
        or manifest.get("schema_version") != 1
        or manifest.get("gpe_version") != 1
        or manifest.get("verified") is not False
    ):
        raise ValueError("stale or incompatible GPE generation manifest")
    for name, expected in manifest["files"].items():
        if Path(name).name != name or cached_sha256(output / name) != expected:
            raise ValueError(f"GPE artifact changed: {name}")
    manifest["generation_id"] = generation_id
    return generation_mod._generation(output, manifest)


def _relative_path(value, anchor):
    path = Path(value)
    return path if path.is_absolute() else anchor / path


@digest_scope()
def load_published_selection(
    publication_path: Path,
    *,
    generation_dir: Path | None = None,
    concrete_run: Path | None = None,
    source: Path | None = None,
) -> PublishedSelection:
    """Authenticate a published GPE candidate against its exact frozen artifact."""
    resolved = Path(publication_path).resolve(strict=True)
    if resolved.is_dir():
        if (resolved / "result.json").is_file():
            file_path = resolved / "result.json"
        elif (resolved / "candidate.json").is_file():
            file_path = resolved / "candidate.json"
        else:
            raise ValueError(
                f"Expected result.json or candidate.json in {resolved}"
            )
    else:
        file_path = resolved
    source_bytes = file_path.read_bytes()
    raw = json.loads(source_bytes)
    if not isinstance(raw, dict):
        raise ValueError(f"{file_path}: expected JSON object")
    fmt = raw.get("format")
    if fmt == "gpe-subject-result-v1":
        if raw.get("verified") is not False:
            raise ValueError("subject result must remain verified=false")
        if raw.get("status") != "evaluated" or raw.get("reconciled") is not True:
            raise ValueError(
                f"cannot verify non-reconciled GPE subject result (status={raw.get('status')!r}, "
                f"reconciled={raw.get('reconciled')!r})"
            )
        publication = raw.get("candidate")
        if not isinstance(publication, dict):
            raise ValueError("evaluated GPE subject result has no candidate publication")
        if (
            publication.get("generation_id") != raw.get("generation_id")
            or not raw.get("final_epoch")
            or publication.get("epoch_id") != raw.get("final_epoch")
            or raw.get("last_completed_epoch") != raw.get("final_epoch")
        ):
            raise ValueError("subject result publication disagrees with final epoch")
    elif fmt == "gpe-synthesis-publication-v1":
        publication = raw
    else:
        raise ValueError(f"unsupported GPE publication format: {fmt!r}")

    if (
        publication.get("format") != "gpe-synthesis-publication-v1"
        or publication.get("kind") != "gpe-direct-candidate"
        or publication.get("status") != "published"
        or publication.get("verified") is not False
    ):
        raise ValueError("invalid GPE synthesis publication header")
    candidate = publication.get("candidate")
    if not isinstance(candidate, dict):
        raise ValueError("missing candidate object in publication")
    candidate_id = candidate.get("id")
    statement = candidate.get("statement")
    origin = candidate.get("origin")
    descriptor_hex = publication.get("descriptor")
    if (
        not isinstance(candidate_id, str)
        or not candidate_id
        or not isinstance(statement, str)
        or not statement.strip()
        or origin not in ("fixed", "manual", "no-llm", "llm")
        or not isinstance(descriptor_hex, str)
        or descriptor_hex != candidate.get("descriptor")
        or _HEX_EVEN.fullmatch(descriptor_hex) is None
    ):
        raise ValueError("invalid candidate identity or descriptor in publication")
    origins = publication.get("origins")
    if (
        not isinstance(origins, list)
        or not origins
        or any(o not in ("fixed", "manual", "no-llm", "llm") for o in origins)
        or origins != sorted(set(origins))
        or origin not in origins
    ):
        raise ValueError("invalid candidate origins provenance in publication")
    artifact_meta = publication.get("artifact")
    if (
        not isinstance(artifact_meta, dict)
        or not isinstance(artifact_meta.get("path"), str)
        or not isinstance(artifact_meta.get("sha256"), str)
        or _HEX64.fullmatch(artifact_meta["sha256"]) is None
    ):
        raise ValueError("invalid artifact metadata in publication")

    # Resolve generation directory without rebuilding anything.
    if generation_dir is None:
        gen_meta = publication.get("generation_manifest")
        if isinstance(gen_meta, dict) and isinstance(gen_meta.get("path"), str):
            gen_manifest_path = _relative_path(gen_meta["path"], file_path.parent)
            generation_dir = gen_manifest_path.parent
        else:
            generation_dir = _relative_path(artifact_meta["path"], file_path.parent).parent
    generation_dir = Path(generation_dir).resolve(strict=True)

    gen_meta = publication.get("generation_manifest")
    if isinstance(gen_meta, dict) and isinstance(gen_meta.get("sha256"), str):
        if cached_sha256(generation_dir / generation_mod._MANIFEST) != gen_meta["sha256"]:
            raise ValueError("generation.json SHA-256 differs from published selection")

    generation = _load_generation_standalone(generation_dir)
    frozen_view = _publication_view(publication, generation, file_path.parent)
    if (concrete_run is not None and frozen_view is None
            and generation_mod._run_binding(Path(concrete_run))[0] != generation.manifest["run"]):
        raise ValueError("stale or incompatible GPE generation")
    if frozen_view is not None:
        if concrete_run is not None and Path(concrete_run).resolve(strict=True) != frozen_view.run:
            raise ValueError("explicit concrete run differs from frozen_view")
        if source is not None and Path(source).resolve(strict=True) != frozen_view.source:
            raise ValueError("explicit source differs from frozen_view")
    if raw is not publication and (raw.get("input_mode") == "frozen"
            or raw.get("frozen_view") is not None or raw.get("frozen_inputs") is not None):
        if frozen_view is None:
            raise ValueError("subject result frozen provenance has no pinned publication view")
        if raw.get("frozen_view") is not None:
            root_view = _publication_view(raw, generation, file_path.parent)
            if root_view.binding != frozen_view.binding:
                raise ValueError("subject result frozen_view differs from publication")
        summary = raw.get("frozen_inputs")
        if summary is not None and (not isinstance(summary, dict)
                or any(summary.get(key) != value for key, value in frozen_view.binding.items())):
            raise ValueError("subject result frozen_inputs differs from publication")

    if generation.binding is None or generation.manifest is None:
        raise ValueError("GPE verification requires a BRGC/1 generation")
    if generation.generation_id != publication.get("generation_id"):
        raise ValueError("generation_id mismatch between generation and publication")
    actual_artifact_sha = generation.manifest["files"][generation.artifact.name]
    if (
        actual_artifact_sha != artifact_meta["sha256"]
        or cached_sha256(generation.artifact) != artifact_meta["sha256"]
    ):
        raise ValueError("published .brgpatched SHA-256 disagrees with generation artifact")
    if (
        publication.get("binding") is not None
        and codec.encode_binding(generation.binding).hex() != publication["binding"]
    ):
        raise ValueError("BRGC capture binding disagrees with publication")
    compiled = compile_patch(statement, generation.plan)
    descriptor = bytes.fromhex(descriptor_hex)
    if compiled != descriptor:
        raise ValueError("compiled candidate statement disagrees with published descriptor")

    # Verify publication sidecars if present.
    pub_dir = file_path.parent
    if fmt == "gpe-subject-result-v1":
        # Subject results may point to candidate_manifest inside runs/<id>/search/.
        cand_meta = publication.get("candidate_manifest")
        if isinstance(cand_meta, dict) and isinstance(cand_meta.get("path"), str):
            pub_dir = _relative_path(cand_meta["path"], file_path.parent).parent
    selector_path = pub_dir / "selector.json"
    if selector_path.is_file():
        selector = json.loads(selector_path.read_bytes())
        if (
            not isinstance(selector, dict)
            or selector.get("descriptor") != descriptor_hex
            or selector.get("id") != 1
            or selector.get("iteration", 0) != 0
        ):
            raise ValueError("selector.json disagrees with published descriptor")
    cand_meta = publication.get("candidate_manifest")
    brgm_path = (
        _relative_path(cand_meta["path"], file_path.parent)
        if isinstance(cand_meta, dict) and isinstance(cand_meta.get("path"), str)
        else pub_dir / "candidate.brgm"
    )
    if brgm_path.is_file():
        if isinstance(cand_meta, dict) and isinstance(cand_meta.get("sha256"), str):
            if cached_sha256(brgm_path) != cand_meta["sha256"]:
                raise ValueError("candidate.brgm SHA-256 differs from publication")
        decoded = codec.decode_manifest(brgm_path.read_bytes())
        if decoded["binding"] != generation.binding or decoded["candidates"] != {1: descriptor}:
            raise ValueError("candidate.brgm contents disagree with published selection")

    if source is not None:
        generation_mod._source(Path(source).resolve(strict=True), generation.manifest["run"]["identity"])

    return PublishedSelection(
        source_path=file_path,
        source_format=fmt,
        publication=publication,
        generation_dir=generation_dir,
        generation=generation,
        candidate_id=candidate_id,
        statement=statement,
        descriptor=descriptor,
        origin=origin,
        origins=tuple(origins),
        artifact_sha256=actual_artifact_sha,
        source_sha256=hashlib.sha256(source_bytes).hexdigest(),
        frozen_view=frozen_view,
    )


@dataclass(frozen=True, slots=True)
class _ConcreteCase:
    case_id: str
    path: Path
    sha256: str
    scope: str  # "target", "normal", "other-crash", "held-out"
    original_exit: str | None = None
    original_fault: int | None = None
    original_hits: int | None = None
    representative: bool = False


def _frozen_cases(view, rows) -> list[_ConcreteCase]:
    representative = next(row for row in view.rows if row["id"] == view.representative_id)
    target_fault = verifier.concrete_fault_addr_from_row(representative["original"])
    cases = []
    for row in rows:
        original = row["original"]
        fault = verifier.concrete_fault_addr_from_row(original)
        is_representative = row["id"] == view.representative_id
        scope = ("normal" if original.get("exit") == "ok" else
                 "target" if original.get("exit") == "crash" and
                 (is_representative or (target_fault is not None and fault == target_fault)) else
                 "other-crash")
        cases.append(_ConcreteCase(f"concrete:{row['id']}", Path(row["path"]), row["sha256"],
                                   scope, original.get("exit"), fault, original.get("patch-hit"),
                                   is_representative))
    return cases


def _load_concrete_cases(
    selection: PublishedSelection,
    concrete_run: Path | None,
    source: Path | None,
    held_out_dir: Path | None,
) -> tuple[list[_ConcreteCase], list[_ConcreteCase], bool, str | None]:
    """Load corpus and held-out cases without rescanning/rehashing on hot ticks."""
    identity = selection.generation.manifest["run"]["identity"]
    location = selection.generation.manifest["site"]["address"]
    poc_sha = identity["poc"]["sha256"]
    cases: list[_ConcreteCase] = []
    seen_sha: set[str] = set()
    source_complete = True
    source_reason: str | None = None

    if selection.frozen_view is not None:
        view = selection.frozen_view
        cases = _frozen_cases(view, view.rows)
        source_complete = view.complete
        source_reason = None if view.complete else f"concrete-source-{view.summary['parent_terminal_reason'] or 'open'}"
    elif concrete_run is not None:
        run_dir = Path(concrete_run).resolve(strict=True)
        if (run_dir / concrete.WATERMARK).exists():
            reader = concrete.ConcreteReader(run_dir)
            rows = reader.poll()
            boundary = reader.boundary
            terminal = boundary.get("terminal_reason") if boundary else None
            if boundary is None or boundary.get("invalidated"):
                raise ValueError("concrete producer boundary is invalidated")
            if terminal not in ("done", "wall-time-reached"):
                source_complete = False
                source_reason = f"concrete-source-{terminal or 'open'}"
        else:
            rows, terminal = concrete.completed_rows(run_dir, location, check_inputs=False)
            if terminal not in ("done", "wall-time-reached"):
                source_complete = False
                source_reason = f"concrete-source-{terminal}"

        # Identify target fault reference from representative row if present.
        poc_fault: int | None = None
        for row in rows:
            if row["sha256"] == poc_sha:
                poc_fault = verifier.concrete_fault_addr_from_row(row["original"])
                break

        # Order representative first, then committed sequence order.
        ordered = sorted(rows, key=lambda r: (0 if r["sha256"] == poc_sha else 1, r["id"]))
        for row in ordered:
            digest = row["sha256"]
            if digest in seen_sha:
                continue
            seen_sha.add(digest)
            input_path = Path(row["path"])
            orig = row["original"]
            exit_kind = orig.get("exit")
            fault = verifier.concrete_fault_addr_from_row(orig)
            if exit_kind == "ok":
                scope = "normal"
            elif exit_kind == "crash" and poc_fault is not None and fault == poc_fault:
                scope = "target"
            elif digest == poc_sha and exit_kind == "crash":
                scope = "target"
            else:
                scope = "other-crash"
            cases.append(
                _ConcreteCase(
                    case_id=f"concrete:{row['id']}",
                    path=input_path,
                    sha256=digest,
                    scope=scope,
                    original_exit=exit_kind,
                    original_fault=fault,
                    original_hits=orig.get("patch-hit"),
                    representative=(digest == poc_sha),
                )
            )
    elif source is not None:
        poc_path = Path(source).resolve(strict=True) / identity["poc"]["path"]
        cases.append(
            _ConcreteCase(
                case_id="concrete:poc",
                path=poc_path,
                sha256=poc_sha,
                scope="target",
                representative=True,
            )
        )
        seen_sha.add(poc_sha)
        source_complete = False
        source_reason = "poc-only-no-concrete-corpus"

    held_out: list[_ConcreteCase] = []
    if held_out_dir is not None:
        ho_root = Path(held_out_dir).resolve(strict=True)
        if not ho_root.is_dir():
            raise ValueError(f"held-out path is not a directory: {ho_root}")
        for index, entry in enumerate(sorted(p for p in ho_root.iterdir() if p.is_file())):
            digest = sha256(entry)
            held_out.append(
                _ConcreteCase(
                    case_id=f"held-out:{index}:{entry.name}",
                    path=entry,
                    sha256=digest,
                    scope="held-out",
                )
            )

    return cases, held_out, source_complete, source_reason


def _run_qasan_case(
    runner: GpeQasan,
    case: _ConcreteCase,
    sel: evaluation.Selection,
    suffix: str,
    poc_fault: int | None,
    scratch_root: Path,
    deadline: float | None,
    memory_mb: int,
    case_timeout: float,
) -> dict:
    if deadline is not None and time.monotonic() >= deadline:
        return {"id": case.case_id, "scope": case.scope, "status": "gap", "reason": "verification-deadline"}
    if not case.path.is_file():
        return {"id": case.case_id, "scope": case.scope, "status": "gap", "reason": "missing-input-file"}
    with tempfile.TemporaryDirectory(prefix="gpe-verify-", dir=scratch_root) as temp:
        work = Path(temp)
        input_name = f".verify-input{suffix}"
        staged = work / input_name
        digest = hashlib.sha256()
        with case.path.open("rb") as src, staged.open("wb") as dst:
            while chunk := src.read(65536):
                if deadline is not None and time.monotonic() >= deadline:
                    return {"id": case.case_id, "scope": case.scope, "status": "gap",
                            "reason": "verification-deadline"}
                digest.update(chunk)
                dst.write(chunk)
        if digest.hexdigest() != case.sha256:
            return {"id": case.case_id, "scope": case.scope, "status": "gap", "reason": "input-digest-mismatch"}

        remaining = case_timeout if deadline is None else min(case_timeout, max(0.0, deadline - time.monotonic()))
        if remaining <= 0:
            return {"id": case.case_id, "scope": case.scope, "status": "gap", "reason": "verification-deadline"}

        try:
            probe, branch_bytes, err = runner.probe(staged, work, remaining, memory_mb, selection=sel, deadline=deadline)
        except (OSError, ValueError, RuntimeError) as exc:
            return {"id": case.case_id, "scope": case.scope, "status": "gap", "reason": f"qasan-error:{exc}"}

        completed = probe is not None and err is None and probe.exit_info in ("ok", "crash")
        try:
            blog = evaluation.read_branches(
                branch_bytes,
                sel,
                complete=completed,
            )
            branches = blog.branches
            branch_complete = blog.complete and probe is not None and len(branches) == probe.patch_hit_cnt
        except evaluation.BranchChannelError as exc:
            branches = exc.log.branches
            branch_complete = False

        trapped = 2 in branches
        fired = 1 in branches
        cand_fault = probe.concrete_fault_addr if (probe is not None and probe.exit_info == "crash") else None
        if probe is None or err is not None:
            outcome = None
        elif probe.exit_info == "ok":
            outcome = "normal"
        elif probe.exit_info == "crash" and cand_fault is not None:
            outcome = "target" if (poc_fault is not None and cand_fault == poc_fault) else "other-crash"
        else:
            outcome = None

        row: dict[str, Any] = {
            "id": case.case_id,
            "scope": case.scope,
            "outcome": outcome,
            "exit": None if probe is None else probe.exit_info,
            "fault_addr": hex(cand_fault) if cand_fault is not None else None,
            "hits": len(branches) if branch_complete else None,
            "fired": fired,
            "trapped": trapped,
            "status": "evaluated" if (trapped or (outcome is not None and branch_complete)) else "gap",
            "reason": err,
        }
        if trapped:
            row["rejection"] = "predicate-trap"
        elif outcome == "target":
            row["rejection"] = "same-crash" if case.scope == "target" else "introduced-crash"
        elif outcome is None:
            row["reason"] = err or (
                "qasan-crash-identity-unavailable"
                if probe is not None and probe.exit_info == "crash" and cand_fault is None
                else f"exit:{None if probe is None else probe.exit_info}"
            )
        elif not branch_complete:
            row["reason"] = "incomplete-branch-channel"
        return row


def _safe_case(run_one, case):
    try:
        return run_one(case)
    except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
        return {"id": case.case_id, "scope": case.scope, "status": "gap",
                "reason": f"case-verification-error:{exc}"}


def _verify_concrete_native(
    selection: PublishedSelection,
    cases: list[_ConcreteCase],
    held_out: list[_ConcreteCase],
    scratch_root: Path,
    *,
    workers: int,
    case_timeout: float,
    memory_mb: int,
    normal_exit: int,
    deadline: float | None,
    execution_policy: dict | None = None,
    fault_reference: dict | None = None,
) -> dict:
    """Independent native execution without reusing any synthesis cache."""
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("verification-deadline")
    # cache_bytes=0 guarantees zero synthesis/in-process reuse; every case runs fresh.
    ev = evaluation.Evaluator(
        selection.generation,
        directory=scratch_root,
        cache_bytes=0,
        execution_deadline=deadline,
        execution_policy=execution_policy,
    )
    try:
        cand_sel = evaluation.Selection(selection.descriptor, id=1, iteration=0, statement=selection.statement)
        neutral_sel = evaluation.Selection(evaluation.NEUTRAL, id=0, iteration=0)
        oracle = evaluation.Oracle("normal", normal_exit)
    
        # First authenticate the neutral PoC outcome independently on the exact artifact.
        poc_case = next((c for c in cases if c.representative), None)
        poc_signal: int | None = None if fault_reference is None else fault_reference.get("signal")
        fault_ref: dict[str, Any] = ({"engine": "native", "valid": False}
                                      if fault_reference is None else fault_reference)
        if fault_reference is None and poc_case is not None and poc_case.path.is_file():
            ecase = ev.system_case(
                poc_case.path, oracle=oracle, timeout=case_timeout, memory_mb=memory_mb,
                admitted_sha256=poc_case.sha256,
            )
            neutral_res = ev._execute_system(ecase, neutral_sel)
            if (neutral_res.verdict in ("pass", "fail") and neutral_res.outcome is not None
                    and neutral_res.outcome.kind == "signal"):
                poc_signal = neutral_res.outcome.value
                fault_ref = {
                    "engine": "native",
                    "valid": True,
                    "signal": poc_signal,
                    "poc_case_id": poc_case.case_id,
                    "poc_sha256": poc_case.sha256,
                }
    
        def run_one(case: _ConcreteCase) -> dict:
            if deadline is not None and time.monotonic() >= deadline:
                return {"id": case.case_id, "scope": case.scope, "status": "gap", "reason": "verification-deadline"}
            if not case.path.is_file():
                return {"id": case.case_id, "scope": case.scope, "status": "gap", "reason": "missing-input-file"}
            try:
                ecase = ev.system_case(
                    case.path, oracle=oracle, timeout=case_timeout, memory_mb=memory_mb,
                    admitted_sha256=case.sha256,
                )
            except (OSError, ValueError) as exc:
                return {"id": case.case_id, "scope": case.scope, "status": "gap", "reason": str(exc)}
            res = ev._execute_system(ecase, cand_sel)
            rec = res.recording
            branches = rec.branch_log.branches if (rec is not None and rec.branch_log is not None) else ()
            branch_complete = bool(rec is not None and rec.branch_log is not None and rec.branch_log.complete)
            trapped = (res.verdict == "rejected" and res.reason == "authenticated-semantic-trap") or (2 in branches)
            fired = 1 in branches
            outcome_obj = res.outcome
            if outcome_obj is None:
                outcome = None
            elif outcome_obj.kind == "normal":
                outcome = "normal"
            elif outcome_obj.kind == "signal":
                if poc_signal is not None and outcome_obj.value == poc_signal:
                    outcome = "target"
                else:
                    outcome = "other-crash"
            else:
                outcome = None
    
            usable = outcome is not None and branch_complete and res.verdict in ("pass", "fail")
            row: dict[str, Any] = {
                "id": case.case_id,
                "scope": case.scope,
                "outcome": outcome,
                "exit": None if outcome_obj is None else f"{outcome_obj.kind}:{outcome_obj.value}",
                "hits": len(branches) if branch_complete else None,
                "fired": fired,
                "trapped": trapped,
                "status": "evaluated" if usable or trapped else "gap",
                "reason": None if usable else res.reason,
            }
            if trapped:
                row["rejection"] = "predicate-trap"
            elif outcome == "target":
                row["rejection"] = "same-crash" if case.scope == "target" else "introduced-crash"
            return row
    
        corpus_rows: list[dict] = []
        held_out_rows: list[dict] = []
        all_work = [("corpus", c) for c in cases] + [("held_out", c) for c in held_out]
        if workers <= 1 or len(all_work) <= 1:
            for bucket, item in all_work:
                (corpus_rows if bucket == "corpus" else held_out_rows).append(_safe_case(run_one, item))
        else:
            indexed: dict[int, tuple[str, dict]] = {}
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(copy_context().run, _safe_case, run_one, item): (idx, bucket) for idx, (bucket, item) in enumerate(all_work)}
                for fut in as_completed(futures):
                    idx, bucket = futures[fut]
                    indexed[idx] = (bucket, fut.result())
            for idx in range(len(all_work)):
                bucket, row = indexed[idx]
                (corpus_rows if bucket == "corpus" else held_out_rows).append(row)
    
        return _summarize_concrete("native", fault_ref, corpus_rows, held_out_rows)
    finally:
        ev.close()


def _verify_concrete_qasan(
    selection: PublishedSelection,
    source: Path,
    cases: list[_ConcreteCase],
    held_out: list[_ConcreteCase],
    scratch_root: Path,
    *,
    workers: int,
    case_timeout: float,
    memory_mb: int,
    deadline: float | None,
    execution_policy: dict | None = None,
    fault_reference: dict | None = None,
) -> dict:
    """Independent QASAN execution of the exact .brgpatched artifact + descriptor."""
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("verification-deadline")
    identity = selection.generation.manifest["run"]["identity"]
    source = Path(source).resolve(strict=True)
    suffix = safe_input_suffix(identity["poc"]["path"])

    # The admitted immutable binaries and their exact sidecars already have
    # stable identities. Only input bytes and guest-created files need staging.
    scratch_root.mkdir(parents=True, exist_ok=True)
    runner = GpeQasan(selection.generation, source, selection.generation.artifact,
                      execution_policy=execution_policy)
    try:
    
        # Tail checks reuse only this FINAL's independent original reference,
        # never a synthesis or mutation observation.
        if fault_reference is None:
            poc_path = source / identity["poc"]["path"]
            reference_work = scratch_root / "reference"
            reference_work.mkdir()
            reference_input = reference_work / (".verify-input" + suffix)
            shutil.copyfile(poc_path, reference_input)
            if sha256(reference_input) != identity["poc"]["sha256"]:
                raise ValueError("original reference input digest mismatch")
            poc_timeout = case_timeout if deadline is None else min(case_timeout, max(0.0, deadline - time.monotonic()))
            poc_probe, _, poc_err = runner.probe(reference_input, reference_work, poc_timeout, memory_mb, deadline=deadline)
            poc_fault = (poc_probe.concrete_fault_addr
                         if poc_probe is not None and poc_err is None and poc_probe.exit_info == "crash" else None)
            fault_ref = {
                "engine": "qasan", "oracle": verifier.CONCRETE_ORACLE,
                "valid": poc_fault is not None,
                "fault_addr": hex(poc_fault) if poc_fault is not None else None,
                "poc_exit": None if poc_probe is None else poc_probe.exit_info,
                "poc_hits": None if poc_probe is None else poc_probe.patch_hit_cnt,
                "poc_sha256": identity["poc"]["sha256"],
            }
        else:
            fault_ref = fault_reference
            address = fault_ref.get("fault_addr")
            poc_fault = int(address, 16) if address is not None and fault_ref.get("valid") is True else None
        if poc_fault is None:
            return {
                "engine": "qasan",
                "status": "unavailable",
                "coverage": "unavailable",
                "reason": "original-poc-fault-reference-unavailable",
                "fault_reference": fault_ref,
                **_summarize_concrete("qasan", fault_ref,
                    [{"id": case.case_id, "scope": case.scope, "status": "gap",
                      "reason": "original-poc-fault-reference-unavailable"} for case in cases],
                    [{"id": case.case_id, "scope": case.scope, "status": "gap",
                      "reason": "original-poc-fault-reference-unavailable"} for case in held_out]),
                "reason": "original-poc-fault-reference-unavailable",
            }
    
        sel = evaluation.Selection(selection.descriptor, id=1, iteration=0)
        case_scratch = scratch_root / "cases"
        case_scratch.mkdir(parents=True, exist_ok=True)
    
        def run_one(case: _ConcreteCase) -> dict:
            return _run_qasan_case(
                runner,
                case,
                sel,
                suffix,
                poc_fault,
                case_scratch,
                deadline,
                memory_mb,
                case_timeout,
            )
    
        corpus_rows: list[dict] = []
        held_out_rows: list[dict] = []
        all_work = [("corpus", c) for c in cases] + [("held_out", c) for c in held_out]
        if workers <= 1 or len(all_work) <= 1:
            for bucket, item in all_work:
                (corpus_rows if bucket == "corpus" else held_out_rows).append(_safe_case(run_one, item))
        else:
            indexed: dict[int, tuple[str, dict]] = {}
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(copy_context().run, _safe_case, run_one, item): (idx, bucket) for idx, (bucket, item) in enumerate(all_work)}
                for fut in as_completed(futures):
                    idx, bucket = futures[fut]
                    indexed[idx] = (bucket, fut.result())
            for idx in range(len(all_work)):
                bucket, row = indexed[idx]
                (corpus_rows if bucket == "corpus" else held_out_rows).append(row)
    
        return _summarize_concrete("qasan", fault_ref, corpus_rows, held_out_rows)
    finally:
        runner.close()


def _empty_concrete_counts() -> dict[str, int]:
    return {
        "total": 0,
        "evaluated": 0,
        "gaps": 0,
        "targets": 0,
        "normals": 0,
        "other_crashes_input": 0,
        "repairs": 0,
        "target_crashes": 0,
        "introduced_crashes": 0,
        "other_crashes": 0,
        "normal_preserved": 0,
        "normal_fires": 0,
        "traps": 0,
    }


def _summarize_held_out(rows: list[dict]) -> dict[str, Any]:
    return {
        "total": len(rows),
        "evaluated": sum(r.get("status") == "evaluated" for r in rows),
        "normal": sum(r.get("status") == "evaluated" and r.get("outcome") == "normal"
                      and not r.get("trapped") for r in rows),
        "target_crashes": sum(r.get("outcome") == "target" for r in rows),
        "other_crashes": sum(r.get("outcome") == "other-crash" for r in rows),
        "fired": sum(bool(r.get("fired")) for r in rows),
        "traps": sum(bool(r.get("trapped")) for r in rows),
        "gaps": sum(r.get("status") != "evaluated" for r in rows),
        "cases": rows,
    }


def _summarize_concrete(
    engine: str,
    fault_ref: dict,
    corpus_rows: list[dict],
    held_out_rows: list[dict],
) -> dict:
    counts = _empty_concrete_counts()
    rejections: list[dict] = []
    for row in corpus_rows:
        counts["total"] += 1
        scope = row["scope"]
        if scope == "target":
            counts["targets"] += 1
        elif scope == "normal":
            counts["normals"] += 1
        else:
            counts["other_crashes_input"] += 1
        if row.get("status") == "evaluated":
            counts["evaluated"] += 1
        else:
            counts["gaps"] += 1
        if row.get("trapped"):
            counts["traps"] += 1
        outcome = row.get("outcome")
        if outcome == "target":
            if scope == "target":
                counts["target_crashes"] += 1
            else:
                counts["introduced_crashes"] += 1
        elif outcome == "other-crash":
            counts["other_crashes"] += 1
        elif outcome == "normal" and not row.get("trapped"):
            if (scope == "target" and row.get("status") == "evaluated"
                    and row.get("fired") and row.get("hits") is not None):
                counts["repairs"] += 1
            elif scope == "normal":
                if row.get("fired"):
                    counts["normal_fires"] += 1
                elif row.get("status") == "evaluated":
                    counts["normal_preserved"] += 1
        if "rejection" in row:
            rejections.append({"case_id": row["id"], "scope": scope, "reason": row["rejection"]})

    # Held-out target crashes or traps also reject!
    for row in held_out_rows:
        if "rejection" in row:
            rejections.append({"case_id": row["id"], "scope": "held-out", "reason": row["rejection"]})

    held_out = _summarize_held_out(held_out_rows)
    total_evaluated = counts["evaluated"] + held_out["evaluated"]
    total_gaps = counts["gaps"] + held_out["gaps"]
    if rejections:
        status = "rejected"
    elif (corpus_rows and total_evaluated > 0 and total_gaps == 0
          and fault_ref.get('valid') is True):
        status = "not_rejected"
    else:
        status = "unavailable"
    coverage = (
        "unavailable"
        if total_evaluated == 0
        else "partial"
        if total_gaps > 0 or fault_ref.get('valid') is not True
        else "complete"
    )
    return {
        "engine": engine,
        "status": status,
        "coverage": coverage,
        "reason": (rejections[0]["reason"] if rejections else
                   'invalid-fault-reference' if fault_ref.get('valid') is not True else
                   'incomplete-concrete-verification' if total_gaps else
                   None if status == 'not_rejected' else 'no-usable-concrete-cases'),
        "fault_reference": fault_ref,
        "counts": counts,
        "rejections": rejections,
        "held_out": held_out,
        "cases": corpus_rows,
    }


def _verify_frozen_tail(selection, *, requested, source, engine, output, workers,
                        case_timeout, memory_mb, normal_exit, deadline, policy, fault_reference):
    """Authenticate excluded payloads only after all in-scope FINAL obligations."""
    started = time.monotonic()
    empty = {"engine": engine, "status": "not_run", "verdict": "not_run",
             "coverage": "unavailable", "reason": "disabled", "requested": requested,
             "counts": _empty_concrete_counts(), "cases": [], "rejections": [],
             "fault_reference": fault_reference, "elapsed_seconds": 0.0}
    if not requested:
        return empty
    view = selection.frozen_view
    total = view.summary["excluded_count"]
    if total == 0:
        return {**empty, "status": "not_applicable", "verdict": "not_applicable",
                "coverage": "complete", "reason": "empty-frozen-tail"}
    cases = []
    try:
        if time.monotonic() >= deadline:
            raise TimeoutError("verification-deadline")
        cases = _frozen_cases(view, view.tail_rows(deadline_monotonic=deadline, verify_inputs=False))
        if time.monotonic() >= deadline:
            raise TimeoutError("verification-deadline")
        with tempfile.TemporaryDirectory(prefix=".frozen-tail-", dir=output) as scratch:
            options = dict(workers=workers, case_timeout=case_timeout, memory_mb=memory_mb,
                           deadline=deadline, execution_policy=policy, fault_reference=fault_reference)
            if engine == "qasan":
                result = _verify_concrete_qasan(selection, source, cases, [], Path(scratch), **options)
            else:
                result = _verify_concrete_native(selection, cases, [], Path(scratch),
                                                 normal_exit=normal_exit, **options)
    except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
        reason = "verification-deadline" if isinstance(exc, TimeoutError) else f"frozen-tail-verification-error:{exc}"
        result = _summarize_concrete(engine, fault_reference,
            [{"id": case.case_id, "scope": case.scope, "status": "gap", "reason": reason}
             for case in cases], [])
        if not cases:
            result["counts"].update(total=total, gaps=total)
        result["reason"] = reason
    return {**result, "requested": True, "verdict": result["status"],
            "elapsed_seconds": max(0.0, time.monotonic() - started)}


def _neutral_mutation_outcomes(resident_run: Path) -> tuple[dict | None, dict[int, dict]]:
    """Read committed unmodified attempt-1 reference and patch-0 outcomes from binradar.br."""
    br_path = resident_run / "binradar.br"
    if not br_path.is_file():
        return None, {}
    if evidence.evidence_version(br_path, evidence.EvidenceKind.BINRADAR) != evidence.BINRADAR_VERSION:
        raise ValueError("resident binradar.br requires current canonical version")
    outcomes: dict[int, dict] = {}
    ref_dict: dict | None = None
    ref_key = None
    with closing(evidence.read_binradar(br_path)) as frames:
        attempt1 = next(frames, None)
        if attempt1 is None:
            return None, {}
        ref = baseline.reference_from_baseline(attempt1)
        if ref is not None:
            ref_key = ref.exact_fault_key
            ref_dict = {
                "valid": True,
                "fault_addr": hex(ref.address),
                "source": ref.source,
                "image_id": ref.image_id,
                "image_offset": None if ref.image_offset is None else hex(ref.image_offset),
                "fault_signal": ref.signal,
                "callee_image_id": ref.callee_image_id,
                "callee_image_offset": None if ref.callee_image_offset is None else hex(ref.callee_image_offset),
            }
        for frame in frames:
            orig_group = next((g for g in frame.groups if 0 in g.members), None)
            if orig_group is None:
                continue
            if orig_group.outcome == "normal":
                kind = "normal"
            elif orig_group.outcome == "crash":
                key = verifier.TracerFaultReference(
                    orig_group.fault_addr,
                    orig_group.source,
                    orig_group.image_id,
                    orig_group.image_offset,
                    orig_group.fault_signal,
                    orig_group.callee_image_id,
                    orig_group.callee_image_offset,
                ).exact_fault_key
                kind = "target-crash" if (ref_key is not None and key == ref_key) else "other-crash"
            else:
                kind = None
            outcomes[frame.iteration] = {"outcome": kind, "branches": orig_group.branches}
    return ref_dict, outcomes


def _evaluate_resident_mutations(
    selection: PublishedSelection,
    resident_run: Path,
    endpoint: Path,
    *,
    timeout: float,
    generation_stop: str | None = None,
    deadline_monotonic: float | None = None,
) -> dict:
    client = replay.GPEReplayClient(endpoint, selection.generation, timeout=timeout,
                                    deadline_monotonic=deadline_monotonic)
    status = client.status()
    inventory = client.inventory()
    if not inventory.mutation_ids:
        return {
            "status": "unavailable",
            "coverage": "unavailable",
            "reason": "zero-retained-mutations",
            "resident_id": inventory.resident_id,
            "execution_sha256": inventory.execution_sha256,
            "generation_stop": generation_stop or status.get("generation_stop"),
            "fault_reference": None,
            "counts": {
                "retained": 0, "evaluated": 0, "gaps": 0, "crash_normal": 0,
                "normal_equal": 0, "normal_different": 0, "same_crash": 0,
                "introduced_crash": 0, "other_crash": 0, "traps": 0,
            },
            "rejections": [],
        }

    ref_dict, neutral_map = _neutral_mutation_outcomes(resident_run)
    patches = [{"id": 1, "predicate": selection.statement}]
    counts = {
        "retained": len(inventory.mutation_ids),
        "evaluated": 0,
        "gaps": 0,
        "crash_normal": 0,
        "normal_equal": 0,
        "normal_different": 0,
        "same_crash": 0,
        "introduced_crash": 0,
        "other_crash": 0,
        "traps": 0,
    }
    rejections: list[dict] = []
    mutation_ids = list(inventory.mutation_ids)
    for start in range(0, len(mutation_ids), 256):
        batch = mutation_ids[start : start + 256]
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            counts["gaps"] += len(mutation_ids) - start
            break
        try:
            rows = client.evaluate(patches, mutation_ids=batch)
        except (OSError, ValueError, RuntimeError, TimeoutError):
            counts["gaps"] += len(mutation_ids) - start
            break
        for row in rows[:-1]:
            mid = row["mutation"]
            outcome = row["outcome"]
            reason = row.get("reason")
            neutral = neutral_map.get(mid)
            if outcome in ("unavailable", "ignored"):
                if reason == "predicate-trap":
                    counts["traps"] += 1
                    counts["evaluated"] += 1
                    rejections.append({"mutation": mid, "reason": "predicate-trap"})
                else:
                    counts["gaps"] += 1
                continue
            n_kind = neutral['outcome'] if neutral else None
            if n_kind is None or not ref_dict or ref_dict.get('valid') is not True:
                counts['gaps'] += 1
                continue
            counts["evaluated"] += 1
            if outcome == "target-crash":
                if n_kind == "normal":
                    counts["introduced_crash"] += 1
                    rejections.append({"mutation": mid, "reason": "introduced-crash"})
                elif n_kind == 'target-crash':
                    counts["same_crash"] += 1
                    rejections.append({"mutation": mid, "reason": "same-crash"})
                else:
                    counts['other_crash'] += 1
            elif outcome == "other-crash":
                counts["other_crash"] += 1
            elif outcome == "normal":
                if n_kind == "target-crash":
                    counts["crash_normal"] += 1
                elif n_kind == "normal":
                    # A candidate executed fresh/reused under GPE without divergence
                    # from neutral (reuse == exact-descriptor/full-vector-equivalent on neutral)
                    # preserves normal behavior; fresh execution diverged.
                    cap = row.get("capture") or {}
                    if cap.get("patch_id") == 0:
                        counts["normal_equal"] += 1
                    else:
                        counts["normal_different"] += 1
                else:
                    counts["normal_different"] += 1

    stop_reason = generation_stop or status.get("generation_stop")
    queue_complete = stop_reason == "exhausted" and status.get("remaining_plans", 0) == 0
    if rejections:
        verdict = "rejected"
    elif (counts['evaluated'] > 0 and counts['gaps'] == 0 and queue_complete
          and ref_dict is not None and ref_dict.get('valid') is True):
        verdict = "not_rejected"
    else:
        verdict = "unavailable"
    coverage = (
        "unavailable"
        if counts["evaluated"] == 0
        else "complete"
        if counts["gaps"] == 0 and queue_complete
        else "partial"
    )
    return {
        "status": verdict,
        "coverage": coverage,
        "reason": (rejections[0]['reason'] if rejections else
                   'invalid-fault-reference' if not ref_dict or ref_dict.get('valid') is not True else
                   'incomplete-mutation-verification' if counts['gaps'] or not queue_complete else
                   None if counts['evaluated'] else 'no-usable-mutations'),
        "resident_id": inventory.resident_id,
        "execution_sha256": inventory.execution_sha256,
        "generation_stop": stop_reason,
        "fault_reference": ref_dict,
        "counts": counts,
        "rejections": rejections,
    }


def _verify_mutation(
    selection: PublishedSelection,
    *,
    source: Path | None,
    concrete_run: Path | None,
    resident_run: Path | None,
    output: Path,
    timeout: float,
    child_timeout: int,
    attempts: int,
    entrypoint: int | None,
    disable_binradar: bool,
    deadline_monotonic: float | None = None,
    execution_policy: dict | None = None,
) -> dict:
    empty = {
        "status": "not_run",
        "coverage": "unavailable",
        "reason": "disabled" if disable_binradar else None,
        "resident_id": None,
        "execution_sha256": None,
        "generation_stop": None,
        "fault_reference": None,
        "counts": {},
        "rejections": [],
    }
    if disable_binradar:
        return empty
    if timeout <= 0 or (deadline_monotonic is not None and time.monotonic() >= deadline_monotonic):
        return {**empty, "status": "unavailable", "reason": "verification-deadline"}
    evaluated = None
    try:
        from . import paths
        from .gpe_mapping import admit_mapping_peer
        admit_mapping_peer(selection.generation, Path(paths.TRACER_BIN), 'tracer')
        if resident_run is not None:
            rdir = Path(resident_run).resolve(strict=True)
            endpoint = rdir / "replay.sock"
            if not endpoint.exists():
                return {**empty, "status": "unavailable", "reason": "resident-socket-unavailable"}
            return _evaluate_resident_mutations(selection, rdir, endpoint, timeout=timeout,
                                                deadline_monotonic=deadline_monotonic)
        if source is None or concrete_run is None:
            return {**empty, "status": "unavailable", "reason": "missing-source-or-concrete-run-for-mutation"}
        mut_out = output / "mutation"
        # Generation has its own relative clock. Leave time inside the absolute
        # mutation deadline for FINISH, candidate replay and orderly shutdown.
        generation_timeout = timeout * 0.8
        replay_deadline = (None if deadline_monotonic is None else
                           deadline_monotonic - min(2.0, timeout * 0.05))
        with replay.resident(
            selection.generation,
            source,
            concrete_run,
            mut_out,
            timeout=generation_timeout,
            child_timeout=child_timeout,
            attempts=attempts,
            entrypoint=entrypoint,
            overwrite=False,
            deadline_monotonic=deadline_monotonic,
            mount_namespace=execution_policy["effective"]["mount_namespace"] if execution_policy is not None else None,
            capture_max_bytes=execution_policy["effective"]["capture_max_bytes"] if execution_policy is not None else None,
            execution_policy=execution_policy,
        ) as run:
            evaluated = _evaluate_resident_mutations(
                selection,
                mut_out,
                mut_out / "replay.sock",
                timeout=timeout,
                deadline_monotonic=replay_deadline,
                generation_stop=run.stop_reason,
            )
        return evaluated
    except (OSError, ValueError, RuntimeError, EOFError) as exc:
        if evaluated is not None:
            return {**evaluated, 'cleanup_gap': str(exc)}
        detail = str(exc)
        if '[snapshot] [exit] [normal] [entrypoint-hit 0]' in detail:
            return {**empty, 'status': 'unavailable', 'reason': 'resident-entrypoint-not-reached',
                    'diagnostic': detail}
        return {**empty, "status": "unavailable", "reason": detail}


def _render_sbsv(record: dict) -> str:
    src = record["source_publication"]
    conc = record["concrete"]
    mut = record["mutation"]
    cc = conc.get("counts") or {}
    mc = mut.get("counts") or {}
    lines = [
        f"[gpe-final] [start] [format {FORMAT}] [schema {SCHEMA_VERSION}] "
        f"[generation {src['generation_id']}] [epoch {src['epoch_id']}]",
        f"[gpe-final] [artifact] [sha256 {src['artifact_sha256']}] "
        f"[candidate {src['candidate_id']}] [origin {src['origin']}] "
        f"[descriptor {src['descriptor']}]",
        f"[gpe-final] [concrete] [engine {conc['engine']}] [status {conc['status']}] "
        f"[coverage {conc['coverage']}] [evaluated {cc.get('evaluated', 0)}] "
        f"[total {cc.get('total', 0)}] [repairs {cc.get('repairs', 0)}] "
        f"[target-crashes {cc.get('target_crashes', 0)}] "
        f"[introduced-crashes {cc.get('introduced_crashes', 0)}] "
        f"[normal-fires {cc.get('normal_fires', 0)}] [traps {cc.get('traps', 0)}] "
        f"[gaps {cc.get('gaps', 0)}]",
        f"[gpe-final] [mutation] [status {mut['status']}] [coverage {mut['coverage']}] "
        f"[evaluated {mc.get('evaluated', 0)}] [retained {mc.get('retained', 0)}] "
        f"[crash-normal {mc.get('crash_normal', 0)}] "
        f"[same-crash {mc.get('same_crash', 0)}] "
        f"[introduced-crash {mc.get('introduced_crash', 0)}] "
        f"[traps {mc.get('traps', 0)}] [gaps {mc.get('gaps', 0)}]",
        f"[gpe-final] [verdict] [verdict {record['verdict']}] "
        f"[coverage {record['coverage']}] [verified {str(record['verified']).lower()}] "
        f"[elapsed {record['elapsed_seconds']:.3f}]",
        f"[gpe-final] [done] [verdict {record['verdict']}] [verified {str(record['verified']).lower()}]",
    ]
    tail = record.get("frozen_tail")
    if tail is not None:
        counts = tail["counts"]
        lines.insert(-2, f"[gpe-final] [frozen-tail] [status {tail['status']}] "
                     f"[coverage {tail['coverage']}] [total {counts['total']}] "
                     f"[evaluated {counts['evaluated']}] [gaps {counts['gaps']}] "
                     f"[targets {counts['targets']}] [normals {counts['normals']}] "
                     f"[other-crashes-input {counts['other_crashes_input']}] "
                     f"[elapsed {tail['elapsed_seconds']:.3f}]")
    return "\n".join(lines) + "\n"


def _infer_coordinator_inputs(
    sel: PublishedSelection,
    source: Path | None,
    concrete_run: Path | None,
) -> tuple[Path | None, Path | None]:
    """Resolve private workdir/concrete paths from a coordinator run layout when omitted."""
    if sel.frozen_view is not None:
        view = sel.frozen_view
        if "concrete_run" in sel.publication:
            recorded = _relative_path(sel.publication["concrete_run"], sel.source_path.parent).resolve(strict=True)
            if recorded != view.run:
                raise ValueError("publication concrete_run differs from frozen_view physical run")
        return view.source, view.run
    if concrete_run is None and "concrete_run" in sel.publication:
        # A recorded path is a locator, never authority: verify_published binds
        # the resolved producer identity to the authenticated generation below.
        concrete_run = _relative_path(sel.publication["concrete_run"], sel.source_path.parent).resolve(strict=True)
    if sel.source_format != "gpe-subject-result-v1":
        return source, concrete_run
    # Older paired LLM publications have no private concrete directory. The
    # shared generation resides beside the owning coordinator's workdir.
    roots = [sel.generation_dir.parent]
    cand_meta = sel.publication.get("candidate_manifest")
    if isinstance(cand_meta, dict) and isinstance(cand_meta.get("path"), str):
        roots.append(_relative_path(cand_meta["path"], sel.source_path.parent).resolve().parent.parent)
    for root in roots:
        if source is None and (root / "workdir" / "generate-concrete.env").is_file():
            source = root / "workdir"
        if concrete_run is None and (root / "concrete" / "original-identity.json").is_file():
            concrete_run = root / "concrete"
    return source, concrete_run


@digest_scope()
def verify_published(
    publication: Path,
    output: Path,
    *,
    source: Path | None = None,
    generation_dir: Path | None = None,
    concrete_run: Path | None = None,
    resident_run: Path | None = None,
    held_out: Path | None = None,
    concrete_engine: str = "qasan",
    disable_binradar: bool = False,
    workers: int = 4,
    timeout: float | None = None,
    case_timeout: float | None = None,
    memory_mb: int | None = None,
    normal_exit: int = 0,
    mutation_timeout: float | None = None,
    child_timeout: int | None = None,
    attempts: int = 0,
    entrypoint: int | None = None,
    overwrite: bool = False,
    deadline_monotonic: float | None = None,
    execution_policy: dict | None = None,
    held_out_inputs: Sequence[Path] | None = None,
    expected_publication_sha256: str | None = None,
    mount_namespace: bool | None = None,
    capture_max_bytes: int | None = None,
    verify_frozen_tail: bool = False,
) -> dict:
    """Independently verify one published GPE selection and emit gpe-final.{json,sbsv}."""
    started = time.monotonic()
    if deadline_monotonic is not None and not math.isfinite(deadline_monotonic):
        raise ValueError("verification deadline must be finite")
    if concrete_engine not in ("qasan", "native"):
        raise ValueError(f"unsupported concrete engine: {concrete_engine!r}")
    if (
        (timeout is not None and (not math.isfinite(timeout) or timeout <= 0))
        or (case_timeout is not None and (not math.isfinite(case_timeout) or case_timeout <= 0))
        or (mutation_timeout is not None and (not math.isfinite(mutation_timeout) or mutation_timeout <= 0))
        or workers < 1 or (memory_mb is not None and memory_mb < 1)
        or (child_timeout is not None and (type(child_timeout) is not int or child_timeout < 1))
        or attempts < 0
    ):
        raise ValueError("verification limits must be positive finite values")

    out_dir = Path(output).resolve()
    sel = load_published_selection(
        publication,
        generation_dir=generation_dir,
        concrete_run=concrete_run,
        source=source,
    )
    if expected_publication_sha256 is not None and sel.source_sha256 != expected_publication_sha256:
        raise ValueError("publication SHA-256 differs from selected campaign receipt")
    if verify_frozen_tail and (sel.frozen_view is None or sel.frozen_view.cutoff_ms is None):
        raise ValueError("--verify-frozen-tail requires a timed frozen_view")
    source, concrete_run = _infer_coordinator_inputs(sel, source, concrete_run)
    policy = runtime_policy(sel.generation.manifest, execution_policy)
    if execution_policy is None and not sel.generation.manifest.get("execution_policy"):
        from .gpe_policy import resolve_execution_policy
        policy = resolve_execution_policy(source)
    overrides = {key: value for key, value in (("case_timeout", case_timeout),
                 ("memory_mb", memory_mb), ("mount_namespace", mount_namespace),
                 ("capture_max_bytes", capture_max_bytes)) if value is not None}
    if overrides:
        from .gpe_policy import resolve_execution_policy
        parsed = resolve_execution_policy(None, options=overrides, environ={})
        policy = {**policy,
                  "requested": {**policy["requested"], **overrides},
                  "effective": {**policy["effective"],
                                **{key: parsed["effective"][key] for key in overrides}},
                  "origins": {**policy["origins"], **dict.fromkeys(overrides, "option")}}
    case_timeout = policy["effective"]["case_timeout"]
    memory_mb = policy["effective"]["memory_mb"]
    child_timeout = policy['effective']['child_timeout'] if child_timeout is None else child_timeout
    publication_sha256 = sel.source_sha256
    generation_sha256 = cached_sha256(sel.generation_dir / generation_mod._MANIFEST)
    if source is not None:
        generation_mod._source(Path(source).resolve(strict=True), sel.generation.manifest["run"]["identity"])
    if concrete_run is not None:
        # The generation bytes were admitted above. Only the newly inferred
        # producer locator needs rebinding, not another artifact/manifest scan.
        run_binding = (sel.frozen_view.run_binding if sel.frozen_view is not None else
                       generation_mod._run_binding(Path(concrete_run))[0])
        if run_binding != sel.generation.manifest['run']:
            raise ValueError('stale or incompatible GPE generation')
    admitted_files = [sel.source_path, sel.generation_dir / generation_mod._MANIFEST,
                      *(sel.generation_dir / name for name in sel.generation.manifest['files']),
                      *([sel.frozen_view.path] if sel.frozen_view is not None else [])]
    if source is not None:
        identity = sel.generation.manifest['run']['identity']
        admitted_files.extend([Path(source) / (identity['binary'] + '.orig'),
                               Path(source) / identity['poc']['path']])
    def version(path):
        state = path.stat()
        return (state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns, state.st_ctime_ns)
    admitted_versions = [(path, version(path)) for path in admitted_files]
    protected = [
        sel.source_path.parent,
        sel.generation_dir,
        *(Path(p).resolve() for p in (source, concrete_run, resident_run, held_out) if p is not None),
        *(Path(p).resolve() for p in (held_out_inputs or ())),
        *([sel.frozen_view.path, sel.frozen_view.inventory_path] if sel.frozen_view is not None else []),
    ]
    if any(out_dir.is_relative_to(p) or p.is_relative_to(out_dir) for p in protected):
        raise ValueError("verification output overlaps an immutable input tree")

    deadline = started + timeout if timeout is not None else deadline_monotonic
    if deadline is None:
        deadline = started + 1800.0
    if deadline_monotonic is not None:
        deadline = min(deadline, deadline_monotonic)
    with generation_mod._output_lock(out_dir):
        if out_dir.exists():
            if (not overwrite or not out_dir.is_dir()
                    or (out_dir / '.gpe-final.pinned').exists()
                    or any((out_dir / name).exists() for name in
                           ('candidate.json', 'result.json', generation_mod._MANIFEST))):
                raise ValueError(f'verification output already exists or is pinned: {out_dir}; allocate a fresh attempt')
            shutil.rmtree(out_dir)
        out_dir.mkdir(parents=True)

        cases, ho_cases, source_complete, source_reason = _load_concrete_cases(
            sel, concrete_run, source, held_out
        )
        if held_out_inputs is not None:
            for index, path in enumerate(held_out_inputs, start=len(ho_cases)):
                path = Path(path).resolve(strict=True)
                if not path.is_file():
                    raise ValueError(f"held-out input is not a file: {path}")
                ho_cases.append(_ConcreteCase(f"held-out:{index}:{path.name}", path,
                                             sha256(path), "held-out"))
        with tempfile.TemporaryDirectory(prefix=".concrete-", dir=out_dir) as concrete_scratch:
            try:
                if concrete_engine == "qasan":
                    if source is None:
                        raise ValueError("QASAN concrete verification requires --source")
                    concrete_res = _verify_concrete_qasan(
                        sel, source, cases, ho_cases, Path(concrete_scratch),
                        workers=workers, case_timeout=case_timeout, memory_mb=memory_mb,
                        deadline=deadline, execution_policy=policy)
                else:
                    concrete_res = _verify_concrete_native(
                        sel, cases, ho_cases, Path(concrete_scratch), workers=workers,
                        case_timeout=case_timeout, memory_mb=memory_mb, normal_exit=normal_exit,
                        deadline=deadline, execution_policy=policy)
            except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
                reason = f"concrete-verification-error:{exc}"
                gap = lambda case: {"id": case.case_id, "scope": case.scope,
                                    "status": "gap", "reason": reason}
                concrete_res = _summarize_concrete(concrete_engine, {"valid": False},
                                                   list(map(gap, cases)), list(map(gap, ho_cases)))
                concrete_res["reason"] = reason
        if not source_complete:
            if concrete_res['coverage'] == 'complete':
                concrete_res['coverage'] = 'partial'
            concrete_res['source_gap'] = source_reason
            if concrete_res['status'] != 'rejected':
                concrete_res['status'] = 'unavailable'
                concrete_res['reason'] = source_reason

        if (held_out is not None or held_out_inputs) and not ho_cases:
            concrete_res['coverage'] = ('partial' if concrete_res['counts']['evaluated'] else 'unavailable')
            if concrete_res['status'] != 'rejected':
                concrete_res['status'] = 'unavailable'
                concrete_res['reason'] = 'empty-held-out-population'

        mutation_start = time.monotonic()
        mutation_deadline = deadline
        if verify_frozen_tail and sel.frozen_view.summary['excluded_count']:
            # The temporal holdout is a requested independent obligation. Give
            # it at least a quarter of the remaining post-concrete window.
            mutation_deadline -= max(0.0, deadline - mutation_start) / 4
        if mutation_timeout is not None:
            mutation_deadline = min(mutation_deadline, mutation_start + mutation_timeout)
        rem_mut = max(0.0, mutation_deadline - mutation_start)
        mutation_res = _verify_mutation(
            sel,
            source=source,
            concrete_run=concrete_run,
            resident_run=resident_run,
            output=out_dir,
            timeout=rem_mut,
            child_timeout=child_timeout,
            attempts=attempts,
            entrypoint=entrypoint,
            disable_binradar=disable_binradar,
            deadline_monotonic=mutation_deadline,
            execution_policy=policy,
        )

        tail_res = _verify_frozen_tail(sel, requested=verify_frozen_tail, source=source,
            engine=concrete_engine, output=out_dir, workers=workers, case_timeout=case_timeout,
            memory_mb=memory_mb, normal_exit=normal_exit, deadline=deadline, policy=policy,
            fault_reference=concrete_res.get("fault_reference") or {"valid": False})
        if sel.frozen_view is not None:
            sel.frozen_view.validate(verify_inputs=False)
        if any(version(path) != admitted for path, admitted in admitted_versions):
            raise ValueError('selected verification evidence changed during execution')

        # Independent rejections remain meaningful even if another domain has gaps.
        if (concrete_res["status"] == "rejected" or mutation_res["status"] == "rejected"
                or tail_res["status"] == "rejected"):
            verdict = "rejected"
        elif (concrete_res['status'] == 'not_rejected'
              and concrete_res['coverage'] == 'complete'
              and concrete_res.get('fault_reference', {}).get('valid') is True
              and (not verify_frozen_tail or (tail_res['status'] in ('not_rejected', 'not_applicable')
                                             and tail_res['coverage'] == 'complete'))
              and (disable_binradar or (
                  mutation_res['status'] == 'not_rejected'
                  and mutation_res['coverage'] == 'complete'
                  and (mutation_res.get('fault_reference') or {}).get('valid') is True))):
            verdict = 'not_rejected'
        else:
            verdict = "unavailable"

        active_covs = [concrete_res["coverage"]]
        if not disable_binradar:
            active_covs.append(mutation_res["coverage"])
        if verify_frozen_tail:
            active_covs.append(tail_res["coverage"])
        if all(c == "unavailable" for c in active_covs):
            coverage = "unavailable"
        elif all(c == "complete" for c in active_covs):
            coverage = "complete"
        else:
            coverage = "partial"

        verified = verdict in ("not_rejected", "rejected")
        elapsed = max(0.0, time.monotonic() - started)
        pub = sel.publication
        record = {
            "format": FORMAT,
            "schema_version": SCHEMA_VERSION,
            "verified": verified,
            "final_observed": True,
            "required_domains": ['concrete', *([] if disable_binradar else ['mutation']),
                                 *(['held-out'] if held_out is not None or held_out_inputs else []),
                                 *(['frozen-tail'] if verify_frozen_tail else [])],
            **({"input_mode": "frozen", "budget_scope": "frozen-consumer",
                "frozen_view": sel.frozen_view.reference(out_dir),
                "frozen_inputs": sel.frozen_view.summary,
                "frozen_tail": tail_res} if sel.frozen_view is not None else {}),
            "disabled_domains": ['mutation'] if disable_binradar else [],
            "verdict": verdict,
            "verification_status": verdict,
            "binradar_verification": mutation_res["status"],
            "unavailable_domains": {name: domain.get('reason') for name, domain in (
                ('concrete', concrete_res), ('mutation', mutation_res), ('frozen-tail', tail_res))
                if domain['status'] == 'unavailable'},
            "mutation_deadline_monotonic": None if disable_binradar else mutation_deadline,
            "coverage": coverage,
            "elapsed_seconds": elapsed,
            "execution_policy": policy,
            "synthesis_execution_policy": sel.generation.manifest.get("execution_policy"),
            "deadline_monotonic": deadline,
            "verification_id": hashlib.sha256(os.urandom(32)).hexdigest(),
            "source_publication": {
                "path": os.path.relpath(sel.source_path, out_dir),
                "sha256": publication_sha256,
                "descriptor_sha256": hashlib.sha256(sel.descriptor).hexdigest(),
                "generation_manifest_sha256": generation_sha256,
                "format": sel.source_format,
                "generation_id": sel.generation.generation_id,
                "context": pub.get("context"),
                "epoch_id": pub.get("epoch_id"),
                "scope_digest": pub.get("scope_digest"),
                "evaluation_id": pub.get("evaluation_id"),
                "candidate_id": sel.candidate_id,
                "statement": sel.statement,
                "descriptor": sel.descriptor.hex(),
                "origin": sel.origin,
                "origins": list(sel.origins),
                "artifact_path": os.path.relpath(sel.generation.artifact, out_dir),
                "artifact_sha256": sel.artifact_sha256,
                "synthesis_coverage": pub.get("coverage"),
            },
            "corpus_identity": hashlib.sha256(_canonical_json([[case.case_id, case.sha256, case.scope] for case in cases])).hexdigest(),
            "held_out_identity": hashlib.sha256(_canonical_json([[case.case_id, case.sha256] for case in ho_cases])).hexdigest(),
            "held_out_inputs": [{"path": os.path.relpath(case.path, out_dir), "sha256": case.sha256, "id": case.case_id} for case in ho_cases],
            "concrete": concrete_res,
            "mutation": mutation_res,
        }
        _atomic(out_dir / "gpe-final.sbsv", _render_sbsv(record).encode("utf-8"))
        _atomic(out_dir / "gpe-final.json", _canonical_json(record))
        return record


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Independently verify a published GPE/1 candidate on its exact artifact."
    )
    parser.add_argument(
        "--publication", type=Path, required=True,
        help="published candidate.json, reconciled result.json, or containing directory",
    )
    parser.add_argument("--output", type=Path, required=True, help="fresh verification output directory")
    parser.add_argument("--source", type=Path, help="immutable init workdir (required for QASAN and fresh resident)")
    parser.add_argument("--generation", type=Path, help="frozen generation directory (default: from publication)")
    parser.add_argument("--concrete-run", type=Path, help="concrete producer run directory")
    parser.add_argument("--resident-run", type=Path, help="existing live bound GPE resident directory")
    parser.add_argument("--held-out", type=Path, help="optional directory of held-out inputs")
    parser.add_argument("--verify-frozen-tail", action="store_true",
                        help="verify the complementary temporal tail after in-scope FINAL (timed frozen views only)")
    parser.add_argument("--concrete-engine", choices=("qasan", "native"), default="qasan")
    parser.add_argument("--disable-binradar", action="store_true", help="skip independent mutation verification")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument('--timeout', type=float, help='overall seconds (default: caller deadline, otherwise 1800)')
    parser.add_argument("--case-timeout", type=float)
    parser.add_argument("--memory-mb", type=int)
    parser.add_argument("--mount-namespace", action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument("--capture-max-bytes", type=int)
    parser.add_argument("--held-out-input", action="append", type=Path)
    parser.add_argument("--normal-exit", type=int, default=0)
    parser.add_argument('--mutation-timeout', type=float, help='optional mutation cap within the overall allowance')
    parser.add_argument('--child-timeout', type=int)
    parser.add_argument("--attempts", type=int, default=0)
    parser.add_argument("--entrypoint", type=lambda v: int(v, 16))
    parser.add_argument("--overwrite", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        record = verify_published(
            args.publication,
            args.output,
            source=args.source,
            generation_dir=args.generation,
            concrete_run=args.concrete_run,
            resident_run=args.resident_run,
            held_out=args.held_out,
            verify_frozen_tail=args.verify_frozen_tail,
            concrete_engine=args.concrete_engine,
            disable_binradar=args.disable_binradar,
            workers=args.workers,
            timeout=args.timeout,
            case_timeout=args.case_timeout,
            memory_mb=args.memory_mb,
            mount_namespace=args.mount_namespace,
            capture_max_bytes=args.capture_max_bytes,
            held_out_inputs=args.held_out_input,
            normal_exit=args.normal_exit,
            mutation_timeout=args.mutation_timeout,
            child_timeout=args.child_timeout,
            attempts=args.attempts,
            entrypoint=args.entrypoint,
            overwrite=args.overwrite,
        )
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"gpe-verification: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "format": record["format"],
        "verdict": record["verdict"],
        "verified": record["verified"],
        "coverage": record["coverage"],
        "concrete_status": record["concrete"]["status"],
        "mutation_status": record["mutation"]["status"],
        "output": str(args.output.resolve()),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
