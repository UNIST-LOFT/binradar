"""Taosc feedback artifact export."""

import os
import re
import shutil
import tempfile
from pathlib import Path
from collections.abc import Callable
from dataclasses import dataclass

from .binradar_capture import read_capture_bytes
from . import binradar_baseline
from . import binradar_evidence
from . import binradar_verifier
from .binradar_feedback_export import write_classification
from .binradar_taosc_predicates import RUNTIME_MANIFEST_NAME, parse_cached_snapshots
from . import logger
import sbsv


@dataclass(frozen=True)
class FeedbackExportRequest:
    workdir: str
    run_dir: str
    original_binary: str
    poc_source: str
    run_prefix: str
    run_id: int
    save_progress: Callable[[str], None]
    candidate_ids: tuple[int, ...]
    poc_concrete_fault_addr: int | None = None
    poc_memcheck_policy: str | None = None


def _validate_feedback_identity(line: str):
    pairs = re.findall(r"\[([\w-]+) ([^\[\]]*)\]", line)
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate feedback identity fields")

    def reference(prefix: str):
        valid = fields[prefix + "fault-valid"]
        if valid not in ("true", "false"):
            raise ValueError("invalid feedback fault validity")
        source = fields[prefix + "fault-source"]
        if valid == "false" and source != "unavailable":
            raise ValueError("unavailable feedback fault carries source")
        row = {"version": 4 if exact else 3, "valid": valid == "true", "source": source,
               "address": int(fields[prefix + "fault-addr"], 16),
               "image": fields[prefix + "fault-image"],
               "image-offset": int(fields[prefix + "fault-image-offset"], 16)}
        if exact:
            row.update({"signal": int(fields[prefix + "fault-signal"]),
                        "callee-image": fields[prefix + "fault-callee-image"],
                        "callee-offset": int(fields[prefix + "fault-callee-offset"], 16)})
        return binradar_verifier.decode_snapshot_fault_reference(row)

    exact = fields.get("version") == "5"
    if not exact and any(name.endswith(("fault-signal", "fault-callee-image", "fault-callee-offset"))
                         for name in fields):
        raise ValueError("historical feedback cannot carry exact fault fields")
    try:
        observed = reference("")
        poc = reference("poc-")
        if (fields["outcome"] not in ("normal", "crash")
                or (fields["outcome"] == "crash" and observed is None)):
            raise ValueError("invalid feedback outcome/source pair")
        if fields["outcome"] == "normal" and observed is not None:
            raise ValueError("normal feedback outcome carries fault identity")
        expected = (fields["outcome"] == "crash" and observed is not None
                    and poc is not None and (observed.same_fault(poc) if exact
                                             else observed.identity_key == poc.identity_key))
        if fields["same-fault"] != str(expected).lower():
            raise ValueError("feedback same-fault claim disagrees with identity")
        if fields["version"] in ("4", "5"):
            for prefix, ref in (("", observed), ("poc-", poc)):
                expected_stop = ref is not None and ref.source in (
                    "provenance-access", "syscall-request")
                if fields[prefix + "finding-stopped"] != str(expected_stop).lower():
                    raise ValueError("feedback finding-stop disagrees with fault source")
        elif "finding-stopped" in fields or "poc-finding-stopped" in fields:
            raise ValueError("historical feedback cannot carry finding-stop flags")
    except (KeyError, TypeError) as exc:
        raise ValueError("missing feedback fault identity fields") from exc
    return observed, poc


_PAIR_NAME = re.compile(r"iteration-([0-9]{8,10})-patch-([0-9]{8,10})\.(brch(?:\.zlib)?|sbsv)\Z")
_FEEDBACK_SCHEMA = (
    "[binradar-feedback] [version: int] [iteration: int] [patch: int] "
    "[snapshot-file: str] [snapshot-count: int] [branches: str] "
    "[outcome: str] [fault-addr: hex] [fault-valid: bool] [fault-source: str] "
    "[poc-fault-addr: hex] [poc-fault-valid: bool] [poc-fault-source: str] "
    "[same-fault: bool] [result: str] [mutation-writes: int] "
    "[fault-image: str] [fault-image-offset: hex] "
    "[poc-fault-image: str] [poc-fault-image-offset: hex]")
_FEEDBACK_SCHEMA_V4 = (_FEEDBACK_SCHEMA
                       + " [finding-stopped: bool] [poc-finding-stopped: bool]")
_FEEDBACK_SCHEMA_V5 = (_FEEDBACK_SCHEMA_V4
                       + " [fault-signal: int] [poc-fault-signal: int]"
                       + " [fault-callee-image: str] [fault-callee-offset: hex]"
                       + " [poc-fault-callee-image: str] [poc-fault-callee-offset: hex]")
FEEDBACK_SCHEMAS = {3: _FEEDBACK_SCHEMA, 4: _FEEDBACK_SCHEMA_V4, 5: _FEEDBACK_SCHEMA_V5}
_MUTATION_SCHEMA = (
    "[binradar-mutation] [index: int] [kind: str] [addr: hex] "
    "[size: int] [value: str] [target-extent: int]")


def _validate_mutation_pair(reference, pair, iteration, group, parser, binding, *,
                            poc_finding_stopped, sidecar_version, write_hash=None):
    snapshot_path, sidecar_path = pair
    with open(sidecar_path, "rb") as sidecar:
        line = sidecar.readline().decode("utf-8")
        header = parser.parse_line_detached(line)
        if not line.endswith("\n") or header is None or header.get_name() != "binradar-feedback":
            raise ValueError(f"Invalid mutation feedback header: {sidecar_path}")
        observed, poc = _validate_feedback_identity(line)
        if (header["iteration"] != iteration or header["patch"] != group.representative
                or header["snapshot-file"] != os.path.basename(snapshot_path)):
            raise ValueError(f"Mutation feedback pair identity mismatch: {sidecar_path}")
        expected_poc = reference if reference is not None and reference.valid else None
        if ((poc is None) != (expected_poc is None)
                or (poc is not None and poc.exact_fault_key != expected_poc.exact_fault_key)):
            raise ValueError(f"Mutation feedback POC reference mismatch: {sidecar_path}")
        if header["version"] != sidecar_version:
            raise ValueError(f"Mutation feedback requires sidecar version {sidecar_version}: {sidecar_path}")
        if header["version"] >= 4 and (
                header["finding-stopped"] != group.finding_stopped
                or header["poc-finding-stopped"] != poc_finding_stopped):
            raise ValueError(f"Mutation feedback finding-stop mismatch: {sidecar_path}")
        expected_result = ("benign" if header["outcome"] == "normal" else
                           "malicious" if header["same-fault"] else "ignored")
        if (header["outcome"] != group.outcome or header["result"] != expected_result
                or (observed.source if observed is not None else None) != group.source
                or header["fault-addr"] != group.fault_addr
                or (observed.image_id if observed is not None else None) != group.image_id
                or (observed.image_offset if observed is not None else None) != group.image_offset
                or (observed.signal if observed else 0) != group.fault_signal
                or (observed.callee_image_id if observed else None) != group.callee_image_id
                or (observed.callee_image_offset if observed else None) != group.callee_image_offset):
            raise ValueError(f"Mutation feedback disagrees with committed outcome: {sidecar_path}")
        writes = 0
        for raw_line in sidecar:
            if write_hash is not None:
                write_hash.update(raw_line)
            line = raw_line.decode("utf-8")
            row = parser.parse_line_detached(line)
            if (not line.endswith("\n") or row is None or row.get_name() != "binradar-mutation"
                    or row["index"] != writes or row["size"] <= 0
                    or row["kind"] not in ("bytes", "pointer-null", "pointer-oob", "pointer-fresh")
                    or (row["kind"] == "pointer-fresh" and row["value"] != "dynamic")
                    or (row["kind"] != "pointer-fresh"
                        and re.fullmatch(r"[0-9a-f]{%d}" % (2 * row["size"]), row["value"]) is None)):
                raise ValueError(f"Invalid or incomplete mutation writes: {sidecar_path}")
            writes += 1
        if writes != header["mutation-writes"]:
            raise ValueError(f"Incomplete mutation writes: {sidecar_path}")
    capture = read_capture_bytes(Path(snapshot_path))
    snapshots, error = parse_cached_snapshots(
        capture, expected_observation_count=binding["count"],
        expected_observation_plan_crc32=binding["plan_crc32"])
    # The sidecar writes `none` both when the representative recorded a null
    # vector and when it recorded an empty one; the committed frame keeps
    # that distinction, so compare the three sources with `none` ≡ empty.
    branches = [] if header["branches"] == "none" else [
        int(value) for value in header["branches"].split(",")]
    committed = [] if group.branches is None else group.branches
    if (error is not None or header["snapshot-count"] != len(snapshots)
            or branches != committed or len(branches) != len(snapshots)
            or any(snapshot.patch_id != group.representative or snapshot.branch != branch
                   for snapshot, branch in zip(snapshots, branches))):
        raise ValueError(f"Invalid or inconsistent BRCH pair {snapshot_path}: {error or 'vector/count/id mismatch'}")
    return dict(header.data), capture, snapshots


@dataclass(frozen=True, slots=True)
class _MutationPair:
    paths: tuple[str, str]
    parser: sbsv.parser
    binding: dict
    poc_finding_stopped: bool
    sidecar_version: int

    def read(self, reference, iteration, group, *, write_hash=None):
        return _validate_mutation_pair(reference, self.paths, iteration, group,
                                       self.parser, self.binding,
                                       poc_finding_stopped=self.poc_finding_stopped,
                                       sidecar_version=self.sidecar_version, write_hash=write_hash)


def _validated_mutations(request: FeedbackExportRequest, reference, *, evidence_path=None, frames=None):
    """Dataset import consumes the authenticated source pair and its states together."""
    for pair, frame, group in _matched_mutations(request, reference, evidence_path=evidence_path, frames=frames):
        yield (pair.paths, frame, group, *pair.read(reference, frame.iteration, group))


def _matched_mutations(request: FeedbackExportRequest, reference, *, evidence_path=None, frames=None,
                       destination: Path | None = None):
    """Match filenames to committed representatives; the consumer must validate the pair.

    Export stages private copies first so the bytes checked are the bytes published.

    A split rename or truncated final evidence frame is an interruption remnant,
    not a published pair. Never recover it by recursively reading staging.
    """
    required_evidence_version, required_sidecar_version = binradar_evidence.MUTATION_VERSIONS.get(
        request.poc_memcheck_policy, (None, None))
    if evidence_path is None:
        evidence_path = os.path.join(request.run_dir, "binradar.br")
    if required_evidence_version is not None and os.path.isfile(evidence_path) and binradar_evidence.evidence_version(
            evidence_path, binradar_evidence.EvidenceKind.BINRADAR) != required_evidence_version:
        raise ValueError(f"Mutation feedback requires canonical BINRADAR v{required_evidence_version} evidence; use a fresh run")
    directory = os.path.join(request.run_dir, "binradar-feedback")
    if not os.path.isdir(directory):
        return
    if required_evidence_version is None:
        raise ValueError("Mutation feedback requires a source-bearing memcheck policy; use a fresh run")
    version_parser = sbsv.parser()
    version_parser.add_schema("[binradar-feedback] [version: int]")
    names = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            if not entry.is_file(follow_symlinks=False):
                logger.warning(f"[FEEDBACK] Excluding unpublished/non-file entry: {entry.path}")
                continue
            if entry.name.endswith(".sbsv"):
                with open(entry.path, "r", encoding="utf-8") as sidecar:
                    header = version_parser.parse_line_detached(sidecar.readline())
                if header is None or header["version"] != required_sidecar_version:
                    raise ValueError(
                        f"Mutation feedback requires sidecar version {required_sidecar_version}; "
                        "use a fresh run rather than reclassifying archived pairs: " + entry.path)
            match = _PAIR_NAME.fullmatch(entry.name)
            if match is None:
                raise ValueError(f"Unrecognized mutation feedback file: {entry.path}")
            iteration, patch = int(match[1]), int(match[2])
            canonical = f"iteration-{iteration:08d}-patch-{patch:08d}.{match[3]}"
            if iteration <= 1 or max(iteration, patch) > 0xffffffff or entry.name != canonical:
                raise ValueError(f"Invalid mutation feedback file identity: {entry.path}")
            names.add(entry.name)
    candidates = {}
    for name in sorted(names):
        stem = name.split(".", 1)[0]
        if not name.endswith(".sbsv"):
            if stem + ".sbsv" not in names:
                logger.warning(f"[FEEDBACK] Skipping interrupted split pair: {directory}/{name}")
            continue
        peers = [stem + suffix for suffix in (".brch", ".brch.zlib")
                 if stem + suffix in names]
        if not peers:
            logger.warning(f"[FEEDBACK] Skipping interrupted split pair: {directory}/{name}")
            continue
        if len(peers) != 1:
            raise ValueError(f"Ambiguous mutation feedback pair: {directory}/{name}")
        peer = peers[0]
        match = _PAIR_NAME.fullmatch(name)
        assert match is not None
        candidates[int(match[1]), int(match[2])] = (
            os.path.join(directory, peer), os.path.join(directory, name))
    if not candidates:
        return
    parser = sbsv.parser()
    parser.add_schema(FEEDBACK_SCHEMAS[required_sidecar_version])
    parser.add_schema(_MUTATION_SCHEMA)
    from .observation_plan import load_observation_binding
    from .binradar_taosc_predicates import load_runtime_observation
    binding = load_observation_binding(Path(request.workdir))
    if binding != load_runtime_observation(Path(request.workdir) / RUNTIME_MANIFEST_NAME):
        raise ValueError("mutation feedback observation plan binding mismatch")
    strict_audit = os.environ.get("BINRADAR_REPLAY_STRICT_AUDIT") == "1"
    if frames is None:
        frames = binradar_evidence.read_binradar(evidence_path)
    poc_finding_stopped = None
    for frame in frames:
        if frame.iteration == 1:
            if binradar_baseline.reference_from_baseline(frame) != reference:
                raise ValueError("Mutation feedback reference disagrees with immutable baseline")
            poc_finding_stopped = frame.groups[0].finding_stopped
        if poc_finding_stopped is None:
            raise ValueError("Mutation feedback requires committed immutable baseline first")
        for group in frame.groups:
            pair = candidates.pop((frame.iteration, group.representative), None)
            if pair is not None and not (strict_audit and frame.external_unsupported):
                if destination is not None:
                    snapshot, sidecar = pair
                    pair = (shutil.copyfile(snapshot, str(destination / os.path.basename(snapshot))),
                            shutil.copyfile(sidecar, str(destination / os.path.basename(sidecar))))
                yield _MutationPair(pair, parser, binding, poc_finding_stopped, required_sidecar_version), frame, group
    for pair in candidates.values():
        logger.warning(f"[FEEDBACK] Skipping pair without a committed representative: {pair[1]}")


def export_feedback(request: FeedbackExportRequest) -> None:
    """Export baseline minimizer and cached-mutation feedback for Taosc."""
    minimizer_result_file = os.path.join(request.run_dir, "minimizer.sbsv")
    if not os.path.exists(minimizer_result_file):
        raise FileNotFoundError(
            f"Minimizer result file not found: {minimizer_result_file}")

    reference = binradar_baseline.read_mutation_reference(
        os.path.join(request.run_dir, "binradar.br"))

    request.save_progress(
        f"[feedback] [start] [prefix {request.run_prefix}] "
        f"[id {request.run_id}]")

    feedback_dir = os.path.join(request.run_dir, "feedback")
    # Only the final directory is consumable. Interruption during copying can
    # leave a hidden staging directory, never a split pair under feedback/.
    with tempfile.TemporaryDirectory(prefix=".feedback-", dir=request.run_dir) as staging:
        staged_bundle = os.path.join(staging, "bundle")
        _write_feedback_bundle(request, staged_bundle, reference)
        if os.path.exists(feedback_dir):
            shutil.rmtree(feedback_dir)
        os.replace(staged_bundle, feedback_dir)
    request.save_progress(
        f"[feedback] [done] [prefix {request.run_prefix}] "
        f"[id {request.run_id}]")


def _write_feedback_bundle(request: FeedbackExportRequest, feedback_dir: str,
                           reference: binradar_verifier.TracerFaultReference | None) -> None:
    os.makedirs(feedback_dir)
    destination = Path(feedback_dir) / "binradar"
    if os.path.isdir(os.path.join(request.run_dir, "binradar-feedback")):
        destination.mkdir()
    mutation_pairs = {
        (frame.iteration, group.representative): pair
        for pair, frame, group in _matched_mutations(request, reference, destination=destination)
    }
    shutil.copyfile(
        os.path.join(request.workdir, "binradar.env"),
        os.path.join(feedback_dir, "binradar.env"))
    shutil.copyfile(
        request.original_binary,
        os.path.join(feedback_dir, os.path.basename(request.original_binary)))

    poc_relative = os.path.relpath(request.poc_source, request.workdir)
    if (poc_relative == os.pardir
            or poc_relative.startswith(os.pardir + os.sep)):
        poc_relative = os.path.join(
            "poc", os.path.basename(request.poc_source))
    poc_destination = os.path.join(feedback_dir, poc_relative)
    os.makedirs(os.path.dirname(poc_destination), exist_ok=True)
    shutil.copyfile(request.poc_source, poc_destination)

    manifest = os.path.join(request.workdir, RUNTIME_MANIFEST_NAME)
    if os.path.exists(manifest):
        shutil.copyfile(manifest, os.path.join(feedback_dir, RUNTIME_MANIFEST_NAME))

    concrete_dir = os.path.join(feedback_dir, "concrete")
    benign_dir = os.path.join(concrete_dir, "benign")
    malicious_dir = os.path.join(concrete_dir, "malicious")
    os.makedirs(benign_dir, exist_ok=True)
    os.makedirs(malicious_dir, exist_ok=True)
    with open(os.path.join(concrete_dir, "oracle.sbsv"), "w", encoding="utf-8") as oracle:
        concrete_reference = request.poc_concrete_fault_addr
        oracle.write(
            f"[concrete-feedback] [version 1] [oracle {binradar_verifier.CONCRETE_ORACLE}] "
            f"[poc-fault-valid {'true' if concrete_reference is not None else 'false'}] "
            f"[poc-fault-addr {concrete_reference if concrete_reference is not None else 0:x}]\n")

    write_classification(request, feedback_dir, mutation_pairs, reference)
