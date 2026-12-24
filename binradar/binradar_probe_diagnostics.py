"""Diagnostic-only archive of the existing PROBE reference execution.

Nothing in this module selects or authenticates a fault reference. In particular,
terminal-looking output from a cancelled process is only an observed log record.
"""

import json
import os
import shutil
import tempfile
from dataclasses import asdict
from pathlib import Path

import sbsv

from . import binradar_verifier
from .binradar_feedback_capture import file_sha256

# Record the effective values of an explicit allowlist, not the inherited
# environment (which can contain credentials and is not a replay manifest).
_SETTINGS = (
    "BINRADAR_FORKSERVER_ENABLE", "BINRADAR_ENTRYPOINT",
    "BINRADAR_MEMCHECK_ENABLE", "BINRADAR_MEMCHECK_POLICY",
    "BINRADAR_OSPREY_ENABLE", "BINRADAR_SYMBOLIC_MUTATION_MODE",
    "BINRADAR_TRACE_FILE", "BINRADAR_TRACER_LOG_FILE", "BINRADAR_PROBE_FILE",
    "PLT_INFO_FILE", "E9_EXCLUDE_RANGES", "E9_RELOCATED_CALL_JUMPS",
    "E9_RELOCATED_INSTRUCTIONS", "E9_ORIGINAL_ENTRYPOINT",
    "BINRADAR_BROBS_PC", "BINRADAR_BROBS_COUNT", "BINRADAR_BROBS_CRC32", "BINRADAR_BROBS_SHA256",
    "QEMU_RAND_SEED", "QEMU_LD_PREFIX",
    "QEMU_CPU", "QEMU_SET_ENV", "QEMU_UNSET_ENV", "LD_PRELOAD",
    "LD_LIBRARY_PATH", "GLIBC_TUNABLES", "MALLOC_PERTURB_",
)


def _file_identity(path, cwd):
    if not path:
        return {"path": None, "sha256": None, "unavailable": "not configured"}
    path = os.path.abspath(os.path.join(cwd, path))
    try:
        return {"path": path, "sha256": file_sha256(path)}
    except OSError as exc:
        return {"path": path, "sha256": None, "unavailable": str(exc)}


def _terminal_kind(result):
    """Describe complete terminal rows, never infer completion from success."""
    try:
        if binradar_verifier.read_snapshot_finding_stop(result.stderr or ""):
            return "finding-stop"
    except ValueError:
        return "unknown"
    parser = sbsv.parser()
    parser.add_schema("[snapshot] [exit] [normal] [entrypoint-hit: int]")
    parser.add_schema(
        "[snapshot] [crash] [hit-count: int] [reason: str] [guest_pc: hex] "
        "[guest_cs_base: hex] [fault_addr: hex] [host_fault_addr: hex]")
    kind = "unknown"
    for line in (result.stderr or "").splitlines(keepends=True):
        # A killed writer may leave a partial last row. It is not a terminal.
        if not line.endswith("\n"):
            continue
        try:
            row = parser.parse_line_detached(line)
        except (ValueError, KeyError, TypeError):
            continue
        if row is None:
            continue
        if row.schema_name == "snapshot$crash":
            return ("signal" if result.exit_code < 0 or
                    "unhandled_target_signal" in row["reason"] else "crash")
        if row.schema_name == "snapshot$exit$normal":
            kind = "normal"
    return kind


_LOG_FILES = {
    "stdout": "probe-tracer.stdout.log",
    "stderr": "probe-tracer.stderr.log",
}
_RESULT_FILE = "probe-tracer-result.json"


class ProbeTraceDiagnostics:
    def __init__(self, run_dir, *, command, cwd, environment, testcase, timeout):
        self.root = Path(run_dir)
        self._staged_logs = {}
        self._retained = False
        # execute() resolves bare command names using the child's PATH.
        tracer = command[0]
        if os.path.dirname(tracer) == "":
            tracer = shutil.which(tracer, path=environment.get("PATH")) or tracer
        self.record = {
            "version": 1,
            "command": list(command),
            "cwd": os.path.abspath(cwd),
            "timeout_seconds": timeout,
            "elapsed_seconds": None,
            "exit_code": None,
            "success": None,
            "timed_out": None,
            "cancelled": None,
            "memcheck_policy_requested": environment["BINRADAR_MEMCHECK_POLICY"],
            "memcheck_policy_acknowledged": None,
            "entrypoint": environment.get("BINRADAR_ENTRYPOINT"),
            "terminal_kind": "unknown",
            "reference_admission_reason": "missing-or-unusable-terminal",
            "reference": None,
            "error": None,
            "files": {
                "executable": _file_identity(command[1], cwd),
                "poc": _file_identity(testcase, cwd),
                "tracer": _file_identity(tracer, cwd),
                "plt_metadata": _file_identity(environment.get("PLT_INFO_FILE"), cwd),
            },
            "settings": {key: environment.get(key) for key in _SETTINGS},
            "settings_scope": "explicit allowlist; inherited environment not fully recorded",
        }

    def retain_output(self, result):
        # These are the decoded strings returned by execute(), including its
        # post-timeout drain, not a claim of byte-for-byte subprocess capture.
        # Stage both logs; publish() installs them together with the result so a
        # failed retry can never pair new output with a previous result record.
        staged = {}
        try:
            for name in ("stdout", "stderr"):
                fd, temporary = tempfile.mkstemp(
                    prefix=f".probe-tracer-{name}-", dir=self.root)
                staged[name] = temporary
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    stream.write(getattr(result, name) or "")
                    stream.flush()
                    os.fsync(stream.fileno())
        except BaseException:
            for temporary in staged.values():
                os.unlink(temporary)
            raise
        # A retained-but-unpublished previous attempt is superseded here.
        for temporary in self._staged_logs.values():
            if os.path.lexists(temporary):
                os.unlink(temporary)
        self._staged_logs = staged
        self._retained = True
        self.record.update(
            exit_code=result.exit_code, success=result.success,
            timed_out=result.timed_out,
            cancelled=binradar_verifier.tracer_execution_cancelled(result.exit_code),
            terminal_kind=_terminal_kind(result))

    def publish(self, *, reason, reference=None, error=None):
        self.record.update(reference_admission_reason=reason,
                           reference=asdict(reference) if reference is not None else None,
                           error=str(error) if error is not None else None)
        # Match the existing capture/evidence fsync + replace publication rule.
        # Stage the record first so a failure leaves the previous archive intact;
        # then invalidate the previous result before any log is replaced, so the
        # only reachable end states are the old complete unit, no result, or the
        # new complete unit. A result record is never paired with foreign logs.
        result_path = self.root / _RESULT_FILE
        temporary = None
        try:
            fd, temporary = tempfile.mkstemp(prefix=".probe-tracer-result-", dir=self.root)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(self.record, stream, sort_keys=True, separators=(",", ":"))
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            if os.path.lexists(result_path):
                os.unlink(result_path)
            staged = self._staged_logs if self._retained else {}
            for name, filename in _LOG_FILES.items():
                target = self.root / filename
                if name in staged:
                    os.replace(staged[name], target)
                    del staged[name]
                elif os.path.lexists(target):
                    os.unlink(target)
            os.replace(temporary, result_path)
            temporary = None
        finally:
            # Unpublished staging is discarded; installed files were already
            # removed from this map. The result is replaced last, so no surviving
            # record can be paired with logs from another execution.
            for path in (temporary, *self._staged_logs.values()):
                if path is not None and os.path.lexists(path):
                    os.unlink(path)
            self._staged_logs = {}
            self._retained = False
