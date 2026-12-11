"""Host-owned stages using only the installed upstream Taosc implementation.

A successful stage is build/preparation evidence, never a repair verdict. In
particular, guard status 1 is usable only with complete outputs and independent
host observations proving rejection; it is not permission to fall back by itself.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time

from binradar.binradar_taosc_predicates import ALLOCATOR_KINDS, parse_allocator_trace

from .process_supervisor import RunnerTimeout, Supervisor


class TaoscError(ValueError):
    """Upstream stage could not supply complete, authenticated artifacts."""


_SINGLE = frozenset(f"Single CWE-{cwe}" for cwe in (617, 369, 823, 805))
_ERM = frozenset(("ERM generic", "ERM CWE-805"))
_DIAGNOSTIC_LIMIT = 65536
_METADATA_LIMIT = 1024 * 1024

# Positional arguments carry all host values. No target arguments, addresses or
# paths are interpolated into shell source, and no upstream functions are copied.
_BIND = r'''
set -euo pipefail
. "$1"
timeout=$2
wd=$3
bin="$wd/$4"
binary="$bin.orig"
args="$(sed 's/[^ ]\+ //' "$wd/args")"
patch_loc="0x$(< "$wd/patch-location")"
'''
_REFRESH = _BIND + r'''
exploit="$wd/input/poc/$(< "$wd/poc")"
test -f "$exploit"
save_exit_code_qasan "$exploit" "$binary" $args > "$wd/trace/qasan.log"
printf '%s\n' "$exit_code" > "$5/exit-code"
trace_crash_qasan "$binary" < "$wd/trace/qasan.log" > "$5/crash.log"
'''
_ALLOCATOR = _BIND + r'''
. "$5"
trace_alloc
'''
_STACK = _BIND + '\nmeasure_stack_size\n'


def _record(path: Path, *, limit: int | None = None, executable: bool = False,
            allow_empty: bool = False) -> dict:
    """Hash a stable regular file without following a replaced leaf symlink."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or (before.st_size == 0 and not allow_empty):
                raise TaoscError(f"required nonempty regular file: {path.name}")
            if executable and not before.st_mode & 0o111:
                raise TaoscError(f"required executable file: {path.name}")
            if limit is not None and before.st_size > limit:
                raise TaoscError(f"oversized stage file: {path.name}")
            digest = hashlib.sha256()
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
        current = path.lstat()
        fields = lambda item: (item.st_dev, item.st_ino, item.st_size,
                               item.st_mtime_ns, item.st_ctime_ns, item.st_mode)
        if fields(before) != fields(after) or fields(before) != fields(current):
            raise TaoscError(f"stage file changed while reading: {path.name}")
        return {"sha256": digest.hexdigest(), "bytes": before.st_size}
    except OSError as error:
        raise TaoscError(f"required regular stage file {path.name}: {error}") from error


def _text(path: Path) -> str:
    expected = _record(path, limit=_METADATA_LIMIT)
    try:
        value = path.read_text()
    except (OSError, UnicodeError) as error:
        raise TaoscError(f"invalid stage text {path.name}: {error}") from error
    if _record(path, limit=_METADATA_LIMIT) != expected:
        raise TaoscError(f"stage text changed while reading: {path.name}")
    return value.strip()


def _e9_json(text: str) -> str:
    """Remove E9's container trailing commas, never punctuation in strings."""
    parts = []
    start = 0
    quoted = escaped = False
    for index, character in enumerate(text):
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
        elif character == '"':
            quoted = True
        elif character == ",":
            following = index + 1
            while following < len(text) and text[following] in " \t\r\n":
                following += 1
            preceding = index - 1
            while preceding >= 0 and text[preceding] in " \t\r\n":
                preceding -= 1
            # An empty container with a comma is corrupt, not a trailing comma.
            if (following < len(text) and text[following] in "]}"
                    and preceding >= 0 and text[preceding] not in "[{,:"):
                parts.append(text[start:index])
                start = index + 1
    if not parts:
        return text
    parts.append(text[start:])
    return "".join(parts)


def _validate_e9_metadata(path: Path) -> None:
    """Require a complete E9Tool command stream, not merely a JSON prefix.

    E9Tool's sendMessageFooter emits sequential IDs; binary starts the stream
    and emit terminates it. The BinRadar regex reader extracts selected fields
    but intentionally ignores other text, so it cannot validate this boundary.
    This is structural build evidence, not proof of binary/metadata equivalence
    or of the selected repair's behavior.
    """
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate E9 field: {key}")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError(f"invalid E9 number: {value}")

    def number(value):
        if type(value) is int:
            return value
        if isinstance(value, str) and re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", value):
            return int(value, 16 if value.startswith("0x") else 10)
        raise ValueError("invalid E9 numeric field")

    text = _e9_json(path.read_text(encoding="utf-8"))
    decoder = json.JSONDecoder(object_pairs_hook=object_pairs, parse_constant=invalid_constant)
    required = {"binary": ("filename", "mode"), "options": ("argv",),
                "reserve": ("address",), "trampoline": ("name", "template"),
                "instruction": ("address", "length", "offset"),
                "patch": ("trampoline", "offset"), "emit": ("filename", "format")}
    offset = count = 0
    instructions = set()
    patched = emitted = False
    while offset < len(text):
        if text[offset] in " \t\r\n":
            offset += 1
            continue
        message, offset = decoder.raw_decode(text, offset)
        if (not isinstance(message, dict)
                or set(message) != {"jsonrpc", "method", "params", "id"}
                or message["jsonrpc"] != "2.0"
                or type(message["id"]) is not int or message["id"] != count):
            raise ValueError("invalid E9 command envelope or sequence")
        method, params = message["method"], message["params"]
        if (not isinstance(method, str) or method not in required
                or not isinstance(params, dict) or not all(key in params for key in required[method])):
            raise ValueError("invalid E9 method or parameters")
        if emitted or (method == "binary") != (count == 0):
            raise ValueError("E9 stream must start with binary and end with emit")
        if method in {"binary", "emit"}:
            if not isinstance(params["filename"], str) or not params["filename"]:
                raise ValueError("missing E9 binary filename")
            if method == "binary" and params["mode"] not in {"elf.exe", "elf.dso", "pe.exe", "pe.dll"}:
                raise ValueError("invalid E9 binary mode")
        if method in {"instruction", "patch"}:
            instruction_offset = number(params["offset"])
            if instruction_offset < 0:
                raise ValueError("invalid E9 instruction offset")
            if method == "instruction":
                if not 0 <= number(params["address"]) < 2**64:
                    raise ValueError("invalid E9 instruction address")
                if type(params["length"]) is not int or not 1 <= params["length"] <= 15:
                    raise ValueError("invalid E9 instruction length")
                instructions.add(instruction_offset)
            else:
                if instruction_offset not in instructions:
                    raise ValueError("E9 patch lacks a preceding instruction")
                if not isinstance(params["trampoline"], (str, list)) or not params["trampoline"]:
                    raise ValueError("missing E9 patch trampoline")
                if "metadata" in params and not isinstance(params["metadata"], dict):
                    raise ValueError("invalid E9 patch metadata")
                patched = True
        if method == "emit":
            if params["format"] != "binary" or not patched:
                raise ValueError("E9 stream has no patched binary emission")
            emitted = True
        count += 1
    if not emitted:
        raise ValueError("incomplete E9 stream: missing final emit")


def _address(value: str, *, zero: bool = False) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", value):
        raise TaoscError("invalid stage address")
    number = int(value, 16)
    if number >= 2**64 or (number == 0 and not zero):
        raise TaoscError("stage address out of range")
    return f"0x{number:x}"


def _crash_frames(path: Path) -> list[tuple[int, str]]:
    """Normalize upstream's subject-only fault/return PCs, retaining frame gaps."""
    frames = []
    for line in _text(path).splitlines():
        match = re.fullmatch(r"#([0-9]+) (0x[0-9a-fA-F]+)", line)
        if match is None:
            raise TaoscError(f"invalid upstream crash frames: {path.name}")
        try:
            index = int(match[1])
        except ValueError as error:
            raise TaoscError(f"invalid upstream crash frame index: {path.name}") from error
        if frames and index <= frames[-1][0]:
            raise TaoscError(f"unordered upstream crash frames: {path.name}")
        frames.append((index, _address(match[2])))
    if not frames:
        raise TaoscError(f"missing upstream crash frames: {path.name}")
    return frames


def _installation(environment: dict) -> tuple[Path, Path, Path]:
    selected = environment.get("TAOSC_GUARD", os.environ.get("TAOSC_GUARD", "taosc-guard"))
    found = shutil.which(selected, path=environment.get("PATH", os.defpath))
    if found is None:
        raise TaoscError("installed taosc-guard is unavailable")
    guard = Path(found).resolve(strict=True)
    if guard.parent.name != "bin":
        raise TaoscError("taosc-guard must belong to an installed bin/ prefix")
    helpers = guard.parent.parent / "libexec/taosc/helpers"
    allocator = helpers.parent / "cwe805/helpers"
    _record(guard, executable=True)
    _record(helpers)
    return guard, helpers, allocator


def stage(workdir: Path, format_text: str, location: str, destination: str,
          timeout: float, environment: dict) -> dict:
    """Complete one private upstream-init site/action, under one wall deadline.

    Single invokes unchanged ``taosc-guard TIMEOUT WORKDIR``. ERM never invokes
    guard (which would synthesize); it calls installed stack/allocator helpers.
    The caller owns corpus filtering, independent observations and acceptance.
    """
    if format_text not in _SINGLE | _ERM:
        raise TaoscError(f"unsupported upstream stage format: {format_text}")
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise TaoscError("stage timeout must be finite and positive")
    deadline = time.monotonic() + timeout
    workdir = Path(workdir).resolve(strict=True)
    location, destination = _address(location), _address(destination, zero=True)
    invocation = _text(workdir / "args")
    binary, separator, _ = invocation.partition(" ")
    if not separator or binary in (".", "..") or not binary or "/" in binary:
        raise TaoscError("invalid upstream args binary/invocation")
    original_path = workdir / f"{binary}.orig"
    original = _record(original_path, executable=True)
    guard, helpers, allocator_helpers = _installation(environment)
    cwe805 = format_text.endswith("CWE-805")
    if cwe805:
        _record(allocator_helpers)
    # Stages are single-use. Existing outputs cannot turn an upstream failure
    # into apparently complete build/preparation evidence.
    fresh = [workdir / f"{binary}.{suffix}"
             for suffix in ("patched", "brpatched", "brpatched.json")]
    fresh.append(workdir / "stack-size")
    if cwe805:
        fresh.extend(workdir / "trace" / f"{kind}.{suffix}"
                     for kind in ALLOCATOR_KINDS for suffix in ("calls", "returns"))
    if any(path.exists() or path.is_symlink() for path in fresh):
        raise TaoscError("stage requires fresh output artifacts")
    for name, text in (("patch-format", format_text), ("patch-location", location[2:]),
                       ("destinations", destination[2:]), ("patch-destination", destination[2:])):
        path = workdir / name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise TaoscError(f"required regular stage selection: {name}")
        path.write_text(text + "\n")

    artifacts = {}
    with tempfile.TemporaryDirectory(prefix=".upstream-stage-", dir=workdir) as temporary:
        temporary = Path(temporary)
        child_environment = dict(environment)
        # Dyninst otherwise creates a host-sized OpenMP team for every stage.
        if not child_environment.get("OMP_NUM_THREADS"):
            child_environment["OMP_NUM_THREADS"] = "8"
        # Shell startup hooks/ambient exported functions must not redefine the
        # installed upstream helpers.
        for key in tuple(child_environment):
            if key in {"BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS"} or key.startswith("BASH_FUNC_"):
                child_environment.pop(key)
        child_environment.update(HOME=str(temporary), TMPDIR=str(temporary), LC_ALL="C")
        bash = shutil.which("bash", path=child_environment.get("PATH", os.defpath))
        if bash is None:
            raise TaoscError("Bash is required by upstream Taosc helpers")
        stdout, stderr = temporary / "stdout", temporary / "stderr"

        def diagnostic() -> str:
            parts = []
            for path in (stderr, stdout):
                if path.exists():
                    with path.open("rb") as stream:
                        stream.seek(max(0, path.stat().st_size - _DIAGNOSTIC_LIMIT))
                        parts.append(stream.read(_DIAGNOSTIC_LIMIT).decode("utf-8", errors="replace"))
            return "\n".join(parts)[-_DIAGNOSTIC_LIMIT:].strip()

        with Supervisor(min(1, timeout)) as supervisor:
            def run(command: list[str], accepted: tuple[int, ...] = (0,)) -> int:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TaoscError("upstream Taosc stage exceeded its timeout")

                def bounded_diagnostics():
                    if any(path.exists() and path.stat().st_size > _DIAGNOSTIC_LIMIT
                           for path in (stdout, stderr)):
                        raise TaoscError("upstream Taosc diagnostic output exceeded 64 KiB")

                try:
                    job = supervisor.start(command, cwd=workdir, env=child_environment,
                                           stdout=stdout, stderr=stderr, name="upstream-taosc-stage")
                    status = supervisor.wait(job, timeout=max(0.001, deadline - time.monotonic()),
                                             tick=bounded_diagnostics)
                    bounded_diagnostics()
                except RunnerTimeout as error:
                    raise TaoscError("upstream Taosc stage exceeded its timeout") from error
                except (OSError, RuntimeError) as error:
                    raise TaoscError(f"upstream Taosc stage could not complete: {error}") from error
                if status not in accepted:
                    raise TaoscError(f"upstream Taosc stage failed ({status}): {diagnostic()}")
                return status

            def shell(source: str, *extra: str) -> int:
                return run([bash, "--noprofile", "--norc", "-c", source, "taosc-stage",
                            str(helpers), str(timeout), str(workdir), binary, *extra])

            if cwe805:
                fault_path = workdir / "trace/crash.address"
                fault_record = _record(fault_path, limit=_METADATA_LIMIT,
                                       allow_empty=format_text == "ERM CWE-805")
                recorded_fault = _address(_text(fault_path)) if fault_record["bytes"] else None
                recorded_frames = None
                if recorded_fault is None:
                    recorded_frames = _crash_frames(workdir / "trace/crash.log")
                    calls = [_address(line) for line in
                             _text(workdir / "trace/crash.calls").splitlines()]
                    if recorded_frames[0][0] == 0 or location not in calls:
                        raise TaoscError("indirect CWE-805 stage requires recorded caller/site evidence")
                if _text(workdir / "weakness") != "CWE-805":
                    raise TaoscError("CWE-805 stage requires upstream CWE-805 crash evidence")
                # Init's QASAN log names the external source. The upstream
                # allocator helper greps $binary, now the frozen private .orig.
                # Replay through upstream QASAN rather than relabeling that log.
                shell(_REFRESH, str(temporary))
                code = _text(temporary / "exit-code")
                frames = _crash_frames(temporary / "crash.log")
                # Library faults have no subject frame #0. Equal ordered return
                # PCs on the same frozen original retain init's caller/site binding.
                same_crash = (frames[0] == (0, recorded_fault) if recorded_fault is not None
                              else frames == recorded_frames)
                if code != "139" or not same_crash:
                    raise TaoscError("refreshed CWE-805 PoC signal/fault disagrees with recorded crash")
                if "SUMMARY: QEMU-AddressSanitizer: heap-buffer-overflow" not in _text(workdir / "trace/qasan.log"):
                    raise TaoscError("refreshed CWE-805 PoC lacks heap-buffer-overflow evidence")
                artifacts["trace/qasan.log"] = _record(workdir / "trace/qasan.log", limit=_METADATA_LIMIT)

            guard_status = None
            if format_text in _SINGLE:
                guard_status = run([str(guard), str(timeout), str(workdir)], (0, 1))
                try:
                    for suffix in ("patched", "brpatched", "brpatched.json"):
                        name = f"{binary}.{suffix}"
                        artifacts[name] = _record(workdir / name, executable=suffix != "brpatched.json")
                except TaoscError as error:
                    raise TaoscError(f"upstream Taosc guard incomplete outputs (status {guard_status}): "
                                     f"{error}; {diagnostic()}") from error
                try:
                    _validate_e9_metadata(workdir / f"{binary}.brpatched.json")
                except (OSError, ValueError, TypeError, RecursionError) as error:
                    raise TaoscError(f"upstream Taosc emitted invalid E9 JSON stream: {error}") from error
            else:
                if cwe805:
                    shell(_ALLOCATOR, str(allocator_helpers))
                shell(_STACK)
                stack = _text(workdir / "stack-size")
                if not re.fullmatch(r"[0-9]{1,7}", stack) or int(stack) > 1048576:
                    raise TaoscError("upstream stack-size must be decimal 0..1048576")
                artifacts["stack-size"] = _record(workdir / "stack-size", limit=_METADATA_LIMIT)

            if cwe805:
                allocator_records = {}
                for kind in ALLOCATOR_KINDS:
                    for suffix in ("calls", "returns"):
                        name = f"trace/{kind}.{suffix}"
                        path = workdir / name
                        if path.exists() or path.is_symlink():
                            allocator_records[name] = _record(path, limit=_METADATA_LIMIT)
                try:
                    trace = parse_allocator_trace(workdir / "trace")
                except (OSError, ValueError) as error:
                    raise TaoscError(f"invalid upstream allocator trace: {error}") from error
                if trace is None:
                    raise TaoscError("upstream CWE-805 requires a complete allocator trace")
                for suffix in ("calls", "returns"):
                    name = f"trace/{trace.kind}.{suffix}"
                    record = _record(workdir / name, limit=_METADATA_LIMIT)
                    if record != allocator_records.get(name):
                        raise TaoscError(f"allocator trace changed while parsing: {name}")
                    artifacts[name] = record

        if _record(original_path, executable=True) != original:
            raise TaoscError("upstream stage changed the frozen original")
        for name, record in artifacts.items():
            if _record(workdir / name) != record:
                raise TaoscError(f"upstream stage artifact changed: {name}")
        if (_text(workdir / "patch-format") != format_text
                or _address(_text(workdir / "patch-location")) != location
                or _address(_text(workdir / "destinations"), zero=True) != destination
                or _address(_text(workdir / "patch-destination"), zero=True) != destination):
            raise TaoscError("upstream stage changed selected format/site/action")
    result = {"kind": "upstream-taosc-stage", "status": "built" if format_text in _SINGLE else "prepared",
              "verified": False, "binary": binary, "patch_format": format_text,
              "patch_location": location, "patch_destination": destination,
              "original_sha256": original["sha256"], "artifacts": artifacts}
    if guard_status is not None:
        result["guard_status"] = guard_status
    return result
