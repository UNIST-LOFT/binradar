#!/usr/bin/env python3
import argparse
from bisect import bisect_right
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from functools import lru_cache
import enum
import hashlib
from itertools import chain
import json
import multiprocessing
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from . import paths
from . import binradar_taosc_predicates
from . import binradar_utils, qasan_execution
from .observation_plan import (
    cwe805_instrumentation,
    cwe805_optional_indirect_returns,
    load_observation_binding,
    observation_instrumentation,
    prepare_observation_plan,
    publish_artifact_observations,
)
from .binradar_config import (
    resolve_brcache_max_capture_bytes,
    resolve_concrete_input_schedule,
    resolve_replay_no_observation_limit,
    validate_original_baseline,
)
from . import binradar_verifier
from .binradar_taosc_predicates import (
    AllocatorTrace,
    CACHED_SNAPSHOT_MAX_STACK_SIZE,
    CWE805PointerPredicate,
    CWE805SizePredicate,
    CWE805_branch_taken,
    InstrumentationSpec,
    PredicateFamily,
    PredicateRecord,
    RUNTIME_MANIFEST_NAME,
    RegisterCell,
    StackCell,
    _emit_brpatches_inc,
    build_instrumentation_spec,
    load_setup_predicates,
    e9tool_command,
    load_predicates,
    parse_CWE805_predicate,
    parse_allocator_trace,
    predicate_stack_bytes,
    predicate_to_branch_patch_str,
    read_patch_format,
    tokenize_generic,
    write_filter,
    write_runtime_predicates,
)

"""Build BinRadar artifacts and filter candidates against the POC.

`setup` first builds `.brpatched` and, for multi-candidate ERM workdirs,
`.brcached` with every Taosc predicate.  It probes the original binary to
establish the POC fault, runs the behavioral filter through `.brcached`
(with `.brpatched` fallback when no cache exists or a cached observation is
unusable), writes `filter.sbsv`, then compacts the manifest and rebuilds
only a changed static table. The verification pipeline therefore starts with only
POC-surviving candidates and has no separate FILTER phase.

Usage:
  uv run binradar-setup.py setup -w <workdir>

The compiled `.brpatched` table contains at most the top 30 setup-filter
survivors.  `brpatches.sbsv` and `.brcached` cover every survivor so
`--target-patches all` remains loadable and auditable.
"""


PAGE_SIZE = 0x1000


_NATIVE_METADATA = ContextVar('binradar_native_metadata', default=None)
_ORIGINAL_IMAGE = None


def _original_image(path: Path) -> bytes:
    """Reuse one small native original across destination builds, by version."""
    from .native_exec import file_version
    global _ORIGINAL_IMAGE
    key = (path.absolute(), file_version(path.stat()))
    cached = _ORIGINAL_IMAGE
    if cached is not None and cached[0] == key:
        return cached[1]
    data = _native_image(path)
    if len(data) <= 32 * 1024 * 1024:
        _ORIGINAL_IMAGE = key, data
    return data


@contextmanager
def _native_metadata_work():
    current = _NATIVE_METADATA.get()
    token = _NATIVE_METADATA.set({}) if current is None else None
    try:
        yield
    finally:
        if token is not None:
            _NATIVE_METADATA.reset(token)


def _native_image(path: Path) -> bytes:
    from .native_exec import file_version
    current = _NATIVE_METADATA.get()
    if current is None:
        return path.read_bytes()
    key = (path.absolute(), file_version(path.stat()))
    entry = current.get(key)
    if entry is None:
        entry = current[key] = [path.read_bytes(), None]
    return entry[0]


def _native_digest(path: Path) -> str:
    from .native_exec import file_version
    current = _NATIVE_METADATA.get()
    data = _native_image(path)
    if current is None:
        return hashlib.sha256(data).hexdigest()
    entry = current[(path.absolute(), file_version(path.stat()))]
    if entry[1] is None:
        entry[1] = hashlib.sha256(data).hexdigest()
    return entry[1]


def load_env(file: Path) -> Dict[str, str]:
    """
    Loads environment variables from a .env file and returns them as a dictionary.
    """
    env = dict()
    with file.open("r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, value = line.split("=", 1)
                env[key.strip()] = value.strip().strip('"').strip("'")
    return env


def save_env(env: Dict[str, str], file: Path):
    """
    Saves environment variables from a dictionary to a .env file.
    """
    with file.open("w") as f:
        for key, value in env.items():
            f.write(f"{key}=\"{value}\"\n")


def ensure_original_binary(workdir: Path, configdir: Path, config: dict) -> Path:
    """Return the original binary path, copying it into the workdir from
    the guix store (mirroring the `setup` recipe) when missing, so artifact
    preparation can start from a fresh workdir."""
    binary = config["BINARY"]
    original_binary = workdir / f"{binary}.orig"
    if original_binary.exists():
        return original_binary
    cmd = [sys.executable, str(paths.BENCHMARK_SCRIPTS / "binradar_get_binary.py"),
           "-c", str(configdir)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"cannot locate the original binary: {result.stderr.strip()}")
    src = Path(result.stdout.strip())
    print(f"Copying original binary {src} -> {original_binary}")
    shutil.copy(src, original_binary)
    return original_binary


def resolve_poc(configdir: Path, workdir: Path, poc_input: str) -> Optional[Path]:
    """Resolve the POC input; prefer the workdir (already set up), then the
    configdir (fresh subject), then as-is."""
    path = Path(poc_input)
    candidates = []
    if not path.is_absolute():
        candidates += [workdir / path, configdir / path]
    candidates.append(path)
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def _prepare_e9_backend_command(metadata_path: Path, patched_binary: Path) -> List[str]:
    """Replay the frontend's complete stream, changing only its final output path.

    E9Tool's JSON mode emits the same backend input as binary mode, but
    names its final binary ``a.out``. Keep all instruction, trampoline and
    option messages verbatim; the backend must consume this exact stream
    instead of recomputing the frontend's potentially expensive matching.
    """
    backend = paths.e9patch()

    def unique_fields(pairs):
        fields = {}
        for name, value in pairs:
            if name in fields:
                raise ValueError(f"duplicate terminal E9 message field: {name}")
            fields[name] = value
        return fields

    with metadata_path.open("r+b") as stream:
        position, final_position, final_line = 0, 0, b""
        for line in stream:
            if line.strip():
                final_position, final_line = position, line
            position += len(line)
        try:
            message = json.loads(final_line, object_pairs_hook=unique_fields)
        except ValueError as exc:
            raise ValueError(f"invalid terminal E9 emit message in {metadata_path}: {exc}") from exc
        params = message.get("params") if isinstance(message, dict) else None
        if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0"
                or message.get("method") != "emit" or not isinstance(params, dict)
                or params.get("format") != "binary" or not isinstance(params.get("filename"), str)):
            raise ValueError(f"missing terminal binary E9 emit message in {metadata_path}")
        params["filename"] = str(patched_binary.resolve())
        stream.seek(final_position)
        stream.write(json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode() + b"\n")
        stream.truncate()
    return [backend, "--input", str(metadata_path.resolve())]


def build_cached_binary(
    workdir: Path,
    configdir: Path,
    binradar_env: Dict[str, str],
    family: PredicateFamily,
    allocator: Optional[AllocatorTrace],
    *,
    persist_metadata: bool = True,
) -> "E9RuntimeMetadata":
    """Build the verifier's selected-predicate capture artifact.

    Generic ERM instruments only PATCH_LOC.  CWE-805 ERM uses the same
    allocator hooks and ordered multipoint specification as .brpatched.
    The selected predicate is provided per run through TAOSC_PRED.
    Generation disables persistence to keep binradar.env untouched; its
    caller publishes the returned metadata in generate-binradar.env instead.
    """
    if family not in (PredicateFamily.GENERIC_ERM,
                      PredicateFamily.CWE805_ERM):
        raise RuntimeError(f"cannot cache patch family {family.value}")

    binary = binradar_env["BINARY"]
    patch_loc = binradar_env["PATCH_LOC"]
    original_binary = ensure_original_binary(workdir, configdir, binradar_env)
    brcached = workdir / f"{binary}.brcached"
    metadata = workdir / f"{binary}.brcached.json"
    # BINRADAR_EVAL_ONLY in brpatch-cached.c excludes the compiled
    # candidate table: neutral capture requires no brpatches.inc.
    if not (workdir / "brpatch.c").exists():
        raise RuntimeError("brpatch.c must be prepared before building .brcached")

    prepare_observation_plan(workdir, original_binary, int(patch_loc, 0), configdir=configdir)
    shutil.copy(paths.BRPATCH_CACHED_SOURCE, workdir / "brpatch-cached.c")
    destinations_file = workdir / "patch-destination"
    if not destinations_file.exists():
        destinations_file_original = workdir / "destinations"
        if destinations_file_original.exists():
            shutil.copy(destinations_file_original, destinations_file)
    if not destinations_file.exists():
        raise RuntimeError(
            f"{destinations_file.name} not found in {workdir}: the cached "
            f"artifact needs the patch destination")
    dest = None
    with destinations_file.open("r") as f:
        for line in f:
            line = line.strip()
            if line:
                dest = f"0x{line}"
                break
    if dest is None:
        raise RuntimeError(f"no destination found in {destinations_file}")

    compile_defines = [f"-DTAOSC_DEST={dest}"]
    use_plt = False
    patch_action = "if dest(state)@brpatch-cached goto"
    if family == PredicateFamily.CWE805_ERM:
        if allocator is None:
            raise RuntimeError("CWE-805 cache requires an allocator trace")
        spec, use_plt = cwe805_instrumentation(
            workdir, original_binary, allocator, patch_loc,
            patch_action, "brpatch-cached")
        compile_defines += ["-DBRPATCH_CWE805",
                            f"-DBRPATCH_ALLOC_{allocator.kind.upper()}"]
        if use_plt:
            compile_defines.append("-DBRPATCH_CWE805_PLT")
    else:
        spec = InstrumentationSpec(
            ((patch_loc, patch_action),))
        spec = observation_instrumentation(workdir, original_binary, spec, "brpatch-cached")
    cmd = [paths.e9compile(), "brpatch-cached.c"] + compile_defines
    print(" ".join(cmd))
    result = subprocess.run(cmd, cwd=workdir)
    if result.returncode != 0:
        raise RuntimeError(
            f"e9compile failed with exit code {result.returncode}")

    e9_metadata = _build_e9_and_extract_metadata(
        workdir, original_binary, metadata, brcached, patch_loc, spec,
        allocator=allocator if family == PredicateFamily.CWE805_ERM else None,
        use_plt=use_plt, patch_action=patch_action, plugin_name="brpatch-cached",
        raise_on_cmd_fail=True)
    publish_artifact_observations(brcached, original_binary)
    if persist_metadata:
        persist_e9_metadata(workdir, "brcached", e9_metadata)
    return e9_metadata


def _remove_cached_artifact(workdir: Path,
                            binradar_env: Dict[str, str]) -> None:
    binary = binradar_env["BINARY"]
    for name in (f"{binary}.brcached", f"{binary}.brcached.json",
                 f"{binary}.brcached.e9map.json", f"{binary}.brcached.brobs.json",
                 "brpatch-cached.c", "brpatches.json", RUNTIME_MANIFEST_NAME):
        (workdir / name).unlink(missing_ok=True)
    for key in binradar_utils.e9_metadata_keys("brcached"):
        binradar_env.pop(key, None)
    binradar_env.pop("BRCACHE_STACK_SIZE", None)


def _read_cached_stack_size(stack_file: Path) -> int:
    try:
        stack_size = int(stack_file.read_text().strip(), 0)
    except (OSError, ValueError) as exc:
        raise ValueError(f"invalid stack-size in {stack_file}: {exc}") from exc
    if not 0 <= stack_size <= CACHED_SNAPSHOT_MAX_STACK_SIZE:
        raise ValueError(f"invalid stack-size in {stack_file}: "
                         f"expected 0..{CACHED_SNAPSHOT_MAX_STACK_SIZE}")
    return stack_size


def build_cached_artifact(
    workdir: Path,
    configdir: Path,
    binradar_env: Dict[str, str],
    family: PredicateFamily,
    allocator: Optional[AllocatorTrace],
    selected: List[PredicateRecord],
    survived: Optional[List[PredicateRecord]] = None,
) -> None:
    """Build .brcached only when branch-equivalence can skip executions.

    The runtime-id manifest (brpatches.sbsv) exports ``survived`` — every
    predicate that survived setup filtering — not just the top-30
    ``selected`` subset compiled into the binaries.  Cache consumers look up
    only configured candidate ids, so the extra ids are harmless during the
    bootstrap build and keep the survivor set fully auditable.
    """
    _remove_cached_artifact(workdir, binradar_env)
    if family not in (PredicateFamily.GENERIC_ERM,
                      PredicateFamily.CWE805_ERM) or len(selected) <= 1:
        return

    manifest_records = survived if survived is not None else selected
    try:
        stack_size = _read_cached_stack_size(workdir / "stack-size")
    except ValueError as e:
        print(f"Error: {e}")
        exit(1)
    if family == PredicateFamily.CWE805_ERM:
        required_stack_size = max(
            (predicate_stack_bytes(record.parsed)
             for record in manifest_records),
            default=0,
        )
        if stack_size < required_stack_size:
            print(f"Error: invalid CWE-805 cache stack size {stack_size}; "
                  f"predicates require {required_stack_size} byte(s)")
            exit(1)
    binradar_env["BRCACHE_STACK_SIZE"] = str(stack_size)
    try:
        metadata = build_cached_binary(
            workdir, configdir, binradar_env, family, allocator, persist_metadata=False)
    except RuntimeError as e:
        print(f"Error building cached binary: {e}")
        exit(1)
    write_runtime_predicates(
        workdir / RUNTIME_MANIFEST_NAME, family, manifest_records,
        observation=load_observation_binding(workdir))
    binradar_utils.set_e9_metadata(
        binradar_env, "brcached",
        metadata.exclude_ranges_str(), metadata.relocated_calls_str())


class E9MapType(enum.IntEnum):
    TRAMPOLINE = 0
    RESERVE = 1
    REFACTOR = 2


E9_CONFIG_MAGIC = b"E9PATCH\0"
# Use E9's effective address rather than reconstructing signed/RIP operands.
E9_MEM0_ACCESS = "&mem[0],mem[0].size"
E9_CONFIG_STRUCT = struct.Struct("<8s16sIIqqqqIIII" + "II" * 5 + "I")
E9_MAP_STRUCT = struct.Struct("<iII")
E9_TRAP_STRUCT = struct.Struct("<qq")


class QEMUIncompatibleE9ArtifactError(ValueError):
    """Raised when an E9 artifact uses B0 traps incompatible with QEMU."""

    def __init__(self, message: str, *, num_traps: int, trap_addrs: Tuple[int, ...] = ()):
        super().__init__(message)
        self.num_traps = num_traps
        self.trap_addrs = trap_addrs


@dataclass(frozen=True, order=True)
class AddressRange:
    """Half-open [start, end) interval of an E9 mapping."""

    start: int
    end: int


@dataclass(frozen=True)
class E9RuntimeMetadata:
    """Exact runtime metadata of one E9 artifact.

    exclude_ranges: the exact union of the loader interval, every RESERVE
        map, and every TRAMPOLINE map (never REFACTOR maps), sorted and
        coalesced (overlap/adjacency only).
    relocated_calls: (jump_addr, call_site, ret_addr) records for every
        instrumented original call relocated into an E9 trampoline.
    """

    exclude_ranges: Tuple[AddressRange, ...]
    relocated_calls: Tuple[Tuple[int, int, int], ...]
    # The original selected instruction, not an E9 entry or copied exit.
    patch_is_direct_jump: bool = False
    # Parsed with the mappings; nonzero requires B0 loader seccomp support.
    num_traps: int = 0

    def exclude_ranges_str(self) -> str:
        return serialize_exclude_ranges(self.exclude_ranges)

    def relocated_calls_str(self) -> str:
        return ",".join(
            f"0x{binradar_utils.e9_encoded_address(jump):x}:0x{site:x}:0x{ret:x}"
            for jump, site, ret in self.relocated_calls
        )


def normalize_address_ranges(
    ranges: List[Tuple[int, int]],
) -> Tuple[AddressRange, ...]:
    """Validate, sort, and merge overlapping/adjacent half-open intervals.

    Every interval must satisfy start < end.  The result is the exact
    union: disjoint intervals stay disjoint, and only overlapping or
    directly adjacent intervals are coalesced.
    """
    validated = []
    for start, end in ranges:
        start = binradar_utils.e9_relative_address(start)
        end = binradar_utils.e9_relative_address(end)
        if start >= end:
            raise ValueError(
                f"invalid E9 address range 0x{start:x}-0x{end:x}: "
                f"start must be < end")
        validated.append(AddressRange(start, end))
    validated.sort()
    merged: List[AddressRange] = []
    for rng in validated:
        if merged and rng.start <= merged[-1].end:
            if rng.end > merged[-1].end:
                merged[-1] = AddressRange(merged[-1].start, rng.end)
        else:
            merged.append(rng)
    return tuple(merged)


def serialize_exclude_ranges(ranges: Tuple[AddressRange, ...]) -> str:
    """Canonical comma-separated lowercase hex interval list."""
    return ",".join(
        f"0x{binradar_utils.e9_encoded_address(r.start):x}-"
        f"0x{binradar_utils.e9_encoded_address(r.end):x}" for r in ranges)


def parse_exclude_ranges(value: str) -> Tuple[AddressRange, ...]:
    """Parse a canonical E9_EXCLUDE_RANGES value.

    Tokens use unsigned uint64 two's-complement hex endpoints. Ordering,
    overlap and adjacency are evaluated in signed image-relative space,
    including intervals ending at or crossing zero.
    """
    return normalize_address_ranges(binradar_utils.parse_e9_relative_ranges(value))


def persist_e9_metadata(workdir: Path, prefix: str,
                        metadata: E9RuntimeMetadata) -> None:
    """Write one artifact's E9 metadata into binradar.env under its prefix.

    Loads the existing binradar.env (creating it when absent) and updates
    only the prefixed keys, so subject-level fields are preserved.
    """
    env_path = workdir / "binradar.env"
    env_file = load_env(env_path) if env_path.exists() else {}
    binradar_utils.set_e9_metadata(
        env_file, prefix,
        metadata.exclude_ranges_str(), metadata.relocated_calls_str())
    save_env(env_file, env_path)


def _rebase_objdump_text(text: str, delta: int) -> str:
    """Undo a synthetic disassembly VMA for resolved PC-relative operands.

    Instruction encodings and displacement text are unchanged. Only direct
    branch/call targets and RIP/EIP-relative comments depend on the VMA;
    absolute operands and immediates must never be shifted.
    """
    mnemonic = _mnemonic(text)
    if mnemonic == "call" or mnemonic.startswith(("j", "loop")):
        tokens = list(re.finditer(r"\S+", text))
        index = 0
        while index < len(tokens) and _is_prefix_token(tokens[index].group()):
            index += 1
        if index + 1 < len(tokens):
            operand = tokens[index + 1]
            if re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", operand.group()):
                target = (int(operand.group(), 16) + delta) & ((1 << 64) - 1)
                text = text[:operand.start()] + f"0x{target:x}" + text[operand.end():]
    if "rip" in text or "eip" in text:
        mask = (1 << (32 if "eip" in text else 64)) - 1
        text = re.sub(r"(#\s*)(?:0x)?([0-9a-fA-F]+)",
                      lambda match: f"{match[1]}0x{(int(match[2], 16) + delta) & mask:x}",
                      text, count=1)
    return text


def _parse_objdump_instruction_windows(windows):
    """Decode exact-start byte windows in one objdump process.

    Each window is an independent executable section, never concatenated
    into another instruction stream. Section VMAs are zero to avoid GNU
    objdump's section-end wrap bug; resolved relative operands are restored
    by the exact per-window address translation.
    """
    if not windows:
        return []
    names = bytearray(b"\0")
    name_offsets = []
    for index in range(len(windows)):
        name_offsets.append(len(names))
        names.extend(f".br{index}\0".encode())
    strings_name = len(names)
    names.extend(b".shstrtab\0")
    strings_offset = 64 + sum(len(data) for data, _ in windows)
    sections_offset = (strings_offset + len(names) + 7) & ~7
    sections = bytearray(64 * (len(windows) + 2))
    offset = 64
    section_struct = struct.Struct("<IIQQQQIIQQ")
    for index, (data, _address) in enumerate(windows):
        section_struct.pack_into(sections, (index + 1) * 64,
            name_offsets[index], 1, 6, 0, offset, len(data), 0, 0, 1, 0)
        offset += len(data)
    section_struct.pack_into(sections, (len(windows) + 1) * 64,
        strings_name, 3, 0, 0, strings_offset, len(names), 0, 0, 1, 0)
    header = (b"\x7fELF\x02\x01\x01" + b"\0" * 9
        + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, sections_offset,
                      0, 64, 0, 0, 64, len(windows) + 2, len(windows) + 1))
    with tempfile.NamedTemporaryFile(prefix="e9patch-map-", delete=False) as stream:
        map_path = Path(stream.name)
        stream.write(header)
        for data, _ in windows:
            stream.write(data)
        stream.write(names)
        stream.write(b"\0" * (sections_offset - strings_offset - len(names)))
        stream.write(sections)
    try:
        result = subprocess.run([
            "objdump", "-d", "-m", "i386:x86-64", "-Mintel",
            "--insn-width=16", "-z", str(map_path),
        ], capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "objdump failed")
        decoded = [[] for _ in windows]
        line_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)(.*)$")
        section_re = re.compile(r"^Disassembly of section \.br(\d+):$")
        current = None
        for line in result.stdout.splitlines():
            section = section_re.match(line)
            if section is not None:
                current = int(section[1])
                continue
            if current is None:
                continue
            match = line_re.match(line)
            if match is None:
                continue
            address = windows[current][1]
            text = re.sub(r"^rex(?:\.[WRXB]+)?\s+(?=j)", "", match[3].strip())
            if address:
                text = _rebase_objdump_text(text, address)
            decoded[current].append((address + int(match[1], 16),
                                     bytes.fromhex(match[2]), text))
        return decoded
    finally:
        map_path.unlink(missing_ok=True)


def _parse_objdump_instructions(data: bytes, address: int) -> List[Tuple[int, bytes, str]]:
    """Disassemble one exact-start window through the shared batch decoder."""
    return _parse_objdump_instruction_windows(((data, address),))[0]


def _parse_e9tool_patch_metadata(path: Path) -> Tuple[List[int], Dict[int, Tuple[int, int]]]:
    from .native_exec import file_version
    return _e9tool_metadata_at_version(path.absolute(), file_version(path.stat()))


@lru_cache(maxsize=32)
def _e9tool_metadata_at_version(path: Path, version: tuple[int, ...]):
    """Read all patch offsets and instruction address/length from e9tool JSON output.

    e9tool's JSON stream contains JSON-RPC instruction messages but the
    metadata payload can contain trailing commas.  Regex parsing therefore
    keeps this independent of whether the whole line is strict JSON.
    """
    patch_offsets: List[int] = []
    instructions: Dict[int, Tuple[int, int]] = {}
    instruction_re = re.compile(
        r'"method"\s*:\s*"instruction".*?'
        r'"address"\s*:\s*"(0x[0-9a-fA-F]+)".*?'
        r'"length"\s*:\s*(\d+).*?'
        r'"offset"\s*:\s*(\d+)'
    )
    patch_re = re.compile(
        r'"method"\s*:\s*"patch".*?"offset"\s*:\s*(\d+)'
    )

    with path.open("r") as f:
        for line in f:
            match = instruction_re.search(line)
            if match is not None:
                address = int(match.group(1), 16)
                length = int(match.group(2))
                offset = int(match.group(3))
                if not 1 <= length <= 15 or not 0 <= address < 2**64:
                    raise ValueError("invalid e9tool instruction address/length")
                if offset in instructions and instructions[offset] != (address, length):
                    raise ValueError("conflicting e9tool instruction records")
                instructions[offset] = (address, length)
                continue
            match = patch_re.search(line)
            if match is not None:
                patch_offsets.append(int(match.group(1)))

    return patch_offsets, instructions


def _elf_executable_window(data: bytes, address: int):
    """Return the unique executable file offset and remaining segment bytes."""
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        return None
    phoff = struct.unpack_from("<Q", data, 32)[0]
    entsize, count = struct.unpack_from("<HH", data, 54)
    if entsize < 56 or phoff + entsize * count > len(data):
        raise ValueError("malformed ELF program headers")
    offsets = []
    for index in range(count):
        kind, flags, offset, vaddr, _, filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + entsize * index)
        if kind == 1 and flags & 1 and vaddr <= address < vaddr + filesz:
            file_offset = offset + address - vaddr
            remaining = min(vaddr + filesz - address, len(data) - file_offset)
            if remaining > 0:
                offsets.append((file_offset, remaining))
    return offsets[0] if len(offsets) == 1 else None


def _elf_file_offset(data: bytes, address: int, length: int) -> Optional[int]:
    """Resolve a file-backed executable ELF64 address, never a byte search."""
    window = _elf_executable_window(data, address)
    return window[0] if window is not None and length <= window[1] else None


#: Prefix tokens objdump prints before the mnemonic.  E9 may preserve leading
#: prefix bytes of the original instruction before its own jump (a stray REX
#: decodes as ``rex.W``; legacy prefixes render as e.g. ``es jmp``), so every
#: control-flow decision must skip them.
_INSTRUCTION_PREFIXES = frozenset((
    "lock", "rep", "repz", "repnz", "repe", "repne", "bnd", "notrack",
    "data16", "addr16", "addr32", "cs", "ds", "es", "fs", "gs", "ss"))

_REX_PREFIX = re.compile(r"rex(?:\.[a-z]+)?$")


def _is_prefix_token(token: str) -> bool:
    """True for an objdump prefix token (``rex.W``, ``es:``, ``bnd``...)."""
    token = token.rstrip(":").lower()
    return token in _INSTRUCTION_PREFIXES or bool(_REX_PREFIX.fullmatch(token))


def _mnemonic(text: str) -> str:
    """Return the instruction mnemonic with legacy-prefix tokens removed."""
    tokens = text.split()
    index = 0
    while index < len(tokens) and _is_prefix_token(tokens[index]):
        index += 1
    return tokens[index] if index < len(tokens) else ""


def _direct_jump_target(text: str) -> Optional[int]:
    """Direct-branch target of ``text``, tolerating legacy-prefix tokens."""
    tokens = text.split()
    index = 0
    while index < len(tokens) and _is_prefix_token(tokens[index]):
        index += 1
    if index >= len(tokens):
        return None
    mnemonic = tokens[index]
    if not (mnemonic == "jmp" or re.fullmatch(r"j[a-z]+", mnemonic)
            or re.fullmatch(r"loop[a-z]*", mnemonic)):
        return None
    if index + 1 >= len(tokens):
        return None
    match = re.fullmatch(r"(?:0x)?([0-9a-fA-F]+)", tokens[index + 1])
    return binradar_utils.e9_relative_address(int(match.group(1), 16)) if match else None


def _semantic_tokens(text: str) -> List[str]:
    """Objdump tokens with legacy prefixes dropped and mnemonic padding folded.

    Objdump pads the mnemonic column, so the relocated ``jmp``->``call``
    rewrite shifts operand padding by one space; a preserved prefix token is
    not a semantics difference either.  Every other token is kept verbatim.
    """
    tokens = text.split()
    index = 0
    while index < len(tokens) and _is_prefix_token(tokens[index]):
        index += 1
    return tokens[index:]


def _rsp_call_jump(encoded: bytes) -> Optional[bytes]:
    """Encode E9's exact FF /2 RSP-memory -> FF /4 transformation.

    The pushed return address moves RSP by eight. E9 adjusts the signed
    displacement and selects disp0/8/32 afresh, preserving every prefix and
    SIB bit (including index/scale). REX.B selects R12, not RSP. Address-size
    overrides are retained: the backend also adjusts ESP-based operands.
    """
    i, rex = 0, 0
    legacy = (0x67, 0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26,
              0x64, 0x65, 0x66)
    while i < len(encoded):
        byte = encoded[i]
        if 0x40 <= byte <= 0x4f:
            rex = byte
        elif byte not in legacy:
            break
        i += 1
    if i + 2 >= len(encoded) or encoded[i] != 0xff or rex & 1:
        return None
    modrm, sib = encoded[i + 1:i + 3]
    mod = modrm >> 6
    if mod == 3 or modrm & 0x3f != 0x14 or sib & 7 != 4:
        return None
    width = (0, 1, 4)[mod]
    if len(encoded) != i + 3 + width:
        return None
    displacement = int.from_bytes(encoded[i + 3:], 'little', signed=True) if width else 0
    displacement += 8
    if not -(2**31) <= displacement < 2**31:
        # No signed disp32 can prove the original effective address. Do not
        # fall back to the unadjusted FF opcode-only comparison.
        return b""
    new_width = 0 if displacement == 0 else 1 if -128 <= displacement <= 127 else 4
    new_mod = {0: 0, 1: 1, 4: 2}[new_width]
    return (encoded[:i + 1] + bytes(((modrm & 7) | 0x20 | (new_mod << 6), sib))
            + displacement.to_bytes(new_width, 'little', signed=True))


def _same_instruction(original, relocated, call_emulation=False) -> bool:
    """Compare encoded semantics, allowing only proved PC-relative adjustment.

    Objdump resolves RIP-relative memory operands in its comment. The
    displacement is the only encoding field permitted to differ; the
    effective target and every other encoded byte must remain identical.
    """
    oa, ob, ot = original
    ra, rb, rt = relocated
    if call_emulation:
        adjusted = _rsp_call_jump(ob)
        if adjusted is not None:
            return (_mnemonic(ot) == "call" and _mnemonic(rt) == "jmp"
                    and rb == adjusted)
        # FF /2 call -> FF /4 jmp, preserving prefixes/addressing exactly.
        rb = bytearray(rb)
        i = next((i for i, value in enumerate(rb) if value == 0xff), -1)
        if i < 0 or i + 1 >= len(rb) or (rb[i + 1] >> 3) & 7 != 4:
            return False
        rb[i + 1] = (rb[i + 1] & ~0x38) | 0x10
        rb = bytes(rb)
        # Rewrite E9's ``jmp`` back to the original ``call`` mnemonic, keeping
        # any preserved prefix token ahead of it (`bnd jmp`, `es jmp`, ...).
        tokens = rt.split()
        prefix_count = 0
        while prefix_count < len(tokens) and _is_prefix_token(tokens[prefix_count]):
            prefix_count += 1
        if prefix_count < len(tokens) and tokens[prefix_count] == "jmp":
            tokens[prefix_count] = "call"
            rt = " ".join(tokens)
    # A control transfer is excluded from the byte-equality fast path: two
    # identical encodings at different addresses resolve to different target
    # text, so equal bytes do not imply equal text.  Classify through the
    # prefix-aware mnemonic; a preserved `es`/`bnd`/... token must not hide a
    # branch from this guard.
    mnemonic = _mnemonic(ot)
    is_branch = mnemonic.startswith(("j", "loop")) or mnemonic == "call"
    if ob == rb and "rip" not in ot and not is_branch:
        return ot == rt
    if "rip" in ot and "rip" in rt and len(ob) == len(rb):
        om = re.search(r"#\s*(?:0x)?([0-9a-fA-F]+)", ot)
        rm = re.search(r"#\s*(?:0x)?([0-9a-fA-F]+)", rt)
        if om is None or rm is None or int(om[1], 16) != int(rm[1], 16):
            return False
        # Remove only the RIP displacement, retaining mnemonic, width,
        # registers, immediates, and segment overrides.  Objdump pads
        # mnemonics to a fixed column, so the `jmp`->`call` rewrite above
        # shifts the operand padding by one space; collapse runs of
        # whitespace before comparing.
        normalize = lambda text: re.sub(
            r"\s+", " ",
            re.sub(r"\[rip(?:[+-]0x[0-9a-f]+)?\]", "[rip]",
                   text.split("#")[0])).strip()
        if normalize(ot) != normalize(rt):
            return False
        old_disp = struct.pack("<i", int(om[1], 16) - oa - len(ob))
        new_disp = struct.pack("<i", int(rm[1], 16) - ra - len(rb))
        positions = [i for i in range(len(ob) - 3)
                     if ob[i:i + 4] == old_disp and rb[i:i + 4] == new_disp
                     and ob[:i] == rb[:i] and ob[i + 4:] == rb[i + 4:]]
        return len(positions) == 1
    target = _direct_jump_target(ot)
    if target is not None and target == _direct_jump_target(rt):
        # Short/near encodings may differ, but branch condition must not; a
        # preserved legacy prefix (`bnd`/`notrack`/`es`/...) is not a
        # condition difference.
        return _mnemonic(ot) == _mnemonic(rt)
    # Objdump pads mnemonics to a fixed column: rewriting the relocated
    # ``jmp`` back to ``call`` above shifts the operand padding by one space,
    # so compare token-wise.  Encoded bytes and operands have already been
    # checked, so whitespace alone must not reject a match; a preserved legacy
    # prefix token is likewise not a semantics difference.
    return ob == rb and _semantic_tokens(ot) == _semantic_tokens(rt)


_TERMINAL_MNEMONICS = frozenset(
    ("jmp", "ret", "retq", "iret", "iretq", "ud2", "hlt", "int", "int3",
     "syscall", "sysenter"))


_COPY_RUN_LIMIT = 32


def _emulated_call_jump(original, insns, index, in_e9):
    """Prove the reached return setup and return the equivalent jump PC only."""
    address, raw, _ = original
    ret = address + len(raw)
    pc, push, _ = insns[index]
    if push == b"\x50" and index + 3 < len(insns):
        # PIE: push rax; lea rax,[rip+disp32]; xchg [rsp],rax.
        lea, xchg, jump = insns[index + 1:index + 4]
        if (lea[0] != pc + 1 or len(lea[1]) != 7 or lea[1][:3] != b"\x48\x8d\x05"
                or pc + 8 + struct.unpack_from("<i", lea[1], 3)[0] != ret
                or xchg[0] != pc + 8 or xchg[1] != b"\x48\x87\x04\x24"
                or jump[0] != pc + 12):
            return None
    elif (index + 1 < len(insns) and (push[:1], len(push)) in ((b"\x68", 5), (b"\x6a", 2))
          and int.from_bytes(push[1:], "little", signed=True) == ret):
        jump = insns[index + 1]
        if jump[0] != pc + len(push):
            return None
    else:
        return None
    if _mnemonic(jump[2]) != "jmp":
        return None
    kind, displacement = _decode_call_site(raw)
    if kind == "direct":
        target = ret + displacement
        if _direct_jump_target(jump[2]) == target and not in_e9(target):
            return jump[0]
    elif kind == "indirect" and _same_instruction(original, jump, call_emulation=True):
        return jump[0]
    return None


def _relocated_run_length(original_run, insns, index, in_e9,
                          following_at=None) -> Optional[int]:
    """Longest matched prefix with a proved exit; never infer a divergent tail."""
    proved = None
    for k, original in enumerate(original_run):
        j = index + k
        if j >= len(insns) or (k and insns[j][0] != insns[j - 1][0] + len(insns[j - 1][1])):
            # The sorted reachable stream can contain overlapping decodes.
            break
        mnemonic = _mnemonic(original[2])
        if mnemonic == "call" and _mnemonic(insns[j][2]) == "push":
            return k + 1 if _emulated_call_jump(original, insns, j, in_e9) is not None else proved
        if not _same_instruction(original, insns[j]):
            break
        if mnemonic in ("ret", "retq"):
            return k + 1
        continuation = original[0] + len(original[1])
        following = insns[j + 1] if j + 1 < len(insns) else None
        copied_end = insns[j][0] + len(insns[j][1])
        if (following_at is not None
                and (following is None or following[0] > copied_end)):
            # Inspect a structural jump-back after a terminal copy without
            # making its dead fall-through reachable or skipping overlaps.
            following = following_at(copied_end)
        if (following is not None and following[0] == copied_end
                and _mnemonic(following[2]) == "jmp"
                and _direct_jump_target(following[2]) == continuation):
            return k + 1
        target = _direct_jump_target(original[2])
        if target is not None and _direct_jump_target(insns[j][2]) == target and not in_e9(target):
            # A conditional taken edge proves this prefix. Fall-through may
            # itself contain the faulting copy, so keep looking for its exit.
            proved = k + 1
        if mnemonic in _TERMINAL_MNEMONICS:
            break
    return proved


def _original_instruction_run(original_data: bytes, address: int,
                              limit: int = _COPY_RUN_LIMIT, cache=None):
    """Decode a bounded fall-through run, reusing exact instruction starts."""
    if cache is None:
        cache = {}
    run = []
    pc = address
    for _ in range(limit):
        window = _elf_executable_window(original_data, pc)
        if window is None:
            break
        offset, remaining = window
        if pc not in cache:
            # One decode covers the run, rather than spawning objdump for
            # every instruction. Adjacent instrumented sites reuse it too.
            decoded = _parse_objdump_instructions(
                original_data[offset:offset + min(15 * limit, remaining)], pc)
            cache.update((entry[0], entry) for entry in decoded
                         if "(bad)" not in entry[2] and ".byte" not in entry[2]
                         and _mnemonic(entry[2]))
        entry = cache.get(pc)
        if entry is None or len(entry[1]) > remaining:
            break
        run.append(entry)
        if _mnemonic(entry[2]) in _TERMINAL_MNEMONICS:
            break
        pc = entry[0] + len(entry[1])
    return run


def _e9_trap_entries(data: bytes, cfg, mapping_at):
    """Read only the config's loader-relative, bounded e9_trap_s table."""
    pos = data.find(E9_CONFIG_MAGIC)
    if pos < 0 or pos + E9_CONFIG_STRUCT.size > len(data):
        raise ValueError("malformed E9 trap config")
    fields = E9_CONFIG_STRUCT.unpack_from(data, pos)
    count, offset = fields[20:22]
    if not count:
        if offset:
            raise ValueError("E9 trap offset without records")
        return {}
    if (offset < E9_CONFIG_STRUCT.size or offset + count * 16 > cfg["loader_size"]
            or pos + offset + count * 16 > len(data)):
        raise ValueError("E9 trap table extends past loader")
    traps = {}
    previous = -1
    for index in range(count):
        source, target = struct.unpack_from("<qq", data, pos + offset + index * 16)
        if not 0 <= source < cfg["loader_base"] or source <= previous:
            raise ValueError("invalid or conflicting E9 trap records")
        previous = source
        mapping = mapping_at(source, E9MapType.REFACTOR)
        file_offset = (mapping["file_offset"] + source - mapping["address"]
                       if mapping is not None else _elf_file_offset(data, source, 1))
        destination = (mapping_at(target, E9MapType.TRAMPOLINE)
                       or mapping_at(target, E9MapType.REFACTOR))
        if (file_offset is None or file_offset >= len(data) or data[file_offset] != 0x27
                or destination is None or "x" not in destination["prot"]):
            raise ValueError("E9 trap record does not match executable artifact")
        traps[source] = target
    return traps


def _trampoline_entry(mapping_at, instruction_at, address: int, traps=None) -> Optional[int]:
    """Follow E9's own jump chain from ``address`` into a trampoline.

    E9 may rewrite the site once (refactor copy jumps to the trampoline) or
    twice (the site copy jumps to another rewritten location that then jumps
    to the trampoline).  Only the artifact's own mapping records are followed,
    and the chain is bounded so a loop cannot be mistaken for an entry.
    """
    current = address
    seen = set()
    for _ in range(4):
        if current in seen:
            return None
        seen.add(current)
        if traps and current in traps:
            current = traps[current]
            continue
        if mapping_at(current, E9MapType.TRAMPOLINE) is not None:
            return current
        mapping = mapping_at(current, E9MapType.REFACTOR)
        if mapping is None:
            return None
        instruction = instruction_at(current, mapping)
        if instruction is None:
            return None
        target = _direct_jump_target(instruction[2])
        if target is None or target == current:
            return None
        current = target
    return None


def _extract_instruction_relocations(patched_binary: Path, metadata_path: Path,
                                     original_binary: Path, patch_addr: int):
    """Prove instruction identities on the executed site trampoline.

    Each instrumented original instruction is located inside the executed
    trampoline by matching the original fall-through run and proving that the
    copy's control flow leaves along the same original edge.  Copies that are
    not reachable from the site's own entry, or that are ambiguous for one
    original instruction, stay unmapped.
    """
    offsets, metadata = _parse_e9tool_patch_metadata(metadata_path)
    sites = []
    for offset in offsets:
        if offset not in metadata:
            raise ValueError(f"patch offset {offset} has no instruction record in e9tool metadata")
        sites.append((offset, *metadata[offset]))
    patch_sites = [site for site in sites if site[1] == patch_addr]
    if len(patch_sites) != 1:
        raise ValueError(f"requested patch address 0x{patch_addr:x} resolves to {len(patch_sites)} instrumented site(s); expected exactly one")
    unique = {}
    for site in sites:
        if site[1] in unique and unique[site[1]] != site:
            raise ValueError("conflicting instruction site metadata")
        unique[site[1]] = site
    original_data = _original_image(original_binary)
    patched_data = _native_image(patched_binary)
    cfg = parse_e9patch_config(patched_binary)
    maps = [m for m in cfg["maps"] if m["type"] in
            (E9MapType.TRAMPOLINE, E9MapType.REFACTOR)]
    map_indexes = {}
    decoded = {}
    for kind in (E9MapType.TRAMPOLINE, E9MapType.REFACTOR):
        ordered = sorted((m for m in maps if m["type"] == kind),
                         key=lambda m: m["address"])
        starts, max_ends = [], []
        end = -(1 << 63)
        for mapping in ordered:
            if mapping["file_offset"] + mapping["size"] > len(patched_data):
                raise ValueError("E9 mapping extends past the patched binary")
            starts.append(mapping["address"])
            end = max(end, mapping["address"] + mapping["size"])
            max_ends.append(end)
        map_indexes[kind] = (ordered, starts, max_ends)
        decoded[kind] = {}

    def mapping_at(address, kind):
        ordered, starts, max_ends = map_indexes[kind]
        index = bisect_right(starts, address) - 1
        match = None
        while index >= 0 and max_ends[index] > address:
            mapping = ordered[index]
            if address < mapping["address"] + mapping["size"]:
                if match is not None:
                    return None
                match = mapping
            index -= 1
        return match

    def mapped_bytes(address, kind, count):
        # An instruction may straddle virtual neighbors with unrelated file
        # offsets. Every byte still needs a unique mapping, including where
        # a new overlapping map begins inside the requested window.
        pieces = []
        pc = address
        stop = address + count
        starts = map_indexes[kind][1]
        while pc < stop:
            part = mapping_at(pc, kind)
            if part is None:
                break
            end = min(part["address"] + part["size"], stop)
            following = bisect_right(starts, pc)
            if following < len(starts):
                end = min(end, starts[following])
            offset = part["file_offset"] + pc - part["address"]
            pieces.append(patched_data[offset:offset + end - pc])
            pc = end
        return pieces[0] if len(pieces) == 1 else b"".join(pieces)

    def instruction_at(address, mapping):
        kind = mapping["type"]
        insns = decoded[kind]
        if address not in insns:
            data = mapped_bytes(address, kind, 526)
            if data:
                insns.update((a, (a, b, t)) for a, b, t in
                             _parse_objdump_instructions(data, address)
                             if a < address + 512 and "(bad)" not in t and ".byte" not in t)
        return insns.get(address)

    ranges = [(m["address"], m["address"] + m["size"])
              for m in cfg["maps"]
              if m["type"] in (E9MapType.TRAMPOLINE, E9MapType.RESERVE)]
    ranges.append((cfg["loader_base"], cfg["loader_base"] + cfg["loader_size"]))
    ranges = normalize_address_ranges(ranges)

    range_starts = [entry.start for entry in ranges]

    def in_e9(address: int) -> bool:
        index = bisect_right(range_starts, address) - 1
        return index >= 0 and address < ranges[index].end

    def following_at(address):
        mapping = mapping_at(address, E9MapType.TRAMPOLINE)
        return instruction_at(address, mapping) if mapping is not None else None

    traps = _e9_trap_entries(patched_data, cfg, mapping_at)
    original_cache, native_sites = {}, {}

    def prime(jobs):
        windows = [(data, address) for _cache, data, address, _stop, _original in jobs]
        for (cache, _data, _address, stop, original), entries in zip(
                jobs, _parse_objdump_instruction_windows(windows)):
            cache.update((a, (a, b, t)) for a, b, t in entries
                         if a < stop and "(bad)" not in t and ".byte" not in t
                         and (not original or _mnemonic(t)))

    def site_entry(address):
        if address in traps:
            return _trampoline_entry(mapping_at, instruction_at, address, traps)
        pc = address
        while pc < address + 15:
            mapping = mapping_at(pc, E9MapType.REFACTOR)
            insn = instruction_at(pc, mapping) if mapping is not None else native_sites.get(pc)
            if insn is None:
                return None
            if not _mnemonic(insn[2]):
                pc += len(insn[1])
                continue
            if _mnemonic(insn[2]) == "jmp":
                target = _direct_jump_target(insn[2])
                if target is not None:
                    return _trampoline_entry(mapping_at, instruction_at, target, traps)
            return None
        return None

    def prepared_sites():
        # Thousands of hooks must not mean thousands of process startups.
        # Prime only bounded original/site windows, then their proved entry
        # windows. Branch destinations outside these windows remain lazy.
        sites = list(unique.values())
        for begin in range(0, len(sites), 128):
            prepared, jobs = [], []
            for offset, address, length in sites[begin:begin + 128]:
                raw = original_data[offset:offset + length]
                if len(raw) != length:
                    raise ValueError("instruction record extends past original binary")
                window = _elf_executable_window(original_data, address)
                if window is None or window[0] != offset or length > window[1]:
                    raise ValueError("instruction metadata does not match original ELF address")
                kind, _ = _decode_call_site(raw)
                if address not in original_cache:
                    count = length if kind != "other" else 15 * _COPY_RUN_LIMIT
                    data = original_data[offset:offset + min(count, window[1])]
                    jobs.append((original_cache, data, address, address + len(data), True))
                if address not in traps:
                    if mapping_at(address, E9MapType.REFACTOR) is not None:
                        cache = decoded[E9MapType.REFACTOR]
                        data = mapped_bytes(address, E9MapType.REFACTOR, 30) if address not in cache else b""
                    else:
                        cache = native_sites
                        file_offset = _elf_file_offset(patched_data, address, 5)
                        data = (patched_data[file_offset:file_offset + 30]
                                if address not in cache and file_offset is not None else b"")
                    if data:
                        jobs.append((cache, data, address, address + 15, False))
                prepared.append((offset, address, length, raw, kind))
            prime(jobs)
            entries = [site_entry(record[1]) for record in prepared]
            jobs, requested = [], set()
            cache = decoded[E9MapType.TRAMPOLINE]
            for entry in entries:
                if entry is None or entry in cache or entry in requested:
                    continue
                requested.add(entry)
                data = mapped_bytes(entry, E9MapType.TRAMPOLINE, 526)
                if data:
                    jobs.append((cache, data, entry, entry + 512, False))
            prime(jobs)
            for record, entry in zip(prepared, entries):
                yield (*record, entry)

    calls, pairs = [], []
    for _, address, length, raw, kind, executed_entry in prepared_sites():
        original_run = _original_instruction_run(
            original_data, address, limit=1 if kind != "other" else _COPY_RUN_LIMIT, cache=original_cache)
        if not original_run or original_run[0][1] != raw:
            raise ValueError("instruction metadata does not describe one original instruction")
        reachable = {}
        if executed_entry is not None:
            pending = [executed_entry]
            while pending:
                pc = pending.pop()
                if pc in reachable:
                    continue
                mapping = mapping_at(pc, E9MapType.TRAMPOLINE)
                if mapping is None:
                    continue
                insn = instruction_at(pc, mapping)
                if insn is None or "(bad)" in insn[2]:
                    continue
                reachable[pc] = insn
                _, encoded, text = insn
                mnemonic = _mnemonic(text)
                target = _direct_jump_target(text)
                if target is not None:
                    pending.append(target)
                if mnemonic not in _TERMINAL_MNEMONICS:
                    pending.append(pc + len(encoded))

        ordered = [reachable[key] for key in sorted(reachable)]
        if kind != "other":
            if executed_entry is None:
                raise ValueError(
                    f"no relocated call-equivalent jump found for patched "
                    f"original call at 0x{address:x}")
            matches = [pc for index, insn in enumerate(ordered)
                       if _mnemonic(insn[2]) == "push"
                       and (pc := _emulated_call_jump(original_run[0], ordered, index, in_e9)) is not None]
            if len(matches) != 1:
                raise ValueError(
                    f"expected one proved relocated call-equivalent jump for "
                    f"original call at 0x{address:x}; found {len(matches)}")
            pairs.append((matches[0], address))
            calls.append((matches[0], address, address + length))
            continue

        # The return setup is E9 helper code. Only its final equivalent jump
        # gets an instruction identity and a tracer call triple.
        candidates = {}
        for index, insn in enumerate(ordered):
            if not _same_instruction(original_run[0], insn):
                continue
            proved = _relocated_run_length(original_run, ordered, index, in_e9,
                                           following_at=following_at)
            if proved is None:
                continue
            for k in range(proved):
                pc, _, text = ordered[index + k]
                origin, encoded, source = original_run[k]
                ret = None
                if k + 1 == proved and _mnemonic(source) == "call" and _mnemonic(text) == "push":
                    pc = _emulated_call_jump(original_run[k], ordered, index + k, in_e9)
                    ret = origin + len(encoded)
                candidates.setdefault(origin, []).append((pc, ret))
        for original_pc, copies in candidates.items():
            if len(copies) == 1:
                pc, ret = copies[0]
                pairs.append((pc, original_pc))
                if ret is not None:
                    calls.append((pc, original_pc, ret))
    # A copy shared by two byte-identical original instructions is ambiguous;
    # such identities are omitted, never guessed.  Calls are already exact
    # (push-site plus target match), so a non-call conflict cannot invalidate
    # them.
    owners: Dict[int, int] = {}
    conflicting: Set[int] = set()
    for relocated, original in pairs:
        if relocated in owners and owners[relocated] != original:
            conflicting.add(relocated)
        owners.setdefault(relocated, original)
    for relocated in conflicting:
        owners.pop(relocated, None)
    calls = [record for record in calls if record[0] not in conflicting]
    return ([(binradar_utils.e9_encoded_address(pc), original, ret)
             for pc, original, ret in sorted(set(calls))],
            [(binradar_utils.e9_encoded_address(pc), original)
             for pc, original in sorted(owners.items())],
            _direct_jump_target(original_cache[patch_addr][2]) is not None)


def extract_relocated_call_jumps(brpatched_binary: Path, metadata_path: Path,
                                  original_binary: Path, patch_addr: int
                                  ) -> List[Tuple[int, int, int]]:
    """Extract exact executed call-emulation jumps for tracer stack handling."""
    calls, _, _ = _extract_instruction_relocations(
        brpatched_binary, metadata_path, original_binary, patch_addr)
    return calls


def _persist_instruction_map(patched_binary: Path, original_binary: Path,
                             instructions) -> None:
    from .native_exec import cached_sha256
    payload = {"version": 1,
               "artifact-sha256": _native_digest(patched_binary),
               "original-sha256": cached_sha256(original_binary),
               "instructions": [{"relocated": relocated, "original": original}
                                for relocated, original in instructions]}
    destination = Path(str(patched_binary) + ".e9map.json")
    with tempfile.NamedTemporaryFile(mode="w", dir=destination.parent,
                                     prefix=destination.name + ".", delete=False) as f:
        temporary = Path(f.name)
        try:
            json.dump(payload, f, sort_keys=True)
            f.write("\n")
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def _decode_call_site(data: bytes) -> Tuple[str, Optional[int]]:
    """Return (direct/indirect/other, direct target) for an x86-64 call."""
    i = 0
    prefixes = {
        0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65,
        0x66, 0x67, 0xF0, 0xF2, 0xF3,
    }
    while i < len(data) and (data[i] in prefixes or 0x40 <= data[i] <= 0x4F):
        i += 1
    if i >= len(data):
        return "other", None
    if data[i] == 0xE8 and i + 5 <= len(data):
        displacement = struct.unpack_from("<i", data, i + 1)[0]
        return "direct", displacement
    if data[i] == 0xFF and i + 2 <= len(data):
        modrm = data[i + 1]
        if ((modrm >> 3) & 0x7) == 0x2:
            return "indirect", None
    return "other", None


def parse_e9patch_config(path: Path) -> Dict:
    from .native_exec import file_version
    return _e9config_at_version(path.absolute(), file_version(path.stat()))


@lru_cache(maxsize=32)
def _e9config_at_version(path: Path, version: tuple[int, ...]) -> Dict:
    """Parse e9patch's embedded e9_config_s from a patched binary.

    Returns a dict with:
      - loader_base: virtual address of the loader LOAD segment
      - loader_size: size of the loader LOAD segment (page-aligned)
      - entry: original entry point
      - reserves: list of (vaddr, size, prot) for RESERVE type mappings
      - trampolines: list of (vaddr, size, prot) for TRAMPOLINE type mappings
      - refactors: list of (vaddr, size, prot) for REFACTOR type mappings
    """
    data = _native_image(path)

    pos = data.find(E9_CONFIG_MAGIC)
    if pos < 0:
        raise ValueError(f"e9patch config magic not found in {path}")

    fields = E9_CONFIG_STRUCT.unpack_from(data, pos)
    magic, version, flags, loader_size, base, entry, fini, mmap, \
        num_maps0, num_maps1, maps0_off, maps1_off, \
        num_preinits, preinits_off, num_postinits, postinits_off, \
        num_inits, inits_off, num_finis, finis_off, \
        num_traps, traps_off, handler = fields

    result = {
        "loader_base": base,
        "loader_size": loader_size,
        "entry": entry,
        "num_traps": num_traps,
        "trap_addrs": (),
        "maps": [],
        "reserves": [],
        "trampolines": [],
        "refactors": [],
    }
    if (num_traps > 0 and traps_off > 0
            and pos + traps_off + num_traps * E9_TRAP_STRUCT.size <= len(data)):
        trap_start = pos + traps_off
        result["trap_addrs"] = tuple(
            E9_TRAP_STRUCT.unpack_from(data, trap_start + i * E9_TRAP_STRUCT.size)[0]
            for i in range(num_traps)
        )

    for level, num_maps, maps_off in [
        (0, num_maps0, maps0_off),
        (1, num_maps1, maps1_off),
    ]:
        map_start = pos + maps_off
        if map_start + num_maps * 12 > len(data):
            raise ValueError(f"e9patch config maps overflow in {path}")
        for i in range(num_maps):
            addr_s32, file_off_pages, bitfield = E9_MAP_STRUCT.unpack_from(
                data, map_start + i * 12
            )
            size_pages = bitfield & 0xFFFFF
            map_type = (bitfield >> 20) & 0x3
            r = (bitfield >> 28) & 1
            w = (bitfield >> 29) & 1
            x = (bitfield >> 30) & 1
            absolute = bool((bitfield >> 31) & 1)

            vaddr = addr_s32 * PAGE_SIZE
            vsize = size_pages * PAGE_SIZE
            prot = f"{'r' if r else '-'}{'w' if w else '-'}{'x' if x else '-'}"
            mapping = {
                "address": vaddr,
                "file_offset": file_off_pages * PAGE_SIZE,
                "size": vsize,
                "type": E9MapType(map_type),
                "prot": prot,
                "absolute": absolute,
            }
            result["maps"].append(mapping)

            # type_name = ["TRAMPOLINE", "RESERVE", "REFACTOR"][map_type]
            if map_type == E9MapType.RESERVE:
                result["reserves"].append((vaddr, vsize, prot))
            elif map_type == E9MapType.TRAMPOLINE:
                result["trampolines"].append((vaddr, vsize, prot))
            elif map_type == E9MapType.REFACTOR:
                result["refactors"].append((vaddr, vsize, prot))

    return result


def prune_cwe805_b0_optional_returns(
    error: QEMUIncompatibleE9ArtifactError,
    workdir: Path,
    original_binary: Path,
    allocator,
    already_excluded: Set[int],
    *, observation_calls=None,
) -> Set[int]:
    """Return B0 trap PCs only when every trap is an optional CWE-805 return.

    Required hooks (patch_loc, PLT entries, direct allocator returns, PoC trace
    returns, and observation-plan returns) are never eligible for pruning.
    """
    traps = set(error.trap_addrs)
    if not error.num_traps or len(traps) != error.num_traps:
        return set()
    optional = cwe805_optional_indirect_returns(workdir, original_binary, allocator,
                                                observation_calls=observation_calls)
    if traps <= (optional - already_excluded):
        return traps
    return set()


def _build_e9_and_extract_metadata(
    workdir: Path,
    original_binary: Path,
    metadata_path: Path,
    output_binary: Path,
    patch_addr: str,
    spec: InstrumentationSpec,
    *,
    allocator=None,
    use_plt: bool = False,
    patch_action: Optional[str] = None,
    plugin_name: Optional[str] = None,
    raise_on_cmd_fail: bool = False,
    require_qemu_compatible: bool = True,
) -> E9RuntimeMetadata:
    """Build one artifact/metadata pair under the caller's execution policy.

    Existing verifier builds require QEMU compatibility and may prune optional
    CWE-805 return hooks. Native-only generations retain their exact hook set.
    """
    excluded: Set[int] = set()
    current_spec = spec
    for _ in range(4):
        for output, fmt in ((metadata_path, "json"), (output_binary, None)):
            cmd = (e9tool_command(current_spec, output, original_binary, fmt=fmt)
                   if fmt is not None else _prepare_e9_backend_command(metadata_path, output_binary))
            print(" ".join(cmd))
            result = subprocess.run(cmd, cwd=workdir)
            if result.returncode != 0:
                if raise_on_cmd_fail:
                    raise RuntimeError(
                        f"{Path(cmd[0]).name} failed with exit code {result.returncode}: "
                        f"cannot create {output.name}")
                label = "dumping patch metadata" if fmt is not None else "preparing patch"
                print(f"Error {label}: {result.stderr}")
                exit(1)
            if not raise_on_cmd_fail:
                if fmt is not None:
                    print("Patch metadata dumped successfully")
                else:
                    print(f"Prepare patch succeeded, patched binary at {output_binary}")
        try:
            return extract_e9_runtime_metadata(
                output_binary,
                metadata_path,
                original_binary,
                int(patch_addr, 0),
                require_qemu_compatible=require_qemu_compatible,
            )
        except QEMUIncompatibleE9ArtifactError as error:
            if not (use_plt and allocator is not None and patch_action and plugin_name):
                raise
            new_traps = prune_cwe805_b0_optional_returns(
                error, workdir, original_binary, allocator, excluded)
            if not new_traps:
                raise
            excluded |= new_traps
            print(
                f"Pruning {len(new_traps)} optional CWE-805 indirect return(s) "
                f"requiring E9 B0 traps ({len(excluded)} total)"
            )
            current_spec, use_plt = cwe805_instrumentation(
                workdir, original_binary, allocator, patch_addr,
                patch_action, plugin_name, exclude_optional_returns=excluded)
    raise RuntimeError(f"failed to eliminate E9 B0 traps for {output_binary.name}")


def run_fix(configdir: Path, config_path: Path, workdir: Path):
    print(f"Running fix command in {workdir} with config {config_path}")
    result = subprocess.run(["just", "fix", str(workdir)], cwd=configdir, env=os.environ.copy(), capture_output=True, text=True)
    if result.returncode != 0:
        print(f"Error running fix: {result.stderr}")
    else:
        print(f"Fix output: {result.stdout}")


@_native_metadata_work()
def extract_e9_runtime_metadata(
    patched_binary: Path,
    metadata_path: Optional[Path] = None,
    original_binary: Optional[Path] = None,
    patch_addr: Optional[int] = None,
    *,
    require_qemu_compatible: bool = False,
) -> E9RuntimeMetadata:
    """Extract the exact E9 runtime metadata of one patched artifact.

    The exclusion list is the exact union of the loader interval, every
    RESERVE map, and every TRAMPOLINE map of the parsed artifact.  REFACTOR
    maps execute relocated original instructions at original virtual
    addresses and are never excluded.  An excluded map with the absolute
    flag set is rejected: the current setup only emits relative mappings,
    and applying load_bias to an absolute address would be wrong. Builders set
    require_qemu_compatible before publishing authority: current QEMU loaders
    cannot execute any B0 trap's required seccomp filter. Identity-only decoding
    may still inspect those artifacts without authorizing their execution.
    """
    # Invalidate first: malformed or stale producer evidence must never
    # leave an earlier sidecar available to a consumer.
    Path(str(patched_binary) + ".e9map.json").unlink(missing_ok=True)
    cfg = parse_e9patch_config(patched_binary)
    if require_qemu_compatible and cfg["num_traps"]:
        Path(str(patched_binary) + ".brobs.json").unlink(missing_ok=True)
        raise QEMUIncompatibleE9ArtifactError(
            f"QEMU-incompatible E9 artifact {patched_binary.name}: "
            f"num_patched_B0={cfg['num_traps']} requires loader seccomp support; "
            "required hooks were not dropped; regenerate a trap-free artifact",
            num_traps=cfg["num_traps"],
            trap_addrs=cfg["trap_addrs"],
        )
    loader_base = cfg["loader_base"]
    loader_size = cfg["loader_size"]
    ranges: List[Tuple[int, int]] = [
        (loader_base, loader_base + loader_size)]
    print(f"E9 loader range: 0x{loader_base:x}-0x{loader_base + loader_size:x}")

    for mapping in cfg["maps"]:
        if mapping["type"] == E9MapType.REFACTOR:
            continue
        if mapping["absolute"]:
            raise ValueError(
                f"absolute E9 {mapping['type'].name} map at "
                f"0x{mapping['address']:x} is not supported: setup only "
                f"emits relative mappings")
        ranges.append((mapping["address"],
                       mapping["address"] + mapping["size"]))
    exclude_ranges = normalize_address_ranges(ranges)
    print(f"E9 exclude ranges: {serialize_exclude_ranges(exclude_ranges)}")

    relocated_calls: Tuple[Tuple[int, int, int], ...] = ()
    instruction_pairs = []
    patch_is_direct_jump = False
    if metadata_path is not None and original_binary is not None \
            and patch_addr is not None:
        call_jumps, instruction_pairs, patch_is_direct_jump = _extract_instruction_relocations(
            patched_binary,
            metadata_path,
            original_binary,
            patch_addr,
        )
        relocated_calls = tuple(sorted(set(call_jumps)))
        if relocated_calls:
            print(f"E9 relocated call jump(s): "
                  f"{E9RuntimeMetadata((), relocated_calls).relocated_calls_str()}")
        else:
            print("No relocated call-equivalent jump found for the patch site")

    if original_binary is not None:
        _persist_instruction_map(patched_binary, original_binary, instruction_pairs)
    return E9RuntimeMetadata(exclude_ranges, relocated_calls, patch_is_direct_jump,
                             num_traps=cfg["num_traps"])


def prepare_patch(
    configdir: Path, workdir: Path, binradar_env: Dict[str, str],
    predicates: binradar_taosc_predicates.SetupPredicates,
    survivors: Optional[List[int]] = None,
):
    print(f"Preparing patch in {workdir}")
    predicates_file = workdir / "predicates"
    original_binary = workdir / f"{binradar_env['BINARY']}.orig"
    brpatched_binary = workdir / f"{binradar_env['BINARY']}.brpatched"

    if not original_binary.exists():
        print(f"Error: original binary {original_binary.name} not found in {workdir}")
        exit(1)

    family, allocator = predicates.family, predicates.allocator
    observation = prepare_observation_plan(
        workdir, original_binary, int(binradar_env["PATCH_LOC"], 0), configdir=configdir)
    if observation["count"] and family not in (PredicateFamily.GENERIC_ERM, PredicateFamily.CWE805_ERM):
        raise ValueError("runtime observations require an ERM family")
    for record in predicates.records:
        binradar_taosc_predicates.validate_predicate_observations(record.parsed, observation["count"])
    binradar_env["BINRADAR_PATCH_KIND"] = family.value
    binradar_env.pop("BRPATCHED_CWE805_SITE", None)
    patch_format = read_patch_format(workdir)
    if patch_format is not None:
        print(f"Taosc patch-format: {patch_format} -> {family.value}")

    if family == PredicateFamily.CWE805_DIRECT:
        assert allocator is not None
        binradar_env["PATCH_TYPE"] = family.value
        binradar_env["TAOSC_TOTAL_PATCHES"] = "1"
        binradar_env["FILTER_TOTAL_PATCHES"] = "1"
        # The direct call-site metapatch has no predicate list: the E9
        # jnz(&mem[0],mem[0].size,dest) decision evaluates the complete access
        # against the allocation clamps.  A leftover predicates file is stale Taosc
        # output and must not be compiled in.  The binary is rebuilt with
        # BinRadar patch-id switching and [patch] logging (plan §7.4).
        if predicates_file.exists():
            print(f"Warning: ignoring stale {predicates_file.name} "
                  f"(CWE-805 direct call-site family)")
        binradar_env["TOTAL_PATCHES"] = "1"
        dest = None
        destinations_file = workdir / "patch-destination"
        if not destinations_file.exists():
            destinations_file_original = workdir / "destinations"
            if destinations_file_original.exists():
                shutil.copy(destinations_file_original, destinations_file)
        if destinations_file.exists():
            with destinations_file.open("r") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        dest = f"0x{line}"
                        break
        if dest is None:
            print(f"Error: no destination found in {destinations_file}")
            exit(1)
        brpatch_source = workdir / "brpatch.c"
        shutil.copy(paths.BRPATCH_SOURCE, brpatch_source)
        brpatches_inc = workdir / "brpatches.inc"
        _emit_brpatches_inc(brpatches_inc, [])
        patch_addr = binradar_env["PATCH_LOC"]
        metadata_path = workdir / f"{binradar_env['BINARY']}.brpatched.json"
        spec, use_plt = cwe805_instrumentation(
            workdir, original_binary, allocator, patch_addr,
            f"if jnz({E9_MEM0_ACCESS},{dest})@brpatch goto", "brpatch")
        compile_defines = [f"-DTAOSC_DEST={dest}", "-DBRPATCH_CWE805",
                           f"-DBRPATCH_ALLOC_{allocator.kind.upper()}"]
        if use_plt:
            compile_defines.append("-DBRPATCH_CWE805_PLT")
        cmd = [paths.e9compile(), "brpatch.c"] + compile_defines
        print(" ".join(cmd))
        result = subprocess.run(cmd, cwd=workdir)
        if result.returncode != 0:
            print(f"Error compiling patch: {result.stderr}")
            exit(1)
        else:
            print(f"Patch compiled successfully")

        # E9 supplies the effective address and width at the matched site;
        # allocator hooks and the decision share the exact metadata/build spec.
        metadata = _build_e9_and_extract_metadata(
            workdir, original_binary, metadata_path, brpatched_binary,
            patch_addr, spec, allocator=allocator, use_plt=use_plt,
            patch_action=f"if jnz({E9_MEM0_ACCESS},{dest})@brpatch goto",
            plugin_name="brpatch",
        )
        binradar_utils.set_e9_metadata(
            binradar_env, "brpatched",
            metadata.exclude_ranges_str(), metadata.relocated_calls_str())
        publish_artifact_observations(brpatched_binary, original_binary)
        # A direct jump has no memory operand. jnz receives width zero and
        # cannot select any repair destination, independently of the PoC.
        if metadata.patch_is_direct_jump:
            binradar_env["BRPATCHED_CWE805_SITE"] = "direct-jump"
        print(f"Using CWE-805 direct call-site patch at "
              f"{binradar_env['PATCH_LOC']} (candidate id 1)")
        _remove_cached_artifact(workdir, binradar_env)
        return

    if family == PredicateFamily.TAOSC_SPECIALIZED:
        # No predicates: taosc generated a specialized (CWE-369/476/617)
        # patch.  Reuse the prebuilt binary when present.
        binradar_env["PATCH_TYPE"] = family.value
        binradar_env["TAOSC_TOTAL_PATCHES"] = "1"
        binradar_env["FILTER_TOTAL_PATCHES"] = "1"
        if brpatched_binary.exists():
            metadata_path = workdir / f"{binradar_env['BINARY']}.brpatched.json"
            patch_addr = int(binradar_env["PATCH_LOC"], 0)
            metadata = extract_e9_runtime_metadata(
                brpatched_binary,
                metadata_path if metadata_path.exists() else None,
                original_binary,
                patch_addr,
                require_qemu_compatible=True,
            )
            binradar_utils.set_e9_metadata(
                binradar_env, "brpatched",
                metadata.exclude_ranges_str(), metadata.relocated_calls_str())
            publish_artifact_observations(brpatched_binary, original_binary)
            binradar_env["TOTAL_PATCHES"] = "1"
            print(f"Using existing brpatched binary at {brpatched_binary} to extract trampoline info.")
            _remove_cached_artifact(workdir, binradar_env)
            return
        # No prebuilt binary and no predicates: build the artifacts with
        # zero candidates (TOTAL_PATCHES=0); binradar.py handles the
        # no-patch case.
        binradar_env["TAOSC_TOTAL_PATCHES"] = "0"
        binradar_env["FILTER_TOTAL_PATCHES"] = "0"
        print(f"Warning: no {predicates_file.name} and no prebuilt "
              f"brpatched binary in {workdir}; building with zero "
              f"candidate patches")

    shutil.copy(paths.BRPATCH_SOURCE, workdir / "brpatch.c")
    _prepare_table(configdir, workdir, binradar_env, predicates, survivors, reuse_bootstrap=False)


def _prepare_table(configdir: Path, workdir: Path, binradar_env: Dict[str, str],
                   predicates: binradar_taosc_predicates.SetupPredicates,
                   survivors: Optional[List[int]], *, reuse_bootstrap: bool) -> None:
    family, allocator = predicates.family, predicates.allocator
    predicate_records = predicates.records
    if not predicate_records:
        print(f"Warning: no ERM predicates in {workdir}; "
              f"building with zero candidate patches")

    # Filter IDs index this invocation's validated source snapshot, not a
    # persisted filter from a previous run. Only final runtime IDs change.
    patch_records = predicate_records
    if survivors is not None:
        patch_records = []
        for new_id, patch_id in enumerate(survivors, start=1):
            record = predicate_records[patch_id - 1]
            patch_records.append(record if new_id == patch_id else PredicateRecord(
                new_id, record.source_line, record.source_text, record.parsed))
        print(f"[filter] selected {len(patch_records)} of "
              f"{len(predicate_records)} predicates")
    binradar_env["PATCH_TYPE"] = family.value
    binradar_env["TAOSC_TOTAL_PATCHES"] = str(len(predicate_records))
    binradar_env["FILTER_TOTAL_PATCHES"] = str(len(patch_records))

    # The static table embeds only the first 30 ids. The cached runtime
    # selects its descriptor at launch and contains no predicate table.
    selected = patch_records[:30]
    binradar_env["TOTAL_PATCHES"] = str(len(selected))
    if not reuse_bootstrap or selected != predicate_records[:30]:
        _build_static_table(workdir, binradar_env, family, allocator, selected)
    if reuse_bootstrap and len(selected) > 1:
        write_runtime_predicates(workdir / RUNTIME_MANIFEST_NAME, family, patch_records,
                                 observation=load_observation_binding(workdir))
    else:
        build_cached_artifact(workdir, configdir, binradar_env, family, allocator,
                              selected, survived=patch_records)


def _build_static_table(workdir: Path, binradar_env: Dict[str, str], family: PredicateFamily,
                        allocator: Optional[AllocatorTrace], selected: List[PredicateRecord]) -> None:
    original_binary = workdir / f"{binradar_env['BINARY']}.orig"
    brpatched_binary = workdir / f"{binradar_env['BINARY']}.brpatched"
    destinations_file = workdir / "patch-destination"
    if not destinations_file.exists():
        destinations_file_original = workdir / "destinations"
        if destinations_file_original.exists():
            shutil.copy(destinations_file_original, destinations_file)
    if not destinations_file.exists():
        print(f"Error: {destinations_file.name} file not found in {workdir}")
        exit(1)
    dest = None
    with destinations_file.open("r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            dest = f"0x{line}" # Use first line
            break
    if dest is None:
        print(f"Error: no destination found in {destinations_file}")
        exit(1)
    print(f"Targeting top {len(selected)} of {binradar_env['FILTER_TOTAL_PATCHES']} filter survivor(s)")
    _emit_brpatches_inc(workdir / "brpatches.inc", selected)
    patch_addr = binradar_env["PATCH_LOC"]
    metadata_path = workdir / f"{binradar_env['BINARY']}.brpatched.json"
    compile_defines = [f"-DTAOSC_DEST={dest}"]
    use_plt = False
    patch_action = "if dest(state)@brpatch goto"
    if family == PredicateFamily.CWE805_ERM:
        assert allocator is not None
        spec, use_plt = cwe805_instrumentation(
            workdir, original_binary, allocator, patch_addr,
            patch_action, "brpatch")
        compile_defines.append("-DBRPATCH_CWE805")
        compile_defines.append(f"-DBRPATCH_ALLOC_{allocator.kind.upper()}")
        if use_plt:
            compile_defines.append("-DBRPATCH_CWE805_PLT")
    else:
        spec = InstrumentationSpec(
            ((patch_addr, patch_action),))
        spec = observation_instrumentation(workdir, original_binary, spec, "brpatch")
    cmd = [paths.e9compile(), "brpatch.c"] + compile_defines
    print(" ".join(cmd))
    result = subprocess.run(cmd, cwd=workdir)
    if result.returncode != 0:
        print(f"Error compiling patch: {result.stderr}")
        exit(1)
    else:
        print(f"Patch compiled successfully")

    metadata = _build_e9_and_extract_metadata(
        workdir, original_binary, metadata_path, brpatched_binary,
        patch_addr, spec, allocator=allocator,
        use_plt=use_plt, patch_action=patch_action, plugin_name="brpatch",
    )
    binradar_utils.set_e9_metadata(
        binradar_env, "brpatched",
        metadata.exclude_ranges_str(), metadata.relocated_calls_str())
    publish_artifact_observations(brpatched_binary, original_binary)


def _bootstrap_versions(workdir: Path, binary: str, cached: bool) -> dict:
    """Detect changes across the PoC run, never import artifacts from another setup."""
    from .native_exec import file_version

    names = [f"{binary}.orig", "patch-destination", "brpatch.c", "brpatches.inc",
             "brobs_plan.inc", "br-observation.h"]
    if cached:
        names.extend(("brpatch-cached.c", RUNTIME_MANIFEST_NAME))
    for suffix in ("brpatched", "brcached") if cached else ("brpatched",):
        names.extend(f"{binary}.{suffix}{ext}" for ext in ("", ".json", ".e9map.json", ".brobs.json"))
    versions = {name: file_version((workdir / name).stat()) for name in names}
    for name in ("observation-plan.json", "stack-size"):
        path = workdir / name
        if path.exists():
            versions[name] = file_version(path.stat())
    return versions


def _validate_setup_timeouts(env: Dict[str, str]) -> None:
    qasan_execution.Limits.from_env(env)
    # Validate seconds-based subject caps before building artifacts, without
    # changing their serialized spelling or starting unrelated tools.
    for name in ("BINRADAR_QEMU_EXEC_TIMEOUT",
                 "BINRADAR_PROBE_TRACER_TIMEOUT"):
        if name in env:
            binradar_utils.parse_positive_timeout(name, env[name])
    for name in ("BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP", "BINRADAR_REPLAY_CHILD_TIMEOUT"):
        if name not in env:
            continue
        value = env[name]
        replay = name == "BINRADAR_REPLAY_CHILD_TIMEOUT"
        try:
            seconds = int(value)
        except ValueError as exc:
            raise ValueError(f"{name} must be a positive integer in seconds") from exc
        if seconds <= 0 or (replay and (not re.fullmatch(r"[0-9]+", value)
                                       or seconds > (1 << 31) - 1)):
            raise ValueError(f"{name} must be a positive integer in seconds"
                             + (" <= 2147483647 (decimal)" if replay else ""))


def _copy_missing_poc(source: str, destination: str) -> str:
    """Populate missing POCs without replacing a workdir's saved snapshot."""
    if not Path(destination).exists():
        shutil.copy2(source, destination)
    return destination


def _prepare_original_settings(
        configdir: Path, workdir: Path, env: Dict[str, str],
        patch_location_file: Path) -> None:
    _validate_setup_timeouts(env)
    resolve_replay_no_observation_limit(env)
    env.pop("BRCACHE_MAX_BYTES", None)
    capture_limit = resolve_brcache_max_capture_bytes(env)
    if capture_limit is not None:
        env["BRCACHE_MAX_CAPTURE_BYTES"] = capture_limit
    for key in ("POC_INPUT", "POC_DIR", "BINARY", "TEST_CMD"):
        if key not in env or (key != "TEST_CMD" and not env[key].strip()):
            raise ValueError(f"{key} not found or empty in config.env")
    patch_location = patch_location_file.read_text().strip()
    try:
        address = int(patch_location, 16)
    except ValueError as exc:
        raise ValueError(f"invalid patch-location in {patch_location_file}") from exc
    if address < 0:
        raise ValueError(f"invalid patch-location in {patch_location_file}")
    env["PATCH_LOC"] = f"0x{address:x}"

    source = configdir / env["POC_DIR"]
    destination = workdir / env["POC_DIR"]
    if source.is_dir() and source.resolve() != destination.resolve():
        shutil.copytree(source, destination, dirs_exist_ok=True,
                        copy_function=_copy_missing_poc)
    if not destination.is_dir():
        raise FileNotFoundError(f"POC_DIR not found: {destination} (source: {source})")
    poc = workdir / env["POC_INPUT"]
    if not poc.is_file():
        source_poc = configdir / env["POC_INPUT"]
        if not source_poc.is_file():
            raise FileNotFoundError(f"POC_INPUT not found: {poc} (source: {source_poc})")
        poc.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_poc, poc)


def create_binradar_env(configdir: Path, config_path: Path, workdir: Path) -> Dict[str, str]:
    # Ordinary setup retains generated settings; original-only setup never
    # reads this file and starts exclusively from the subject configuration.
    env = dict()
    env_path = workdir / "binradar.env"
    if env_path.exists():
        env = load_env(env_path)
        env.pop("E9_EXCLUDE_RANGES", None)
        env.pop("E9_RELOCATED_CALL_JUMPS", None)
        env.pop("BRCACHE_MAX_CAPTURE_BYTES", None)
        env.pop(qasan_execution.MEMORY_KEY, None)
        for key in tuple(env):
            if key.startswith("PREFILTER_"):
                env.pop(key)
    env.update(load_env(config_path))
    _prepare_original_settings(configdir, workdir, env, workdir / "patch-location")
    return env


def _save_generation_env(env: Dict[str, str], output: Path) -> None:
    """Publish a complete generation configuration, never a partial file."""
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
                dir=output.parent, prefix=f".{output.stem}-", delete=False) as stream:
            temporary = Path(stream.name)
        save_env(env, temporary)
        os.replace(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _generation_metadata_file(configdir: Path, workdir: Path, name: str) -> Path:
    path = workdir / name
    if not path.exists():
        path = configdir / name
    if not path.is_file():
        raise FileNotFoundError(f"{name} not found in {workdir} or {configdir}")
    return path


def _generate_binradar(configdir: Path, workdir: Path) -> None:
    """Prepare neutral ERM capture without loading or synthesizing predicates."""
    configdir = configdir.resolve()
    workdir = workdir.resolve()
    format_file = _generation_metadata_file(configdir, workdir, "patch-format")
    patch_format = read_patch_format(format_file.parent)
    if patch_format is None:
        raise ValueError(f"patch-format is empty in {format_file}")
    families = {"ERM generic": PredicateFamily.GENERIC_ERM,
                "ERM CWE-805": PredicateFamily.CWE805_ERM}
    family = families.get(patch_format)
    output = workdir / "generate-binradar.env"
    if family is None:
        workdir.mkdir(parents=True, exist_ok=True)
        _save_generation_env({
            "BINRADAR_GENERATE_BINRADAR": "1",
            "BINRADAR_PATCH_KIND": "unsupported",
            "TOTAL_PATCHES": "0",
            "BINRADAR_GENERATION_PATCH_FORMAT": patch_format,
        }, output)
        return

    # config.env supplies settings, never a previous artifact's generated
    # counts, E9 map, selected family, or generation schedule.
    env = load_env(configdir / "config.env")
    for key in tuple(env):
        if key == "BRCACHE_MAX_CAPTURE_BYTES":
            continue
        if (key.startswith(("BRPATCHED_", "BRCACHED_", "BRCACHE_", "PREFILTER_",
                            "BINRADAR_GENERATE_", "BINRADAR_GENERATION_"))
                or key in {"E9_EXCLUDE_RANGES", "E9_RELOCATED_CALL_JUMPS",
                           "PATCH_LOC", "PATCH_TYPE", "BINRADAR_PATCH_KIND",
                           "TOTAL_PATCHES", "TAOSC_TOTAL_PATCHES",
                           "FILTER_TOTAL_PATCHES", "BINRADAR_CONCRETE_INPUT_SCHEDULE"}):
            env.pop(key)
    location = _generation_metadata_file(configdir, workdir, "patch-location")
    destination = next((directory / name
                        for directory in (workdir, configdir)
                        for name in ("patch-destination", "destinations")
                        if (directory / name).is_file()), None)
    if destination is None or not destination.read_text().strip():
        raise ValueError("patch-destination (or destinations) is required for --generate-binradar")
    allocator = None
    if family == PredicateFamily.CWE805_ERM:
        trace = workdir / "trace"
        if not trace.exists():
            trace = configdir / "trace"
        allocator = parse_allocator_trace(trace)
        if allocator is None:
            raise ValueError(f"ERM CWE-805 requires a complete allocator trace in {trace}")
    stack_size = _read_cached_stack_size(
        _generation_metadata_file(configdir, workdir, "stack-size"))

    workdir.mkdir(parents=True, exist_ok=True)
    _prepare_original_settings(configdir, workdir, env, location)
    original = ensure_original_binary(workdir, configdir, env)
    if not original.is_file():
        raise FileNotFoundError(f"original binary not found: {original}")
    cached_destination = workdir / "patch-destination"
    if destination != cached_destination:
        shutil.copy2(destination, cached_destination)
    shutil.copy(paths.BRPATCH_SOURCE, workdir / "brpatch.c")
    metadata = build_cached_binary(
        workdir, configdir, env, family, allocator, persist_metadata=False)
    write_runtime_predicates(workdir / RUNTIME_MANIFEST_NAME, family, [],
                             observation=load_observation_binding(workdir))
    binradar_utils.set_e9_metadata(
        env, "brcached", metadata.exclude_ranges_str(), metadata.relocated_calls_str())
    env.update({
        "BINRADAR_GENERATE_BINRADAR": "1", "BINRADAR_GENERATE_CONCRETE": "0",
        "BINRADAR_FEEDBACK_MODE": "1", "BINRADAR_PATCH_KIND": family.value,
        "TOTAL_PATCHES": "0", "BRPATCHED_TOTAL_PATCHES": "0",
        "FILTER_TOTAL_PATCHES": "0", "BRCACHE_STACK_SIZE": str(stack_size),
    })
    _save_generation_env(env, output)
    print(f"cached generation environment saved to {output}")


def _generate_concrete(configdir: Path, workdir: Path, *, execution_policy: dict | None = None) -> None:
    """Prepare only original execution inputs; never invoke patch setup."""
    configdir = configdir.resolve()
    workdir = workdir.resolve()
    env = load_env(configdir / "config.env")
    if execution_policy is not None:
        from .gpe_policy import validate_execution_policy
        effective = validate_execution_policy(execution_policy)['effective']
        for field, key in (
                ('case_timeout', 'BINRADAR_QEMU_EXEC_TIMEOUT'),
                ('memory_mb', 'BINRADAR_QEMU_MEMORY_MB'),
                ('concrete_child_timeout', 'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP'),
                ('child_timeout', 'BINRADAR_FORKSERVER_CHILD_TIMEOUT'),
                ('replay_child_timeout', 'BINRADAR_REPLAY_CHILD_TIMEOUT'),
                ('replay_no_observation_limit', 'BINRADAR_REPLAY_NO_OBSERVATION_LIMIT'),
                ('qemu_rand_seed', 'QEMU_RAND_SEED')):
            env[key] = str(effective[field])
    # Capture and layout are resolved from the subject by the owned GPE
    # preparation, not forwarded to the independent original-only stream.
    env.pop("BRCACHE_MAX_CAPTURE_BYTES", None)
    env.pop("TAOSC_LLM_MOUNT_NAMESPACE", None)
    for key in tuple(env):
        if key.startswith('BINRADAR_OBS_'):
            env.pop(key)
    schedule = resolve_concrete_input_schedule(None, env)
    validate_original_baseline(
        schedule, env.get("BINRADAR_FEEDBACK_MODE", "0") == "1")
    patch_location_file = workdir / "patch-location"
    if not patch_location_file.exists():
        patch_location_file = configdir / "patch-location"
    # Missing location must fail before creating a workdir, not run Taosc.
    if not patch_location_file.is_file():
        raise FileNotFoundError(f"patch-location not found in {workdir} or {configdir}")
    workdir.mkdir(parents=True, exist_ok=True)
    _prepare_original_settings(configdir, workdir, env, patch_location_file)
    original = ensure_original_binary(workdir, configdir, env)
    if not original.is_file():
        raise FileNotFoundError(f"original binary not found: {original}")
    # These are execution settings, not fabricated patch-family metadata.
    env["TOTAL_PATCHES"] = "0"
    env["BINRADAR_GENERATE_CONCRETE"] = "1"
    env["BINRADAR_CONCRETE_INPUT_SCHEDULE"] = schedule
    output = workdir / "generate-concrete.env"
    _save_generation_env(env, output)
    print(f"original execution environment saved to {output}")


def _setup_filter_decision(
    patch_id: int,
    result,
    patch_result: Optional[binradar_verifier.BinRadarPatchResult],
    original_fault_addr: int,
) -> Tuple[bool, str]:
    """Apply the POC filter policy to one concrete candidate observation."""
    if result is None:
        note = "runtime execution failed (kept fail-open)"
        print(f"[filter] [patch {patch_id}] {note}")
        return True, note
    if patch_result is not None and patch_result.crashed():
        note = "patch expression trapped"
        print(f"[filter] [patch {patch_id}] {note}; filtered out")
        return False, note
    if result.is_crash() and result.fault_addr == original_fault_addr:
        note = f"still crashes at original fault address {result.fault_addr:#x}"
        print(f"[filter] [patch {patch_id}] {note}; filtered out")
        return False, note
    return True, ""


def _setup_match_suffix(remaining, previous, current):
    """Transfer first differences only through identical pre-branch states.

    Each pending candidate disagreed with the last valid representative at a
    known index. Before that index it necessarily chose the old branch. At
    that index we know its actual branch (including traps), but nothing later.
    """
    common = 0
    fork = None
    for old, new in zip(previous, current):
        if not old.same_inputs(new):
            break
        if old.branch != new.branch:
            fork = old.branch, new.branch
            break
        common += 1
    if not common and fork is None:
        return list(reversed(remaining)), 0

    eligible = []
    for patch_id in reversed(remaining):
        index, actual = remaining[patch_id]
        if index < common:
            continue  # Same mismatch, so this candidate needs its own run later.
        if fork is not None:
            if index > common:
                remaining[patch_id] = common, fork[0]
                continue
            if actual != fork[1]:
                continue
        eligible.append(patch_id)
    return eligible, common + int(fork is not None)


def run_setup_filter(
    configdir: Path,
    workdir: Path,
    binradar_env: Dict[str, str],
    predicates: binradar_taosc_predicates.SetupPredicates,
) -> List[int]:
    """Filter prepared candidates by executing the POC.

    A probe of the original binary is required because the filter rejects only
    crashes at the original fault address.  Multi-candidate ERM workdirs run
    representatives through `.brcached` and reuse complete branch vectors;
    singleton and non-ERM families use `.brpatched`.  Unusable executions are
    kept fail-open, matching the former pipeline FILTER policy.
    """
    start = time.time()
    family = predicates.family
    if family in (PredicateFamily.GENERIC_ERM, PredicateFamily.CWE805_ERM):
        runtime_records = predicates.records
    else:
        runtime_records = [
            PredicateRecord(patch_id, patch_id, family.value, family.value)
            for patch_id in range(1, int(binradar_env["TOTAL_PATCHES"]) + 1)
        ]

    filter_file = workdir / "filter.sbsv"
    if not runtime_records:
        write_filter(
            filter_file, [], time.time() - start,
            kind=family.value,
            sha256=predicates.sha256,
        )
        binradar_env["FILTER_TOTAL_PATCHES"] = "0"
        return []

    poc = resolve_poc(configdir, workdir, binradar_env["POC_INPUT"])
    if poc is None:
        raise RuntimeError(
            f"POC input {binradar_env['POC_INPUT']} not found in "
            f"{workdir} or {configdir}")
    runner = binradar_verifier.BinRadarQemuRunner.from_env(
        str(workdir), binradar_env)
    probe = runner.test_with_original(str(poc))
    if probe is None:
        raise RuntimeError("setup filter could not probe the original binary")
    if not probe.patch_hit():
        raise RuntimeError("setup filter probe did not reach PATCH_LOC")
    if not probe.is_crash():
        raise RuntimeError("setup filter POC did not crash the original binary")
    if not probe.patch_func_hit():
        raise RuntimeError("setup filter probe did not reach the patch function")
    if probe.multi_patch_func():
        raise RuntimeError(
            "setup filter does not support multiple patch-function hits")

    compiled_total = int(binradar_env["TOTAL_PATCHES"])
    all_ids = [record.runtime_id for record in runtime_records]
    cached_predicates = None
    if family in (PredicateFamily.GENERIC_ERM, PredicateFamily.CWE805_ERM) \
            and len(runtime_records) > 1:
        coverage = binradar_verifier.load_cached_predicate_set(
            workdir / RUNTIME_MANIFEST_NAME,
            workdir / f"{binradar_env['BINARY']}.brcached",
            family.value,
            int(binradar_env.get("BRCACHE_STACK_SIZE", "0"), 0),
            all_ids,
        )
        if coverage.predicates is None:
            print(f"Warning: setup predicate cache disabled: {coverage.reason}")
        else:
            cached_predicates = coverage.predicates

    decisions: Dict[int, Tuple[bool, str]] = {}

    def run_individual(patch_id: int) -> Tuple[bool, str]:
        if patch_id > compiled_total:
            note = "cached execution unusable and candidate is not compiled (kept fail-open)"
            print(f"[filter] [patch {patch_id}] {note}")
            return True, note
        result, patch_result = runner.test_with_patched(str(patch_id), str(poc))
        return _setup_filter_decision(
            patch_id, result, patch_result, probe.fault_addr)

    if cached_predicates is None:
        for patch_id in all_ids:
            decisions[patch_id] = run_individual(patch_id)
    else:
        # Reverse insertion makes popitem() take the first pending source id
        # without shifting a list on every unusable execution.
        remaining = dict.fromkeys(reversed(all_ids))
        previous = ()
        match_pool = None
        match_workers = (min(8, os.cpu_count() or 1) if family == PredicateFamily.GENERIC_ERM
                         and len(all_ids) >= 10_000 else 0)
        with ExitStack() as resources:
            while remaining:
                representative, _ = remaining.popitem()
                print(f"[filter] [cache-run] [patch {representative}]")
                result, cached = runner.test_with_cached(
                    representative, cached_predicates[representative], str(poc))
                if result is None or cached is None:
                    decisions[representative] = run_individual(representative)
                    continue
                observed = cached.br_selection
                environments = binradar_verifier.prepare_generic_environments(cached.snapshots)
                try:
                    evaluated = binradar_verifier.evaluate_cached_predicate(
                        cached_predicates[representative], cached.snapshots, environments)
                except (IndexError, ValueError):
                    evaluated = None
                if evaluated != observed:
                    print(f"Warning: setup cached branch mismatch for patch "
                          f"{representative}; using individual execution")
                    decisions[representative] = run_individual(representative)
                    continue

                decision = _setup_filter_decision(
                    representative, result, binradar_verifier.BinRadarPatchResult(representative, observed),
                    probe.fault_addr)
                decisions[representative] = decision
                if not remaining:
                    break
                eligible, start_index = _setup_match_suffix(remaining, previous, cached.snapshots)
                previous = cached.snapshots
                if start_index == len(observed):
                    for patch_id in eligible:
                        decisions[patch_id] = decision
                        del remaining[patch_id]
                    continue
                if not eligible:
                    continue

                match = binradar_taosc_predicates.match_cached_predicate_ids
                if match_workers > 1 and len(eligible) >= match_workers * 32:
                    if match_pool is None:
                        binradar_taosc_predicates.precompile_generic_predicates(cached_predicates)
                        match_pool = resources.enter_context(multiprocessing.get_context("fork").Pool(
                            match_workers, initializer=binradar_taosc_predicates.initialize_predicate_match_worker,
                            initargs=(cached_predicates,)))
                        print(f"[filter] [parallel-match] [workers {match_workers}]")
                    chunk = (len(eligible) + match_workers - 1) // match_workers
                    tasks = [(eligible[offset:offset + chunk], cached.snapshots, observed, environments, start_index)
                             for offset in range(0, len(eligible), chunk)]
                    proofs = chain.from_iterable(match_pool.map(match, tasks))
                    del tasks  # Do not pin this capture through later serial rounds.
                else:
                    proofs = match((eligible, cached.snapshots, observed, environments, start_index),
                                   cached_predicates)
                for patch_id, proof in zip(eligible, proofs, strict=True):
                    if proof[0] == len(observed):
                        decisions[patch_id] = decision
                        del remaining[patch_id]
                    elif proof[0] < 0:
                        # A gap is not a mismatch witness. Retry the next group
                        # from its first hit, never infer from a partial proof.
                        previous = ()
                    else:
                        remaining[patch_id] = proof

    results = [
        (record.source_line, decisions[record.runtime_id][0],
         decisions[record.runtime_id][1], record.source_text)
        for record in runtime_records
    ]
    write_filter(
        filter_file, results, time.time() - start,
        kind=family.value,
        sha256=predicates.sha256,
    )
    survivors = [patch_id for patch_id in all_ids if decisions[patch_id][0]]
    binradar_env["FILTER_TOTAL_PATCHES"] = str(len(survivors))
    return survivors


def cmd_setup(configdir: Path, workdir: Path):
    configdir = configdir.resolve()
    config_path = configdir / "config.env"
    if not config_path.exists():
        print(f"Error: config.env not found in {configdir}")
        return

    if not workdir.exists():
        print(f"Creating working directory at {workdir}")
        workdir.mkdir(parents=True, exist_ok=True)
        if not (workdir / "patch-location").exists():
            run_fix(configdir, configdir / "config.env", workdir)

    workdir = workdir.resolve()
    binradar_env = create_binradar_env(configdir, config_path, workdir)
    binradar_env_path = workdir / "binradar.env"

    # Pin validation and filter metadata to one source snapshot. All stages
    # share its records; a later setup invocation loads a new snapshot.
    try:
        predicates = load_setup_predicates(workdir)
    except ValueError as e:
        print(f"Error: {e}")
        exit(1)

    # Never let a stale filter narrow the bootstrap artifact. The result file
    # remains persisted evidence, not an intermediate input to this invocation.
    (workdir / "filter.sbsv").unlink(missing_ok=True)
    prepare_patch(configdir, workdir, binradar_env, predicates)
    erm = predicates.family in (PredicateFamily.GENERIC_ERM, PredicateFamily.CWE805_ERM)
    if erm:
        binary = binradar_env["BINARY"]
        cached = len(predicates.records) > 1
        bootstrap = _bootstrap_versions(workdir, binary, cached)
    survivors = run_setup_filter(configdir, workdir, binradar_env, predicates)

    if erm:
        if bootstrap != _bootstrap_versions(workdir, binary, cached):
            raise RuntimeError("setup artifacts changed during filtering; rerun setup")
        # Filtering is a stable subsequence: equal length implies identical ids.
        if len(survivors) != len(predicates.records):
            _prepare_table(configdir, workdir, binradar_env, predicates, survivors, reuse_bootstrap=True)
    else:
        # Direct and specialized singleton artifacts have no predicate table
        # to rebuild; the persisted count alone hides a rejected candidate.
        binradar_env["TOTAL_PATCHES"] = str(len(survivors))
        binradar_env["FILTER_TOTAL_PATCHES"] = str(len(survivors))

    save_env(binradar_env, binradar_env_path)
    print(f"binradar environment variables saved to {binradar_env_path}")


def main():
    from . import gpe_generation

    parser = argparse.ArgumentParser(
        description="binradar-setup: prepare original-only execution inputs, "
                    "build native GPE generations, or build and filter legacy artifacts")
    generation = parser.add_mutually_exclusive_group()
    generation.add_argument("--generate-concrete", action="store_true",
                            help="prepare generate-concrete.env for original execution only")
    generation.add_argument("--generate-binradar", action="store_true",
                            help="prepare generate-binradar.env and a neutral ERM cache")
    generation.add_argument("--generate-gpe", action="store_true",
                            help="build a native selectable .brgpatched generation (not verification)")
    parser.add_argument("-c", "--configdir", type=Path, default=Path.cwd(),
                        help="Config directory (default: current directory)")
    parser.add_argument("-w", "--workdir", type=Path,
                        default=Path.cwd() / "workdir",
                        help="Working directory (default: ./workdir)")
    parser.add_argument('--collection-execution-policy', type=Path,
                        help='saved typed producer overrides; requires --generate-concrete')
    gpe_options = parser.add_argument_group("GPE generation")
    gpe_generation.add_arguments(gpe_options)
    subparsers = parser.add_subparsers(dest="command", metavar="setup")

    setup_parser = subparsers.add_parser(
        "setup", help="filter candidate patches and generate "
                      "<BINARY>.brpatched, .brcached, and binradar.env")
    setup_parser.add_argument("-c", "--configdir", type=Path, required=False,
                              default=Path.cwd(),
                              help="Config directory (default: current directory)")
    setup_parser.add_argument("-w", "--workdir", type=Path, required=False,
                              default=Path.cwd() / "workdir",
                              help="Working directory (default: ./workdir)")

    args = parser.parse_args()
    if args.collection_execution_policy is not None and not args.generate_concrete:
        parser.error('--collection-execution-policy requires --generate-concrete')
    if not args.generate_gpe:
        supplied = [action.option_strings[0] for action in gpe_options._group_actions
                    if getattr(args, action.dest) is not None]
        if supplied:
            parser.error(f"{', '.join(supplied)} require --generate-gpe")
    if args.generate_gpe:
        if args.command is not None:
            parser.error("--generate-gpe cannot be combined with setup")
        if args.concrete_run is None or args.output is None:
            parser.error("--generate-gpe requires --concrete-run and --output")
        try:
            gpe_generation.prepare(args)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            parser.exit(1, f"Error: {exc}\n")
    elif args.generate_concrete or args.generate_binradar:
        mode = "--generate-binradar" if args.generate_binradar else "--generate-concrete"
        if args.command is not None:
            parser.error(f"{mode} cannot be combined with setup")
        try:
            if args.generate_concrete:
                from .gpe_policy import load_execution_policy
                policy = (load_execution_policy(args.collection_execution_policy)
                          if args.collection_execution_policy is not None else None)
                _generate_concrete(args.configdir, args.workdir, execution_policy=policy)
            else:
                _generate_binradar(args.configdir, args.workdir)
        except (OSError, ValueError, RuntimeError) as exc:
            parser.exit(1, f"Error: {exc}\n")
    elif args.command == "setup":
        cmd_setup(args.configdir, args.workdir)
    else:
        parser.error("choose setup, --generate-concrete, --generate-binradar, or --generate-gpe")


if __name__ == "__main__":
    main()
