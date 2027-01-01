"""Validated runtime observation plans, generated tables and artifact binding.

This module never reads guest memory. Runtime authority comes from the exact
original/plan/patched artifact hashes, not from a CRC or an environment FD.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.elffile import ELFFile

from . import paths

REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
ZERO_SHA256 = "0" * 64
PROBE_MARKER = bytes.fromhex("0f1f840042524f420f05c3")
PROBE_SYSCALL_OFFSET = 8
RUNTIME_ENVIRONMENT_KEYS = ("BINRADAR_BROBS_PC", "BINRADAR_BROBS_COUNT",
                            "BINRADAR_BROBS_CRC32", "BINRADAR_BROBS_SHA256")
_MAX_STACK = 1024 * 1024
_MAX_SLOTS = 64
_KIND = {"reg": 0, "global": 1, "deref_chain": 2, "heap_meta": 3}
_ROOT = {"reg": 0, "stack": 1, "global": 2, "alloc_site": 3}
_META = {"obj_size": 0, "obj_remaining": 1, "is_live": 2, "obj_offset": 3}
_ALLOCATORS = {"malloc": 0, "calloc": 1, "realloc": 2, "free": 3,
               "__libc_malloc": 0, "__libc_calloc": 1, "__libc_realloc": 2,
               "__libc_free": 3}


def zero_observation_binding() -> dict:
    return {"schema_version": 1, "count": 0, "plan_sha256": ZERO_SHA256, "plan_crc32": 0}


def cleared_observation_environment() -> dict[str, str]:
    return dict(zip(RUNTIME_ENVIRONMENT_KEYS, ("0", "0", "0", ZERO_SHA256)))


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate observation JSON key: {key}")
        result[key] = value
    return result


def _read_json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError(f"missing/invalid observation metadata: {path}")
    result = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(result, dict):
        raise ValueError("observation metadata must be an object")
    return result


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _integer(value, low=0, high=(1 << 64) - 1) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid observation integer/range")
    return value


def _address(value) -> int:
    if type(value) is int:
        return _integer(value)
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", value):
        raise ValueError("observation address must be hexadecimal ELF VA")
    return int(value, 16)


def _hash(value) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("invalid observation SHA-256")
    return value


def _validate_plan(plan: dict) -> list[dict]:
    if plan.get("schema_version") != 1:
        raise ValueError("unsupported observation plan schema")
    slots = plan.get("slots")
    if not isinstance(slots, list) or len(slots) > _MAX_SLOTS:
        raise ValueError("invalid observation slot count")
    fallback = plan.get("k0_fallback")
    if "k0_fallback" in plan and type(fallback) is not bool:
        raise ValueError("invalid observation k0_fallback flag")
    is_fallback = fallback is True
    status = plan.get("analysis_status")
    if is_fallback:
        if not isinstance(status, str) or not status or status == "execution_error":
            raise ValueError(f"observation plan cannot fall back to K=0: {status!r}")
        if slots:
            raise ValueError("k0 fallback observation plan cannot contain slots")
    else:
        if status not in ("ok", "no_additional_separating_slot"):
            raise ValueError(f"observation plan is incomplete or diagnostic-only: {status!r}")
        if slots and status != "ok":
            raise ValueError("non-successful observation plan contains slots")
    _hash(plan.get("artifact_orig_sha256"))
    _address(plan.get("patch_location"))
    # Completeness describes discovery coverage, not runtime read authority.
    # An unresolved slice can still hand off K=0 with its diagnostics intact.
    annotated = ("analysis_completeness" in plan or "unresolved_origins" in plan
                 or "discovery_complete" in plan
                 or any(isinstance(slot, dict) and "evidence_complete" in slot for slot in slots))
    if annotated:
        completeness = plan.get("analysis_completeness")
        unresolved = plan.get("unresolved_origins", [] if is_fallback else None)
        discovery_complete = plan.get("discovery_complete", True)
        if (completeness not in ("complete", "partial") or not isinstance(unresolved, list)
                or type(discovery_complete) is not bool or len(unresolved) > 1024
                or (completeness == "partial") != (bool(unresolved) or not discovery_complete)):
            raise ValueError("invalid observation analysis completeness")
        for origin in unresolved:
            if (not isinstance(origin, dict)
                    or any(not isinstance(origin.get(key), str) or not 1 <= len(origin[key]) <= 256
                           for key in ("case_id", "origin", "reason"))
                    or type(origin.get("perturb")) is not int or origin["perturb"] not in (85, 170)):
                raise ValueError("invalid unresolved observation origin")
            _integer(origin.get("hit_id"))
            _integer(origin.get("pc"))
    for index, slot in enumerate(slots):
        if not isinstance(slot, dict) or slot.get("id") != index or type(slot.get("id")) is not int:
            raise ValueError("observation slot IDs must be consecutive from zero")
        if annotated and slot.get("evidence_complete") is not True:
            raise ValueError("observation slot lacks complete origin evidence")
        kind = slot.get("kind")
        if kind not in _KIND or slot.get("width") not in (1, 2, 4, 8) or type(slot.get("width")) is not int:
            raise ValueError("unsupported observation slot kind/width")
        if type(slot.get("signed")) is not bool:
            raise ValueError("observation signedness must be explicit")
        offsets = slot.get("offsets", [])
        if not isinstance(offsets, list) or len(offsets) > 4:
            raise ValueError("invalid observation access depth")
        for offset in offsets:
            _integer(offset, -(1 << 31), (1 << 31) - 1)
        if kind == "global":
            _address(slot.get("rva"))
            if offsets:
                raise ValueError("direct global cannot have dereference offsets")
            continue
        root = slot.get("root")
        if not isinstance(root, dict) or root.get("kind") not in _ROOT:
            raise ValueError("invalid observation root")
        root_kind = root["kind"]
        if root_kind == "reg" and root.get("reg") not in REGISTERS:
            raise ValueError("invalid observation register")
        if root_kind == "global":
            _address(root.get("rva"))
        if root_kind == "stack":
            _integer(root.get("offset"), 0, _MAX_STACK - 8)
        if root_kind == "alloc_site":
            _address(root.get("site_pc"))
            if root.get("selection") != "last":
                raise ValueError("only last-allocation site roots are supported")
        if kind == "reg" and (root_kind != "reg" or offsets):
            raise ValueError("direct register slot cannot dereference")
        if kind == "deref_chain" and not offsets:
            raise ValueError("dereference slot requires a leaf offset")
        if kind == "heap_meta" and (slot.get("meta_op") not in _META or slot["width"] != 8 or slot["signed"]):
            raise ValueError("invalid heap metadata operation/type")
        if kind == "heap_meta":
            evidence = slot.get("allocator_ret_pcs")
            if "allocator_ret_pcs" not in slot and root_kind == "alloc_site":
                continue
            if not isinstance(evidence, list) or not evidence or len(evidence) > 4096:
                raise ValueError("observation heap metadata lacks runtime allocator visibility proof; "
                                 "rerun binradar-plan-observations (DSO-internal allocations are unsupported)")
            returns = [_address(site) for site in evidence]
            if len(set(returns)) != len(returns):
                raise ValueError("duplicate observation allocator visibility evidence")
    groups = plan.get("cooccurrence_groups", [])
    if not isinstance(groups, list):
        raise ValueError("invalid observation cooccurrence groups")
    for group in groups:
        if (not isinstance(group, list) or not 2 <= len(group) <= len(slots)
                or any(type(i) is not int or not 0 <= i < len(slots) for i in group)
                or len(set(group)) != len(group)):
            raise ValueError("invalid observation slot ID group")
    for slot in slots:
        if any(key in slot and not isinstance(slot[key], str)
               for key in ("label", "semantic_kind", "slice_role")):
            raise ValueError("invalid observation slot annotation")
        if "nullable_observed" in slot and type(slot["nullable_observed"]) is not bool:
            raise ValueError("invalid observation nullable flag")
    hooks = plan.get("alloc_hooks", [])
    if not isinstance(hooks, list) or len(hooks) > 4096:
        raise ValueError("invalid observation allocator sites")
    for hook in hooks:
        if not isinstance(hook, dict):
            raise ValueError("invalid observation allocator hook")
        _address(hook.get("ret_pc"))
    return slots


def load_observation_plan(path: Path, *, original_sha256: str | None = None,
                          patch_location: int | None = None) -> tuple[dict, dict]:
    """Return the admitted plan and its runtime binding from the same read."""
    plan = _read_json(path)
    slots = _validate_plan(plan)
    if ((original_sha256 is not None and plan["artifact_orig_sha256"] != original_sha256)
            or (patch_location is not None and _address(plan["patch_location"]) != patch_location)):
        raise ValueError("observation plan original/patch-site binding mismatch")
    return plan, _plan_binding(plan, len(slots))


def _plan_binding(plan: dict, count: int) -> dict:
    """Bind the final serialized form of an already admitted recipe plan."""
    if not count:
        return zero_observation_binding()
    import zlib
    encoded = _canonical(plan)
    return {"schema_version": 1, "count": count,
            "plan_sha256": hashlib.sha256(encoded).hexdigest(),
            "plan_crc32": zlib.crc32(encoded) & 0xffffffff}


def _workdir_plan(workdir: Path) -> tuple[dict | None, dict]:
    path = Path(workdir) / "observation-plan.json"
    if not path.exists() and not path.is_symlink():
        return None, zero_observation_binding()
    return load_observation_plan(path)


def load_observation_binding(workdir: Path) -> dict:
    """Return the canonical plan identity; no plan means explicit zero slots."""
    return _workdir_plan(workdir)[1]


def _elf_regions(original: Path) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    with original.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 64 or not elf.little_endian or elf.get_machine_arch() != "x64":
            raise ValueError("observation runtime requires little-endian x86-64 ELF")
        executable, writable = [], []
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            interval = (segment["p_vaddr"], segment["p_vaddr"] + segment["p_memsz"])
            if segment["p_flags"] & 1:
                executable.append(interval)
            if segment["p_flags"] & 2:
                writable.append(interval)
        return executable, writable


_REAL_CHECK_OUTPUT = subprocess.check_output


def _disassemble_allocator_graph_uncached(
    original_path: str,
) -> tuple[dict[int, int], dict[int, int], list[tuple[int, int, int | None]]]:
    output = subprocess.check_output([paths.OBJDUMP_BIN, "-d", "--wide", "--", original_path],
                                     text=True, timeout=120)
    if not output:
        return {}, {}, []
    instructions, entries = {}, {}
    for line in output.splitlines():
        label = re.match(r"^([0-9a-fA-F]+) <([^>]+)>:$", line)
        if label and label[2].split("@", 1)[0] in _ALLOCATORS:
            entries[int(label[1], 16)] = _ALLOCATORS[label[2].split("@", 1)[0]]
        match = re.match(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)\s*(\S+)\s*(.*)$", line)
        if match:
            pc = int(match[1], 16)
            mnemonic, operand = match[3], match[4]
            # CET/MPX PLTs use prefixed control transfers. A BND JMP is
            # terminal, not fallthrough into the next allocator's PLT slot.
            while mnemonic in ("bnd", "notrack", "rep", "repz", "repnz", "data16"):
                fields = operand.split(None, 1)
                mnemonic, operand = fields[0], fields[1] if len(fields) > 1 else ""
            instructions[pc] = (pc + len(match[2].split()), mnemonic, operand)
    if not entries:
        return {}, {}, []
    predecessors = {}
    calls = []
    for pc, (ret, mnemonic, operand) in instructions.items():
        target = re.match(r"([0-9a-fA-F]+)\s+<", operand)
        target = int(target[1], 16) if target else None
        if mnemonic in ("call", "callq"):
            calls.append((pc, ret, target))
        successors = []
        if mnemonic.startswith("j") or mnemonic.startswith("loop"):
            if target is not None:
                successors.append(target)
            if mnemonic not in ("jmp", "jmpq"):
                successors.append(ret)
        elif not mnemonic.startswith(("ret", "iret")) and mnemonic not in ("ud2", "hlt"):
            successors.append(ret)
        for successor in successors:
            if successor in instructions:
                predecessors.setdefault(successor, []).append(pc)
    reachable = {pc: 1 << kind for pc, kind in entries.items()}
    pending = list(entries)
    while pending:
        target = pending.pop()
        for pc in predecessors.get(target, ()):
            kinds = reachable.get(pc, 0) | reachable[target]
            if kinds != reachable.get(pc, 0):
                reachable[pc] = kinds
                pending.append(pc)
    return entries, reachable, calls


@functools.lru_cache(maxsize=8)
def _disassemble_allocator_graph(
    original_path: str, mtime_ns: int, size: int
) -> tuple[dict[int, int], dict[int, int], list[tuple[int, int, int | None]]]:
    del mtime_ns, size
    return _disassemble_allocator_graph_uncached(original_path)


def _allocator_routes(original: Path, *, required_returns: set[int] | None = None,
                      max_calls: int | None = 4096
                      ) -> tuple[list[tuple[int, int]], list[tuple[int, int, int]]]:
    """Find allocator entries and the main return boundaries they can reach.

    Observe arguments at the actual allocator entry, not at a wrapper's caller:
    wrappers may transform sizes or tail-jump without creating a new frame.
    Reverse intraprocedural control flow proves direct callers of tail routes;
    indirect CALL boundaries are candidates during discovery, but runtime
    instrumentation retains only exact required_returns from selected slots.
    A sparse main CALL arm authenticates the origin of an actual entry using
    the guest stack pointer; its matching return alone completes that frame.
    Uniquely proved free routes require only actual-entry retirement, no frame.
    """
    if subprocess.check_output is _REAL_CHECK_OUTPUT:
        try:
            resolved = Path(original).resolve()
            stat = resolved.stat()
        except OSError:
            entries, reachable, calls = _disassemble_allocator_graph_uncached(str(original))
        else:
            entries, reachable, calls = _disassemble_allocator_graph(
                str(resolved), stat.st_mtime_ns, stat.st_size)
    else:
        entries, reachable, calls = _disassemble_allocator_graph_uncached(str(original))
    if not entries:
        return [], []
    found = []
    for pc, ret, target in calls:
        if target in reachable:
            kinds = reachable[target]
            kind = kinds.bit_length() - 1 if not kinds & (kinds - 1) else -1
            # Free has no allocation result: its actual entry already
            # retires the pointer, including through a tail wrapper. Avoid
            # unnecessary arms/return hooks (which can require B0 traps on
            # one-byte caller cleanup instructions). Mixed routes stay -1.
            if kind != _ALLOCATORS["free"]:
                found.append((pc, ret, kind))
        elif target is None and (required_returns is None or ret in required_returns):
            found.append((pc, ret, -1))
    if max_calls is not None and len(found) > max_calls:
        raise ValueError("observation allocator call-site capacity exceeded")
    return sorted(entries.items()), sorted(found)


def _allocator_calls(original: Path) -> list[tuple[int, int, int]]:
    """Return allocation-capable CALL boundaries; proved free needs entry only."""
    return _allocator_routes(original)[1]


def _runtime_allocator_routes(original: Path, slots: list[dict]):
    required = set()
    for slot in slots:
        root = slot.get("root", {})
        if root.get("kind") == "alloc_site":
            required.add(_address(root["site_pc"]))
        if slot["kind"] == "heap_meta":
            required.update(_address(site) for site in slot.get("allocator_ret_pcs", ()))
    allocators, calls = _allocator_routes(original, required_returns=required)
    available = {ret for _, ret, _ in calls}
    if not required <= available:
        raise ValueError("observation allocator visibility evidence lacks a supported main-image hook; "
                         "rerun binradar-plan-observations (DSO-internal allocations are unsupported)")
    return allocators, calls


def rsp_scalar_offset(slot: dict) -> int | None:
    """Recognize a validated direct stack read, never a stack pointer root."""
    if slot['kind'] == 'deref_chain' and len(slot['offsets']) == 1:
        root = slot['root']
        offset = slot['offsets'][0]
        if (root['kind'] == 'reg' and root['reg'] == 'rsp'
                and 0 <= offset <= 4096 - slot['width']):
            return offset
    return None


@dataclass(frozen=True, slots=True)
class ObservationLayout:
    """Build-time rows and allocator routes shared by codegen and every hook pass."""
    rsp_mask: int = 0
    entries: tuple = ()
    calls: tuple = ()


def observation_layout(original: Path, slots: list[dict], *, gpe: bool = False) -> ObservationLayout:
    rsp_mask = 0
    needs_allocator = False
    for i, slot in enumerate(slots):
        if gpe and rsp_scalar_offset(slot) is not None:
            rsp_mask |= 1 << i
        elif slot['kind'] in ('deref_chain', 'heap_meta'):
            needs_allocator = True
    if not needs_allocator:
        return ObservationLayout(rsp_mask)
    entries, calls = _runtime_allocator_routes(original, slots)
    return ObservationLayout(rsp_mask, tuple(entries), tuple(calls))


def prepare_observation_plan(workdir: Path, original: Path, patch_location: int,
                             *, configdir: Path | None = None) -> dict:
    """Write the mandatory generated table and shared guest runtime header."""
    workdir, original = Path(workdir), Path(original)
    target = workdir / "observation-plan.json"
    if configdir is not None and not (target.exists() or target.is_symlink()):
        source = Path(configdir) / target.name
        if (source.exists() or source.is_symlink()) and source.absolute() != target.absolute():
            _read_json(source)
            shutil.copyfile(source, target)
    if target.exists() or target.is_symlink():
        plan, binding = load_observation_plan(target, original_sha256=_sha256(original),
                                              patch_location=patch_location)
    else:
        plan, binding = None, zero_observation_binding()
    return emit_observation_plan(workdir, original, patch_location, plan, binding)


def emit_observation_plan(workdir: Path, original: Path, patch_location: int,
                          plan: dict | None, binding: dict, *, layout: ObservationLayout | None = None) -> dict:
    """Emit the exact validated plan and binding returned by load_observation_plan."""
    slots = plan["slots"] if plan is not None else []
    stack_path = workdir / "stack-size"
    stack_size = int(stack_path.read_text().strip(), 0) if stack_path.exists() else 0
    _integer(stack_size, 0, _MAX_STACK)
    # Observation reads probe live guest memory, not the BRCH stack payload.
    # Match the collector's 4-KiB stack window without expanding captures.
    stack_size = max(stack_size, 4096)
    executable, globals_ = _elf_regions(original) if slots else ([], [])
    if slots and not any(lo <= patch_location < hi for lo, hi in executable):
        raise ValueError("observation patch site is outside main executable text")
    if layout is None:
        layout = observation_layout(original, slots)
    calls = layout.calls
    # Tracer alloc_pc/site_pc names the return boundary, not the CALL.
    # Alloc_site roots and heap metadata visibility name exact return hooks.
    # Other indirect calls need no arm/leave pair. Allocator-entry frames still
    # capture transformed wrapper arguments; unrelated DSO allocations have no
    # proved requested bounds, and saved plans are never silently rewritten.
    sites = {ret: index for index, (_, ret, _) in enumerate(calls)}
    rows = []
    for slot in slots:
        kind = slot["kind"]
        root = slot.get("root", {"kind": "global", "rva": slot.get("rva")})
        root_kind = root["kind"]
        root_index, root_rva = 0, 0
        if root_kind == "reg":
            root_index = REGISTERS.index(root["reg"])
        elif root_kind == "global":
            root_rva = _address(root["rva"])
            width = slot["width"] if kind == "global" else 8
            if not any(lo <= root_rva and root_rva + width <= hi for lo, hi in globals_):
                raise ValueError("observation global root is outside writable main ELF segments")
        elif root_kind == "stack":
            root_rva = root["offset"]
            if root_rva + 8 > stack_size:
                raise ValueError("observation stack root exceeds observation stack extent")
        else:
            site = _address(root["site_pc"])
            if site not in sites:
                raise ValueError("observation allocator root lacks a proved hook")
            root_index = sites[site]
        offsets = slot.get("offsets", [])
        tag = "BROBS_RSP_SCALAR" if layout.rsp_mask & (1 << slot["id"]) else _KIND[kind]
        fields = (tag, _ROOT[root_kind], slot["width"], int(slot["signed"]),
                  len(offsets), _META.get(slot.get("meta_op"), 0), root_index)
        rows.append("    {" + ",".join(map(str, fields)) + f",0x{root_rva:x}ull,{{"
                    + ",".join(map(str, [*offsets, *([0] * (4 - len(offsets)))])) + "}},\n")
    lo = min((start for start, _ in globals_), default=0)
    hi = max((end for _, end in globals_), default=0)
    header = ("/* Generated from a validated, artifact-bound observation plan. */\n"
              f"#define BROBS_COUNT {binding['count']}u\n"
              f"#define BROBS_PLAN_CRC32 {binding['plan_crc32']}u\n"
              f"#define BROBS_PLAN_SHA256 \"{binding['plan_sha256']}\"\n"
              f"#define BROBS_PATCH_LOCATION 0x{patch_location:x}ull\n"
              f"#define BROBS_GLOBAL_BEGIN 0x{lo:x}ull\n"
              f"#define BROBS_GLOBAL_END 0x{hi:x}ull\n"
              f"#define BROBS_STACK_SIZE {stack_size}u\n"
              f"#define BROBS_ALLOC_SITE_COUNT {len(calls)}u\n"
              "static const struct brobs_slot brobs_slots[BROBS_COUNT ? BROBS_COUNT : 1] = {\n"
              + ("".join(rows) if rows else "    {0},\n") + "};\n"
              "static const uint64_t brobs_alloc_sites[BROBS_ALLOC_SITE_COUNT ? BROBS_ALLOC_SITE_COUNT : 1] = {"
              + (",".join(f"0x{ret:x}ull" for _, ret, _ in calls) if calls else "0") + "};\n")
    (workdir / "brobs_plan.inc").write_text(header, encoding="ascii")
    shutil.copyfile(paths.BR_OBSERVATION_SOURCE, workdir / "br-observation.h")
    return binding


def _workdir_layout(workdir: Path, original: Path) -> ObservationLayout:
    path = Path(workdir) / "observation-plan.json"
    if not path.exists():
        return ObservationLayout()
    return observation_layout(original, _validate_plan(_read_json(path)))


def observation_instrumentation(workdir: Path, original: Path, spec, plugin_name: str,
                                *, layout: ObservationLayout | None = None):
    """Add bounded allocator entry/return hooks before the existing ordered spec."""
    from .binradar_taosc_predicates import InstrumentationSpec
    if layout is None:
        layout = _workdir_layout(workdir, original)
    if not layout.entries and not layout.calls:
        return spec
    entries = [(hex(pc), f"brobs_alloc_entry({kind},rdi,rsi,rsp)@{plugin_name}")
               for pc, kind in layout.entries]
    for index, (pc, ret, _) in enumerate(layout.calls):
        entries.append((hex(pc), f"brobs_alloc_arm({index},rsp)@{plugin_name}"))
        entries.append((hex(ret), f"brobs_alloc_leave({index},rax,rsp)@{plugin_name}"))
    return InstrumentationSpec(tuple([*entries, *spec.entries]), o0=True, plt=True)


def _cwe805_plt_plan(workdir: Path, original: Path, allocator, *, observation_calls=None):
    """Resolve PLT allocator routes, observation site bindings, and return sets.

    With no trace (``allocator=None``), classify the observed PLT routes without
    inventing trace returns. Otherwise require the traced allocator and primary
    return, returning ``None`` for legacy/DSO fallback. Returns
    ``(allocators, calls, sites, required_returns, optional_indirect_returns)``.
    """
    workdir, original = Path(workdir), Path(original)
    kind_id = _ALLOCATORS.get(allocator.kind) if allocator is not None else None
    primary_return = (int(allocator.returns[0], 16)
                      if allocator is not None and allocator.returns else None)
    if (not original.is_file()
            or allocator is not None and (kind_id is None or primary_return is None)):
        return None
    try:
        # A normal path can use an indirect allocator call absent from the
        # representative trace. Match all main return boundaries; only an
        # actual PLT entry with the same return PC and SP can complete one.
        # CSV matching does not allocate an observation slot per return.
        allocators, calls = _allocator_routes(original, max_calls=None)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if allocator is not None:
        if not (any(k == kind_id for _, k in allocators)
                and any(ret == primary_return for _, ret, _ in calls)):
            return None
    elif not calls or not any(kind != 3 for _, kind in allocators):
        return None

    if observation_calls is None:
        observation_calls = _workdir_layout(workdir, original).calls
    # Preserve the indices emitted in brobs_plan.inc, not the full PLT order.
    sites = {ret: index for index, (_, ret, _) in enumerate(observation_calls)}

    trace_returns = {int(addr, 16) for addr in allocator.returns} if allocator is not None else set()
    direct_returns = {ret for _, ret, kind in calls if kind >= 0}
    required_returns = frozenset(trace_returns | direct_returns | set(sites))
    optional_indirect_returns = frozenset(
        {ret for _, ret, kind in calls if kind < 0} - required_returns)
    return allocators, calls, sites, required_returns, optional_indirect_returns


def cwe805_optional_indirect_returns(
    workdir: Path, original: Path, allocator, *, observation_calls=None
) -> frozenset[int]:
    """Return indirect main-image return PCs that are optional for CWE-805.

    Direct/wrapper allocator returns, PoC trace returns, and active
    observation-plan returns are excluded so required hooks are never pruned.
    """
    resolved = _cwe805_plt_plan(workdir, original, allocator, observation_calls=observation_calls)
    if resolved is None:
        return frozenset()
    return resolved[4]


def cwe805_instrumentation(
    workdir: Path, original: Path, allocator,
    patch_loc: str, patch_action: str, plugin_name: str,
    *, exclude_optional_returns: set[int] | frozenset[int] = frozenset(),
):
    """Build CWE-805 instrumentation using PLT live heap tracking when supported.

    Uses actual main-binary allocator PLT entries (so tail-call wrappers report
    real libc sizes and free/realloc retire objects) plus return-boundary hooks.
    Falls back to legacy mark/set_size/set_base when the binary lacks a main
    PLT entry for allocator.kind (e.g. DSO-internal allocations or non-PLT
    fixtures). Merges cleanly with observation-plan allocator hooks when active.
    Optional indirect returns listed in ``exclude_optional_returns`` (for
    example, sites where E9Patch would otherwise require a QEMU-incompatible B0
    trap) are omitted; required direct, trace, and observation returns are
    never excluded.
    """
    from .binradar_taosc_predicates import build_instrumentation_spec

    workdir, original = Path(workdir), Path(original)
    resolved = _cwe805_plt_plan(workdir, original, allocator)
    if resolved is None:
        spec = build_instrumentation_spec(
            allocator, patch_loc, patch_action, plugin_name=plugin_name)
        return observation_instrumentation(workdir, original, spec, plugin_name), False

    cwe_allocators, cwe_calls, sites, _required, optional_indirect = resolved
    drop = set(exclude_optional_returns) & optional_indirect

    rets = sorted({ret for _, ret, _ in cwe_calls} - drop)
    return plt_instrumentation(workdir, cwe_allocators, rets, sites, patch_loc,
                               patch_action, plugin_name), True


def plt_instrumentation(workdir, allocators, rets, sites, patch_loc, patch_action,
                        plugin_name, *, quarantine=False):
    """Share the live table and observation-site indices across PLT consumers."""
    from .binradar_taosc_predicates import InstrumentationSpec

    entries = []
    for pc, kind in allocators:
        hook = ("gpe_quarantine(&rdi)" if quarantine and kind == 3 else
                f"cwe805_alloc_entry(addr,{kind},rdi,rsi,rsp)")
        entries.append((hex(pc), f"{hook}@{plugin_name}"))
    if len(rets) > 32:
        (workdir / "cwe805_rets.csv").write_text(
            "\n".join(f"{hex(ret)},{sites.get(ret, 0xffffffff)}" for ret in rets) + "\n",
            encoding="ascii")
        entries.append(("defined(cwe805_rets[0])",
                        f"cwe805_alloc_leave(cwe805_rets[1],addr,rax,rsp)@{plugin_name}"))
    else:
        for ret in rets:
            entries.append((hex(ret),
                            f"cwe805_alloc_leave({sites.get(ret, 0xffffffff)},addr,rax,rsp)@{plugin_name}"))
    entries.append((patch_loc, patch_action))
    return InstrumentationSpec(tuple(entries), o0=True, plt=True)


def _probe_pc(artifact: Path) -> int:
    # Reuse the authoritative E9 mapping parser rather than guessing a plugin
    # base from ELF LOADs (E9 may mmap RESERVE pages outside those LOADs).
    from .binradar_setup import E9MapType, parse_e9patch_config
    mappings = parse_e9patch_config(artifact)["maps"]
    data = artifact.read_bytes()
    found = []
    for mapping in mappings:
        if mapping["type"] != E9MapType.RESERVE:
            continue
        if mapping["absolute"] or mapping["prot"] != "r-x":
            continue
        offset, size = mapping["file_offset"], mapping["size"]
        if offset < 0 or size < 0 or offset + size > len(data):
            raise ValueError("invalid observation plugin mapping")
        begin = offset
        while True:
            at = data.find(PROBE_MARKER, begin, offset + size)
            if at < 0:
                break
            found.append(mapping["address"] + at - offset + PROBE_SYSCALL_OFFSET)
            begin = at + 1
    if len(set(found)) != 1:
        raise ValueError("expected exactly one read-only executable observation probe thunk")
    return _integer(found[0])


def publish_artifact_observations(artifact: Path, original: Path) -> None:
    """Bind runtime authority only after the real E9 artifact has been built."""
    artifact, original = Path(artifact), Path(original)
    binding = load_observation_binding(artifact.parent)
    write_observation_sidecar(artifact, binding, _sha256(artifact), _sha256(original))


def write_observation_sidecar(artifact: Path, binding: dict, artifact_sha256: str,
                              original_sha256: str) -> None:
    """Publish using the admitted binary digests, e.g. from this build's E9 map."""
    sidecar = Path(str(artifact) + ".brobs.json")
    sidecar.unlink(missing_ok=True)
    payload = {"schema_version": 1, "artifact_sha256": artifact_sha256,
               "original_sha256": original_sha256,
               "count": binding["count"], "plan_sha256": binding["plan_sha256"],
               "plan_crc32": binding["plan_crc32"],
               "probe_pc": _probe_pc(artifact) if binding["count"] else 0}
    temporary = sidecar.with_suffix(".json.part")
    temporary.write_bytes(_canonical(payload) + b"\n")
    temporary.replace(sidecar)


def artifact_observation_environment(artifact: Path, *, original: Path | None = None,
                                     expected_binding: dict | None = None,
                                     known_digests: dict[str, str] | None = None) -> dict[str, str]:
    """Check the plan and probe against binary identities, reusing trusted local digests by basename."""
    artifact = Path(artifact)
    if artifact.suffix == ".orig":
        return cleared_observation_environment()
    original = Path(original) if original is not None else artifact.with_suffix(".orig")
    sidecar = _read_json(Path(str(artifact) + ".brobs.json"))
    plan, binding = _workdir_plan(artifact.parent)
    if expected_binding is not None and binding != expected_binding:
        raise ValueError("runtime observation plan hash mismatch")
    def digest(path: Path) -> str:
        if known_digests is not None and path.name in known_digests:
            return known_digests[path.name]
        return _sha256(path)

    if (sidecar.get("schema_version") != 1 or sidecar.get("artifact_sha256") != digest(artifact)
            or sidecar.get("original_sha256") != digest(original)
            or any(sidecar.get(key) != binding[key] for key in ("count", "plan_sha256", "plan_crc32"))):
        raise ValueError("observation artifact/original/plan identity mismatch")
    if binding["count"]:
        if plan is None or plan["artifact_orig_sha256"] != sidecar["original_sha256"]:
            raise ValueError("observation original identity mismatch")
        pc = _integer(sidecar.get("probe_pc"), 1)
        if _probe_pc(artifact) != pc:
            raise ValueError("observation probe thunk identity mismatch")
    else:
        if sidecar.get("probe_pc") != 0:
            raise ValueError("zero-observation artifact has a probe capability")
        pc = 0
    return {"BINRADAR_BROBS_PC": hex(pc) if pc else "0",
            "BINRADAR_BROBS_COUNT": str(binding["count"]),
            "BINRADAR_BROBS_CRC32": str(binding["plan_crc32"]),
            "BINRADAR_BROBS_SHA256": binding["plan_sha256"]}
