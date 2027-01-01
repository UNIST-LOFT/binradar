"""Derive GPE inputs from an original AMD64 ELF instruction, not a trampoline.

Operand ordinals follow E9's default AT&T order. Unsupported inputs leave a
capability gap; they never prevent guards using the raw pre-instruction GPRs.
This module establishes instruction facts, not runtime-provider availability.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import re

from elftools.elf.elffile import ELFFile

from .general_patch import Operand
from .observation_plan import REGISTERS
from .native_exec import file_version


@dataclass(frozen=True, slots=True)
class Site:
    encoded: bytes
    operands: tuple[Operand, ...]
    memory_count: int
    callee: str | None
    ranges: tuple[tuple[str, str], ...]
    mnemonic: str
    memory_widths: tuple[int, ...] = ()
    memory_access: tuple[int, ...] = ()
    gaps: tuple[str, ...] = ()
    memory_kind: str = 'explicit'
    string_width: int = 0
    address_bits: int = 64
    repeated: bool = False
    allocator_callee: str | None = None


# These instructions have fixed-width, ordinary explicit memory accesses.
_MOVES = frozenset(("mov", "movabs", "movzx", "movsx", "movsxd", "movbe",
                    "movd", "movq", "movdqa", "movdqu", "movaps", "movups",
                    "movapd", "movupd", "movss", "movsd", "movntdq", "movnti"))
_VECTOR_MOVES = frozenset(('vmovd', 'vmovq', 'vmovdqa', 'vmovdqu', 'vmovdqa32',
                           'vmovdqa64', 'vmovdqu8', 'vmovdqu16', 'vmovdqu32', 'vmovdqu64',
                           'vmovaps', 'vmovups', 'vmovapd', 'vmovupd', 'vmovss', 'vmovsd',
                           'vmovntdq', 'vmovntdqa', 'vmovntps', 'vmovntpd'))
_SIMD_READ = frozenset(prefix + operation + suffix
                       for prefix in ('', 'v')
                       for operation in ('add', 'sub', 'mul', 'div', 'min', 'max', 'sqrt',
                                         'cmp', 'comi', 'ucomi', 'and', 'andn', 'or', 'xor',
                                         'rcp', 'rsqrt')
                       for suffix in ('ps', 'pd', 'ss', 'sd'))
_X87_READ = frozenset(('fld', 'fild', 'fbld', 'fadd', 'fiadd', 'fmul', 'fimul',
                       'fcom', 'ficom', 'fcomp', 'ficomp', 'fsub', 'fisub', 'fsubr',
                       'fisubr', 'fdiv', 'fidiv', 'fdivr', 'fidivr'))
_X87_WRITE = frozenset(('fst', 'fstp', 'fist', 'fistp', 'fisttp', 'fbstp'))
_MOVES |= _VECTOR_MOVES | frozenset(prefix + name for prefix in ('', 'v') for name in
    ('movhps', 'movlps', 'movhpd', 'movlpd', 'movddup', 'movsldup', 'movshdup',
     'movntps', 'movntpd', 'movntdqa'))
_SIMD_READ |= frozenset(prefix + name for prefix in ('', 'v') for name in
    ('addsubps', 'addsubpd', 'haddps', 'haddpd', 'hsubps', 'hsubpd',
     'paddb', 'paddw', 'paddd', 'paddq', 'paddsb', 'paddsw', 'paddusb', 'paddusw',
     'psubb', 'psubw', 'psubd', 'psubq', 'psubsb', 'psubsw', 'psubusb', 'psubusw',
     'pmullw', 'pmulld', 'pmulhw', 'pmulhuw', 'pmuludq', 'pmuldq', 'pmaddwd',
     'pminub', 'pminuw', 'pminud', 'pminsb', 'pminsw', 'pminsd',
     'pmaxub', 'pmaxuw', 'pmaxud', 'pmaxsb', 'pmaxsw', 'pmaxsd',
     'pcmpeqb', 'pcmpeqw', 'pcmpeqd', 'pcmpeqq', 'pcmpgtb', 'pcmpgtw', 'pcmpgtd', 'pcmpgtq',
     'psllw', 'pslld', 'psllq', 'psrlw', 'psrld', 'psrlq', 'psraw', 'psrad',
     'pand', 'pandn', 'por', 'pxor', 'psadbw', 'pavgb', 'pavgw',
     'cvtsi2ss', 'cvtsi2sd', 'cvtss2sd', 'cvtsd2ss', 'cvtps2pd', 'cvtpd2ps',
     'cvtps2dq', 'cvtpd2dq', 'cvttps2dq', 'cvttpd2dq', 'cvtdq2ps', 'cvtdq2pd',
     'cvtss2si', 'cvtsd2si', 'cvttss2si', 'cvttsd2si'))


def _simd_read(mnemonic: str) -> bool:
    # Objdump renders immediate comparisons using predicate aliases such as
    # cmpeqps/vcmpunordss rather than the generic cmpps mnemonic.
    return mnemonic in _SIMD_READ or re.fullmatch(r'v?cmp[a-z_]*(?:ps|pd|ss|sd)', mnemonic) is not None


_READ = frozenset(("cmp", "test", "div", "idiv", "mul", "imul", "bsf", "bsr",
                   "popcnt", "lzcnt", "tzcnt", "crc32", "call", "jmp", "push"))
_RMW = frozenset(("add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec",
                  "neg", "not", "xadd", "xchg", "cmpxchg", "cmpxchg8b", "cmpxchg16b",
                  "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr", "shld", "shrd"))
_REGISTER_ONLY = frozenset(("bt", "bts", "btr", "btc", "bswap"))
_NO_INPUTS = frozenset(("nop", "endbr64", "ud2", "hlt", "leave", "cld", "std",
                        "cdqe", "cqo", "cwde", "cdq", "cbw", "cwd"))
_WIDTHS = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8, "XMMWORD": 16,
           "YMMWORD": 32, "ZMMWORD": 64, "TBYTE": 10}
_RANGES = {"memcpy": (("rsi", "rdx"), ("rdi", "rdx")),
           "memmove": (("rsi", "rdx"), ("rdi", "rdx")),
           "memset": (("rdi", "rdx"),),
           "read": (("rsi", "rdx"),), "write": (("rsi", "rdx"),)}
_SEGMENTS = frozenset((0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65))
_LEGACY = _SEGMENTS | {0x66, 0x67, 0xf0, 0xf2, 0xf3}
_MEMORY = re.compile(r"(?:(BYTE|WORD|DWORD|QWORD|XMMWORD|YMMWORD|ZMMWORD|TBYTE) PTR )?"
                     r"(?:(?:cs|ds|es|ss):)?\[([^\]]+)\]\Z")
_KNOWN = _MOVES | _READ | _RMW | _REGISTER_ONLY | _NO_INPUTS | _SIMD_READ | _X87_READ | _X87_WRITE


def _registers() -> dict[str, Operand]:
    recipes = {}
    for index, name in enumerate(REGISTERS):
        if index < 4:
            stem = name[1]
            names = ((name, 8), ("e" + name[1:], 4), (name[1:], 2), (stem + "l", 1))
            recipes[stem + "h"] = Operand("reg", 1, index, 8)
        elif index < 8:
            names = ((name, 8), ("e" + name[1:], 4), (name[1:], 2), (name[1:] + "l", 1))
        else:
            names = ((name, 8), (name + "d", 4), (name + "w", 2), (name + "b", 1))
        for alias, width in names:
            recipes[alias] = Operand("reg", width, index)
    return recipes


_REG = _registers()


def _prefixes(encoded: bytes) -> tuple[bytes, bytes, int]:
    end, rex = 0, 0
    while end < len(encoded):
        byte = encoded[end]
        if byte in _LEGACY:
            rex = 0  # A later legacy prefix cancels a preceding REX.
        elif 0x40 <= byte <= 0x4f:
            rex = byte
        else:
            break
        end += 1
    return encoded[:end], encoded[end:], rex


def _window(stream, segments, address: int) -> bytes:
    matches = [segment for segment in segments
               if segment["p_vaddr"] <= address < segment["p_vaddr"] + segment["p_filesz"]]
    if len(matches) != 1:
        return b""
    segment, = matches
    offset = address - segment["p_vaddr"]
    stream.seek(segment["p_offset"] + offset)
    return stream.read(min(15, segment["p_filesz"] - offset))


def _instruction(data: bytes, address: int) -> tuple[bytes, str, list[str]]:
    # Setup also consumes site plans; defer its decoder helpers to avoid an
    # import cycle while retaining one exact-start native disassembly path.
    from .binradar_setup import _is_prefix_token, _parse_objdump_instructions

    decoded = _parse_objdump_instructions(data, address)
    if not decoded or decoded[0][0] != address:
        raise ValueError("cannot decode original patch instruction")
    _, encoded, text = decoded[0]
    fields = text.split("#", 1)[0].split()
    while fields and _is_prefix_token(fields[0]):
        fields.pop(0)
    if not fields or fields[0].startswith(".") or "(bad)" in fields:
        raise ValueError("invalid or truncated original patch instruction")
    mnemonic = fields[0]
    if mnemonic in ("rex", "data16", "addr32"):
        raise ValueError("truncated original patch instruction")
    operands = " ".join(fields[1:])
    # Ordinary admitted instructions never have commas inside a memory address
    # in Intel syntax. Unknown forms are excluded before assigning any inputs.
    return encoded, mnemonic, [part.strip() for part in operands.split(",")] if operands else []


def _immediate(encoded: bytes) -> Operand | None:
    prefixes, opcode, rex = _prefixes(encoded)
    if not opcode:
        return None
    byte = opcode[0]
    word = 2 if 0x66 in prefixes and not rex & 8 else 4
    if byte in (0xd0, 0xd1):
        return Operand("imm", 1, value=1)
    if (0xb0 <= byte <= 0xb7 or byte in (0x6a, 0x6b, 0x80, 0x82, 0x83, 0xa8,
                                        0xc0, 0xc1, 0xc6, 0xf6, 0xeb)
            or 0x70 <= byte <= 0x7f or byte < 0x40 and byte % 8 == 4):
        width = 1
    elif byte == 0xc2:
        width = 2
    elif 0xb8 <= byte <= 0xbf:
        width = 8 if rex & 8 else word
    elif byte in (0x68, 0x69, 0x81, 0xa9, 0xc7, 0xf7) or byte < 0x40 and byte % 8 == 5:
        width = word
    elif byte in (0xe8, 0xe9) or byte == 0x0f and len(opcode) > 1 and 0x80 <= opcode[1] <= 0x8f:
        width = 4
    elif byte == 0x0f and len(opcode) > 1 and opcode[1] in (0xa4, 0xac, 0xba):
        width = 1
    else:
        return None
    return Operand("imm", width, value=int.from_bytes(encoded[-width:], "little"))


def _memory_access(mnemonic: str, intel_index: int) -> int:
    if mnemonic in _MOVES:
        return 2 if intel_index == 0 else 1
    if (mnemonic in _READ or mnemonic in _X87_READ or _simd_read(mnemonic)
            or mnemonic == "bt" or mnemonic.startswith("cmov")):
        return 1
    if mnemonic in _X87_WRITE:
        return 2
    if mnemonic in ("xchg", "bts", "btr", "btc"):
        return 3
    if mnemonic in _RMW:
        return 3 if intel_index == 0 else 1
    if mnemonic == "pop" or mnemonic.startswith("set"):
        return 2
    return 0


def _inputs(encoded: bytes, mnemonic: str, intel: list[str]):
    prefixes, _, _ = _prefixes(encoded)
    known = (mnemonic in _KNOWN or _simd_read(mnemonic) or mnemonic in ("pop", "ret")
             or mnemonic.startswith(("cmov", "set", "j")))
    if not known:
        return (), (), (), (f"unsupported instruction semantics: {mnemonic}",)
    if any('{' in operand or '}' in operand for operand in intel):
        return (), (), (), ('unsupported masked or broadcast memory semantics',)
    if mnemonic in _NO_INPUTS:
        return (), (), (), ("non-access instruction operands",) if intel else ()
    # LEA is deliberately not admitted: its address expression is not a load.
    memory_indices = [index for index, operand in enumerate(intel)
                      if "[" in operand or "PTR" in operand or ":" in operand]
    memory_gap = None
    if memory_indices:
        segment = next((prefix for prefix in reversed(prefixes) if prefix in _SEGMENTS), None)
        if len(memory_indices) != 1:
            memory_gap = "multiple or implicit memory accesses"
        elif segment in (0x64, 0x65):
            # E9 computes &mem with LEA, which cannot include FS/GS bases.
            memory_gap = "segment-dependent memory operand"
        # F2/F3 are mandatory prefixes for e.g. CRC32/POPCNT, not a reason
        # to discard an otherwise supported fixed-width explicit access.
        if mnemonic in _REGISTER_ONLY:
            # An immediate bit index selects within the encoded access width;
            # a register index can move the actual access to another word.
            immediate = _immediate(encoded)
            if mnemonic == "bswap" or immediate is None:
                memory_gap = "bit-string memory address"
    widths, access, memory = [], [], {}
    if memory_indices and memory_gap is None:
        index, = memory_indices
        match = _MEMORY.fullmatch(intel[index])
        if match is None or match[1] is None:
            memory_gap = "unsupported memory address or width"
        else:
            tokens = re.findall(r"0x[0-9a-f]+|[A-Za-z_][A-Za-z_0-9]*|[0-9]+|[^\s]", match[2])
            if any(token not in REGISTERS and token not in ("rip", "eip")
                   and not (token in _REG and _REG[token].width == 4)
                   and not re.fullmatch(r"0x[0-9a-f]+|[0-9]+|[+*\-]", token)
                   for token in tokens):
                memory_gap = "unsupported effective address"
            elif mnemonic == "pop" and any(token in ("rsp", "esp") for token in tokens):
                # POP evaluates this destination after incrementing SP. E9's
                # before-position &mem describes the encoded pre-hit address.
                memory_gap = "post-increment stack destination"
            else:
                flags = _memory_access(mnemonic, index)
                if not flags:
                    memory_gap = "non-access memory operand"
                else:
                    memory[index] = 0
                    widths.append(_WIDTHS[match[1]])
                    access.append(flags)
    # E9 reverses visible/implicit Zydis operands in default AT&T mode and
    # skips hidden operands. Keep only a prefix: dropping an interior operand
    # would silently change every following op[] ordinal.
    operands, gaps = [], [memory_gap] if memory_gap else []
    for index in reversed(range(len(intel))):
        operand = intel[index]
        recipe = _REG.get(operand)
        if index in memory_indices:
            if index in memory and widths[memory[index]] in (1, 2, 4, 8) and access[memory[index]] & 1:
                recipe = Operand("mem", widths[memory[index]], memory[index])
            else:
                recipe = None
        elif re.fullmatch(r"(?:0x)?[0-9a-f]+(?:\s+<[^>]*>)?", operand):
            recipe = _immediate(encoded)
        if recipe is None:
            gaps.append(f"unsupported scalar operand {len(operands)}")
            break
        operands.append(recipe)
    return tuple(operands), tuple(widths), tuple(access), tuple(gaps)


def _plt_slot(stream, segments, address: int) -> int | None:
    # Prove the PLT route from its actual indirect jump, never a displayed
    # symbol label or a local function merely named memcpy/read/etc.
    stub = _window(stream, segments, address)
    if stub.startswith(b"\xf3\x0f\x1e\xfa"):
        stub = stub[4:]
        address += 4
    if stub.startswith(b"\xf2"):
        stub = stub[1:]
        address += 1
    if not stub.startswith(b"\xff\x25") or len(stub) < 6:
        return None
    return (address + 6 + int.from_bytes(stub[2:6], "little", signed=True)) % (1 << 64)


def _libc_slots(elf) -> dict[int, str]:
    versions = elf.get_section_by_name(".gnu.version")
    requirements = elf.get_section_by_name(".gnu.version_r")
    if versions is None or requirements is None:
        return {}
    libc_versions = {aux["vna_other"] & 0x7fff
                     for version, auxiliaries in requirements.iter_versions()
                     for aux in auxiliaries
                     if version.name == "libc.so.6" and aux.name.startswith("GLIBC_")}
    approved = _RANGES.keys() | {"malloc", "calloc", "realloc", "free", "__libc_malloc",
                               "__libc_calloc", "__libc_realloc", "__libc_free"}
    slots = {}
    for section in elf.iter_sections():
        if section["sh_type"] != "SHT_RELA" or section["sh_link"] != versions["sh_link"]:
            continue
        symbols = elf.get_section(section["sh_link"])
        for relocation in section.iter_relocations():
            if relocation["r_info_type"] not in (6, 7):  # GLOB_DAT / JUMP_SLOT
                continue
            symbol_index = relocation["r_info_sym"]
            symbol = symbols.get_symbol(symbol_index)
            version = versions.get_symbol(symbol_index)["ndx"]
            if (symbol.name in approved and symbol["st_shndx"] == "SHN_UNDEF"
                    and symbol["st_info"]["type"] == "STT_FUNC"
                    and isinstance(version, int) and version & 0x7fff in libc_versions):
                slots[relocation["r_offset"]] = symbol.name
    return slots


def _image(stream):
    elf = ELFFile(stream)
    if elf.elfclass != 64 or not elf.little_endian or elf["e_machine"] != "EM_X86_64":
        raise ValueError("GPE site requires little-endian AMD64 ELF")
    segments = [segment for segment in elf.iter_segments()
                if segment["p_type"] == "PT_LOAD" and segment["p_flags"] & 1]
    return elf, segments


@lru_cache(maxsize=64)
def _image_metadata(original: Path, version: tuple[int, ...]):
    with original.open('rb') as stream:
        elf, segments = _image(stream)
        # Retain values, never ELFFile/stream handles across admissions.
        return tuple(dict(segment.header) for segment in segments), _libc_slots(elf)


def libc_plt_symbols(original: Path, addresses: set[int]) -> dict[int, str]:
    """Resolve approved versioned libc PLT entry PCs in one ELF metadata pass.

    Returned names cover allocation hooks and the supported argument-range
    wrappers. Other entries, local functions and unversioned imports are absent.
    This proves the image's binding, not process-wide allocator event coverage.
    """
    if not addresses:
        return {}
    original = original.absolute()
    segments, slots = _image_metadata(original, file_version(original.stat()))
    with original.open("rb") as stream:
        return {address: slots[slot] for address in addresses
                if (slot := _plt_slot(stream, segments, address)) in slots}


def decode_site(original: Path, address: int) -> Site:
    """Decode one executable original-image site and its independently usable inputs.

    Invalid images/sites are rejected. Valid but unsupported instructions return
    empty capabilities and explicit gaps, preserving raw-register guards.
    Only versioned libc PLT direct calls authorize wrapper argument ranges;
    indirect calls, local names, aliases and unversioned imports do not.
    """
    if type(address) is not int or not 0 <= address < 1 << 64:
        raise ValueError("invalid original-image patch address")
    original = original.absolute()
    return _decode_site(original, file_version(original.stat()), address)


@lru_cache(maxsize=2048)
def _decode_site(original: Path, version: tuple[int, ...], address: int) -> Site:
    segments, slots = _image_metadata(original, version)
    with original.open("rb") as stream:
        data = _window(stream, segments, address)
        if not data:
            raise ValueError("patch address is not uniquely file-backed executable code")
        encoded, mnemonic, intel = _instruction(data, address)
        prefixes, opcode, rex = _prefixes(encoded)
        address_bits = 32 if 0x67 in prefixes else 64
        # MOVS/STOS have implicit accesses. A repeated access is a runtime
        # range, never one element with E9's static mem[].size. Operand values
        # are deliberately absent: string operands are not scalar loads.
        if opcode and opcode[0] in (0xa4, 0xa5, 0xaa, 0xab):
            segment = next((p for p in reversed(prefixes) if p in _SEGMENTS), None)
            if segment in (0x64, 0x65) and opcode[0] in (0xa4, 0xa5):
                return Site(encoded, (), 0, None, (), mnemonic,
                            gaps=('segment-dependent string source',))
            width = 1 if opcode[0] in (0xa4, 0xaa) else 8 if rex & 8 else 2 if 0x66 in prefixes else 4
            access = (1, 2) if opcode[0] in (0xa4, 0xa5) else (2,)
            return Site(encoded, (), len(access), None, (), mnemonic,
                        memory_widths=(width,) * len(access), memory_access=access,
                        memory_kind='movs' if len(access) == 2 else 'stos',
                        string_width=width, address_bits=address_bits,
                        repeated=any(p in (0xf2, 0xf3) for p in prefixes))
        operands, widths, access, gaps = _inputs(encoded, mnemonic, intel)
        callee, allocator_callee = None, None
        # Only the actual versioned libc route proves the wrapper ABI.
        if mnemonic == "call" and len(opcode) == 5 and opcode[0] == 0xe8:
            target = (address + len(encoded) + int.from_bytes(opcode[1:], "little", signed=True)) % (1 << 64)
            name = slots.get(_plt_slot(stream, segments, target))
            if name in _RANGES:
                callee = name
            elif name in ('malloc', 'calloc', 'realloc', 'free', '__libc_malloc',
                          '__libc_calloc', '__libc_realloc', '__libc_free'):
                allocator_callee = name
            else:
                gaps += ('direct call has no proved supported libc wrapper range',)
    if callee:
        ranges = _RANGES[callee]
        access = (1, 2) if callee in ('memcpy', 'memmove') else (1,) if callee == 'write' else (2,)
        return Site(encoded, operands, len(ranges), callee, ranges, mnemonic,
                    memory_widths=(0,) * len(ranges), memory_access=access, gaps=gaps,
                    memory_kind='wrapper')
    return Site(encoded=encoded, operands=operands, memory_count=len(widths), callee=None,
                ranges=(), mnemonic=mnemonic, memory_widths=widths, memory_access=access, gaps=gaps,
                allocator_callee=allocator_callee)
