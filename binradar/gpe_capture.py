"""Opt-in BRGC/1 frozen inputs and BRGM/1 runtime manifests.

No function in this module reads guest memory or consults a live provider.
Structural completeness is not execution completion: callers must authenticate
an independent branch log and completed outcome, including for zero hits.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import re
import struct
from types import MappingProxyType
from typing import Mapping

from .general_patch import (Operand, Plan, _Node, _REGISTERS, _TAGS,
                            _plan_initializer, _validate)

_BINDING = struct.Struct('<4sIIIQQQQIIII64s64s64s')
_RECORD = struct.Struct('<6I')
_SPARSE = struct.Struct('<IQQ')
_PLAN_HEAD = struct.Struct('<QI8B4x')
_OPERAND = struct.Struct('<4B4xQ')
_REF = struct.Struct('<BB6xQ')
_REGS = struct.Struct('<16Q')
_MEMORY = struct.Struct('<3Q')
_MASK = (1 << 64) - 1
_HEX = re.compile(r'[0-9a-f]{64}\Z')


def _align8(n: int) -> int:
    return (n + 7) & ~7


@dataclass(frozen=True, slots=True)
class _FrameLayout:
    offsets: Mapping[str, int]
    padding: tuple[tuple[int, int], ...]
    operands: struct.Struct
    observations: struct.Struct
    operand_status: struct.Struct
    observation_status: struct.Struct
    life_count: int


@lru_cache(maxsize=128)
def _frame_layout(plan: Plan) -> _FrameLayout:
    mem = 128
    operand_count = len(plan.operands)
    observation_count = plan.observation_count
    operands = mem + max(plan.memory_count, 1) * 24
    obs = operands + max(operand_count, 1) * 8
    obs_values = obs + _align8(observation_count)
    status = obs_values + observation_count * 8
    heap = status + max(operand_count, 1)
    life = heap + 2
    count = plan.freed_mask.bit_count() + len(plan.ranges)
    life_bytes = (count + 3) // 4
    stack = life + max(life_bytes, 1)
    size = _align8(stack + plan.stack_size)
    offsets = MappingProxyType(dict(regs=0, mem=mem, operands=operands, obs=obs,
                                    status=status, heap=heap, denied=heap + 1,
                                    life=life, stack=stack, size=size))
    # Only the complement of declared fields is padding; in particular, a large
    # stack is an occupied interval, not something admission must scan for zeroes.
    occupied = ((0, 128), (mem, plan.memory_count * 24),
                (operands, operand_count * 8), (obs, observation_count),
                (obs_values, observation_count * 8), (status, operand_count),
                (heap, 2), (life, life_bytes), (stack, plan.stack_size))
    padding = []
    cursor = 0
    for offset, length in occupied:
        if offset > cursor:
            padding.append((cursor, offset))
        cursor = offset + length
    if cursor < size:
        padding.append((cursor, size))
    return _FrameLayout(offsets, tuple(padding),
                        struct.Struct(f'<{operand_count}Q'),
                        struct.Struct(f'<{observation_count}Q'),
                        struct.Struct(f'<{operand_count}B'),
                        struct.Struct(f'<{observation_count}B'), count)


def frame_layout(plan: Plan) -> Mapping[str, int]:
    """AMD64 C layout, including GNU empty brobs_capture and trailing padding."""
    return _frame_layout(plan).offsets


@lru_cache(maxsize=128)
def plan_digest(plan: Plan) -> str:
    """The rendered C initializer identity used by GPE_PLAN_SHA256."""
    return hashlib.sha256(_plan_initializer(plan).encode('ascii')).hexdigest()


@dataclass(frozen=True, slots=True)
class Binding:
    plan: Plan
    location: int
    destination: int
    plan_sha256: str
    observation_sha256: str
    execution_sha256: str
    provider: int = 0
    alignment: int = 0
    lifetime_capacity: int = 0
    quarantine_bytes: int = 0
    quarantine_slots: int = 0

    def __post_init__(self):
        if not isinstance(self.plan, Plan):
            raise ValueError('a frozen Plan is required')
        for name in ('location', 'destination', 'alignment', 'quarantine_bytes'):
            value = getattr(self, name)
            if type(value) is not int or not 0 <= value <= _MASK:
                raise ValueError('invalid binding integer')
        for name in ('provider', 'lifetime_capacity', 'quarantine_slots'):
            value = getattr(self, name)
            if type(value) is not int or not 0 <= value <= 0xffffffff:
                raise ValueError('invalid binding integer')
        if self.provider > 3:
            raise ValueError('unknown GPE provider')
        if self.provider == 3 and (not (self.plan.freed_mask or self.plan.ranges)
                or self.alignment or self.lifetime_capacity or self.quarantine_bytes or self.quarantine_slots):
            raise ValueError('QASAN lifetime uses an engine-owned shadow profile')
        for name in ('plan_sha256', 'observation_sha256', 'execution_sha256'):
            value = getattr(self, name)
            if not isinstance(value, str) or not _HEX.fullmatch(value):
                raise ValueError('binding digests must be lowercase SHA256 hex')
        if self.plan_sha256 != plan_digest(self.plan):
            raise ValueError('binding plan digest mismatch')

    @property
    def frame_size(self) -> int:
        return frame_layout(self.plan)['size']


def encode_binding(binding: Binding) -> bytes:
    return _BINDING.pack(b'BRGC', 1, 256, binding.frame_size,
                         binding.location, binding.destination, binding.alignment,
                         binding.quarantine_bytes, binding.provider,
                         binding.lifetime_capacity, binding.quarantine_slots, 0,
                         binding.plan_sha256.encode('ascii'),
                         binding.observation_sha256.encode('ascii'),
                         binding.execution_sha256.encode('ascii'))


def decode_binding(data: bytes, plan: Plan) -> Binding:
    if len(data) != 256:
        raise ValueError('BRGC binding must contain 256 bytes')
    fields = _BINDING.unpack(data)
    magic, version, size, frame_size, location, destination, alignment, quarantine, provider, capacity, slots, reserved, *digests = fields
    if (magic, version, size, reserved) != (b'BRGC', 1, 256, 0):
        raise ValueError('not a BRGC/1 binding')
    try:
        binding = Binding(plan, location, destination, *(d.decode('ascii') for d in digests),
                          provider, alignment, capacity, quarantine, slots)
    except UnicodeError as error:
        raise ValueError('invalid binding digest') from error
    if frame_size != binding.frame_size:
        raise ValueError('BRGC frame size mismatch')
    return binding


def encode_plan(plan: Plan) -> bytes:
    out = bytearray(_PLAN_HEAD.pack(plan.signed_observations, plan.stack_size,
                    plan.observation_count, len(plan.operands), plan.memory_count,
                    len(plan.ranges), plan.heap_mask, plan.denied_mask,
                    plan.freed_mask, int(plan.projection)))
    for op in plan.operands:
        out.extend(_OPERAND.pack({'reg': 1, 'mem': 2, 'imm': 3}[op.kind],
                                 op.width, op.index, op.shift, op.value))
    out.extend(bytes((8 - len(plan.operands)) * 16))
    for pair in plan._range_refs:
        for ref in pair:
            out.extend(_REF.pack(*ref))
    out.extend(bytes((64 - len(plan.ranges)) * 32))
    return bytes(out)


def _ref_source(op: int, width: int, value: int) -> str:
    if op == 2:
        return str(value)
    if op == 4 and value < 16:
        return _REGISTERS[value]
    if op in (5, 6):
        return f'{"op" if op == 5 else "obs"}[{value}]'
    if op == 7:
        return f'stack({value},{width})'
    if op in (8, 9):
        return f'mem[{value}].{"addr" if op == 8 else "size"}'
    raise ValueError('invalid plan source reference')


def decode_plan(data: bytes) -> Plan:
    if len(data) != 2200:
        raise ValueError('plan must contain 2200 bytes')
    signed, stack, observations, operands, memories, ranges, heap, denied, freed, projection = _PLAN_HEAD.unpack_from(data)
    if operands > 8 or ranges > 64 or projection > 1:
        raise ValueError('invalid plan counts')
    ops = []
    for i in range(operands):
        kind, width, index, shift, value = _OPERAND.unpack_from(data, 24 + i * 16)
        if kind not in (1, 2, 3):
            raise ValueError('invalid operand kind')
        ops.append(Operand(('reg', 'mem', 'imm')[kind - 1], width, index, shift, value))
    pairs = []
    for i in range(ranges):
        pairs.append(tuple(_ref_source(*_REF.unpack_from(data, 152 + i * 32 + j * 16))
                           for j in range(2)))
    plan = Plan(stack_size=stack, observation_count=observations,
                signed_observations=signed, memory_count=memories, operands=tuple(ops),
                ranges=tuple(pairs), heap_mask=heap, denied_mask=denied,
                freed_mask=freed, projection=bool(projection))
    if encode_plan(plan) != data:
        raise ValueError('noncanonical plan padding or reference')
    return plan


def encode_manifest(binding: Binding, candidates: Mapping[int, bytes] | None = None) -> bytes:
    candidates = {} if candidates is None else candidates
    entries = bytearray()
    if any(type(identity) is not int or not 1 <= identity <= (1 << 20)
           for identity in candidates):
        raise ValueError('invalid candidate id')
    for identity in sorted(candidates):
        descriptor = candidates[identity]
        decode_program(descriptor, binding.plan)
        entries.extend(struct.pack('<II', identity, len(descriptor)))
        entries.extend(descriptor)
    size = 16 + 256 + 2200 + len(entries)
    if size > 0xffffffff:
        raise ValueError('manifest too large')
    return (struct.pack('<4sIII', b'BRGM', 1, size, len(candidates)) +
            encode_binding(binding) + encode_plan(binding.plan) + entries)


def decode_manifest(data: bytes) -> Mapping:
    if len(data) < 2472:
        raise ValueError('truncated BRGM manifest')
    magic, version, size, count = struct.unpack_from('<4sIII', data)
    if (magic, version, size) != (b'BRGM', 1, len(data)):
        raise ValueError('invalid BRGM manifest header')
    plan = decode_plan(data[272:2472])
    binding = decode_binding(data[16:272], plan)
    candidates = {}
    cursor = 2472
    for _ in range(count):
        if cursor + 8 > len(data):
            raise ValueError('truncated manifest entry')
        identity, length = struct.unpack_from('<II', data, cursor)
        cursor += 8
        if not 1 <= identity <= (1 << 20) or identity in candidates or cursor + length > len(data):
            raise ValueError('invalid manifest candidate')
        descriptor = data[cursor:cursor + length]
        decode_program(descriptor, plan)
        candidates[identity] = descriptor
        cursor += length
    if cursor != len(data):
        raise ValueError('trailing manifest bytes')
    return MappingProxyType(dict(binding=binding, plan=plan,
                                 candidates=MappingProxyType(candidates)))


@dataclass(frozen=True, slots=True)
class Program:
    descriptor: bytes
    plan: Plan
    root: _Node


def decode_program(descriptor: bytes, plan: Plan) -> Program:
    """Validate binary types exactly; unsigned wire literals never adopt i64."""
    if not isinstance(plan, Plan):
        raise ValueError('a frozen Plan is required')
    if not isinstance(descriptor, bytes) or not 5 <= len(descriptor) <= 4096 or descriptor[:4] != b'GPE\x01':
        raise ValueError('invalid GPE/1 descriptor')
    cursor = 4
    unsigned = []
    range_queries = []
    names = {value: key for key, value in _TAGS.items()}
    immediate = set(range(2, 13)) | {0x14, 0x17}
    unary = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x38, 0x39}

    def uleb():
        nonlocal cursor
        value = 0
        for shift in range(0, 64, 7):
            if cursor == len(descriptor):
                break
            byte = descriptor[cursor]
            cursor += 1
            if shift == 63 and byte > 1:
                break
            value |= (byte & 127) << shift
            if byte < 128:
                if shift and not byte:
                    break
                return value
        raise ValueError('invalid or nonminimal GPE immediate')

    def node(depth):
        nonlocal cursor
        if depth > 256 or cursor == len(descriptor):
            raise ValueError('truncated or overdeep GPE tree')
        tag = descriptor[cursor]
        cursor += 1
        if tag not in names:
            raise ValueError('unknown GPE tag')
        result = _Node(names[tag])
        if tag in immediate:
            result.value = uleb()
            if tag == 3:
                result.value = (result.value >> 1) ^ -(result.value & 1)
            if tag == 7:
                result.width = uleb()
            if tag == 4 and result.value >= 16:
                raise ValueError('invalid register index')
            if tag == 0x14 and not 1 <= result.value <= 64:
                raise ValueError('invalid sign extension width')
        if tag == 2:
            result.number = True
            unsigned.append(result)
        if tag == 0x18:
            range_queries.append(result)
        if tag in unary:
            result.args = (node(depth + 1),)
        elif tag in (0x0f, 0x18) or 0x20 <= tag <= 0x37:
            result.args = (node(depth + 1), node(depth + 1))
        return result

    root = node(1)
    if cursor != len(descriptor):
        raise ValueError('trailing GPE descriptor bytes')
    _validate(root, plan)
    if any(n.type not in ('u64', 'literal') for n in unsigned):
        raise ValueError('wire literals have exact unsigned type')
    for n in unsigned:
        n.type = 'u64'
    if range_queries:
        indices = {pair: index for index, pair in enumerate(
            plan._range_refs, plan.freed_mask.bit_count())}
        for query in range_queries:
            pair = tuple((_TAGS[n.op], n.width, n.value) for n in query.args)
            # This node has no wire immediate; bind its validated lifetime slot
            # once rather than rebuilding/scanning range references at every hit.
            query.value = indices[pair]
    return Program(descriptor, plan, root)


@dataclass(frozen=True, slots=True, eq=False)
class _Projection:
    """Canonical sparse wire slots with the historical 256-slot sequence view."""
    data: bytes

    @property
    def storage_bytes(self):
        return 96 + len(self.data)

    def __len__(self):
        return 256

    def __iter__(self):
        cursor = 0
        for index, begin, end in _SPARSE.iter_unpack(self.data):
            for _ in range(cursor, index):
                yield (0, 0)
            yield (begin, end)
            cursor = index + 1
        for _ in range(cursor, 256):
            yield (0, 0)

    def __reversed__(self):
        cursor = 255
        for offset in range(len(self.data) - _SPARSE.size, -1, -_SPARSE.size):
            index, begin, end = _SPARSE.unpack_from(self.data, offset)
            for _ in range(cursor, index, -1):
                yield (0, 0)
            yield (begin, end)
            cursor = index - 1
        for _ in range(cursor, -1, -1):
            yield (0, 0)

    def visits(self):
        cursor = 255
        for offset in range(len(self.data) - _SPARSE.size, -1, -_SPARSE.size):
            index, begin, end = _SPARSE.unpack_from(self.data, offset)
            # Repeated identical slots cannot change this pure expression's
            # answer. Visit the first empty slot, including its possible trap.
            if cursor > index:
                yield (0, 0)
            yield (begin, end)
            cursor = index - 1
        if cursor >= 0:
            yield (0, 0)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return tuple(self)[index]
        if index < 0:
            index += 256
        if not 0 <= index < 256:
            raise IndexError(index)
        for slot, begin, end in _SPARSE.iter_unpack(self.data):
            if slot == index:
                return (begin, end)
            if slot > index:
                break
        return (0, 0)

    def __eq__(self, other):
        if isinstance(other, _Projection):
            return self.data == other.data
        return isinstance(other, tuple) and tuple(self) == other

    def __hash__(self):
        # A decoded projection and its dense tuple compare equal in Frame keys.
        return hash(tuple(self))


@dataclass(frozen=True, slots=True)
class Frame:
    plan: Plan
    id: int = 0
    iteration: int = 0
    branch: int = 0
    regs: tuple[int, ...] = ()
    mem: tuple[tuple[int, int, int], ...] = ()
    operands: tuple[int, ...] = ()
    status: tuple[int, ...] = ()
    observations: tuple[int, ...] = ()
    observation_status: tuple[int, ...] = ()
    heap: int | None = None
    denied: int | None = None
    life: tuple[int, ...] = ()
    stack: bytes = b''
    projection: tuple[tuple[int, int], ...] | _Projection | None = None


@dataclass(frozen=True, slots=True)
class Capture:
    binding: Binding
    records: tuple[Frame, ...]
    complete: bool

    @property
    def branches(self) -> tuple[int, ...]:
        return tuple(frame.branch for frame in self.records)


def _decode_frame(data: bytes, offset: int, plan: Plan, layout: _FrameLayout,
                  identity: int, iteration: int, branch: int, projection) -> Frame:
    positions = layout.offsets
    for begin, end in layout.padding:
        if data.count(0, offset + begin, offset + end) != end - begin:
            raise ValueError('nonzero frame padding')

    regs = _REGS.unpack_from(data, offset)
    memories = tuple(_MEMORY.unpack_from(data, offset + positions['mem'] + i * 24)
                     for i in range(plan.memory_count))
    operands = layout.operands.unpack_from(data, offset + positions['operands'])
    statuses = layout.operand_status.unpack_from(data, offset + positions['status'])
    obs_status = layout.observation_status.unpack_from(data, offset + positions['obs'])
    observations = layout.observations.unpack_from(
        data, offset + positions['obs'] + _align8(plan.observation_count))
    heap, denied = data[offset + positions['heap']], data[offset + positions['denied']]
    count = layout.life_count
    life_offset = offset + positions['life']
    life = tuple((data[life_offset + i // 4] >> (2 * (i % 4))) & 3 for i in range(count))
    if count % 4 and data[life_offset + count // 4] >> (2 * (count % 4)):
        raise ValueError('nonzero lifetime padding')
    for status, value in zip(statuses + obs_status, operands + observations):
        if status > 4 or (status and value):
            raise ValueError('invalid scalar status/payload')
    if any(access > 3 for _, _, access in memories) or heap & ~plan.heap_mask or denied & ~plan.denied_mask:
        raise ValueError('invalid memory facts')
    for op in plan.operands:
        if op.kind == 'mem' and (memories[op.index][1] != op.width or not memories[op.index][2] & 1):
            raise ValueError('memory operand mismatch')
    if 3 in life:
        raise ValueError('unavailable lifetime fact')
    # Frame.stack remains owned bytes, not a view retaining the full capture.
    stack_offset = offset + positions['stack']
    stack = data[stack_offset:stack_offset + plan.stack_size]
    return Frame(plan, identity, iteration, branch, regs, memories, operands,
                 statuses, observations, obs_status, heap, denied, life, stack, projection)


def read_capture(data: bytes, binding: Binding, selected_id: int | None = None,
                 iteration: int | None = None) -> Capture:
    """Read BRGC only. A partial stream/zero marker is explicitly incomplete."""
    if not data:
        return Capture(binding, (), False)
    if data[:min(4, len(data))] != b'BRGC'[:min(4, len(data))]:
        raise ValueError('not a BRGC stream')
    if len(data) < 256:
        return Capture(binding, (), False)
    if decode_binding(data[:256], binding.plan) != binding:
        raise ValueError('capture binding mismatch')
    records = []
    cursor = 256
    layout = _frame_layout(binding.plan)
    base = 24 + layout.offsets['size']
    while cursor < len(data):
        if cursor + 4 > len(data):
            return Capture(binding, tuple(records), False)
        length = struct.unpack_from('<I', data, cursor)[0]
        if not length:
            if cursor + 4 != len(data):
                raise ValueError('bytes after incomplete marker')
            return Capture(binding, tuple(records), False)
        if length < base:
            raise ValueError('invalid record length')
        if cursor + _RECORD.size > len(data):
            return Capture(binding, tuple(records), False)
        _, identity, actual_iteration, branch, count, reserved = _RECORD.unpack_from(data, cursor)
        if (reserved or branch > 2 or (not identity and branch) or
                count > (256 if binding.plan.projection else 0) or length != base + count * 20):
            raise ValueError('invalid capture record')
        if ((selected_id is not None and identity != selected_id) or
                (iteration is not None and actual_iteration != iteration)):
            raise ValueError('capture selector mismatch')
        if cursor + length > len(data):
            return Capture(binding, tuple(records), False)
        last = -1
        for i in range(count):
            index, begin, end = _SPARSE.unpack_from(data, cursor + base + i * 20)
            if not last < index < 256 or not (begin or end):
                raise ValueError('invalid sparse projection')
            last = index
        projection = (_Projection(data[cursor + base:cursor + length])
                      if binding.plan.projection else None)
        records.append(_decode_frame(data, cursor + 24, binding.plan, layout,
                                      identity, actual_iteration, branch, projection))
        cursor += length
    return Capture(binding, tuple(records), True)


def encode_capture(binding: Binding, records, complete: bool = True) -> bytes:
    """Encode canonical synthetic frozen frames (also useful for codec fixtures)."""
    output = bytearray(encode_binding(binding))
    plan = binding.plan
    layout = frame_layout(plan)
    count = plan.freed_mask.bit_count() + len(plan.ranges)
    for frame in records:
        if frame.plan != plan:
            raise ValueError('frame plan mismatch')
        data = bytearray(layout['size'])

        def put(offset, raw):
            data[offset:offset + len(raw)] = raw

        def values(offset, sequence, length):
            if len(sequence) != length:
                raise ValueError('missing captured input')
            put(offset, struct.pack('<' + 'Q' * length, *sequence))

        values(0, frame.regs, 16)
        if len(frame.mem) != plan.memory_count:
            raise ValueError('missing captured memory')
        for i, memory in enumerate(frame.mem):
            put(layout['mem'] + 24 * i, struct.pack('<QQQ', *memory))
        values(layout['operands'], frame.operands, len(plan.operands))
        values(layout['obs'] + _align8(plan.observation_count),
               frame.observations, plan.observation_count)
        if (len(frame.status) != len(plan.operands) or
                len(frame.observation_status) != plan.observation_count or
                len(frame.stack) != plan.stack_size or len(frame.life) != count):
            raise ValueError('missing captured input')
        put(layout['status'], bytes(frame.status))
        put(layout['obs'], bytes(frame.observation_status))
        heap = frame.heap if frame.heap is not None else (None if plan.heap_mask else 0)
        denied = frame.denied if frame.denied is not None else (None if plan.denied_mask else 0)
        if heap is None or denied is None:
            raise ValueError('missing captured memory facts')
        put(layout['heap'], bytes((heap, denied)))
        for i, fact in enumerate(frame.life):
            if fact not in (0, 1, 2):
                raise ValueError('unavailable captured lifetime fact')
            data[layout['life'] + i // 4] |= fact << (2 * (i % 4))
        put(layout['stack'], frame.stack)
        sparse = bytearray()
        if plan.projection:
            if frame.projection is None or len(frame.projection) != 256:
                raise ValueError('missing captured projection')
            for i, (begin, end) in enumerate(frame.projection):
                if begin or end:
                    sparse.extend(_SPARSE.pack(i, begin, end))
        elif frame.projection is not None:
            raise ValueError('unplanned projection')
        output.extend(_RECORD.pack(24 + len(data) + len(sparse), frame.id,
                                    frame.iteration, frame.branch, len(sparse) // 20, 0))
        output.extend(data)
        output.extend(sparse)
    if not complete:
        output.extend(bytes(4))
    result = bytes(output)
    read_capture(result, binding)
    return result


class _Trap(Exception):
    pass


def _at(sequence, index):
    if index >= len(sequence):
        raise ValueError('missing captured input')
    return sequence[index]


def _scalar(frame, node, validity=False):
    op, index = node.op, node.value
    if op in ('literal', 'signed'):
        return index & _MASK
    if op == 'reg':
        return _at(frame.regs, index)
    if op in ('op', 'obs'):
        status = _at(frame.status if op == 'op' else frame.observation_status, index)
        value = _at(frame.operands if op == 'op' else frame.observations, index)
    elif op == 'stack':
        if index + node.width > len(frame.stack):
            raise ValueError('missing captured stack bytes')
        status = 0
        value = int.from_bytes(frame.stack[index:index + node.width], 'little')
    elif op in ('addr', 'size', 'access'):
        return _at(frame.mem, index)[('addr', 'size', 'access').index(op)]
    else:
        raise ValueError('invalid captured scalar')
    if not 0 <= status <= 4 or (status and value):
        raise ValueError('invalid captured scalar status')
    if validity:
        return status == 0
    if status:
        raise _Trap
    return value


def _signed(value):
    return value - (1 << 64) if value >> 63 else value


def _run(frame, node, clamp=None):
    op, args = node.op, node.args
    if op == 'false':
        return 0
    if op == 'true':
        return 1
    if op in ('literal', 'signed', 'reg', 'op', 'obs', 'stack', 'addr', 'size', 'access'):
        return _scalar(frame, node)
    if op in ('valid', 'invalid'):
        valid = _scalar(frame, args[0], True)
        return int(valid if op == 'valid' else not valid)
    if op in ('heap_oob', 'access_denied'):
        bits = frame.heap if op == 'heap_oob' else frame.denied
        if bits is None:
            raise ValueError('missing captured memory facts')
        return int(bool(bits & (1 << node.value)))
    if op in ('freed', 'freed_range'):
        index = ((frame.plan.freed_mask & ((1 << node.value) - 1)).bit_count()
                 if op == 'freed' else node.value)
        fact = _at(frame.life, index)
        if fact == 2:
            raise _Trap
        if fact not in (0, 1):
            raise ValueError('unavailable captured lifetime fact')
        return fact
    if op in ('any', 'none'):
        if frame.projection is None or len(frame.projection) != 256:
            raise ValueError('missing captured projection')
        slots = (frame.projection.visits() if isinstance(frame.projection, _Projection)
                 else reversed(frame.projection))
        for slot in slots:
            if _run(frame, args[0], slot):
                return int(op == 'any')
        return int(op == 'none')
    if op in ('begin', 'end'):
        return clamp[op == 'end']
    a = _run(frame, args[0], clamp)
    if op == '!':
        return int(not a)
    if op == '~':
        return a ^ _MASK
    if op in ('i64', 'u64'):
        return a
    if op == 'sext':
        sign = 1 << (node.value - 1)
        return ((a & (sign - 1)) - (a & sign)) & _MASK
    if op == '&&' and not a:
        return 0
    if op == '||' and a:
        return 1
    b = _run(frame, args[1], clamp)
    if op in ('&&', '||'):
        return b
    if op == 'fits':
        return int(bool(b and clamp[0] <= a < clamp[1] and b <= clamp[1] - a))
    sign = args[0].type == 'i64'
    x, y = (_signed(a), _signed(b)) if sign else (a, b)
    if op == '==': return int(a == b)
    if op == '!=': return int(a != b)
    if op == '<': return int(x < y)
    if op == '<=': return int(x <= y)
    if op == '>': return int(x > y)
    if op == '>=': return int(x >= y)
    if op == '&': return a & b
    if op == '|': return a | b
    if op == '^': return a ^ b
    if op == '<<': return (a << b) & _MASK if b < 64 else 0
    if op == '>>': return ((x >> b) & _MASK) if b < 64 else (_MASK if sign and x < 0 else 0)
    if op in ('/', '%'):
        if not b or (sign and x == -(1 << 63) and y == -1):
            raise _Trap
        quotient = abs(x) // abs(y)
        if (x < 0) != (y < 0):
            quotient = -quotient
        return (quotient if op == '/' else x - quotient * y) & _MASK
    operation = op.split('_', 1)[0] if op.endswith('_overflow') else op.rsplit('_', 1)[-1]
    if op in ('+', '-', '*'):
        operation = 'add' if op == '+' else 'sub' if op == '-' else 'mul'
    value = x + y if operation == 'add' else x - y if operation == 'sub' else x * y
    overflow = not (-(1 << 63) <= value < (1 << 63) if sign else 0 <= value <= _MASK)
    if op.endswith('_overflow'):
        return int(overflow)
    if op.startswith('checked_') and overflow:
        raise _Trap
    return value & _MASK


def evaluate_program(program: Program, frame: Frame) -> int:
    """Evaluate ordered frozen inputs. Missing bytes/facts raise ValueError."""
    if program.plan != frame.plan:
        raise ValueError('program/frame plan mismatch')
    try:
        return int(_run(frame, program.root))
    except _Trap:
        return 2
