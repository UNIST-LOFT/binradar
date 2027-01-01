"""Compile closed GPE/1 source against an immutable, host-owned site plan."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from functools import lru_cache


_REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
              "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
_MAX_U64 = (1 << 64) - 1
_MAX_I64 = (1 << 63) - 1
_MAGIC = b"GPE\x01"
_TAGS = {
    "false": 0x00, "true": 0x01, "literal": 0x02, "signed": 0x03,
    "reg": 0x04, "op": 0x05, "obs": 0x06, "stack": 0x07,
    "addr": 0x08, "size": 0x09, "access": 0x0a, "heap_oob": 0x0b,
    "access_denied": 0x0c, "begin": 0x0d, "end": 0x0e, "fits": 0x0f,
    "valid": 0x10, "invalid": 0x11, "i64": 0x12, "u64": 0x13,
    "sext": 0x14, "!": 0x15, "~": 0x16, "freed": 0x17,
    "freed_range": 0x18, "==": 0x20, "!=": 0x21, "<": 0x22,
    "<=": 0x23, ">": 0x24, ">=": 0x25, "&&": 0x26, "||": 0x27,
    "+": 0x28, "-": 0x29, "*": 0x2a, "/": 0x2b, "%": 0x2c,
    "<<": 0x2d, ">>": 0x2e, "&": 0x2f, "^": 0x30, "|": 0x31,
    "checked_add": 0x32, "checked_sub": 0x33, "checked_mul": 0x34,
    "add_overflow": 0x35, "sub_overflow": 0x36, "mul_overflow": 0x37,
    "any": 0x38, "none": 0x39,
}
_PRECEDENCE = {op: rank for rank, group in enumerate((
    ("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="),
    ("<", "<=", ">", ">="), ("<<", ">>"), ("+", "-"),
    ("*", "/", "%"), ("!", "~")), 1) for op in group}
_ARITIES = {"valid": 1, "invalid": 1, "heap_oob": 1, "access_denied": 1,
            "freed": 1, "freed_range": 2, "i64": 1, "u64": 1, "sext": 2,
            "checked_add": 2, "checked_sub": 2, "checked_mul": 2,
            "add_overflow": 2, "sub_overflow": 2, "mul_overflow": 2,
            "any": 1, "none": 1, "fits": 2}
_TOKEN = re.compile(r"0x[0-9a-fA-F]+|[0-9]+|[A-Za-z_][A-Za-z_0-9]*|"
                    r"&&|\|\||<<|>>|<=|>=|==|!=|[()\[\],.;!~*/%+<>=&^|\-]")
_NUMBER = re.compile(r"(?:0x[0-9a-fA-F]+|[0-9]+)\Z")


def _integer(value: int, low: int, high: int) -> None:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid GPE integer/range")


@dataclass(frozen=True, slots=True)
class Operand:
    kind: str
    width: int
    index: int = 0
    shift: int = 0
    value: int = 0

    def __post_init__(self) -> None:
        if self.kind not in ("reg", "mem", "imm"):
            raise ValueError("unsupported operand kind")
        _integer(self.width, 1, 8)
        if self.width not in (1, 2, 4, 8):
            raise ValueError("unsupported operand width")
        _integer(self.index, 0, 15)
        _integer(self.shift, 0, 8)
        _integer(self.value, 0, _MAX_U64)
        if self.kind == "reg":
            if self.value or (self.shift and not (
                    self.shift == 8 and self.width == 1 and self.index < 4)):
                raise ValueError("invalid register slice")
        elif self.kind == "mem":
            if self.shift or self.value:
                raise ValueError("unused memory operand fields must be zero")
        elif self.index or self.shift or self.value >= 1 << (8 * self.width):
            raise ValueError("invalid immediate operand")


@dataclass(frozen=True, slots=True, kw_only=True)
class Plan:
    stack_size: int = 0
    observation_count: int = 0
    signed_observations: int = 0
    memory_count: int = 0
    operands: tuple[Operand, ...] = ()
    heap_mask: int = 0
    denied_mask: int = 0
    freed_mask: int = 0
    projection: bool = False
    ranges: tuple[tuple[str, str], ...] = field(default=(), compare=False)
    _range_refs: tuple = field(init=False, repr=False)

    def __post_init__(self) -> None:
        _integer(self.stack_size, 0, 1024 * 1024)
        _integer(self.observation_count, 0, 64)
        _integer(self.signed_observations, 0, (1 << self.observation_count) - 1)
        _integer(self.memory_count, 0, 2)
        for mask in (self.heap_mask, self.denied_mask, self.freed_mask):
            _integer(mask, 0, (1 << self.memory_count) - 1)
        if type(self.projection) is not bool:
            raise ValueError("projection must be Boolean")
        if not isinstance(self.operands, tuple) or len(self.operands) > 8:
            raise ValueError("operands must be a tuple of at most eight operands")
        for operand in self.operands:
            if not isinstance(operand, Operand):
                raise ValueError("invalid operand")
            if operand.kind == "mem" and operand.index >= self.memory_count:
                raise ValueError("undeclared memory operand")
        if not isinstance(self.ranges, tuple) or len(self.ranges) > 64:
            raise ValueError("ranges must be a tuple of at most 64 pairs")
        refs = []
        for pair in self.ranges:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise ValueError("invalid range pair")
            refs.append(tuple(_source_ref(_parse(text), self, size=bool(index))
                              for index, text in enumerate(pair)))
        if len(set(refs)) != len(refs):
            raise ValueError("duplicate range query")
        object.__setattr__(self, "_range_refs", tuple(refs))


@dataclass(slots=True)
class _Node:
    op: str
    args: tuple[_Node, ...] = ()
    value: int = 0
    width: int = 0
    decimal: bool = False
    number: bool = False
    type: str = ""


def _tokens(source: str) -> list[str]:
    if not isinstance(source, str) or not source.isascii() or len(source) > 4096:
        raise ValueError("GPE source must be ASCII and at most 4096 bytes")
    result = []
    position = 0
    while position < len(source):
        if source[position] in " \t\r\n":
            position += 1
            continue
        match = _TOKEN.match(source, position)
        if match is None:
            raise ValueError("invalid GPE token")
        result.append(match.group())
        position = match.end()
    return result


class _Parser:
    """Iterative operator parser; redundant parentheses never consume tree depth."""

    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.position = 0

    def take(self, expected: str | None = None) -> str:
        if self.position == len(self.tokens):
            raise ValueError("incomplete GPE expression")
        token = self.tokens[self.position]
        self.position += 1
        if expected is not None and token != expected:
            raise ValueError(f"expected {expected!r}")
        return token

    def index(self) -> int:
        token = self.take()
        if not token.isdecimal():
            raise ValueError("index must be unsigned decimal")
        value = int(token)
        _integer(value, 0, _MAX_U64)
        return value

    def expression(self) -> _Node:
        values: list[_Node] = []
        operators: list[str | tuple[str, int, int]] = []
        expect_value = True

        def reduce_operator() -> None:
            op = operators.pop()
            if not isinstance(op, str):
                raise ValueError("unclosed GPE parenthesis")
            count = 1 if op in ("!", "~") else 2
            if len(values) < count:
                raise ValueError("missing GPE operand")
            args = tuple(values[-count:])
            del values[-count:]
            values.append(_Node(op, args))

        while self.position < len(self.tokens):
            token = self.take()
            if expect_value:
                if token in ("!", "~"):
                    operators.append(token)
                    continue
                if token == "(":
                    operators.append(("", len(values), 0))
                    continue
                if token in _ARITIES:
                    self.take("(")
                    if token in ("any", "none", "fits"):
                        self.take("c")
                        self.take(",")
                    operators.append((token, len(values), 0))
                    continue
                if token == "-" or _NUMBER.fullmatch(token):
                    negative = token == "-"
                    number = self.take() if negative else token
                    if not _NUMBER.fullmatch(number):
                        raise ValueError("minus is only a negative literal prefix")
                    value = int(number, 16 if number.startswith("0x") else 10)
                    _integer(value, 0, 1 << 63 if negative else _MAX_U64)
                    values.append(_Node("signed" if negative else "literal",
                                        value=-value if negative else value,
                                        decimal=not negative and number.isdecimal(), number=True))
                elif token in ("true", "false"):
                    values.append(_Node(token))
                elif token in ("READ", "WRITE"):
                    values.append(_Node("literal", value=1 if token == "READ" else 2))
                elif token in _REGISTERS:
                    values.append(_Node("reg", value=_REGISTERS.index(token)))
                elif token in ("op", "obs", "mem"):
                    self.take("[")
                    index = self.index()
                    self.take("]")
                    if token == "mem" and self.position < len(self.tokens) and self.tokens[self.position] == ".":
                        self.take(".")
                        attribute = self.take()
                        if attribute not in ("addr", "size", "access"):
                            raise ValueError("unknown memory attribute")
                        token = attribute
                    values.append(_Node(token, value=index))
                elif token == "stack":
                    self.take("(")
                    offset = self.index()
                    self.take(",")
                    width = self.index()
                    self.take(")")
                    values.append(_Node("stack", value=offset, width=width))
                elif token == "c":
                    self.take(".")
                    attribute = self.take()
                    if attribute not in ("begin", "end"):
                        raise ValueError("unknown clamp attribute")
                    values.append(_Node(attribute))
                else:
                    raise ValueError("expected GPE value")
                expect_value = False
            elif token in (",", ")"):
                while operators and isinstance(operators[-1], str):
                    reduce_operator()
                if not operators:
                    raise ValueError("unexpected GPE delimiter")
                function, start, commas = operators.pop()
                if len(values) != start + commas + 1:
                    raise ValueError("invalid GPE arguments")
                if token == ",":
                    if not function:
                        raise ValueError("comma outside a call")
                    operators.append((function, start, commas + 1))
                    expect_value = True
                else:
                    args = tuple(values[start:])
                    del values[start:]
                    if function:
                        values.append(_call(function, args))
                    elif len(args) == 1:
                        values.append(args[0])
                    else:
                        raise ValueError("invalid grouped expression")
            elif token in _PRECEDENCE and token not in ("!", "~"):
                while (operators and isinstance(operators[-1], str)
                       and _PRECEDENCE[operators[-1]] >= _PRECEDENCE[token]):
                    reduce_operator()
                operators.append(token)
                expect_value = True
            else:
                raise ValueError("expected GPE operator")
        if expect_value:
            raise ValueError("missing GPE value")
        while operators:
            reduce_operator()
        if len(values) != 1:
            raise ValueError("invalid GPE expression")
        return values[0]


def _call(function: str, args: tuple[_Node, ...]) -> _Node:
    if len(args) != _ARITIES[function]:
        raise ValueError("wrong GPE call arity")
    if function in ("heap_oob", "access_denied", "freed"):
        if args[0].op != "mem":
            raise ValueError("memory query requires a memory handle")
        return _Node(function, value=args[0].value)
    if function == "sext":
        bits = args[1]
        if bits.op != "literal" or not bits.decimal or not 1 <= bits.value <= 64:
            raise ValueError("sext width must be decimal in 1..64")
        return _Node(function, (args[0],), value=bits.value)
    return _Node(function, args)


def _parse(source: str) -> _Node:
    return _Parser(_tokens(source)).expression()


def _source_ref(node: _Node, plan: Plan, *, size: bool) -> tuple[int, int, int]:
    permitted = ("reg", "op", "obs", "stack", "size" if size else "addr")
    if node.op not in permitted and not (size and node.op == "literal" and node.number):
        raise ValueError("range argument must be an approved unsigned source")
    _input_type(node, plan)
    if node.op == "obs" and plan.signed_observations & (1 << node.value):
        raise ValueError("range source must have exact u64 type")
    return _TAGS[node.op], node.width, node.value


def _input_type(node: _Node, plan: Plan) -> str:
    op, value = node.op, node.value
    if op == "op" and value >= len(plan.operands):
        raise ValueError("undeclared operand")
    if op == "obs":
        if value >= plan.observation_count:
            raise ValueError("undeclared observation")
        return "i64" if plan.signed_observations & (1 << value) else "u64"
    if op == "stack" and (node.width not in (1, 2, 4, 8)
                          or value > plan.stack_size or node.width > plan.stack_size - value):
        raise ValueError("stack scalar outside declared extent")
    if op in ("addr", "size", "access", "heap_oob", "access_denied", "freed"):
        if value >= plan.memory_count:
            raise ValueError("undeclared memory access")
        mask = {"heap_oob": plan.heap_mask, "access_denied": plan.denied_mask,
                "freed": plan.freed_mask}.get(op)
        if mask is not None:
            if not mask & (1 << value):
                raise ValueError("memory query not approved by plan")
            return "bool"
    return "u64"


def _require(node: _Node, expected: str) -> None:
    if node.type == "literal":
        node.type = expected if expected in ("u64", "i64") else "u64"
        if node.type == "i64" and node.value > _MAX_I64:
            raise ValueError("positive literal outside i64 range")
    if node.type != expected:
        raise ValueError(f"expected {expected}, got {node.type}")


def _like_integers(left: _Node, right: _Node, *, equality: bool = False) -> str:
    if left.type == "literal":
        _require(left, "u64" if right.type == "literal" else right.type)
    if right.type == "literal":
        _require(right, left.type)
    if left.type != right.type or left.type not in (("bool", "u64", "i64") if equality else ("u64", "i64")):
        raise ValueError("GPE operands must have the same exact type")
    return left.type


def _validate(root: _Node, plan: Plan) -> None:
    pending = [(root, False, 1, False)]
    while pending:
        node, bound, depth, visited = pending.pop()
        op, args = node.op, node.args
        if not visited:
            if depth > 256:
                raise ValueError("GPE tree exceeds 256 nodes in depth")
            if op in ("any", "none"):
                if bound or not plan.projection:
                    raise ValueError("nested or unplanned clamp scan")
            if op in ("begin", "end", "fits") and not bound:
                raise ValueError("unbound clamp")
            pending.append((node, bound, depth, True))
            pending.extend((child, bound or op in ("any", "none"), depth + 1, False)
                           for child in reversed(args))
            continue
        if op == "literal":
            node.type = "literal"
        elif op == "signed":
            node.type = "i64"
        elif op in ("true", "false"):
            node.type = "bool"
        elif op in ("reg", "op", "obs", "stack", "addr", "size", "access",
                    "heap_oob", "access_denied", "freed", "begin", "end"):
            node.type = _input_type(node, plan)
        elif op in ("valid", "invalid"):
            if args[0].op not in ("op", "obs", "stack"):
                raise ValueError("valid/invalid requires a scalar input")
            node.type = "bool"
        elif op in ("i64", "u64", "sext", "~"):
            if args[0].type == "literal":
                _require(args[0], "u64")
            if args[0].type not in ("u64", "i64"):
                raise ValueError("integer operation requires an integer")
            if op == "sext":
                _require(args[0], "u64")
            node.type = "i64" if op == "sext" else args[0].type if op == "~" else op
        elif op in ("!", "&&", "||", "any", "none"):
            for arg in args:
                _require(arg, "bool")
            node.type = "bool"
        elif op in ("fits", "freed_range"):
            for arg in args:
                _require(arg, "u64")
            if op == "freed_range":
                pair = (_source_ref(args[0], plan, size=False),
                        _source_ref(args[1], plan, size=True))
                if pair not in plan._range_refs:
                    raise ValueError("range query not approved by plan")
            node.type = "bool"
        elif op in ("<<", ">>"):
            if args[0].type == "literal":
                _require(args[0], "u64")
            if args[0].type not in ("u64", "i64"):
                raise ValueError("shift requires an integer")
            _require(args[1], "u64")
            node.type = args[0].type
        elif op in _TAGS:
            value_type = _like_integers(*args, equality=op in ("==", "!="))
            node.type = "bool" if op in ("==", "!=", "<", "<=", ">", ">=",
                                            "add_overflow", "sub_overflow", "mul_overflow") else value_type
        else:
            raise ValueError("memory handles are not GPE values")
    _require(root, "bool")


def _uleb(value: int) -> bytes:
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def compile_patch(source: str, plan: Plan) -> bytes:
    """Return the canonical GPE/1 descriptor, without simplifying dead paths."""
    if not isinstance(plan, Plan):
        raise ValueError("a host-owned Plan is required")
    if not isinstance(source, str):
        raise ValueError("GPE source must be text")
    return _compile_patch(source, plan)


@lru_cache(maxsize=8192)
def _compile_patch(source: str, plan: Plan) -> bytes:
    tokens = _tokens(source)
    if tokens[:2] != ["if", "("] or tokens[-4:] != [")", "goto", "error_handling", ";"]:
        raise ValueError("expected one if (...) goto error_handling; statement")
    root = _Parser(tokens[2:-4]).expression()
    _validate(root, plan)
    output = bytearray(_MAGIC)
    pending = [root]
    while pending:
        node = pending.pop()
        tag = _TAGS[node.op]
        if node.op == "literal" and node.type == "i64":
            tag = _TAGS["signed"]
        output.append(tag)
        if tag == 0x03:
            output.extend(_uleb(2 * node.value if node.value >= 0 else -2 * node.value - 1))
        elif node.op in ("literal", "reg", "op", "obs", "stack", "addr", "size",
                         "access", "heap_oob", "access_denied", "freed", "sext"):
            output.extend(_uleb(node.value))
            if node.op == "stack":
                output.extend(_uleb(node.width))
        pending.extend(reversed(node.args))
        if len(output) > 4096:
            raise ValueError("GPE descriptor exceeds 4096 bytes")
    return bytes(output)


def _plan_initializer(plan: Plan) -> str:
    lines = ["static const struct gpe_plan gpe_plan = {",
             f"    .signed_observations = 0x{plan.signed_observations:016x}ULL,",
             f"    .stack_size = {plan.stack_size},",
             f"    .observation_count = {plan.observation_count},",
             f"    .operand_count = {len(plan.operands)},",
             f"    .memory_count = {plan.memory_count},",
             f"    .range_count = {len(plan.ranges)},",
             f"    .heap_mask = {plan.heap_mask},",
             f"    .denied_mask = {plan.denied_mask},",
             f"    .freed_mask = {plan.freed_mask},",
             f"    .projection = {int(plan.projection)},",
             "    .operands = {"]
    for operand in plan.operands:
        kind = {"reg": 1, "mem": 2, "imm": 3}[operand.kind]
        lines.append(f"        {{{kind}, {operand.width}, {operand.index}, {operand.shift}, 0x{operand.value:016x}ULL}},")
    if not plan.operands:
        lines.append("        {0},")
    lines.extend(("    },", "    .ranges = {"))
    for pair in plan._range_refs:
        refs = [f"{{0x{op:02x}, {width}, 0x{value:016x}ULL}}" for op, width, value in pair]
        lines.append("        {" + ", ".join(refs) + "},")
    if not plan.ranges:
        lines.append("        {{0}, {0}},")
    lines.extend(("    },", "};"))
    return "\n".join(lines) + "\n"


def render_plan(source: str, plan: Plan) -> str:
    """Emit relocation-free C plan tables and the candidate-1 descriptor."""
    descriptor = compile_patch(source, plan)
    initializer = _plan_initializer(plan)
    lifetime = bool(plan.freed_mask or plan.ranges)
    macros = [f"#define GPE_NEEDS_LIFETIME {int(lifetime)}",
              f"#define GPE_NEEDS_HEAP {int(bool(plan.heap_mask or plan.projection or lifetime))}",
              f"#define GPE_NEEDS_BOUNDS {int(bool(plan.heap_mask or plan.projection))}",
              f"#define GPE_NEEDS_PROBE {int(bool(plan.stack_size or any(op.kind == 'mem' for op in plan.operands)))}",
              f"#define GPE_STACK_BYTES {plan.stack_size}",
              f"#define GPE_OPERAND_COUNT {len(plan.operands)}",
              f"#define GPE_MEMORY_COUNT {plan.memory_count}",
              f"#define GPE_LIFETIME_COUNT {plan.freed_mask.bit_count() + len(plan.ranges)}",
              f'#define GPE_PLAN_SHA256 "{hashlib.sha256(initializer.encode("ascii")).hexdigest()}"']
    lines = macros + [initializer.rstrip("\n"), "static const uint8_t gpe_default[] = {"]
    for offset in range(0, len(descriptor), 16):
        lines.append("    " + ", ".join(f"0x{byte:02x}" for byte in descriptor[offset:offset + 16]) + ",")
    lines.extend(("};", ""))
    return "\n".join(lines)
