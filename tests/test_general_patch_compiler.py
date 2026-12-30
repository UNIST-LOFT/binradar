"""Typed GPE/1 compilation and relocation-free host plan tables."""
from __future__ import annotations

from dataclasses import replace

import pytest

from binradar.general_patch import Operand, Plan, compile_patch, render_plan


MAGIC = b"GPE\x01"
REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
GUIDE_PLAN = Plan(operands=(Operand("reg", 8),), observation_count=1,
                  memory_count=1, heap_mask=1, denied_mask=1, freed_mask=1,
                  projection=True,
                  ranges=(("rsi", "rdx"), ("rdi", "rdx"), ("rdi", "1")))


def compile_expr(expression, plan=Plan()):
    return compile_patch(f"if ({expression}) goto error_handling;", plan)


@pytest.mark.parametrize("expression,hex_tree", [
    ("false", "00"),
    ("true", "01"),
    ("op[0] == 0", "20 05 00 02 00"),
    ("heap_oob(mem[0])", "0b 00"),
    ("access_denied(mem[0])", "0c 00"),
    ("freed(mem[0])", "17 00"),
    ("freed_range(rdi, 1)", "18 04 05 02 01"),
    ("freed_range(rsi, rdx) || freed_range(rdi, rdx)", "27 18 04 04 04 03 18 04 05 04 03"),
    ("i64(rax) < 0", "22 12 04 00 03 00"),
    ("none(c, fits(c, rdi, 1))", "39 0f 04 05 02 01"),
    ("i64(rax) < 0 || rcx == 0", "27 22 12 04 00 03 00 20 04 02 02 00"),
    ("valid(obs[0]) && rdx > obs[0]", "26 10 06 00 24 04 03 06 00"),
    ("rdx != 0 && none(c, fits(c, rdi, rdx))", "26 21 04 03 02 00 39 0f 04 05 04 03"),
    ("none(c, fits(c, rdi, 1) && checked_mul(4, rcx) < c.end - c.begin)",
     "39 26 0f 04 05 02 01 22 34 02 04 04 02 29 0e 0d"),
    ("mul_overflow(4, rcx) || 4 * rcx > rdx", "27 37 02 04 04 02 24 2a 02 04 04 02 04 03"),
    ("rdx != 0 && heap_oob(mem[0])", "26 21 04 03 02 00 0b 00"),
])
def test_guide_descriptors(expression, hex_tree):
    assert compile_expr(expression, GUIDE_PLAN) == MAGIC + bytes.fromhex(hex_tree)


@pytest.mark.parametrize("expression,canonical", [
    ("1 + 2 * 3 == 7", "(1 + (2 * 3)) == 7"),
    ("8 / 2 % 3 == 1", "((8 / 2) % 3) == 1"),
    ("8 - 3 - 1 == 4", "((8 - 3) - 1) == 4"),
    ("1 + 2 << 3 == 24", "((1 + 2) << 3) == 24"),
    ("32 >> 2 >> 1 == 4", "((32 >> 2) >> 1) == 4"),
    ("rax < rbx == false", "(rax < rbx) == false"),
    ("1 | 2 ^ 3 & 4 == 0", "1 | (2 ^ (3 & (4 == 0)))"),
    ("false || true && false", "false || (true && false)"),
    ("!~rax == 0", "(!((~rax))) == 0"),
    ("~ ~rax == 0", "(~(~rax)) == 0"),
])
def test_precedence_and_associativity(expression, canonical):
    # Some precedence examples are intentionally ill-typed in both spellings.
    try:
        expected = compile_expr(canonical)
    except ValueError:
        with pytest.raises(ValueError):
            compile_expr(expression)
    else:
        assert compile_expr(expression) == expected


@pytest.mark.parametrize("operator,tag", [
    ("==", 0x20), ("!=", 0x21), ("<", 0x22), ("<=", 0x23),
    (">", 0x24), (">=", 0x25), ("+", 0x28), ("-", 0x29),
    ("*", 0x2a), ("/", 0x2b), ("%", 0x2c), ("<<", 0x2d),
    (">>", 0x2e), ("&", 0x2f), ("^", 0x30), ("|", 0x31),
])
def test_operator_tags_preserve_left_to_right_inputs(operator, tag):
    body = bytes((tag, 0x04, 0, 0x04, 1))
    comparison = operator in ("==", "!=", "<", "<=", ">", ">=")
    expression = f"rax {operator} rbx"
    if not comparison:
        expression = f"({expression}) == 0"
        body = b"\x20" + body + b"\x02\x00"
    assert compile_expr(expression) == MAGIC + body


@pytest.mark.parametrize("name,tag", [
    ("checked_add", 0x32), ("checked_sub", 0x33), ("checked_mul", 0x34),
    ("add_overflow", 0x35), ("sub_overflow", 0x36), ("mul_overflow", 0x37),
])
def test_arithmetic_call_tags(name, tag):
    expression = f"{name}(rax, rbx)"
    body = bytes((tag, 4, 0, 4, 1))
    if name.startswith("checked"):
        expression += " == 0"
        body = b"\x20" + body + b"\x02\x00"
    assert compile_expr(expression) == MAGIC + body


@pytest.mark.parametrize("index,register", enumerate(REGISTERS))
def test_register_encoding_order(index, register):
    assert compile_expr(f"{register} == 0") == MAGIC + bytes((0x20, 4, index, 2, 0))


@pytest.mark.parametrize("expression,hex_tree", [
    ("i64(rax) == 1", "20 12 04 00 03 02"),
    ("1 == i64(rax)", "20 03 02 12 04 00"),
    ("(1) + (-2) == -1", "20 28 03 02 03 03 03 01"),
    ("checked_add(1, -2) == -1", "20 32 03 02 03 03 03 01"),
    ("add_overflow(1, -2)", "35 03 02 03 03"),
    ("i64(rax) << 1 == -2", "20 2d 12 04 00 02 01 03 03"),
    ("-0 == 0", "20 03 00 03 00"),
    ("u64(-1) == 0xffffffffffffffff", "20 13 03 01 02 ff ff ff ff ff ff ff ff ff 01"),
    ("sext(rax, 64) < 0", "22 14 40 04 00 03 00"),
    ("sext(rax, 1) < 0", "22 14 01 04 00 03 00"),
    ("true == !false", "20 01 15 00"),
    ("invalid(obs[0]) || valid(obs[0])", "27 11 06 00 10 06 00"),
    ("(mem[0].access & WRITE) != 0", "21 2f 0a 00 02 02 02 00"),
])
def test_exact_typing_and_contextual_literals(expression, hex_tree):
    assert compile_expr(expression, GUIDE_PLAN) == MAGIC + bytes.fromhex(hex_tree)


@pytest.mark.parametrize("expression", [
    "rax", "1", "-1", "mem[0]", "c.begin", "!1", "~true", "true + false",
    "rax == -1", "i64(rax) == rax", "i64(rax) << -1 == 0",
    "true < false", "true == 1", "1 == false", "1 && true", "false || rax",
    "i64(true) == 0", "u64(false) == 0", "sext(-1, 8) < 0",
    "i64(rax) == 9223372036854775808", "9223372036854775808 == i64(rax)",
    "(1 + 2) == -1", "checked_add(1, 2) == -1", "checked_mul(rax, -1) == 0",
    "valid(rax)", "invalid(1)", "valid(mem[0].addr)", "valid(op[0] + 1)",
    "sext(rax, 0) == 0", "sext(rax, 65) == 0", "sext(rax, 0x8) == 0",
    "sext(rax, -1) == 0", "sext(rax, READ) == 0", "sext(rax, 1+1) == 0",
    "heap_oob(rax)", "freed(mem[0].addr)", "fits(c, rdi, 1)",
    "none(c, 1)", "none(c, any(c, true))", "any(c, none(c, false))",
])
def test_type_and_scope_errors(expression):
    with pytest.raises(ValueError):
        compile_expr(expression, GUIDE_PLAN)


@pytest.mark.parametrize("source", [
    "", "true", "if (true) goto elsewhere;", "if (true) goto error_handling",
    "if (true) goto error_handling; ;", "if (true) goto error_handling; false",
    "if (true) goto error_handling; if (false) goto error_handling;",
    "if (true) { goto error_handling; }", "IF (true) goto error_handling;",
    "if (true /* comment */) goto error_handling;", "if (true // comment\n) goto error_handling;",
    "if (trüe) goto error_handling;", "if (true\v) goto error_handling;",
    "if (true\f) goto error_handling;", "if (true\x00) goto error_handling;",
    "if (rax = 0) goto error_handling;", "if (++rax == 0) goto error_handling;",
    "if (-rax == 0) goto error_handling;", "if (+1 == 1) goto error_handling;",
    "if (0X10 == 16) goto error_handling;", "if (1.0 == 1) goto error_handling;",
    "if (0x == 0) goto error_handling;", "if (foo(1)) goto error_handling;",
    "if (true()) goto error_handling;", "if ((true, false)) goto error_handling;",
    "if (any(c,)) goto error_handling;", "if (any(d, true)) goto error_handling;",
    "if (checked_add(1) == 1) goto error_handling;",
    "if (checked_add(1, 2, 3) == 1) goto error_handling;",
    "if ((true) goto error_handling;", "if (true)) goto error_handling;",
    "if (op[0x0] == 0) goto error_handling;", "if (obs[-1] == 0) goto error_handling;",
    "if (stack(0, 0x8) == 0) goto error_handling;", "if (mem[0].unknown == 0) goto error_handling;",
])
def test_closed_statement_grammar(source):
    with pytest.raises(ValueError):
        compile_patch(source, GUIDE_PLAN)


def test_spelling_and_parentheses_do_not_change_descriptor():
    expected = compile_expr("rax == 10")
    assert compile_patch("\tif\r\n( ( rax ) == ( 0x0A ) )\tgoto error_handling ;\n", Plan()) == expected
    assert compile_expr("rax == 000010") == expected
    assert compile_expr("(" * 1900 + "true" + ")" * 1900) == MAGIC + b"\x01"


@pytest.mark.parametrize("value,encoded", [
    ("0", "00"), ("127", "7f"), ("128", "80 01"),
    ("16383", "ff 7f"), ("16384", "80 80 01"),
    ("18446744073709551615", "ff ff ff ff ff ff ff ff ff 01"),
])
def test_unsigned_numeric_limits_and_minimal_leb(value, encoded):
    assert compile_expr(f"rax == {value}") == MAGIC + b"\x20\x04\x00\x02" + bytes.fromhex(encoded)


@pytest.mark.parametrize("value,encoded", [
    ("-1", "01"), ("-64", "7f"), ("-65", "81 01"),
    ("-9223372036854775808", "ff ff ff ff ff ff ff ff ff 01"),
    ("9223372036854775807", "fe ff ff ff ff ff ff ff ff 01"),
])
def test_signed_numeric_limits_and_zigzag(value, encoded):
    assert compile_expr(f"i64(rax) == {value}") == MAGIC + b"\x20\x12\x04\x00\x03" + bytes.fromhex(encoded)


@pytest.mark.parametrize("value", [
    "18446744073709551616", "0x10000000000000000", "-9223372036854775809",
    "-0x8000000000000001", "9" * 1000,
])
def test_numeric_overflow_is_rejected_even_when_dead(value):
    with pytest.raises(ValueError):
        compile_expr(f"false && rax == {value}")


def test_observation_types_follow_exact_plan_slot():
    plan = Plan(observation_count=64, signed_observations=(1 << 63) | 1)
    assert compile_expr("obs[0] < 1", plan) == MAGIC + bytes.fromhex("22 06 00 03 02")
    assert compile_expr("obs[63] < -1", plan) == MAGIC + bytes.fromhex("22 06 3f 03 01")
    assert compile_expr("obs[1] < 1", plan) == MAGIC + bytes.fromhex("22 06 01 02 01")
    with pytest.raises(ValueError):
        compile_expr("obs[0] == obs[1]", plan)
    with pytest.raises(ValueError):
        compile_expr("true || obs[64] == 0", plan)


@pytest.mark.parametrize("expression", [
    "false && obs[0] == 0", "true || valid(obs[0])", "false && op[0] == 0",
    "true || valid(stack(0, 1))", "false && mem[0].addr == 0",
    "true || mem[0].size == 0", "false && mem[0].access == 0",
    "false && heap_oob(mem[0])", "true || access_denied(mem[0])",
    "true || freed(mem[0])", "false && none(c, true)",
    "false && freed_range(rdi, 1)",
])
def test_inactive_paths_cannot_acquire_plan_capabilities(expression):
    with pytest.raises(ValueError):
        compile_expr(expression)


def test_statically_trapping_branches_are_not_folded_or_eagerly_rejected():
    assert compile_expr("false && 1 / 0 == 0") == MAGIC + bytes.fromhex("26 00 20 2b 02 01 02 00 02 00")
    assert compile_expr("true || checked_add(rax, 1) == 0") == MAGIC + bytes.fromhex("27 01 20 32 04 00 02 01 02 00")
    plan = Plan(observation_count=1)
    guarded = compile_expr("valid(obs[0]) && obs[0] == 0", plan)
    reversed_order = compile_expr("obs[0] == 0 && valid(obs[0])", plan)
    assert guarded == MAGIC + bytes.fromhex("26 10 06 00 20 06 00 02 00")
    assert reversed_order == MAGIC + bytes.fromhex("26 20 06 00 02 00 10 06 00")


@pytest.mark.parametrize("offset,width", [(0, 1), (0, 8), (7, 1), (4, 4)])
def test_exact_stack_extent(offset, width):
    assert compile_expr(f"stack({offset}, {width}) == 0", Plan(stack_size=8)) == (
        MAGIC + bytes((0x20, 7, offset, width, 2, 0)))


@pytest.mark.parametrize("offset,width", [(8, 1), (7, 2), (0, 0), (0, 3), (0, 16), (9, 1)])
def test_invalid_stack_extent_is_rejected_on_dead_path(offset, width):
    with pytest.raises(ValueError):
        compile_expr(f"false && stack({offset}, {width}) == 0", Plan(stack_size=8))


def test_operand_and_memory_ordinals_are_independent():
    plan = Plan(memory_count=2, heap_mask=2, denied_mask=1, freed_mask=2,
                operands=(Operand("imm", 1, value=1), Operand("mem", 4, index=1)))
    assert compile_expr("op[1] == mem[0].size", plan) == MAGIC + bytes.fromhex("20 05 01 09 00")
    assert compile_expr("freed(mem[1])", plan) == MAGIC + bytes.fromhex("17 01")
    for expression in ("op[2] == 0", "mem[2].addr == 0", "heap_oob(mem[0])",
                       "access_denied(mem[1])", "freed(mem[0])"):
        with pytest.raises(ValueError):
            compile_expr("false && " + expression, plan)


@pytest.mark.parametrize("base,size,hex_tree", [
    ("rax", "rcx", "18 04 00 04 02"),
    ("op[0]", "obs[0]", "18 05 00 06 00"),
    ("stack(0, 8)", "stack(8, 4)", "18 07 00 08 07 08 04"),
    ("mem[0].addr", "mem[1].size", "18 08 00 09 01"),
    ("rdi", "0", "18 04 05 02 00"),
    ("rdi", "0xffffffffffffffff", "18 04 05 02 ff ff ff ff ff ff ff ff ff 01"),
])
def test_all_approved_range_source_kinds(base, size, hex_tree):
    plan = Plan(stack_size=12, observation_count=1, memory_count=2,
                operands=(Operand("reg", 8),), ranges=((base, size),))
    assert compile_expr(f"freed_range({base}, {size})", plan) == MAGIC + bytes.fromhex(hex_tree)
    with pytest.raises(ValueError):
        compile_expr(f"freed_range({base}, {size})", replace(plan, ranges=()))


def test_range_allowlist_uses_ordered_normalized_sources_not_spelling():
    plan = Plan(ranges=(("rdi", "0001"), ("rsi", "rdx")))
    assert compile_expr("freed_range((rdi), 0x1)", plan) == MAGIC + bytes.fromhex("18 04 05 02 01")
    for expression in ("freed_range(rdx, rsi)", "freed_range(rdi, 2)",
                       "freed_range(rdi + 0, 1)", "freed_range(u64(rdi), 1)",
                       "freed_range(rdi, 1 + 0)", "freed_range(rdi, READ)"):
        with pytest.raises(ValueError):
            compile_expr("true || " + expression, plan)


@pytest.mark.parametrize("pair", [
    ("1", "1"), ("rdi", "-1"), ("rdi", "READ"), ("rdi + 1", "1"),
    ("u64(rdi)", "1"), ("rdi", "mem[0].addr"), ("mem[0].size", "1"),
    ("obs[0]", "1"), ("rdi", "obs[0]"), ("c.begin", "1"),
    ("rdi", "stack(0, 8)"), ("rdi", "18446744073709551616"),
])
def test_plan_rejects_untyped_or_unavailable_range_sources(pair):
    with pytest.raises(ValueError):
        Plan(observation_count=1, signed_observations=1, memory_count=1, ranges=(pair,))


def test_range_capacity_is_separate_from_observation_capacity():
    ranges = tuple(("rdi", str(index)) for index in range(64))
    plan = Plan(observation_count=64, ranges=ranges)
    assert compile_expr("freed_range(rdi, 63)", plan) == MAGIC + bytes.fromhex("18 04 05 02 3f")
    with pytest.raises(ValueError):
        Plan(ranges=ranges + (("rdi", "64"),))
    with pytest.raises(ValueError):
        Plan(ranges=(("rdi", "1"), ("rdi", "0x01")))


@pytest.mark.parametrize("kwargs", [
    {"stack_size": -1}, {"stack_size": 1048577}, {"stack_size": True},
    {"observation_count": 65}, {"observation_count": -1}, {"observation_count": 1.0},
    {"signed_observations": 1}, {"observation_count": 1, "signed_observations": 2},
    {"memory_count": 3}, {"memory_count": -1}, {"heap_mask": 1},
    {"memory_count": 1, "heap_mask": 2}, {"memory_count": 1, "denied_mask": 2},
    {"memory_count": 1, "freed_mask": 2}, {"memory_count": 1, "freed_mask": True},
    {"projection": 1}, {"operands": []}, {"operands": ("rax",)},
    {"operands": (Operand("reg", 8),) * 9},
    {"operands": (Operand("mem", 8),)}, {"memory_count": 1, "operands": (Operand("mem", 8, 1),)},
    {"ranges": []}, {"ranges": (["rdi", "1"],)}, {"ranges": (("rdi",),)},
    {"ranges": (("rdi", 1),)},
])
def test_invalid_host_plan(kwargs):
    with pytest.raises(ValueError):
        Plan(**kwargs)


@pytest.mark.parametrize("args,kwargs", [
    (("unknown", 8), {}), (("reg", 0), {}), (("reg", 3), {}), (("reg", True), {}),
    (("reg", 8), {"index": 16}), (("reg", 8), {"index": -1}),
    (("reg", 8), {"value": 1}), (("reg", 8), {"shift": 8}),
    (("reg", 1), {"index": 4, "shift": 8}), (("reg", 1), {"shift": 1}),
    (("mem", 8), {"shift": 8}), (("mem", 8), {"value": 1}),
    (("imm", 1), {"value": 256}), (("imm", 8), {"value": 1 << 64}),
    (("imm", 1), {"value": -1}), (("imm", 1), {"index": 1}),
    (("imm", 1), {"shift": 1}), (("imm", 1), {"value": True}),
])
def test_invalid_operand_recipe(args, kwargs):
    with pytest.raises(ValueError):
        Operand(*args, **kwargs)


def test_all_operand_widths_and_high_byte_registers():
    operands = tuple(Operand("reg", width, index) for index, width in enumerate((1, 2, 4, 8)))
    high_bytes = tuple(Operand("reg", 1, index, 8) for index in range(4))
    assert compile_expr("op[7] == 0", Plan(operands=operands + high_bytes)) == MAGIC + bytes.fromhex("20 05 07 02 00")
    for width in (1, 2, 4, 8):
        operand = Operand("imm", width, value=(1 << (8 * width)) - 1)
        assert compile_expr("op[0] == 0", Plan(operands=(operand,))) == MAGIC + bytes.fromhex("20 05 00 02 00")


def test_tree_depth_counts_nodes_not_parentheses_or_call_metadata():
    assert compile_expr("!" * 255 + "true") == MAGIC + b"\x15" * 255 + b"\x01"
    with pytest.raises(ValueError):
        compile_expr("!" * 256 + "true")
    expression = "rax"
    for _ in range(254):
        expression = f"sext(u64({expression}), 8)"
    with pytest.raises(ValueError):
        compile_expr(expression + " == 0")


def test_source_byte_limit_is_independent_of_tree_size():
    source = "if (true) goto error_handling;"
    assert compile_patch(source + " " * (4096 - len(source)), Plan()) == MAGIC + b"\x01"
    with pytest.raises(ValueError):
        compile_patch(source + " " * (4097 - len(source)), Plan())


def test_descriptor_byte_limit_is_independent_of_source_and_depth():
    def expression(extra_bytes):
        literals = ["0"] * 1363
        literals[:extra_bytes] = ["128"] * extra_bytes
        groups = ["(" + "+".join(literals[start:start + 200]) + ")"
                  for start in range(0, len(literals), 200)]
        return "+".join(groups) + " == 0"

    assert len(compile_expr(expression(1))) == 4096
    with pytest.raises(ValueError, match="descriptor"):
        compile_expr(expression(2))


def test_ordered_binders_encode_whole_body_without_scope_leakage():
    plan = Plan(projection=True)
    assert compile_expr("any(c, c.begin < c.end)", plan) == MAGIC + bytes.fromhex("38 22 0d 0e")
    assert compile_expr("none(c, fits(c, rdi, 0))", plan) == MAGIC + bytes.fromhex("39 0f 04 05 02 00")
    assert compile_expr("any(c, true) || none(c, false)", plan) == MAGIC + bytes.fromhex("27 38 01 39 00")
    for expression in ("any(c, true) && c.begin == 0", "none(c, fits(c, -1, 1))",
                       "none(c, fits(c, rdi, i64(rax)))"):
        with pytest.raises(ValueError):
            compile_expr(expression, plan)


def test_source_cannot_choose_or_expand_host_plan():
    source = "if (true || freed_range(rdi, 1)) goto error_handling;"
    with pytest.raises(ValueError):
        render_plan(source, Plan())
    with pytest.raises(ValueError):
        compile_patch("if (true) goto error_handling;", {})
