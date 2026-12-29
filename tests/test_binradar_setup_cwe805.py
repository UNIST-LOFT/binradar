#!/usr/bin/env python3
"""Taosc 61f9f3a predicate parsing, lowering and runtime compatibility.

Generic predicates use the generic converter. CWE-119 bounds expressions
require typed CWE-805 descriptors and must never silently parse as generic.

Fixtures under tests/fixtures/taosc-61f9f3a/ are verbatim copies of Taosc
revision 61f9f3a6ad09bb0a7a6712a71c32d9da922333ed output, taken from the
stored workdirs:

  generic/            jasper/CVE-2016-8691/workdir (82,365 generic lines)
  cwe805-erm/         libxml2/CVE-2016-1839/workdir-013 (342 CWE-119 lines,
                      realloc allocator, crash.address != patch-location)
  cwe805-direct/      libtiff/CVE-2017-5225/workdir (malloc allocator,
                      crash.address == patch-location, stale predicates)
  calloc-trace/       potrace/CVE-2013-7437/workdir-013 (calloc allocator)
  taosc-specialized/  libjpeg/CVE-2012-2806/workdir (no predicates, no
                      allocator trace; CWE-369/476/617-style prebuilt)

Grammar source: utils/taosc/CWE805/filter.zig (61f9f3a).
"""

import os
import re
import subprocess
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _e9_executables(monkeypatch):
    native = {name: os.environ.get(name) for name in ("E9TOOL", "E9COMPILE")}
    monkeypatch.setenv("E9TOOL", "/bin/true")
    monkeypatch.setenv("E9COMPILE", "/bin/false")
    return native


ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "taosc-61f9f3a"

from binradar import binradar_setup, binradar_taosc_predicates

predicate_to_branch_patch_str = binradar_setup.predicate_to_branch_patch_str
load_predicates = binradar_setup.load_predicates

REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")

# The closed CWE-119 grammar emitted by CWE805/filter.zig.
POINTER_REGEX = re.compile(
    r"^(?P<c1>s->(?:rax|rbx|rcx|rdx|rsi|rdi|rsp|rbp|r8|r9|r10|r11|r12|r13|r14|r15)"
    r"|\(\(uint64_t \*\)s->rsp\)\[[0-9]+\]) >= i->begin && "
    r"(?P<c2>s->(?:rax|rbx|rcx|rdx|rsi|rdi|rsp|rbp|r8|r9|r10|r11|r12|r13|r14|r15)"
    r"|\(\(uint64_t \*\)s->rsp\)\[[0-9]+\]) < i->end$")
SIZE_REGEX = re.compile(
    r"^(?P<scale>[1-9][0-9]*) \* "
    r"(?P<cell>s->(?:rax|rbx|rcx|rdx|rsi|rdi|rsp|rbp|r8|r9|r10|r11|r12|r13|r14|r15)"
    r"|\(\(uint(?:8|16|32)_t \*\)s->rsp\)\[[0-9]+\]) < i->end - i->begin$")


def _load_lines(name: str) -> list:
    return (FIXTURES / name / "predicates").read_text().splitlines()


def test_generic_fixture_is_generic():
    """Every generic fixture line parses with the current converter."""
    lines = _load_lines("generic")
    assert lines, "generic fixture must not be empty"
    for line in lines:
        assert predicate_to_branch_patch_str(line), line


def test_generic_fixture_has_no_CWE805_forms():
    for line in _load_lines("generic"):
        assert "i->begin" not in line and "i->end" not in line
        assert not line.startswith("s->")
        assert "s->rsp" not in line


def test_generic_fixture_covers_operator_forms():
    """The generic fixture exercises every operator the converter supports."""
    lines = _load_lines("generic")
    text = "\n".join(lines)
    for op in ("+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>",
               "==", "!=", "<", "<=", ">", ">=", "~"):
        assert op in text, f"generic fixture lacks operator {op!r}"
    # Unary plus and minus (e.g. "+max1", "-max1").
    assert re.search(r"(?<![<>=!])[+-]max1", text)


def test_cwe805_erm_fixture_matches_closed_grammar():
    """Every CWE-119 ERM line matches the closed filter.zig grammar."""
    lines = _load_lines("cwe805-erm")
    assert lines, "cwe805-erm fixture must not be empty"
    for line in lines:
        m = POINTER_REGEX.match(line)
        if m:
            assert m.group("c1") == m.group("c2"), \
                f"pointer predicate cells differ: {line!r}"
            continue
        m = SIZE_REGEX.match(line)
        assert m, f"line outside the closed CWE-119 grammar: {line!r}"
        assert m.group("scale") in ("1", "2", "4", "8"), \
            f"unexpected size scale: {line!r}"


def test_cwe805_erm_fixture_covers_all_forms():
    """All 16 registers, both cell kinds, all widths, and all 4 scales."""
    lines = _load_lines("cwe805-erm")
    text = "\n".join(lines)

    for reg in REGISTERS:
        assert f"s->{reg} >= i->begin" in text, f"missing pointer reg {reg}"
        assert f"{reg} < i->end" in text, f"missing size reg {reg}"

    for width in ("8", "16", "32", "64"):
        assert f"((uint{width}_t *)s->rsp)" in text, \
            f"missing stack width {width}"
    for scale in ("1", "2", "4", "8"):
        assert re.search(rf"^{scale} \* ", text, re.M), \
            f"missing size scale {scale}"

    # Pointer predicates must use uint64_t stack cells only.
    assert re.search(r"\(\(uint64_t \*\)s->rsp\)\[[0-9]+\] >= i->begin", text)
    assert not re.search(r"\(\(uint(?:8|16|32)_t \*\)s->rsp\)\[[0-9]+\] >= "
                         r"i->begin", text)


def test_cwe805_erm_fixture_stack_bounds():
    """Stack cell indices stay within stack-size (104 bytes)."""
    stack_size = int((FIXTURES / "cwe805-erm" / "stack-size").read_text())
    assert stack_size == 104
    for line in _load_lines("cwe805-erm"):
        for m in re.finditer(r"\(\(uint(8|16|32|64)_t \*\)s->rsp\)\[([0-9]+)\]",
                             line):
            width, index = int(m.group(1)), int(m.group(2))
            assert (index + 1) * (width // 8) <= stack_size, line


def test_cwe805_erm_fixture_allocator_trace():
    """The realloc calls/returns pair is present and well-formed."""
    trace = FIXTURES / "cwe805-erm" / "trace"
    calls = trace.joinpath("realloc.calls").read_text().splitlines()
    returns = trace.joinpath("realloc.returns").read_text().splitlines()
    assert calls and returns
    for line in calls:
        assert re.match(r"^[0-9]+\s+[0-9a-f]+$", line), line
    for line in returns:
        assert re.match(r"^[0-9a-f]+$", line), line
    # First call address receives set_size; first return receives set_base.
    assert calls[0].split()[1] == "486b4f"
    assert returns[0] == "486b55"
    # Bit indices must fit Taosc's 64-bit trace mask.
    assert all(int(line.split()[0]) < 64 for line in calls)


def test_cwe805_erm_fixture_crash_address_differs_from_patch_location():
    crash = (FIXTURES / "cwe805-erm" / "trace" / "crash.address").read_text()
    patch = (FIXTURES / "cwe805-erm" / "patch-location").read_text()
    assert crash.strip() == "4d56d6"
    assert patch.strip() == "4d60a5"
    assert crash.strip() != patch.strip()


def test_cwe805_direct_fixture_manifest():
    """crash.address == patch-location; stale predicates are generic."""
    trace = FIXTURES / "cwe805-direct" / "trace"
    crash = trace.joinpath("crash.address").read_text().strip()
    patch = (FIXTURES / "cwe805-direct" / "patch-location").read_text().strip()
    assert crash == patch == "4066d0"
    assert trace.joinpath("malloc.calls").exists()
    assert trace.joinpath("malloc.returns").exists()
    # The leftover predicates file is stale generic output, not CWE-119.
    for line in _load_lines("cwe805-direct"):
        assert "i->begin" not in line and "i->end" not in line


def test_calloc_trace_fixture():
    calls = (FIXTURES / "calloc-trace" / "calloc.calls").read_text().splitlines()
    returns = (FIXTURES / "calloc-trace" / "calloc.returns").read_text().splitlines()
    assert calls and returns
    assert calls[0].split()[1] == "40675c"
    assert returns[0] == "406761"


def test_taosc_specialized_fixture_manifest():
    """No predicates, no allocator trace: the prebuilt specialized path."""
    assert (FIXTURES / "taosc-specialized" / "predicates").read_text() == ""
    trace = FIXTURES / "taosc-specialized" / "trace"
    assert not trace.joinpath("malloc.calls").exists()
    assert not trace.joinpath("realloc.calls").exists()
    assert not trace.joinpath("calloc.calls").exists()
    crash = trace.joinpath("crash.address").read_text().strip()
    patch = (FIXTURES / "taosc-specialized" / "patch-location").read_text().strip()
    assert crash == "40a569"
    assert patch == "407f98"
    assert crash != patch


def test_current_converter_rejects_CWE805_erm():
    """The generic converter must reject CWE-119 bounds expressions."""
    for line in _load_lines("cwe805-erm"):
        try:
            predicate_to_branch_patch_str(line)
        except ValueError as e:
            assert "unknown identifier" in str(e) or "unexpected" in str(e), \
                f"unexpected error for {line!r}: {e}"
        else:
            raise AssertionError(
                f"CWE-119 line must not convert with the generic parser: "
                f"{line!r}")


def test_current_converter_rejects_malformed_CWE805():
    """Malformed CWE-119 variants fail loudly, never silently mis-parse."""
    malformed = [
        "s->rax >= i->begin && s->rbx < i->end",   # mismatched cells
        "s->rax >= i->begin && s->rax < i->end && s->rax > i->begin",
        "s->rax >= i->begin",                       # truncated
        "1 * s->rax < i->end - i->begin + 1",       # extra term
        "1 * s->rax < i->end - i->begin",           # valid size form
        "((uint64_t *)s->rsp)[0] >= i->begin && ((uint64_t *)s->rsp)[0] < i->end",
        "s->rax >= i->begin && s->rax < i->end",    # valid pointer form
    ]
    for line in malformed:
        try:
            predicate_to_branch_patch_str(line)
        except ValueError:
            pass
        else:
            raise AssertionError(f"malformed line must not convert: {line!r}")


def test_load_predicates_keeps_physical_lines():
    """load_predicates retains physical source line numbers."""
    records = load_predicates(FIXTURES / "cwe805-erm" / "predicates")
    assert len(records) == 342
    assert records[0] == (1, "s->rax >= i->begin && s->rax < i->end")
    assert records[-1][0] == 342
    assert records[-1][1].startswith("8 * ")


# ---------------------------------------------------------------------------
# Typed parser and lowering
# ---------------------------------------------------------------------------

def test_strict_generic_lexer():
    """Unknown punctuation is an error, never silently skipped."""
    tokenize = binradar_setup.tokenize_generic
    assert tokenize("max1 - rdx == ~max1") == \
        ["max1", "-", "rdx", "==", "~", "max1"]
    # Whitespace variants are fine.
    assert tokenize("  max1\t- rdx  == ~max1 ") == \
        ["max1", "-", "rdx", "==", "~", "max1"]
    for bad in ("max1 ? rdx", "max1 @ rdx", "max1 # rdx", "max1; rdx",
                "max1, rdx", "max1!rdx"):
        try:
            tokenize(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"must reject {bad!r}")
    # "s->rax" is a valid generic token sequence (identifier, -, identifier);
    # the CWE-119 family detection, not the lexer, routes it to the typed
    # parser.
    assert tokenize("s->rax") == ["s", "-", ">", "rax"]


def test_parse_CWE805_pointer_descriptors():
    parse = binradar_setup.parse_CWE805_predicate
    RegisterCell = binradar_setup.RegisterCell
    StackCell = binradar_setup.StackCell
    CWE805PointerPredicate = binradar_setup.CWE805PointerPredicate

    pred = parse("s->rax >= i->begin && s->rax < i->end")
    assert pred == CWE805PointerPredicate(RegisterCell(0))
    pred = parse("s->r15 >= i->begin && s->r15 < i->end")
    assert pred == CWE805PointerPredicate(RegisterCell(15))
    pred = parse("((uint64_t *)s->rsp)[3] >= i->begin && "
                 "((uint64_t *)s->rsp)[3] < i->end")
    assert pred == CWE805PointerPredicate(StackCell(64, 3))


def test_parse_CWE805_size_descriptors():
    parse = binradar_setup.parse_CWE805_predicate
    RegisterCell = binradar_setup.RegisterCell
    StackCell = binradar_setup.StackCell
    CWE805SizePredicate = binradar_setup.CWE805SizePredicate

    assert parse("1 * s->rbx < i->end - i->begin") == \
        CWE805SizePredicate(1, RegisterCell(1))
    assert parse("8 * s->r15 < i->end - i->begin") == \
        CWE805SizePredicate(8, RegisterCell(15))
    assert parse("2 * ((uint8_t *)s->rsp)[40] < i->end - i->begin") == \
        CWE805SizePredicate(2, StackCell(8, 40))
    assert parse("4 * ((uint16_t *)s->rsp)[8] < i->end - i->begin") == \
        CWE805SizePredicate(4, StackCell(16, 8))
    assert parse("8 * ((uint32_t *)s->rsp)[4] < i->end - i->begin") == \
        CWE805SizePredicate(8, StackCell(32, 4))


def test_parse_CWE805_rejects_malformed():
    parse = binradar_setup.parse_CWE805_predicate
    malformed = [
        "s->rax >= i->begin && s->rbx < i->end",   # mismatched cells
        "s->rax >= i->begin && s->rax < i->end && s->rax > i->begin",
        "s->rax >= i->begin",                       # truncated
        "1 * s->rax < i->end - i->begin + 1",       # extra term
        "3 * s->rax < i->end - i->begin",           # unsupported scale
        "0 * s->rax < i->end - i->begin",           # zero scale
        "1 * ((uint64_t *)s->rsp)[0] < i->end - i->begin",  # 64-bit size cell
        "1 * s->rax < i->end",                      # missing - i->begin
        "s->rax >= i->begin && s->rax < i->end;",   # trailing junk
        "max1 - rdx == ~max1",                      # generic line
    ]
    for line in malformed:
        try:
            parse(line)
        except ValueError:
            pass
        else:
            raise AssertionError(f"must reject {line!r}")


def test_detect_family_generic():
    loaded = binradar_setup.load_setup_predicates(FIXTURES / "generic")
    assert loaded.family is binradar_setup.PredicateFamily.GENERIC_ERM
    assert loaded.allocator is None


def test_detect_family_generic_ignores_empty_allocator_trace(tmp_path):
    """patch-format=ERM generic must not fail on a leftover empty trace.

    Regression test for zziplib/CVE-2017-5979: the POC crashed inside the
    very first realloc (QASAN SEGV in __libqasan_realloc), so taosc left
    0-byte trace/realloc.calls and trace/realloc.returns files behind.
    The generic family does not use the allocator trace, so the empty
    files must be ignored instead of raising "realloc.calls is empty".
    """
    workdir = tmp_path / "workdir"
    trace = workdir / "trace"
    trace.mkdir(parents=True)
    (trace / "realloc.calls").write_text("")
    (trace / "realloc.returns").write_text("")
    (trace / "crash.address").write_text("")
    (workdir / "patch-format").write_text("ERM generic\n")
    (workdir / "predicates").write_text("max1 - rdx == ~max1\n")

    loaded = binradar_setup.load_setup_predicates(workdir)
    assert loaded.family is binradar_setup.PredicateFamily.GENERIC_ERM
    assert loaded.allocator is None


def test_detect_family_CWE805_erm():
    loaded = binradar_setup.load_setup_predicates(FIXTURES / "cwe805-erm")
    assert loaded.family is binradar_setup.PredicateFamily.CWE805_ERM
    assert loaded.allocator is not None
    assert loaded.allocator.kind == "realloc"
    assert loaded.allocator.calls[0] == (0, "486b4f")
    assert loaded.allocator.returns[0] == "486b55"


def test_detect_family_CWE805_direct():
    loaded = binradar_setup.load_setup_predicates(FIXTURES / "cwe805-direct")
    assert loaded.family is binradar_setup.PredicateFamily.CWE805_DIRECT
    assert loaded.allocator is not None
    assert loaded.allocator.kind == "malloc"
    assert loaded.records == []


def test_detect_family_taosc_specialized():
    loaded = binradar_setup.load_setup_predicates(FIXTURES / "taosc-specialized")
    assert loaded.family is binradar_setup.PredicateFamily.TAOSC_SPECIALIZED
    assert loaded.allocator is None
    assert loaded.records == []


def test_detect_family_mixed_file_rejected(tmp_path):
    """Mixed generic/CWE-119 files fail with a source-line diagnostic."""
    workdir = tmp_path / "workdir"
    (workdir / "trace").mkdir(parents=True)
    (workdir / "predicates").write_text(
        "max1 - rdx == ~max1\n"
        "s->rax >= i->begin && s->rax < i->end\n")
    try:
        binradar_setup.load_setup_predicates(workdir)
    except ValueError as e:
        assert "predicates:2:" in str(e)
    else:
        raise AssertionError("mixed family must be rejected")


def test_detect_family_unknown_punctuation_rejected(tmp_path):
    workdir = tmp_path / "workdir"
    workdir.mkdir()
    (workdir / "predicates").write_text("max1 ? rdx == ~max1\n")
    try:
        binradar_setup.load_setup_predicates(workdir)
    except ValueError as e:
        assert "predicates:1:" in str(e)
    else:
        raise AssertionError("unknown punctuation must be rejected")


def test_parse_allocator_trace(tmp_path):
    parse = binradar_setup.parse_allocator_trace
    trace = tmp_path / "trace"
    trace.mkdir()

    # No artifacts -> None.
    assert parse(trace) is None

    # Partial set -> ValueError.
    (trace / "malloc.calls").write_text("0\t409200\n")
    try:
        parse(trace)
    except ValueError as e:
        assert "incomplete" in str(e)
    else:
        raise AssertionError("partial trace must be rejected")

    # Ambiguous kinds -> ValueError.
    (trace / "malloc.returns").write_text("409205\n")
    (trace / "realloc.calls").write_text("0\t486b4f\n")
    (trace / "realloc.returns").write_text("486b55\n")
    try:
        parse(trace)
    except ValueError as e:
        assert "ambiguous" in str(e)
    else:
        raise AssertionError("ambiguous trace must be rejected")

    # Bit index >= 64 -> ValueError.
    (trace / "malloc.calls").unlink()
    (trace / "malloc.returns").unlink()
    (trace / "realloc.calls").write_text("64\t486b4f\n")
    (trace / "realloc.returns").write_text("486b55\n")
    try:
        parse(trace)
    except ValueError as e:
        assert "bit index" in str(e)
    else:
        raise AssertionError("bit index >= 64 must be rejected")

    # Malformed call line -> ValueError.
    (trace / "realloc.calls").write_text("0 486b4f extra\n")
    try:
        parse(trace)
    except ValueError as e:
        assert "realloc.calls:1" in str(e)
    else:
        raise AssertionError("malformed call line must be rejected")

    # Empty files -> ValueError.
    (trace / "realloc.calls").write_text("")
    try:
        parse(trace)
    except ValueError as e:
        assert "empty" in str(e)
    else:
        raise AssertionError("empty calls must be rejected")


@pytest.mark.parametrize("table", ["", "411990 411995\n", "438333 438338\n411990 411995\n",
                                   "411990 438338\n438333 438338\n"])
def test_allocator_rejects_missing_shifted_or_ambiguous_first_pair(tmp_path, table):
    (tmp_path / "malloc.calls").write_text("0 411990\n")
    (tmp_path / "malloc.returns").write_text("438338\n411995\n")
    (tmp_path / "static.calls").write_text(table)
    with pytest.raises(ValueError, match="call/return pair"):
        binradar_setup.parse_allocator_trace(tmp_path)


def test_allocator_accepts_unique_first_pair_with_unresolved_outer_frame(tmp_path):
    (tmp_path / "malloc.calls").write_text("0 0043833a\n")
    (tmp_path / "malloc.returns").write_text("43833F\n411995\n")
    (tmp_path / "static.calls").write_text("43833A 0043833f\n43833a 43833f\n")
    trace = binradar_setup.parse_allocator_trace(tmp_path)
    assert trace.calls[0] == (0, "0043833a")
    assert trace.returns[0] == "43833f"


def test_parse_allocator_trace_calloc_fixture():
    allocator = binradar_setup.parse_allocator_trace(
        FIXTURES / "calloc-trace")
    assert allocator is not None
    assert allocator.kind == "calloc"
    assert allocator.calls[0] == (0, "40675c")
    assert allocator.returns[0] == "406761"



def test_CWE805_logical_tree_codec_scope_and_precedence():
    api = binradar_taosc_predicates
    pointer = "s->rax >= i->begin && s->rax < i->end"
    size = "1 * s->rbx < i->end - i->begin"
    predicate = api.parse_CWE805_predicate(f"({pointer}) && ({size})")
    assert api.predicate_descriptor(predicate) == "c3Ac1p0c2p1q1"
    assert api.parse_predicate_descriptor(api.predicate_descriptor(predicate)) == predicate
    # Different allocations satisfy the leaves separately, but no same clamp does.
    regs = [110, 20] + [0] * 14
    clamps = [(100, 115), (200, 300)]
    assert api.CWE805_branch_taken(predicate, regs, b"", clamps) == 1
    disjunction = api.parse_CWE805_predicate(f"{pointer} || {size}")
    assert api.CWE805_branch_taken(disjunction, regs, b"", clamps) == 0
    ordered = api.parse_CWE805_predicate(f"{pointer} || {size} && ({pointer})")
    assert api.predicate_descriptor(ordered) == "c3Oc1p0Ac2p1q1c1p0"


def test_CWE805_reverse_clamp_order_skips_and_sticky_overflow():
    api = binradar_taosc_predicates
    predicate = api.parse_predicate_descriptor("c3Oc1p0c2p1q8")
    regs = [110, 1 << 63] + [0] * 14
    # Highest raw clamp is safe, so overflowing RHS is never visited.
    assert api.CWE805_branch_taken(predicate, regs, b"", [(0, 0), (100, 200)]) == 0
    # Reverse order reaches overflow first; a later safe clamp cannot erase it.
    assert api.CWE805_branch_taken(predicate, regs, b"", [(100, 200), (0, 0)]) == 2
    conjunction = api.parse_predicate_descriptor("c3Ac1p0c2p1q8")
    assert api.CWE805_branch_taken(conjunction, regs, b"", [(0, 0)]) == 1
    assert api.CWE805_branch_taken(conjunction, regs, b"", [(100, 200)]) == 2


def test_CWE805_full_tree_stack_admission_and_lazy_loads():
    import pytest
    api = binradar_taosc_predicates
    predicate = api.parse_predicate_descriptor("c3Oc1p0c2s32i7q8")
    assert api.predicate_stack_bytes(predicate) == 32
    with pytest.raises(ValueError, match="insufficient captured stack"):
        api.CWE805_branch_taken(predicate, [110] + [0] * 15, b"", [(100, 200)])
    with pytest.raises(ValueError, match="insufficient captured stack"):
        api.CWE805_branch_taken(api.parse_predicate_descriptor("c1s64i0"), [0] * 16, b"x", [(0, 100)])

    class UnreadStack(bytes):
        def __getitem__(self, key):
            raise AssertionError("short-circuited stack must not be loaded")

    assert api.CWE805_branch_taken(predicate, [110] + [0] * 15, UnreadStack(bytes(32)), [(100, 200)]) == 0


def test_CWE805_source_descriptor_bounds():
    import pytest
    api = binradar_taosc_predicates
    pointer = "s->rax >= i->begin && s->rax < i->end"
    for source in (pointer + " || INVALID", "(" * 257 + pointer + ")" * 257,
                   "((uint64_t *)s->rsp)[65536] >= i->begin && ((uint64_t *)s->rsp)[65536] < i->end",
                   pointer + " " * 4096):
        with pytest.raises(ValueError):
            api.parse_CWE805_predicate(source)
    assert api.parse_CWE805_predicate("(" * 256 + pointer + ")" * 256) == api.parse_CWE805_predicate(pointer)
    descriptor = "c3" + "A" * 255 + "c1p0" * 256
    assert api.parse_predicate_descriptor(descriptor)
    with pytest.raises(ValueError):
        api.parse_predicate_descriptor("c3" + "A" * 256 + "c1p0" * 257)


def test_filter_meta_identity(tmp_path):
    """filter.sbsv metadata pins kind + predicates SHA-256."""
    load = binradar_taosc_predicates.load_filter_passed_ids
    write = binradar_setup.write_filter
    sha = binradar_taosc_predicates.predicates_sha256

    predicates = tmp_path / "predicates"
    predicates.write_text("max1 - rdx == ~max1\n")
    sbsv = tmp_path / "filter.sbsv"
    write(sbsv, [(1, True, "", "max1 - rdx == ~max1")], 0.0,
          kind="generic-erm", sha256=sha(predicates))

    # Matching metadata parses.
    assert load(sbsv, expected_kind="generic-erm",
                expected_sha256=sha(predicates)) == {1: 1}
    # Wrong kind fails open.
    assert load(sbsv, expected_kind="cwe805-erm",
                expected_sha256=sha(predicates)) is None
    # Wrong hash fails open.
    assert load(sbsv, expected_kind="generic-erm",
                expected_sha256="0" * 64) is None
    # Missing metadata fails open when expected.
    missing_meta = tmp_path / "missing-meta.sbsv"
    missing_meta.write_text(
        "[filter] [res] [id 1] [pass true] [new-id 1]\n"
        "[filter] [done] [total 1] [survived 1] [time 0.01]\n")
    assert load(missing_meta, expected_kind="generic-erm",
                expected_sha256=sha(predicates)) is None
    assert load(missing_meta) == {1: 1}
    # The meta row is written first.
    assert sbsv.read_text().startswith(
        f"[filter] [meta] [version 1] [kind generic-erm] [sha256 {sha(predicates)}]\n")





# ---------------------------------------------------------------------------
# Runtime parity
# ---------------------------------------------------------------------------

# Scenario table shared with tests/test_brpatch_dest.c.  Each entry is
# (name, descriptor, registers, stack bytes, clamps, expected_br).
# The C test prints "RESULT <name> <br> <jumped>"; the Python mirror must
# agree on <br> for every scenario.
CWE805_SCENARIOS = [
    # (name, predicate, regs, stack, clamps, expected_br)
    ("ptr-reg-inside", "s->rax >= i->begin && s->rax < i->end",
     [0x1000] + [0] * 15, b"", [(0x1000, 0x2000)], 0),
    ("ptr-reg-outside", "s->rax >= i->begin && s->rax < i->end",
     [0x3000] + [0] * 15, b"", [(0x1000, 0x2000)], 1),
    ("ptr-reg-boundary", "s->rax >= i->begin && s->rax < i->end",
     [0x2000] + [0] * 15, b"", [(0x1000, 0x2000)], 1),
    ("ptr-stack-inside", "((uint64_t *)s->rsp)[0] >= i->begin && "
     "((uint64_t *)s->rsp)[0] < i->end",
     [0] * 16, (0x1500).to_bytes(8, "little"), [(0x1000, 0x2000)], 0),
    ("ptr-zero-clamp", "s->rax >= i->begin && s->rax < i->end",
     [0] * 16, b"", [(0, 0)], 1),
    ("size-reg-equal", "1 * s->rbx < i->end - i->begin",
     [0, 0x1000] + [0] * 14, b"", [(0x1000, 0x2000)], 1),
    ("size-reg-inside", "1 * s->rbx < i->end - i->begin",
     [0, 0x800] + [0] * 14, b"", [(0x1000, 0x2000)], 0),
    ("size-reg-scale8", "8 * s->rbx < i->end - i->begin",
     [0, 0x1ff] + [0] * 14, b"", [(0x1000, 0x2000)], 0),
    ("size-reg-overflow", "8 * s->rbx < i->end - i->begin",
     [0, 0x2000000000000000] + [0] * 14, b"", [(0x1000, 0x2000)], 2),
    ("size-stack16", "2 * ((uint16_t *)s->rsp)[0] < i->end - i->begin",
     [0] * 16, (0x500).to_bytes(2, "little"), [(0x1000, 0x2000)], 0),
    ("size-stack8", "1 * ((uint8_t *)s->rsp)[0] < i->end - i->begin",
     [0] * 16, b"\xff", [(0x1000, 0x2000)], 0),
    ("ptr-multi-clamp", "s->rax >= i->begin && s->rax < i->end",
     [0x2500] + [0] * 15, b"", [(0x1000, 0x2000), (0x2000, 0x3000)], 0),
    ("size-multi-clamp-none", "1 * s->rbx < i->end - i->begin",
     [0, 0x5000] + [0] * 14, b"", [(0x1000, 0x2000), (0x2000, 0x3000)], 1),
]

# (name, patch_id, effective_address, access_size, clamps, br).
JNZ_SCENARIOS = [
    ("jnz-id0-inside", 0, 0x1000, 1, [(0x1000, 0x2000)], 0),
    ("jnz-id0-outside", 0, 0x3000, 1, [(0x1000, 0x2000)], 0),
    ("jnz-id2-outside", 2, 0x3000, 1, [(0x1000, 0x2000)], 0),
    ("jnz-id1-inside", 1, 0x1000, 1, [(0x1000, 0x2000)], 0),
    ("jnz-id1-outside", 1, 0x3000, 1, [(0x1000, 0x2000)], 1),
    ("jnz-id1-indexed", 1, 0x1020, 4, [(0x1000, 0x2000)], 0),
    ("jnz-id1-boundary", 1, 0x1FFF, 1, [(0x1000, 0x2000)], 0),
    ("jnz-id1-final-wide", 1, 0x1FF8, 8, [(0x1000, 0x2000)], 0),
    ("jnz-id1-straddle", 1, 0x1FF9, 8, [(0x1000, 0x2000)], 1),
    ("jnz-id1-one-past", 1, 0x2000, 1, [(0x1000, 0x2000)], 1),
    ("jnz-id1-below", 1, 0xFFF, 1, [(0x1000, 0x2000)], 1),
    ("jnz-id1-empty", 1, 0, 1, [(0, 0)], 1),
    ("jnz-id1-zero-width", 1, 0, 0, [(0x1000, 0x2000)], 0),
    ("jnz-id1-multi", 1, 0x2500, 1, [(0x1000, 0x2000), (0x2000, 0x3000)], 0),
    ("jnz-id1-extent-overflow", 1, (1 << 64) - 4, 8, [((1 << 64) - 8, (1 << 64) - 1)], 1),
    ("jnz-id1-huge-width", 1, 0x1000, (1 << 64) - 1, [(0x1000, 0x2000)], 1),
]


def _write_empty_observation_plan(tmp_path):
    (tmp_path / "brobs_plan.inc").write_text(
        """/* Canonical empty generated observation plan. */
#define BROBS_COUNT 0
#define BROBS_PLAN_CRC32 0u
#define BROBS_PLAN_SHA256 "0000000000000000000000000000000000000000000000000000000000000000"
#define BROBS_PATCH_LOCATION 0ull
#define BROBS_GLOBAL_BEGIN 0ull
#define BROBS_GLOBAL_END 0ull
#define BROBS_STACK_SIZE 0ull
#define BROBS_ALLOC_SITE_COUNT 0
static const struct brobs_slot brobs_slots[1] = {{0}};
static const uint64_t brobs_alloc_sites[1] = {0};
"""
    )


def _build_brpatches_inc(tmp_path):
    """Use the real static emitter, plus one intentionally invalid metadata row."""
    _write_empty_observation_plan(tmp_path)
    api = binradar_taosc_predicates
    descriptors = ["=p1p1", "c1p0", "c1s64i0", "c2p1q1", "c2s16i0q2", "c2p1q8"]
    out = tmp_path / "brpatches.inc"
    api._emit_brpatches_inc(out, [
        api.PredicateRecord(index, index, descriptor, api.parse_predicate_descriptor(descriptor))
        for index, descriptor in enumerate(descriptors, 1)
    ])
    text = out.read_text()
    text = text.replace("    default:",
                        "    case 7: *out = (struct br_predicate){ .kind = (enum br_predicate_kind)99 }; return;\n    default:")
    out.write_text(text)
    return out


def _run_c_runtime_test(tmp_path):
    """Compile and run tests/test_brpatch_dest.c, returning its output."""
    executable = tmp_path / "test_brpatch_dest"
    subprocess.run([
        "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-Wno-missing-field-initializers", "-Wno-unused-parameter",
        "-Wno-unused-function", "-Wno-implicit-fallthrough",
        "-DBRPATCH_CWE805", "-DBRPATCH_ALLOC_MALLOC",
        f"-I{ROOT / 'utils' / 'e9patch' / 'examples'}",
        f"-I{tmp_path}",
        str(ROOT / "tests" / "test_brpatch_dest.c"),
        "-o", str(executable),
    ], check=True)
    result = subprocess.run([str(executable)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


@pytest.mark.parametrize("with_observations", [False, True], ids=["empty-plan", "observations"])
def test_c_runtime_parity(with_observations):
    """C dest()/jnz() and the Python mirror agree on every CWE-119 vector."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _build_brpatches_inc(tmp_path)
        if with_observations:
            (tmp_path / "brobs_plan.inc").write_bytes(
                (ROOT / "tests/fixtures/brobs/brobs_plan.inc").read_bytes())
        output = _run_c_runtime_test(tmp_path)

    results = {}
    for line in output.splitlines():
        if line.startswith("RESULT "):
            fields = line.split()
            results[fields[1]] = fields[2:]
    assert "ALL-PASS" in output, output

    # dest() scenarios: mirror must agree with the C branch value.
    for name, text, regs, stack, clamps, expected in CWE805_SCENARIOS:
        predicate = binradar_setup.parse_CWE805_predicate(text)
        br = binradar_setup.CWE805_branch_taken(predicate, regs, stack, clamps)
        assert br == expected, f"{name}: mirror br {br} != expected {expected}"
        c_br, jumped = results[name]
        assert int(c_br) == expected, \
            f"{name}: C br {c_br} != expected {expected}"
        assert jumped == ("1" if expected == 1 else "0"), \
            f"{name}: C jumped {jumped} inconsistent with br {c_br}"

    # Mathematical extents do not wrap; inactive selectors/empty accesses never repair.
    for name, patch_id, address, access_size, clamps, expected in JNZ_SCENARIOS:
        if patch_id != 1 or access_size == 0:
            assert expected == 0
        else:
            inside = any(begin <= address and address + access_size <= end
                         for begin, end in clamps)
            assert expected == (0 if inside else 1)
        c_br, jumped = results[name]
        assert int(c_br) == expected, f"{name}: C br {c_br}"
        assert jumped == ("1" if expected == 1 else "0"), name

    # Dynamic selection: patch_shm {id=1, v=7} overrides env PATCH_ID.
    assert results["jnz-dynamic"] == ["1", "1", "1", "7"]

    # Tracker semantics: mark arms the hooks; set_size/set_base record.
    assert results["tracker-record"] == ["PASS"]
    assert results["tracker-ring"] == ["PASS"]

    # Invalid static metadata reports br2 without jumping; unknown ids are neutral.
    assert results["malformed-descriptor"] == ["2", "0"]
    assert results["unknown-id"] == ["0", "0"]
    # Generic entry still evaluates: "=p1p1" is always true.
    assert results["generic-always-true"] == ["1", "1"]
    # Patch id 0 never jumps.
    assert results["patch-id-0"] == ["0", "0"]


def _build_cached_runtime_test(tmp_path, cwe805):
    _write_empty_observation_plan(tmp_path)
    executable = tmp_path / ("cached-cwe805" if cwe805 else "cached-generic")
    cmd = [
        "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-Wno-unused-function", "-Wno-unused-parameter",
        "-Wno-missing-field-initializers", "-Wno-implicit-fallthrough",
        f"-I{ROOT / 'utils' / 'e9patch' / 'examples'}",
        f"-I{tmp_path}",
        str(ROOT / "tests" / "test_brpatch_cached.c"),
        "-o", str(executable),
    ]
    if cwe805:
        cmd[1:1] = ["-DBRPATCH_CWE805", "-DBRPATCH_ALLOC_MALLOC"]
    subprocess.run(cmd, check=True, timeout=10)
    return executable


def _run_cached_runtime_test(tmp_path, cwe805):
    executable = _build_cached_runtime_test(tmp_path, cwe805)
    return subprocess.run(
        [str(executable)], check=True, capture_output=True, timeout=2)


@pytest.mark.parametrize("cwe805", [False, True], ids=["generic", "CWE805"])
def test_cached_concrete_selection_survives_guest_environment_mutation(tmp_path, cwe805):
    executable = _build_cached_runtime_test(tmp_path, cwe805)
    nonneutral = "c1p0" if cwe805 else "=p0p0"
    for descriptor, expected_branch, invalid in (
            ("p0", 0, False), (nonneutral, 1, False),
            ("Op1v16", 0, True), (None, 0, True)):
        for mutation in ("overwrite", "unset", "replace"):
            patch_id = 0 if descriptor == "p0" else 37
            environment = dict(os.environ, PATCH_ID=str(patch_id), BRCACHE_STACK_SIZE="0")
            environment.pop("TAOSC_PRED", None)
            if descriptor is not None:
                environment["TAOSC_PRED"] = descriptor
            result = subprocess.run(
                [str(executable), mutation], env=environment,
                check=True, capture_output=True, timeout=2)
            fields = binradar_taosc_predicates.CACHED_SNAPSHOT_HEADER.unpack_from(result.stdout)
            assert fields[2:5] == (patch_id, expected_branch, 0), (descriptor, mutation, fields)
            assert bool(fields[5] & 4) == invalid, (descriptor, mutation, fields)
            if not invalid:
                snapshots, error = binradar_taosc_predicates.parse_cached_snapshots(result.stdout)
                assert error is None
                assert snapshots[0].branch == expected_branch


@pytest.mark.parametrize("cwe805", [False, True], ids=["generic", "CWE805"])
def test_cached_shm_selection_republishes_for_each_forked_child(tmp_path, cwe805):
    import ctypes

    executable = _build_cached_runtime_test(tmp_path, cwe805)
    libc = ctypes.CDLL(None, use_errno=True)
    key = int.from_bytes(os.urandom(4), "little") & 0x7fffffff or 1
    shmid = libc.shmget(key, 32, 0o1000 | 0o2000 | 0o600)
    assert shmid >= 0, os.strerror(ctypes.get_errno())
    try:
        environment = dict(os.environ, PATCH_ID="123456", BINRADAR_PATCH_SHM_KEY=str(key))
        subprocess.run([str(executable), "shm-reuse"], env=environment,
                       check=True, capture_output=True, timeout=2)
    finally:
        assert libc.shmctl(shmid, 0, None) == 0


def test_cwe805_capture_budget_preserves_long_complete_vectors(tmp_path):
    from binradar import binradar_config as config

    executable = _build_cached_runtime_test(tmp_path, True)
    record_size = 40 + 4 + 20 + 16 * 8 + 1184
    header = binradar_taosc_predicates.CACHED_SNAPSHOT_HEADER
    phase = config.PhaseEnvironmentConfig(60, 60, False, 0, cache_enabled=True)
    for limit, hits in ((None, (8 * 1024 * 1024) // record_size),
                        (str(record_size), 1), ("67108864", 10000)):
        settings = {"BRCACHE_STACK_SIZE": "1184"}
        if limit is not None:
            settings["BRCACHE_MAX_CAPTURE_BYTES"] = limit
        env = config.build_phase_environment("binradar", str(tmp_path), settings, phase,
                                             inherited_environment={})
        env.update(PATCH_ID="0", TAOSC_PRED="p0")
        with (tmp_path / "capture.brch").open("w+b") as capture:
            subprocess.run([executable, "capture-loop"], env=env, stdout=capture,
                           check=True, timeout=5)
            truncated = hits < 10000
            assert capture.tell() == hits * record_size + (header.size if truncated else 0)
            capture.seek((hits - 1) * record_size)
            snapshots, error = binradar_taosc_predicates.parse_cached_snapshots(
                capture.read(record_size))
            assert error is None and snapshots[0].branch == 0
            if truncated:
                assert header.unpack(capture.read())[5] & 1  # TRUNCATED, not a usable prefix


def test_cached_runtime_captures_generic_and_CWE805_states(tmp_path):
    predicates = binradar_setup.binradar_taosc_predicates

    expected_stack = [bytes.fromhex(first + " 11 12 13 14 15 16 17")
                      for first in ("10", "20", "30")]
    generic_run = _run_cached_runtime_test(tmp_path, False)
    generic_record_size = 40 + 16 * 8 + 8
    assert len(generic_run.stdout) == 3 * generic_record_size
    snapshots, error = predicates.parse_cached_snapshots(
        generic_run.stdout[:2 * generic_record_size])
    dynamic_snapshots, dynamic_error = predicates.parse_cached_snapshots(
        generic_run.stdout[2 * generic_record_size:])
    assert error is None
    assert dynamic_error is None
    assert [snapshot.patch_id for snapshot in snapshots] == [0, 0]
    assert [snapshot.branch for snapshot in snapshots] == [0, 1]
    assert [snapshot.patch_id for snapshot in dynamic_snapshots] == [7]
    assert [snapshot.branch for snapshot in dynamic_snapshots] == [1]
    assert generic_run.stderr.decode().splitlines() == [
        "[patch] [id 0] [br 0] [v 0]",
        "[patch] [id 0] [br 1] [v 0]",
        "[patch] [id 7] [br 1] [v 11]",
    ]
    assert all(not snapshot.is_CWE805 for snapshot in snapshots + dynamic_snapshots)
    assert [snapshot.stack for snapshot in snapshots + dynamic_snapshots] == expected_stack
    assert predicates.evaluate_cached_predicate(
        "=p1p0", [snapshots[0]]) == [0]

    cwe805_run = _run_cached_runtime_test(tmp_path, True)
    cwe805_record_size = generic_record_size + 4 + 20
    assert len(cwe805_run.stdout) == 3 * cwe805_record_size
    snapshots, error = predicates.parse_cached_snapshots(
        cwe805_run.stdout[:2 * cwe805_record_size])
    dynamic_snapshots, dynamic_error = predicates.parse_cached_snapshots(
        cwe805_run.stdout[2 * cwe805_record_size:])
    assert error is None
    assert dynamic_error is None
    assert [snapshot.patch_id for snapshot in snapshots] == [0, 0]
    assert [snapshot.branch for snapshot in snapshots] == [0, 1]
    assert [snapshot.patch_id for snapshot in dynamic_snapshots] == [7]
    assert [snapshot.branch for snapshot in dynamic_snapshots] == [1]
    assert cwe805_run.stderr.decode().splitlines() == [
        "[patch] [id 0] [br 0] [v 0]",
        "[patch] [id 0] [br 1] [v 0]",
        "[patch] [id 7] [br 1] [v 11]",
    ]
    assert all(snapshot.is_CWE805 for snapshot in snapshots + dynamic_snapshots)
    assert all(len(snapshot.clamps) == 256 for snapshot in snapshots + dynamic_snapshots)
    assert [snapshot.stack for snapshot in snapshots + dynamic_snapshots] == expected_stack
    assert snapshots[0].clamps[0] == (0x1000, 0x2000)


def test_runtime_predicate_manifest_round_trip(tmp_path):
    predicates = binradar_setup.binradar_taosc_predicates
    selected = [
        predicates.PredicateRecord(1, 7, "pointer",
                                   predicates.CWE805PointerPredicate(
                                       predicates.RegisterCell(0))),
        predicates.PredicateRecord(2, 9, "size",
                                   predicates.CWE805SizePredicate(
                                       4, predicates.StackCell(16, 3))),
    ]
    path = tmp_path / "brpatches.sbsv"
    predicates.write_runtime_predicates(
        path, predicates.PredicateFamily.CWE805_ERM, selected)
    manifest = predicates.load_runtime_manifest(path)
    assert manifest.family is predicates.PredicateFamily.CWE805_ERM
    assert manifest.predicates == {record.runtime_id: record.parsed for record in selected}
    assert manifest.source_lines == {1: 7, 2: 9}


@pytest.mark.parametrize("defect,error_text", [
    ("version", "unsupported cached snapshot version 1"),
    ("flags", "unknown cached snapshot flags"),
    ("truncated-stack", "partial cached state payload"),
    ("mixed-stack-sizes", "cached snapshot stack sizes differ"),
    ("oversize", "cached stack payload too large"),
])
def test_generic_cached_snapshot_rejects_malformed_stream(defect, error_text):
    predicates = binradar_setup.binradar_taosc_predicates
    header = predicates.CACHED_SNAPSHOT_HEADER
    registers = predicates.CACHED_SNAPSHOT_REGS.pack(*range(16))
    stack = b"\x00\xff\x33\x44"
    good = header.pack(predicates.CACHED_SNAPSHOT_MAGIC, 3, 1, 0, len(stack), 0, 0, 0) + registers + stack
    size = 0x100001 if defect == "oversize" else len(stack)
    if defect == "mixed-stack-sizes":
        stack += b"\x55"
        size = len(stack)
    if defect == "truncated-stack":
        stack = stack[:-1]
    if defect == "version":
        size, stack = 0, b""
    bad = header.pack(predicates.CACHED_SNAPSHOT_MAGIC, 1 if defect == "version" else 3,
                      1, 1, size, 16 if defect == "flags" else 0, 0, 0) + registers + stack
    snapshots, error = predicates.parse_cached_snapshots(good + bad)
    assert snapshots == []
    assert error_text in error


def test_cached_snapshot_truncation_disables_inference():
    predicates = binradar_setup.binradar_taosc_predicates
    marker = predicates.CACHED_SNAPSHOT_HEADER.pack(
        predicates.CACHED_SNAPSHOT_MAGIC,
        predicates.CACHED_SNAPSHOT_VERSION,
        1,
        0,
        0,
        predicates.CACHED_SNAPSHOT_FLAG_TRUNCATED,
        0, 0,
    )
    snapshots, error = predicates.parse_cached_snapshots(marker)
    assert snapshots == []
    assert error == "cached snapshot capture truncated"


def test_c_runtime_parity_overflow_and_boundary():
    """Overflow reports br 2; the size boundary is a branch (not <)."""
    predicate = binradar_setup.parse_CWE805_predicate(
        "8 * s->rbx < i->end - i->begin")
    # 8 * 0x2000000000000000 overflows u64 -> br 2.
    assert binradar_setup.CWE805_branch_taken(
        predicate, [0, 0x2000000000000000] + [0] * 14, b"",
        [(0x1000, 0x2000)]) == 2
    # size == capacity is NOT < capacity -> branch (br 1).
    assert binradar_setup.CWE805_branch_taken(
        predicate, [0, 0x200] + [0] * 14, b"",
        [(0x1000, 0x2000)]) == 1
    # size < capacity -> no branch (br 0).
    assert binradar_setup.CWE805_branch_taken(
        predicate, [0, 0x1ff] + [0] * 14, b"",
        [(0x1000, 0x2000)]) == 0


# ---------------------------------------------------------------------------
# Multipoint E9 build
# ---------------------------------------------------------------------------

def test_parse_e9tool_patch_metadata_all_offsets(tmp_path):
    """All patch offsets are returned, not just the last one."""
    metadata = tmp_path / "meta.json"
    metadata.write_text(
        '{"jsonrpc":"2.0","method":"instruction","params":'
        '{"address":"0x40de52","length":5,"offset":56914},"id":1}\n'
        '{"jsonrpc":"2.0","method":"instruction","params":'
        '{"address":"0x4d60a5","length":5,"offset":876709},"id":2}\n'
        '{"jsonrpc":"2.0","method":"patch","params":{"trampoline":"$tmp_0",'
        '"metadata":{},"offset":56914},"id":3}\n'
        '{"jsonrpc":"2.0","method":"patch","params":{"trampoline":"$tmp_1",'
        '"metadata":{},"offset":876709,},"id":4}\n')
    offsets, instructions = binradar_setup._parse_e9tool_patch_metadata(
        metadata)
    assert offsets == [56914, 876709]
    assert instructions[56914] == (0x40de52, 5)
    assert instructions[876709] == (0x4d60a5, 5)


def test_build_instrumentation_spec_order():
    """First call gets set_size, later calls mark, first return set_base,
    patch site last (mirrors taosc CWE805/synth.in::e9trace)."""
    trace = binradar_setup.AllocatorTrace(
        "malloc",
        [(0, "409200"), (1, "410370"), (2, "4046a9")],
        ["409205", "410375", "4046ae"])
    spec = binradar_setup.build_instrumentation_spec(
        trace, "0x409249", "if dest(state)@brpatch goto")
    assert spec.entries == (
        ("0x409200", "set_size(rdi,rsi)@brpatch"),
        ("0x410370", "mark(1)@brpatch"),
        ("0x4046a9", "mark(2)@brpatch"),
        ("0x409205", "set_base(rax)@brpatch"),
        ("0x409249", "if dest(state)@brpatch goto"),
    )
    assert spec.o0 is True


def test_e9tool_command_identical_spec():
    """JSON-metadata and final-binary commands share one ordered spec."""
    trace = binradar_setup.AllocatorTrace(
        "realloc",
        [(0, "486b4f"), (1, "487287")],
        ["486b55", "48728c"])
    spec = binradar_setup.build_instrumentation_spec(
        trace, "0x4d60a5", "if jnz(&mem[0],mem[0].size,dest)@brpatch goto")
    json_cmd = binradar_setup.e9tool_command(
        spec, Path("out.json"), Path("bin.orig"), fmt="json")
    bin_cmd = binradar_setup.e9tool_command(
        spec, Path("out.bin"), Path("bin.orig"))
    # Identical ordered -M/-P pairs; only --format and -o differ.
    json_pairs = [(json_cmd[i], json_cmd[i + 1])
                  for i in range(len(json_cmd))
                  if json_cmd[i] in ("-M", "-P")]
    bin_pairs = [(bin_cmd[i], bin_cmd[i + 1])
                 for i in range(len(bin_cmd))
                 if bin_cmd[i] in ("-M", "-P")]
    assert json_pairs == bin_pairs
    assert "--format=json" in json_cmd
    assert "--format=json" not in bin_cmd
    assert "-O0" in json_cmd and "-O0" in bin_cmd
    assert json_cmd[-3:] == ["-o", "out.json", "bin.orig"]
    assert bin_cmd[-3:] == ["-o", "out.bin", "bin.orig"]


def test_real_direct_effective_address_and_width(tmp_path, monkeypatch, _e9_executables):
    """Benign backed storage: negative/indexed/RIP addresses and width reach jnz."""
    import shutil
    tools = _e9_executables
    if any(not tools[name] or not shutil.which(tools[name]) for name in tools):
        pytest.skip("native direct guard requires explicit E9TOOL/E9COMPILE")
    for name, value in tools.items():
        monkeypatch.setenv(name, value)
    source = tmp_path / "fixture.c"
    source.write_text(r'''
#include <stdint.h>
unsigned char arena[32] = {[0 ... 31] = 7};
extern uintptr_t allocate_outer(unsigned long);
extern uint64_t read_disp(uintptr_t), read_index(uintptr_t, uint64_t);
extern uint64_t read_rip(void), read_wide(void);
__asm__(
    ".text\n"
    "allocate_inner: lea arena(%rip),%rax; ret\n"
    ".globl allocate_outer\n"
    "allocate_outer: sub $8,%rsp\n"
    ".globl inner_call\ninner_call: call allocate_inner\n"
    ".globl inner_return\ninner_return: add $8,%rsp; ret\n"
    ".globl read_disp, site_disp\n"
    "read_disp:\nsite_disp: movzbl -8(%rdi),%eax; ret\n"
    ".globl read_index, site_index\n"
    "read_index:\nsite_index: movzbl -8(%rdi,%rsi,8),%eax; ret\n"
    ".globl read_rip, site_rip\n"
    "read_rip:\nsite_rip: movzbl arena+15(%rip),%eax; ret\n"
    ".globl read_wide, site_wide\n"
    "read_wide:\nsite_wide: mov arena+8(%rip),%rax; ret\n");
int main(int argc, char **argv) {
    if (argc != 2) return 99;
    uintptr_t base;
    __asm__ volatile("mov $16, %%edi\n.globl outer_call\nouter_call: call allocate_outer"
        : "=a"(base) : : "rdi", "rsi", "rdx", "rcx", "r8", "r9", "r10", "r11", "memory");
    uint64_t value;
    switch (argv[1][0]) {
    case 'd': value = read_disp(base + 8); break;
    case 'i': value = read_index(base + 16, UINT64_MAX); break;
    case 'w': value = read_index(base + 8, UINT64_C(1) << 61); break;
    case 'r': value = read_rip(); break;
    case 'q': value = read_wide(); break;
    /* Outside the tracked 16-byte extent, still inside the real 32-byte arena. */
    case 'o': value = read_disp(base + 24); break;
    default: return 99;
    }
    return (value & 255) == 7 ? 17 : 98;
}
''')
    original = tmp_path / "fixture.orig"
    subprocess.run(["cc", "-O0", "-g", "-fno-pie", "-no-pie", str(source), "-o", str(original)],
                   check=True, capture_output=True, timeout=10)
    symbols = subprocess.run(["nm", "--defined-only", str(original)],
                             check=True, capture_output=True, text=True, timeout=5).stdout
    addresses = {name: int(address, 16) for line in symbols.splitlines()
                 if len(parts := line.split()) == 3 for address, _, name in [parts]}
    _build_brpatches_inc(tmp_path)
    (tmp_path / "brpatch.c").write_text(f'#include "{ROOT / "resources/patches/brpatch.c"}"\n')
    subprocess.run([tools["E9COMPILE"], "brpatch.c", "-DBRPATCH_CWE805", "-DBRPATCH_ALLOC_MALLOC",
                    "-DTAOSC_DEST=0", f"-I{tmp_path}", f"-I{ROOT / 'utils/e9patch/examples'}"],
                   cwd=tmp_path, check=True, capture_output=True, text=True, timeout=15)
    trace = binradar_setup.AllocatorTrace("malloc", [
        (0, f"{addresses['inner_call']:x}"), (1, f"{addresses['outer_call']:x}")],
        [f"{addresses['inner_return']:x}"])
    action = f"if jnz({binradar_setup.E9_MEM0_ACCESS},0)@brpatch goto"
    spec = binradar_setup.build_instrumentation_spec(trace, hex(addresses["site_disp"]), action)
    spec = binradar_setup.InstrumentationSpec(spec.entries + tuple(
        (hex(addresses[name]), action) for name in ("site_index", "site_rip", "site_wide")), o0=True)
    patched = tmp_path / "fixture.brpatched"
    subprocess.run(binradar_setup.e9tool_command(spec, patched, original), cwd=tmp_path,
                   check=True, capture_output=True, text=True, timeout=15)
    environment = {key: value for key, value in os.environ.items()
                   if key not in ("PATCH_FD", "BINRADAR_PATCH_SHM_KEY")}
    cases = [(mode, 1, 17, 0) for mode in "diwrq"] + [("o", 1, 128, 1), ("o", 0, 17, 0)]
    for mode, patch_id, expected_status, expected_branch in cases:
        result = subprocess.run([str(patched), mode], env={**environment, "PATCH_ID": str(patch_id)},
                                capture_output=True, text=True, timeout=3)
        assert result.returncode == expected_status, (mode, result.stderr)
        assert re.findall(r"\[patch\] \[id (\d+)\] \[br (\d+)\] \[v (\d+)\]", result.stderr) == [
            (str(patch_id), str(expected_branch), "0")]


@pytest.mark.parametrize("with_observations", [False, True])
@pytest.mark.parametrize("extra_returns", [0, 36], ids=["inline-matcher", "csv-matcher"])
def test_real_plt_tail_wrappers_free_realloc_and_brch_parity(
        tmp_path, monkeypatch, _e9_executables, with_observations, extra_returns):
    """PLT live heap tracking handles tail wrappers, free/realloc retirement,
    >256 live objects, and bit-exact BRCH v4 / .brpatched / Python parity."""
    import shutil
    from binradar import observation_plan

    tools = _e9_executables
    if any(not tools[name] or not shutil.which(tools[name]) for name in tools):
        pytest.skip("native PLT CWE-805 test requires explicit E9TOOL/E9COMPILE")
    for name, value in tools.items():
        monkeypatch.setenv(name, value)

    source = tmp_path / "plt_fixture.c"
    source.write_text(r'''
#include <stdint.h>
#include <stdlib.h>

/* Tail-call wrappers with non-libc argument positions. Volatile pointers
 * ensure normal-path calls remain indirect and absent from the PoC trace. */
__attribute__((noinline)) void *wrap_malloc(void *ctx, size_t n) {
    (void)ctx;
    return malloc(n);
}
__attribute__((noinline)) void *wrap_calloc1(size_t n) {
    return calloc(n, 1);
}
__attribute__((noinline)) void *wrap_realloc(void *ctx, void *old, size_t n) {
    (void)ctx;
    return realloc(old, n);
}
__attribute__((noinline)) void wrap_free(void *ctx, void *p) {
    (void)ctx;
    free(p);
}
static void *(*volatile indirect_malloc)(void *, size_t) = wrap_malloc;
static void *(*volatile indirect_realloc)(void *, void *, size_t) = wrap_realloc;
extern void *primary_malloc(size_t);
__asm__(".text\n.globl primary_malloc, plt_primary_call, plt_primary_return\n"
        "primary_malloc: sub $8,%rsp\n"
        "plt_primary_call: call malloc@PLT\n"
        "plt_primary_return: add $8,%rsp\nret\n");

__attribute__((noinline)) int check_access(uint8_t *p) {
    int v;
    __asm__ volatile(
        ".globl plt_direct_site\n"
        "plt_direct_site: movzbl (%1), %0\n"
        : "=r"(v) : "r"(p) : "memory");
    return v;
}

__attribute__((noinline)) int check_erm_site(uint8_t *p, uint64_t len) {
    volatile uint64_t sink = 0;
    __asm__ volatile(
        ".globl plt_erm_site\n"
        "plt_erm_site: nop\n"
        : "+r"(sink) : "D"(p), "S"(len) : "memory");
    return (int)sink;
}

int main(int argc, char **argv) {
    if (argc != 2) return 99;
    void *ctx = (void *)(uintptr_t)0xdeadbeefULL;
    uint8_t *seed = primary_malloc(32);
    uint8_t *a = indirect_malloc(ctx, 16);
    uint8_t *b = wrap_calloc1(24);
    uint8_t *c = wrap_realloc(ctx, NULL, 8);
    if (!seed || !a || !b || !c) return 98;
    seed[0] = 42; a[0] = 5; a[15] = 8; b[0] = 6; c[0] = 7;

    /* Keep more than 256 objects alive after the indirect allocation. */
    void *churn[280];
    for (int i = 0; i < 280; ++i)
        churn[i] = malloc(32);
    /* Distinct indirect boundaries force the CSV matcher path. */
    if (argv[1][0] == 'x') {
''' + "\n".join(f"        free(indirect_malloc(ctx, {i + 1}));" for i in range(extra_returns)) + r'''
    }

    int mode = argv[1][0];
    int rc = 17;
    if (mode == 'a') {
        rc = check_access(a + 15) == 8 ? 17 : 96;
    } else if (mode == 'b') {
        rc = check_access(b + 23) == 0 ? 17 : 96;
    } else if (mode == 'r') {
        uint8_t *c2 = indirect_realloc(ctx, c, 40);
        if (!c2) return 97;
        c2[39] = 9;
        rc = check_access(c2 + 39) == 9 ? 17 : 96;
        c = c2;
    } else if (mode == 's') {
        uint8_t *a2 = indirect_realloc(ctx, a, 8);
        if (!a2) return 97;
        check_access(a2 + 12); /* Old 16-byte bounds must not survive. */
        a = a2;
    } else if (mode == 'n') {
        if (indirect_realloc(ctx, a, SIZE_MAX)) return 97;
        rc = check_access(a + 15) == 8 ? 17 : 96;
    } else if (mode == 'z') {
        uintptr_t old = (uintptr_t)a;
        a = indirect_realloc(ctx, a, 0);
        if (a) return 97;
        check_access((void *)old);
    } else if (mode == 'f') {
        wrap_free(ctx, a);
        check_access(a);
        a = NULL;
    } else if (mode == 'e') {
        check_erm_site(a, 16);
        check_erm_site(b, 24);
        wrap_free(ctx, a);
        check_erm_site(a, 16);
        a = NULL;
    }
    for (int i = 0; i < 280; ++i) free(churn[i]);
    free(seed); free(a); free(b); free(c);
    return rc;
}
''')
    original = tmp_path / "plt_fixture.orig"
    subprocess.run(["cc", "-O2", "-fno-pie", "-no-pie", str(source), "-o", str(original)],
                   check=True, capture_output=True, timeout=15)
    symbols = subprocess.run(["nm", "--defined-only", str(original)],
                             check=True, capture_output=True, text=True, timeout=5).stdout
    addrs = {name: int(addr, 16) for line in symbols.splitlines()
             if len(parts := line.split()) == 3 for addr, _, name in [parts]}
    _, routes = observation_plan._allocator_routes(original)
    assert routes, "expected PLT allocator routes in dynamically linked fixture"
    trace = binradar_setup.AllocatorTrace(
        "malloc", [(0, f"{addrs['plt_primary_call']:x}")],
        [f"{addrs['plt_primary_return']:x}"])

    def prepare_observations(directory, location):
        import json
        if with_observations:
            original_path = directory / original.name
            plan = {
                "schema_version": 1, "analysis_status": "ok",
                "artifact_orig_sha256": observation_plan._sha256(original_path),
                "patch_location": hex(location),
                "slots": [
                    {"id": 0, "kind": "heap_meta", "width": 8, "signed": False,
                     "root": {"kind": "reg", "reg": "rdi"}, "meta_op": "obj_size",
                     "allocator_ret_pcs": [hex(addrs["plt_primary_return"])]},
                    {"id": 1, "kind": "deref_chain", "width": 1, "signed": False,
                     "root": {"kind": "alloc_site", "site_pc": hex(addrs["plt_primary_return"]),
                              "selection": "last"}, "offsets": [0]},
                ],
            }
            (directory / "observation-plan.json").write_text(json.dumps(plan))
        observation_plan.prepare_observation_plan(directory, directory / original.name, location)

    def build_runtime(spec, target, location):
        directory = target.parent
        metadata = Path(str(target) + ".json")
        for output, fmt in ((metadata, "json"), (target, None)):
            subprocess.run(
                binradar_setup.e9tool_command(spec, output, directory / original.name, fmt=fmt),
                cwd=directory, check=True, capture_output=True, text=True, timeout=20)
        mapping = binradar_setup.extract_e9_runtime_metadata(
            target, metadata, directory / original.name, location, require_qemu_compatible=True)
        assert mapping.relocated_calls_str() == ""

    # 1. Direct CWE-805 (jnz) test: tail wrappers, >280 live objects, free/realloc retirement.
    direct_dir = tmp_path / "direct"
    direct_dir.mkdir()
    shutil.copy2(original, direct_dir / original.name)
    prepare_observations(direct_dir, addrs["plt_direct_site"])
    shutil.copyfile(ROOT / "resources/patches/brpatch.c", direct_dir / "brpatch.c")
    binradar_taosc_predicates._emit_brpatches_inc(direct_dir / "brpatches.inc", [])
    direct_spec, use_plt = observation_plan.cwe805_instrumentation(
        direct_dir, direct_dir / original.name, trace, hex(addrs["plt_direct_site"]),
        f"if jnz({binradar_setup.E9_MEM0_ACCESS},0)@brpatch goto", "brpatch")
    assert use_plt is True
    subprocess.run(
        [tools["E9COMPILE"], "brpatch.c", "-DTAOSC_DEST=0", "-DBRPATCH_CWE805",
         "-DBRPATCH_ALLOC_MALLOC", "-DBRPATCH_CWE805_PLT"],
        cwd=direct_dir, check=True, capture_output=True, text=True, timeout=20)
    direct_bin = direct_dir / "plt_fixture.brpatched"
    build_runtime(direct_spec, direct_bin, addrs["plt_direct_site"])
    env_clean = {k: v for k, v in os.environ.items() if k not in ("PATCH_FD", "BINRADAR_PATCH_SHM_KEY")}
    for mode, exp_rc, exp_br in [("a", 17, 0), ("b", 17, 0), ("r", 17, 0),
                                ("s", 128, 1), ("n", 17, 0), ("z", 128, 1), ("f", 128, 1)]:
        res = subprocess.run([str(direct_bin), mode], env={**env_clean, "PATCH_ID": "1"},
                             capture_output=True, text=True, timeout=5)
        assert res.returncode == exp_rc, (mode, res.returncode, res.stderr)
        assert re.findall(r"\[patch\] \[id (\d+)\] \[br (\d+)\] \[v (\d+)\]", res.stderr) == [
            ("1", str(exp_br), "0")], (mode, res.stderr)

    # 2. ERM CWE-805 + BRCH v4 parity between .brcached, Python evaluator, and .brpatched!
    erm_dir = tmp_path / "erm"
    erm_dir.mkdir()
    shutil.copy2(original, erm_dir / original.name)
    prepare_observations(erm_dir, addrs["plt_erm_site"])
    shutil.copyfile(ROOT / "resources/patches/brpatch.c", erm_dir / "brpatch.c")
    shutil.copyfile(ROOT / "resources/patches/brpatch-cached.c", erm_dir / "brpatch-cached.c")
    pred_src = "s->rdi >= i->begin && s->rdi < i->end"
    pred_parsed = binradar_taosc_predicates.parse_CWE805_predicate(pred_src)
    binradar_taosc_predicates._emit_brpatches_inc(
        erm_dir / "brpatches.inc",
        [binradar_taosc_predicates.PredicateRecord(1, 1, pred_src, pred_parsed)])
    cached_spec, use_plt_c = observation_plan.cwe805_instrumentation(
        erm_dir, erm_dir / original.name, trace, hex(addrs["plt_erm_site"]),
        "if dest(state)@brpatch-cached goto", "brpatch-cached")
    patched_spec, use_plt_p = observation_plan.cwe805_instrumentation(
        erm_dir, erm_dir / original.name, trace, hex(addrs["plt_erm_site"]),
        "if dest(state)@brpatch goto", "brpatch")
    assert use_plt_c is True and use_plt_p is True
    for src_name in ("brpatch-cached.c", "brpatch.c"):
        subprocess.run(
            [tools["E9COMPILE"], src_name, "-DTAOSC_DEST=0", "-DBRPATCH_CWE805",
             "-DBRPATCH_ALLOC_MALLOC", "-DBRPATCH_CWE805_PLT"],
            cwd=erm_dir, check=True, capture_output=True, text=True, timeout=20)
    cached_bin = erm_dir / "plt_fixture.brcached"
    patched_bin = erm_dir / "plt_fixture.brpatched"
    build_runtime(cached_spec, cached_bin, addrs["plt_erm_site"])
    build_runtime(patched_spec, patched_bin, addrs["plt_erm_site"])

    # Capture BRCH v4 with p0 (never fires -> captures all 3 hits!)
    brch_file = erm_dir / "capture.brch"
    with brch_file.open("wb") as stream:
        r_fd = os.dup(stream.fileno())
        try:
            res_c = subprocess.run(
                [str(cached_bin), "e"],
                env={**env_clean, "PATCH_ID": "0", "TAOSC_PRED": "p0",
                     "PATCH_CACHED_FD": str(r_fd), "BRCACHE_STACK_SIZE": "64"},
                pass_fds=(r_fd,), capture_output=True, text=True, timeout=5)
        finally:
            os.close(r_fd)
    assert res_c.returncode == 17, res_c.stderr
    snaps, trunc = binradar_taosc_predicates.parse_cached_snapshots(brch_file.read_bytes())
    assert trunc is None and len(snaps) == 3
    if with_observations:
        assert [s.observation_status for s in snaps] == [(0, 0), (0, 0), (3, 0)]
        assert [s.observation_values for s in snaps] == [(16, 42), (24, 42), (0, 42)]
    # Evaluate pred_parsed against captured BRCH v4 in Python:
    # hit 0: a (live, prioritized despite 280 churn objects!) -> br=0
    # hit 1: b (live) -> br=0
    # hit 2: a after wrap_free (retired!) -> br=1
    py_branches = [
        binradar_taosc_predicates.CWE805_branch_taken(
            pred_parsed, s.registers, s.stack, s.clamps)
        for s in snaps
    ]
    assert py_branches == [0, 0, 1], py_branches

    # Run compiled .brpatched with PATCH_ID=1 -> must match [0, 0, 1] and exit(128) on hit 2!
    res_p = subprocess.run([str(patched_bin), "e"], env={**env_clean, "PATCH_ID": "1"},
                           capture_output=True, text=True, timeout=5)
    assert res_p.returncode == 128, res_p.stderr
    guest_branches = [int(br) for _, br, _ in re.findall(
        r"\[patch\] \[id (\d+)\] \[br (\d+)\] \[v (\d+)\]", res_p.stderr)]
    assert guest_branches == py_branches == [0, 0, 1]

    # The selected pointer guard must make the same decisions while capturing,
    # on the first truncation marker, and after free with the sink disabled.
    from binradar import binradar_verifier as verifier
    with brch_file.open('wb') as stream, (erm_dir / 'branches.rle').open('w+b') as rle:
        os.ftruncate(rle.fileno(), verifier.PATCH_RLE_MAP_BYTES)
        selected = subprocess.run([str(cached_bin), 'e'], env={
            **env_clean, 'PATCH_ID': '1', 'TAOSC_PRED': 'c1p5', 'PATCH_RLE_FD': str(rle.fileno()),
            'PATCH_CACHED_FD': str(stream.fileno()), 'BRCACHE_STACK_SIZE': '64',
            'BRCACHE_MAX_HITS': '1'}, pass_fds=(stream.fileno(), rle.fileno()), capture_output=True, timeout=5)
        assert selected.returncode == 128
        assert verifier.read_patch_rle_file(rle) == [(1, 0, 0, 2), (1, 1, 0, 1)]
    raw = brch_file.read_bytes()
    header = binradar_taosc_predicates.CACHED_SNAPSHOT_HEADER
    assert header.unpack(raw[-header.size:])[2:6] == (1, 0, 0, 3 | (8 if with_observations else 0))
    before_limit, error = binradar_taosc_predicates.parse_cached_snapshots(
        raw[:-header.size], expected_observation_count=len(snaps[0].observation_status),
        expected_observation_plan_crc32=snaps[0].observation_plan_crc32)
    assert error is None and len(before_limit) == 1
    assert before_limit[0].branch == binradar_taosc_predicates.evaluate_cached_branch(pred_parsed, before_limit[0]) == 0
    assert before_limit[0].observation_values == snaps[0].observation_values


@pytest.mark.parametrize("with_observations", [False, True], ids=["empty-plan", "observations"])
def test_plt_direct_cached_traversal(tmp_path, with_observations):
    """Positive traversal needs no mutex; lifetime/width changes still reject."""
    if with_observations:
        plan_include = "-Itests/fixtures/brobs"
    else:
        _write_empty_observation_plan(tmp_path)
        plan_include = f"-I{tmp_path}"
    source = tmp_path / "direct-cache.c"
    source.write_text(r'''
#define main lifetime_fixture_main
#include "test_cwe805_plt_lifetimes.c"
#undef main

int main(int argc, char **argv)
{
    const uint64_t base = 0x7000000000ULL;
    const void *destination = (const void *)0x1234;
    brobs_init();
    patch_fd = -1;
    env_patch_id = 1;
    if (argc > 1) {
        /* Optional bounded comparison: startup/population plus 8192 hits.
         * No subject, E9, QEMU, log sink or increased worker count. */
        for (unsigned i = 0; i < 4096; ++i) {
            entry(0, 16, 0); leave(base + 128 * i);
        }
        const uint64_t hot = base + 0x1000000;
        entry(0, 65536, 0); leave(hot);
        unsigned safe = 0;
        for (unsigned i = 0; i < 8192; ++i)
            safe += jnz((const void *)(hot + i + 1), 8, destination) == NULL;
        printf("SAFE %u\n", safe);
        return safe == 8192 ? 0 : 1;
    }

    entry(0, 64, 0); leave(base);
    entry(0, 8, 0); leave(base + 16); /* Too-small exact base inside it. */
    CHECK(jnz((const void *)(base + 1), 1, destination) == NULL);
    brobs_lock();
    /* A regression that reacquires the nonrecursive mutex times out. Every
     * address, including the small exact base, fits the cached live object. */
    for (unsigned i = 0; i < 64; ++i)
        CHECK(jnz((const void *)(base + i), 64 - i, destination) == NULL);
    mutex_unlock(&brobs_mutex);
    CHECK(jnz((const void *)(base + 63), 2, destination) == destination);
    CHECK(jnz((const void *)(base + 64), 1, destination) == destination);
    CHECK(jnz((const void *)(base - 1), UINT64_MAX, destination) == destination);
    CHECK(jnz((const void *)(base + 64), 0, NULL) == NULL);

    uint32_t selector[2] = {1, 7};
    patch_shm = selector;
    env_patch_id = MAGIC_VALUE_PATCH;
    CHECK(jnz((const void *)(base + 64), 1, destination) == destination);
    selector[0] = 0;
    CHECK(jnz((const void *)(base + 64), 1, destination) == NULL);
    selector[0] = 2;
    CHECK(jnz((const void *)(base + 64), 1, destination) == NULL);
    selector[0] = 1;
    CHECK(jnz((const void *)(base + 60), 4, destination) == NULL);
    entry(3, base, 0);
    CHECK(jnz((const void *)(base + 60), 1, destination) == destination);
    CHECK(jnz((const void *)(base + 16), 8, destination) == NULL);

    entry(0, 64, 0); leave(base);
    CHECK(jnz((const void *)(base + 60), 4, destination) == NULL);
    entry(0, 2, 0); leave(base); /* Exact-base lifetime replacement, no free. */
    CHECK(jnz((const void *)(base + 60), 1, destination) == destination);
    CHECK(jnz((const void *)(base + 1), 1, destination) == NULL);
    entry(0, 0, 0); leave(base);
    CHECK(jnz((const void *)base, 1, destination) == destination);
    CHECK(jnz((const void *)base, 0, NULL) == NULL);
    return 0;
}
''')
    executable = tmp_path / "cwe805-direct-cache"
    command = ["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
               "-Wno-unused-function", "-Wno-unused-parameter",
               "-Wno-missing-field-initializers", "-Wno-implicit-fallthrough",
               "-DBRPATCH_CWE805", "-DBRPATCH_ALLOC_MALLOC", "-DBRPATCH_CWE805_PLT",
               "-Iutils/e9patch/examples", "-Itests", plan_include,
               str(source), "-o", str(executable)]
    compiled = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=15)
    assert compiled.returncode == 0, compiled.stderr
    result = subprocess.run([str(executable)], capture_output=True, timeout=5)
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)


@pytest.mark.parametrize("with_observations", [False, True], ids=["empty-plan", "observations"])
def test_plt_realloc_lifetime_boundaries(tmp_path, with_observations):
    executable = tmp_path / "cwe805-lifetimes"
    if with_observations:
        plan_include = "-Itests/fixtures/brobs"
    else:
        _write_empty_observation_plan(tmp_path)
        plan_include = f"-I{tmp_path}"
    command = ["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
               "-Wno-unused-function", "-Wno-unused-parameter",
               "-Wno-missing-field-initializers", "-Wno-implicit-fallthrough",
               "-DBRPATCH_CWE805", "-DBRPATCH_ALLOC_MALLOC", "-DBRPATCH_CWE805_PLT",
               "-Iutils/e9patch/examples", plan_include,
               "tests/test_cwe805_plt_lifetimes.c", "-o", str(executable)]
    compiled = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=15)
    assert compiled.returncode == 0, compiled.stderr
    result = subprocess.run([str(executable)], capture_output=True, timeout=5)
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)


def test_parse_e9patch_config_extracts_trap_addrs(tmp_path):
    """Real E9 trap tables expose exact trapped instruction PCs."""
    import struct
    artifact = tmp_path / "trapped.brpatched"
    header = bytearray(binradar_setup.E9_CONFIG_STRUCT.size)
    traps = struct.pack("<qqqq", 0x450a8f, 0x7f3045be, 0x451234, 0x7f304600)
    traps_off = len(header)
    binradar_setup.E9_CONFIG_STRUCT.pack_into(
        header, 0,
        binradar_setup.E9_CONFIG_MAGIC, b"1.0.1\x00" + b"\x00" * 10,
        0, 0x1000, 0x70000000, 0x401000, 0, 0,
        0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0,
        2, traps_off, 0,
    )
    artifact.write_bytes(bytes(header) + traps)
    cfg = binradar_setup.parse_e9patch_config(artifact)
    assert cfg["num_traps"] == 2
    assert cfg["trap_addrs"] == (0x450a8f, 0x451234)


def test_cwe805_b0_pruning_drops_only_optional_indirect_returns(tmp_path, monkeypatch):
    """Required direct/trace/observation returns are never pruned on B0 retry."""
    import json
    from binradar import observation_plan

    fake_orig = tmp_path / "prog.orig"
    fake_orig.write_bytes(b"ELF")
    orig_sha = observation_plan._sha256(fake_orig)
    plan = {
        "schema_version": 1,
        "analysis_status": "ok",
        "artifact_orig_sha256": orig_sha,
        "patch_location": "0x402000",
        "slots": [{
            "id": 0, "kind": "heap_meta", "width": 8, "signed": False,
            "root": {"kind": "reg", "reg": "rdi"}, "meta_op": "obj_size",
            "allocator_ret_pcs": ["0x401405"],
        }],
    }
    (tmp_path / "observation-plan.json").write_text(json.dumps(plan), encoding="utf-8")

    def fake_routes(original, *, required_returns=None, max_calls=4096):
        del original, max_calls
        allocators = [(0x401010, 0)]
        calls = [
            (0x401200, 0x401205, 0),   # direct malloc (required)
            (0x401300, 0x401305, -1),  # PoC trace indirect return (required)
            (0x401400, 0x401405, -1),  # observation-plan indirect return (required)
            (0x401500, 0x401505, -1),  # optional indirect return #1
            (0x401600, 0x401605, -1),  # optional indirect return #2
        ]
        if required_returns is not None:
            calls = [c for c in calls if c[2] >= 0 or c[1] in required_returns]
        return allocators, calls

    monkeypatch.setattr(observation_plan, "_allocator_routes", fake_routes)
    trace = binradar_setup.AllocatorTrace("malloc", [(0, "401300")], ["401305"])

    optional = observation_plan.cwe805_optional_indirect_returns(tmp_path, fake_orig, trace)
    assert optional == frozenset({0x401505, 0x401605})

    # Even if required returns are passed in exclude_optional_returns, only optional ones drop.
    spec, use_plt = observation_plan.cwe805_instrumentation(
        tmp_path, fake_orig, trace, "0x402000", "if dest(state)@brpatch goto", "brpatch",
        exclude_optional_returns={0x401205, 0x401305, 0x401405, 0x401505},
    )
    assert use_plt is True
    hooked_rets = {entry[0] for entry in spec.entries if "cwe805_alloc_leave" in entry[1]}
    assert hooked_rets == {"0x401205", "0x401305", "0x401405", "0x401605"}

    # _build_e9_and_extract_metadata retries when all traps are optional, and fails on required traps.
    meta_ok = binradar_setup.E9RuntimeMetadata((), ())
    monkeypatch.setattr(binradar_setup, "_prepare_e9_backend_command", lambda m, o: ["e9patch"])
    monkeypatch.setattr(binradar_setup.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0))

    attempts = []

    def fake_extract(output, metadata, original, patch_addr, *, require_qemu_compatible=False):
        del output, metadata, original, patch_addr
        assert require_qemu_compatible is True
        attempts.append(1)
        if len(attempts) == 1:
            raise binradar_setup.QEMUIncompatibleE9ArtifactError(
                "B0 trap", num_traps=1, trap_addrs=(0x401505,))
        return meta_ok

    monkeypatch.setattr(binradar_setup, "extract_e9_runtime_metadata", fake_extract)
    initial_spec, _ = observation_plan.cwe805_instrumentation(
        tmp_path, fake_orig, trace, "0x402000", "if dest(state)@brpatch goto", "brpatch")
    got = binradar_setup._build_e9_and_extract_metadata(
        tmp_path, fake_orig, tmp_path / "p.json", tmp_path / "p.bin",
        "0x402000", initial_spec, allocator=trace, use_plt=True,
        patch_action="if dest(state)@brpatch goto", plugin_name="brpatch",
        raise_on_cmd_fail=True)
    assert got == meta_ok and len(attempts) == 2

    # Required trap (0x401305 = PoC return) must NOT be pruned and must raise ValueError.
    def fake_extract_required(*a, **kw):
        raise binradar_setup.QEMUIncompatibleE9ArtifactError(
            "B0 required trap", num_traps=1, trap_addrs=(0x401305,))

    monkeypatch.setattr(binradar_setup, "extract_e9_runtime_metadata", fake_extract_required)
    try:
        binradar_setup._build_e9_and_extract_metadata(
            tmp_path, fake_orig, tmp_path / "p.json", tmp_path / "p.bin",
            "0x402000", initial_spec, allocator=trace, use_plt=True,
            patch_action="if dest(state)@brpatch goto", plugin_name="brpatch",
            raise_on_cmd_fail=True)
    except ValueError as err:
        assert "B0 required trap" in str(err)
    else:
        raise AssertionError("required B0 trap must fail instead of being pruned")


def _real_multipoint_workdir():
    """The libxml2 CVE-2016-1839 workdir-013 artifacts (gitignored)."""
    return ROOT / "benchmarks" / "loftix" / "libxml2" / "CVE-2016-1839" \
        / "workdir-013"


def test_extract_relocated_call_jumps_multipoint_real():
    """Every instrumented original call maps to one relocation record.

    Uses the stored libxml2 CVE-2016-1839 workdir-013 artifacts (latest
    taosc output): 13 realloc call sites + the patch site 0x4d60a5.  The
    set_base hook site (0x486b55, not a call) must not produce a record.
    """
    wd = _real_multipoint_workdir()
    if not (wd / "xmllint.brpatched").exists():
        import pytest
        pytest.skip("workdir-013 artifacts not present")
    jumps = binradar_setup.extract_relocated_call_jumps(
        wd / "xmllint.brpatched", wd / "xmllint.brpatched.json",
        wd / "xmllint.orig", 0x4d60a5)
    sites = {site for _, site, _ in jumps}
    assert 0x4d60a5 in sites  # the requested patch site
    assert 0x486b4f in sites  # first realloc call (set_size hook)
    assert 0x487287 in sites  # later realloc call (mark hook)
    assert 0x486b55 not in sites  # set_base site is not a call
    assert len(sites) == 14  # 13 realloc calls + patch site
    for _, site, ret in jumps:
        assert ret == site + 5 or ret == site + 6  # call length
    # Every record is unique.
    assert len(jumps) == len(set(jumps))


def test_extract_relocated_call_jumps_requires_patch_site():
    """A patch address that resolves to no site fails setup."""
    wd = _real_multipoint_workdir()
    if not (wd / "xmllint.brpatched").exists():
        import pytest
        pytest.skip("workdir-013 artifacts not present")
    try:
        binradar_setup.extract_relocated_call_jumps(
            wd / "xmllint.brpatched", wd / "xmllint.brpatched.json",
            wd / "xmllint.orig", 0x123456)
    except ValueError as e:
        assert "resolves to 0 instrumented site(s)" in str(e)
    else:
        raise AssertionError("missing patch site must fail")


























def _main():
    import sys
    failed = 0
    for name in sorted(globals()):
        if name.startswith("test_") and callable(globals()[name]):
            try:
                globals()[name]()
                print(f"PASS {name}")
            except Exception:
                failed += 1
                print(f"FAIL {name}")
                import traceback
                traceback.print_exc()
    if failed:
        print(f"{failed} test(s) failed")
        sys.exit(1)
    print("all tests passed")


if __name__ == "__main__":
    _main()
