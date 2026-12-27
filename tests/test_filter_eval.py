#!/usr/bin/env python3
"""Unit tests for Taosc predicate parsing, evaluation, and filter mapping."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
from binradar import binradar_taosc_predicates

eval_patch_str = binradar_taosc_predicates.eval_patch_str
predicate_to_patch_str = binradar_taosc_predicates.predicate_to_patch_str
predicate_to_branch_patch_str = \
    binradar_taosc_predicates.predicate_to_branch_patch_str
load_predicates = binradar_taosc_predicates.load_predicates
load_filter_passed_ids = binradar_taosc_predicates.load_filter_passed_ids
write_filter = binradar_taosc_predicates.write_filter
PredicateTrap = binradar_taosc_predicates.PredicateTrap
INT64_MIN = binradar_taosc_predicates.INT64_MIN
INT64_MAX = (1 << 63) - 1

ZERO_ENV = [0] * 16


def test_c_evaluator():
    from tempfile import TemporaryDirectory

    with TemporaryDirectory() as tmp:
        executable = Path(tmp) / "test_brpatch_eval"
        (Path(tmp) / "brobs_plan.inc").write_text(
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
        subprocess.run([
            "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-missing-field-initializers", "-Wno-unused-parameter",
            "-Wno-unused-function", "-Wno-implicit-fallthrough",
            f"-I{ROOT / 'utils' / 'e9patch' / 'examples'}",
            f"-I{tmp}",
            str(ROOT / "tests" / "test_brpatch_eval.c"),
            "-o", str(executable),
        ], check=True)
        subprocess.run([str(executable)], check=True)


def test_positive_constant():
    assert eval_patch_str("p0", ZERO_ENV) == 0
    assert eval_patch_str("p1", ZERO_ENV) == 1
    assert eval_patch_str("p9223372036854775807", ZERO_ENV) == INT64_MAX


def test_negative_constant():
    assert eval_patch_str("n5", ZERO_ENV) == -5
    # n9223372036854775808 encodes INT64_MIN (emit_patch of min64).
    assert eval_patch_str("n9223372036854775808", ZERO_ENV) == INT64_MIN


def test_not_equal():
    assert eval_patch_str("!p0p0", ZERO_ENV) == 0  # 0 != 0
    assert eval_patch_str("!p1p0", ZERO_ENV) == 1  # 1 != 0
    assert eval_patch_str("!p1p1", ZERO_ENV) == 0  # 1 != 1


def test_relational():
    assert eval_patch_str("=p1p1", ZERO_ENV) == 1
    assert eval_patch_str(">p1p0", ZERO_ENV) == 1
    assert eval_patch_str(">=p1p1", ZERO_ENV) == 1
    assert eval_patch_str("<p0p1", ZERO_ENV) == 1
    assert eval_patch_str("<=p1p0", ZERO_ENV) == 0
    # (0 / v0) < 0 with v0 = 1: 0 < 0 -> 0 (division is fine, not by zero)
    assert eval_patch_str("</p0v0p0", [1] + [0] * 15) == 0


def test_division_by_zero_traps():
    for s in ("/p1p0", "%p1p0"):
        try:
            eval_patch_str(s, ZERO_ENV)
        except PredicateTrap:
            pass
        else:
            raise AssertionError(f"{s!r} should raise PredicateTrap")


def test_int64_min_div_minus1_traps():
    for s in ("/n9223372036854775808n1", "%n9223372036854775808n1"):
        try:
            eval_patch_str(s, ZERO_ENV)
        except PredicateTrap:
            pass
        else:
            raise AssertionError(f"{s!r} should raise PredicateTrap")


def test_wraparound():
    # INT64_MAX + 1 wraps to INT64_MIN
    assert eval_patch_str("+p9223372036854775807p1", ZERO_ENV) == INT64_MIN
    # INT64_MIN - 1 wraps to INT64_MAX
    assert eval_patch_str("-n9223372036854775808p1", ZERO_ENV) == INT64_MAX
    # INT64_MAX * 2 wraps to -2
    assert eval_patch_str("*p9223372036854775807p2", ZERO_ENV) == -2


def test_shift_semantics():
    # Zig's std.math helpers saturate large counts and reverse direction for
    # negative counts.
    assert eval_patch_str("lp1p64", ZERO_ENV) == 0
    assert eval_patch_str("lp1p1", ZERO_ENV) == 2
    assert eval_patch_str("lp1p65", ZERO_ENV) == 0
    assert eval_patch_str("lp8n1", ZERO_ENV) == 4
    assert eval_patch_str("ln1n64", ZERO_ENV) == -1
    assert eval_patch_str("rp1p64", ZERO_ENV) == 0
    assert eval_patch_str("rn1p64", ZERO_ENV) == -1
    assert eval_patch_str("rp1n1", ZERO_ENV) == 2
    assert eval_patch_str("rn1p1", ZERO_ENV) == -1  # arithmetic shift
    assert eval_patch_str("rn8p1", ZERO_ENV) == -4


def test_bitwise():
    assert eval_patch_str("~p0", ZERO_ENV) == -1
    assert eval_patch_str("~n1", ZERO_ENV) == 0
    assert eval_patch_str("&p7p3", ZERO_ENV) == 3
    assert eval_patch_str("|p4p3", ZERO_ENV) == 7
    assert eval_patch_str("^p7p3", ZERO_ENV) == 4


def test_truncating_division_and_modulo():
    assert eval_patch_str("/n7p3", ZERO_ENV) == -2  # C: -7 / 3 == -2
    assert eval_patch_str("%n7p3", ZERO_ENV) == -1  # C: -7 % 3 == -1
    assert eval_patch_str("%p7n3", ZERO_ENV) == 1   # C: 7 % -3 == 1


def test_variable_lookup():
    env = list(range(16))
    assert eval_patch_str("v0", env) == 0
    assert eval_patch_str("v15", env) == 15
    assert eval_patch_str("+v1v2", env) == 3


def test_predicate_conversion_and_branch_polarity():
    predicate = "max64 + r10 >= ~max1"
    patch_str = ">=+p9223372036854775807v10~p0"
    assert predicate_to_patch_str(predicate) == patch_str
    assert predicate_to_branch_patch_str(predicate) == f"={patch_str}p0"



def test_load_filter_passed_ids():
    from tempfile import TemporaryDirectory

    with TemporaryDirectory() as tmp:
        sbsv = Path(tmp) / "filter.sbsv"

        # Done marker must be skipped, not treated as a parse error.
        sbsv.write_text(
            "[filter] [res] [id 1] [pass false] [new-id -1]\n"
            "[filter] [res] [id 2] [pass true] [new-id 1]\n"
            "[filter] [res] [id 3] [pass true] [new-id 2]\n"
            "[filter] [done] [total 3] [survived 2] [time 0.01]\n")
        assert load_filter_passed_ids(sbsv) == {2: 1, 3: 2}

        # Blank lines are fine.
        sbsv.write_text(
            "\n[filter] [res] [id 7] [pass true] [new-id 1]\n\n")
        assert load_filter_passed_ids(sbsv) == {7: 1}

        # A malformed row fails open (None).
        sbsv.write_text(
            "[filter] [res] [id 1] [pass true] [new-id 1]\n"
            "garbage\n")
        assert load_filter_passed_ids(sbsv) is None

        # An unknown-schema row fails open (None).
        sbsv.write_text(
            "[filter] [res] [id 1] [pass true] [new-id 1]\n"
            "[prefilter] [res] [id 2] [pass true] [new-id 2]\n")
        assert load_filter_passed_ids(sbsv) is None

        # The pre-[res] row format remains invalid.
        sbsv.write_text("[filter] [id 1] [pass true]\n")
        assert load_filter_passed_ids(sbsv) is None

        # A passing row must have a positive new-id.
        sbsv.write_text(
            "[filter] [res] [id 1] [pass true] [new-id -1]\n")
        assert load_filter_passed_ids(sbsv) is None

        # A rejected row must have new-id -1.
        sbsv.write_text(
            "[filter] [res] [id 1] [pass false] [new-id 1]\n")
        assert load_filter_passed_ids(sbsv) is None

        # An all-false file yields no survivors.
        sbsv.write_text(
            "[filter] [res] [id 1] [pass false] [new-id -1]\n")
        assert load_filter_passed_ids(sbsv) == {}


def test_predicate_source_and_runtime_ids():
    from tempfile import TemporaryDirectory

    with TemporaryDirectory() as tmp:
        predicates = Path(tmp) / "predicates"
        predicates.write_text("first\n\nthird\n")
        assert load_predicates(predicates) == [(1, "first"), (3, "third")]

        sbsv = Path(tmp) / "filter.sbsv"
        write_filter(sbsv, [(1, False, "", "first"), (3, True, "", "third"),
                               (8, True, "", "eighth")], 0.0)
        assert "[filter] [res] [id 1] [pass false] [new-id -1]" \
            in sbsv.read_text()
        assert "[filter] [res] [id 3] [pass true] [new-id 1]" \
            in sbsv.read_text()
        assert "[filter] [res] [id 8] [pass true] [new-id 2]" \
            in sbsv.read_text()
        assert load_filter_passed_ids(sbsv) == {3: 1, 8: 2}


def test_logical_truth_precedence_and_parenthesized_scalars():
    examples = {
        "7 && -2": 1, "0 || -9": 1, "0 && 9": 0,
        "1 || 0 && 0": 1, "(1 || 0) && 0": 0,
        "(rax && rbx) + 2": 2, "2 | 0 && 4": 1,
        "2 & 1 || 3": 1, "1 == 1 && 2 < 3": 1,
    }
    for source, expected in examples.items():
        assert eval_patch_str(predicate_to_patch_str(source), ZERO_ENV) == expected
        assert eval_patch_str(predicate_to_branch_patch_str(source), ZERO_ENV) == int(expected == 0)


def test_logical_short_circuit_and_sticky_visited_traps():
    import pytest
    for source, result in (("0 && 1 / 0", 0), ("9 || 1 % 0", 1),
                           ("0 && min64 / -1", 0)):
        assert eval_patch_str(predicate_to_patch_str(source), ZERO_ENV) == result
    for source in ("1 && 1 / 0", "0 || 1 % 0", "(1 / 0) || 1",
                   "0 & (1 / 0)", "1 | (1 / 0)"):
        with pytest.raises(PredicateTrap):
            eval_patch_str(predicate_to_patch_str(source), ZERO_ENV)


def test_logical_cached_branches_and_lazy_register_load():
    api = binradar_taosc_predicates

    class UnreadRegisters:
        def __getitem__(self, index):
            raise AssertionError("short-circuited register must not be loaded")

    assert eval_patch_str("Op1v15", UnreadRegisters()) == 1
    assert eval_patch_str("Ap0v15", UnreadRegisters()) == 0
    snapshot = api.CachedSnapshot(1, 0, tuple(ZERO_ENV))
    assert api.evaluate_cached_branch("O/p1p0p1", snapshot) == 2
    assert api.evaluate_cached_branch("Op1/p1p0", snapshot) == 1
    assert api.evaluate_cached_branch("Ap0/p1p0", snapshot) == 0


def test_strict_descriptor_validation_in_skipped_operands():
    import pytest
    parse = binradar_taosc_predicates.parse_predicate_descriptor
    for descriptor in ("", "p", "n", "v", "v16", "Op1v16", "Ap0?", "p1p0",
                       "p18446744073709551616", "c3c1p0", "c3Ac1p0p0",
                       "c1s64i65536", "c2s64i0q1", "c2p16q1", "c2p0q3",
                       "c4s64i0q1", "c4p0q0", "c4o0", "c4u0q1", "c3c4p0q1",
                       "c5o0", "c5o0Gu", "c5o0Gs8i0", "c5p0Go0", "c5o0+o0",
                       "c5o0Go64", "c5o64Gu0", "c5o0Gp16", "c5o0Gu0q1",
                       "c3OV0c5o0Gu18446744073709551616", "c3I", "c3I64", "c3OV0I64",
                       "I0", "Op1I0"):
        with pytest.raises(ValueError):
            parse(descriptor)
    assert parse("c1s64i65535")
    assert parse("c3Oc1p0c2s32i65535q8")


def test_depth_and_byte_limits_and_wrapped_source_literals():
    import pytest
    parse = binradar_taosc_predicates.parse_predicate_descriptor
    # Python source generation formerly hit its parentheses limit here.
    assert eval_patch_str("~" * 255 + "p0", ZERO_ENV) == -1
    assert eval_patch_str("A" * 255 + "p1" + "p1" * 255, ZERO_ENV) == 1
    with pytest.raises(ValueError):
        parse("~" * 256 + "p0")
    assert predicate_to_patch_str("(" * 256 + "1" + ")" * 256) == "p1"
    with pytest.raises(ValueError):
        predicate_to_patch_str("(" * 257 + "1" + ")" * 257)
    with pytest.raises(ValueError):
        predicate_to_patch_str("1+" * 256 + "1")
    with pytest.raises(ValueError):
        predicate_to_branch_patch_str("~" * 255 + "0")
    assert predicate_to_patch_str("1" + " " * 4095) == "p1"
    with pytest.raises(ValueError):
        predicate_to_patch_str("1" + " " * 4096)
    assert predicate_to_patch_str(str(1 << 64)) == "p0"
    assert predicate_to_patch_str(str((1 << 64) - 1)) == "n1"
    assert eval_patch_str("p18446744073709551615", ZERO_ENV) == -1
    leaves = ["p" + "0" * 14] * 256
    while len(leaves) > 1:
        leaves = ["O" + left + right for left, right in zip(leaves[::2], leaves[1::2])]
    assert len(leaves[0]) == 4095
    assert parse(leaves[0]) == leaves[0]
    assert eval_patch_str("p" + "0" * 4094, ZERO_ENV) == 0
    with pytest.raises(ValueError):
        parse(leaves[0] + "0")


def test_observation_source_and_guarded_trap_vectors():
    import pytest
    api = binradar_taosc_predicates
    assert predicate_to_patch_str("valid(o0) && o0 > 5") == "AV0>o0p5"
    assert predicate_to_patch_str("o1 + rax") == "+o1v0"
    states = [api.CachedSnapshot(0, 0, tuple(ZERO_ENV), observation_values=(value,),
                               observation_status=(status,), observation_plan_crc32=19)
              for value, status in ((9, 0), (0, 1), (0, 2), (0, 3), (0, 4), (2, 0))]
    assert api.evaluate_cached_predicate(">o0p5", states) == [1, 2, 2, 2, 2, 0]
    assert api.evaluate_cached_predicate("AV0>o0p5", states) == [1, 0, 0, 0, 0, 0]
    assert api.evaluate_cached_predicate("OV0>o0p5", states) == [1, 2, 2, 2, 2, 1]
    assert api.cached_predicate_matches("AV0>o0p5", states, [1, 0, 0, 0, 0, 0])
    assert api.eval_patch_str("o0", ZERO_ENV, [(1 << 64) - 1], [0]) == -1
    with pytest.raises(ValueError, match="bound plan"):
        api.eval_patch_str("Ap0o1", ZERO_ENV, [1], [0])
    with pytest.raises(ValueError, match="out of range"):
        predicate_to_patch_str("valid(o64)")


def test_cached_matching_skips_only_the_proven_prefix_and_stops_at_divergence():
    import pytest
    api = binradar_taosc_predicates
    for descriptor, clamps in [('>o0p5', ()), ('c5o0Gp0', ((0, 0),))]:
        predicate = api.parse_predicate_descriptor(descriptor)
        states = [api.CachedSnapshot(0, 0, tuple(ZERO_ENV), clamps,
                                     observation_values=(9,), observation_status=(code,))
                  for code in (0, 1, 0)]
        expected = api.evaluate_cached_predicate(predicate, states)
        assert expected[1] == 2
        expected[0] ^= 1
        assert not api.cached_predicate_matches(predicate, states, expected)
        assert api.cached_predicate_matches(predicate, states, expected, start_index=1)
        assert api.cached_predicate_matches(predicate, states, expected, start_index=3)
        states[-1] = api.CachedSnapshot(0, 0, tuple(ZERO_ENV), clamps)
        expected[1] = 0
        assert not api.cached_predicate_matches(predicate, states, expected, start_index=1)
        with pytest.raises(ValueError, match='bound plan'):
            api.cached_predicate_matches(predicate, states, expected, start_index=2)


def test_observation_cwe_same_clamp_and_guarded_trap():
    api = binradar_taosc_predicates
    parse = api.parse_predicate_descriptor
    registers = tuple(ZERO_ENV)
    clamps = ((100, 120), (200, 220))
    # Each atom matches a different clamp; conjunction must not merge them.
    state = api.CachedSnapshot(0, 0, registers, clamps,
                               observation_values=(110, 210), observation_status=(0, 0))
    predicate = parse("c3Ac1o0c1o1")
    assert api.evaluate_cached_branch(predicate, state) == 1
    assert api.predicate_descriptor(predicate) == "c3Ac1o0c1o1"
    unavailable = api.CachedSnapshot(0, 0, registers, clamps,
                                     observation_values=(0,), observation_status=(3,))
    assert api.evaluate_cached_branch(parse("c1o0"), unavailable) == 2
    assert api.evaluate_cached_branch(parse("c3AV0c1o0"), unavailable) == 1
    assert api.evaluate_cached_branch(parse("c3OV0c1o0"), unavailable) == 2
    guarded = api.parse_CWE805_predicate("!valid(o0) || (o0 >= 724)")
    states = [api.CachedSnapshot(0, 0, registers, ((0, 0),),
                                 observation_values=(value,), observation_status=(status,))
              for value, status in ((723, 0), (724, 0), (0, 1), (0, 2), (0, 3), (0, 4))]
    assert api.evaluate_cached_predicate(guarded, states) == [1, 0, 0, 0, 0, 0]
    assert api.evaluate_cached_predicate(parse("c3I0"), states) == [1, 1, 0, 0, 0, 0]
    assert api.predicate_descriptor(api.parse_CWE805_predicate(
        "valid(o0) && (o0 >= i->begin && o0 < i->end)")) == "c3AV0c1o0"
    assert api.predicate_descriptor(api.parse_CWE805_predicate(
        "4 * o0 < i->end - i->begin")) == "c2o0q4"


def test_brch_v3_integrity_and_bound_plan_vectors():
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as directory:
        _check_brch_v3_integrity_and_bound_plan_vectors(Path(directory))


def _check_brch_v3_integrity_and_bound_plan_vectors(tmp_path):
    import struct
    import pytest
    api = binradar_taosc_predicates
    def capture(*, version=3, count=2, crc=19, flags=8, status=b"\x00\x03", padding=bytes(6), values=(9, 0)):
        return (api.CACHED_SNAPSHOT_HEADER.pack(api.CACHED_SNAPSHOT_MAGIC, version, 0, 0, 0, flags, count, crc)
                + api.CACHED_SNAPSHOT_REGS.pack(*ZERO_ENV) + status + padding
                + struct.pack("<" + "Q" * len(values), *values))
    raw = capture()
    states, error = api.parse_cached_snapshots(raw, expected_observation_count=2, expected_observation_plan_crc32=19)
    assert error is None and len(states) == 1
    assert states[0].observation_values == (9, 0)
    assert states[0].observation_status == (0, 3)
    assert states[0].observation_plan_crc32 == 19
    assert api.evaluate_cached_predicate("AV1=o1p0", states) == [0]
    for malformed in (capture(version=2), capture(count=65), capture(flags=0),
                      capture(status=b"\x00\x05"), capture(padding=b"\x01" + bytes(5)),
                      capture(values=(9, 1)), raw[:-1], raw + capture(crc=20)):
        rejected, error = api.parse_cached_snapshots(malformed)
        assert rejected == [] and error is not None
    for count, crc in ((1, 19), (2, 20)):
        assert api.parse_cached_snapshots(raw, expected_observation_count=count,
            expected_observation_plan_crc32=crc)[1] is not None
    binding = {"schema_version": 1, "count": 2, "plan_sha256": "a" * 64, "plan_crc32": 19}
    manifest = tmp_path / "brpatches.sbsv"
    record = api.PredicateRecord(1, 1, "guard", "AV0>o0p5")
    api.write_runtime_predicates(manifest, api.PredicateFamily.GENERIC_ERM, [record], binding)
    assert api.load_runtime_observation(manifest) == binding
    assert api.load_runtime_predicates(manifest)[1] == {1: record.parsed}
    valid = manifest.read_bytes()
    manifest.write_bytes(valid.replace(b"[descriptor AV0>o0p5]", b"[descriptor Ap0o2]"))
    with pytest.raises(ValueError, match="bound plan"):
        api.load_runtime_predicates(manifest)
    for version in (b"[version 1]", b"[version 2]"):
        manifest.write_bytes(valid.replace(b"[version 3]", version))
        with pytest.raises(ValueError, match="unsupported"):
            api.load_runtime_predicates(manifest)
    empty = (api.CACHED_SNAPSHOT_HEADER.pack(api.CACHED_SNAPSHOT_MAGIC, 3, 0, 0, 0, 0, 0, 0)
             + api.CACHED_SNAPSHOT_REGS.pack(*ZERO_ENV))
    assert api.parse_cached_snapshots(empty)[1] is None
    assert api.parse_cached_snapshots(b"", expected_observation_count=2,
        expected_observation_plan_crc32=19) == ([], None)


def _main():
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
