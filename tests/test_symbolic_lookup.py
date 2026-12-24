"""Native range/overflow contracts for the production private shadow lookup."""

from pathlib import Path
import subprocess

import pytest


SYMBOLIC = Path(__file__).resolve().parents[1] / "tracer" / "tcg" / "symbolic"


@pytest.fixture(scope="module")
def shadow_lookup_driver(tmp_path_factory):
    work = tmp_path_factory.mktemp("symbolic-lookup")
    production = (SYMBOLIC / "symbolic.c").read_text(encoding="utf-8")
    signature = "static Expr** get_expr_addr("
    # There is no standalone include seam for this private function. Compile
    # its actual definition and shadow-table declarations, not a test copy of
    # the algorithm. Expr itself comes from the real production header.
    declarations = production[production.index("#define L1_PAGE_BITS"):
                              production.index(signature)]
    start = production.rindex("\n" + signature) + 1
    lookup = production[start:production.index("\n}\n", start) + 3]
    source = work / "lookup.c"
    source.write_text(r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "symbolic-struct.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static struct {
    void *pointer;
    size_t size;
    void *snapshot;
} blocks[32];
static size_t block_count;

static void *lookup_malloc0(size_t size)
{
    CHECK(block_count < sizeof(blocks) / sizeof(*blocks));
    void *pointer = calloc(1, size);
    CHECK(pointer);
    blocks[block_count].pointer = pointer;
    blocks[block_count++].size = size;
    return pointer;
}
#define g_malloc0 lookup_malloc0
''' + declarations + lookup + r'''

static l1_page_t root_snapshot;
static const uintptr_t seed_addresses[] = {
    0, 0xffff, 0x10000, UINT64_C(0xffffffff), (UINT64_C(1) << 48) - 1
};
static Expr seeds[sizeof(seed_addresses) / sizeof(*seed_addresses)];
static Expr **seed_slots[sizeof(seeds) / sizeof(*seeds)];

static void seed_shadow(void)
{
    for (size_t i = 0; i < sizeof(seeds) / sizeof(*seeds); ++i) {
        seeds[i].opkind = IS_SYMBOLIC;
        seed_slots[i] = get_expr_addr(seed_addresses[i], 1, 1, NULL);
        CHECK(seed_slots[i]);
        *seed_slots[i] = &seeds[i];
    }
    root_snapshot = s_memory.table;
    for (size_t i = 0; i < block_count; ++i) {
        blocks[i].snapshot = malloc(blocks[i].size);
        CHECK(blocks[i].snapshot);
        memcpy(blocks[i].snapshot, blocks[i].pointer, blocks[i].size);
    }
}

static void check_seeds(void)
{
    for (size_t i = 0; i < sizeof(seeds) / sizeof(*seeds); ++i)
        CHECK(*seed_slots[i] == &seeds[i]);
}

static void check_unchanged(size_t original_blocks)
{
    CHECK(block_count == original_blocks);
    CHECK(!memcmp(&root_snapshot, &s_memory.table, sizeof(root_snapshot)));
    for (size_t i = 0; i < block_count; ++i)
        CHECK(!memcmp(blocks[i].snapshot, blocks[i].pointer, blocks[i].size));
}

int main(int argc, char **argv)
{
    CHECK(argc == 6);
    uintptr_t address = strtoull(argv[2], NULL, 0);
    size_t size = strtoull(argv[3], NULL, 0);
    uint8_t allocate = strtoul(argv[4], NULL, 0);
    bool with_overflow = strtoul(argv[5], NULL, 0);
    seed_shadow();
    size_t original_blocks = block_count;
    size_t overflow = SIZE_MAX;
    if (!strcmp(argv[1], "excluded")) {
        Expr **result = get_expr_addr(address, size, allocate,
                                      with_overflow ? &overflow : NULL);
        CHECK(!result);
        if (with_overflow) CHECK(overflow == 0);
        check_unchanged(original_blocks);
    } else if (!strcmp(argv[1], "tail")) {
        /* A supported first byte retains its normal leaf/overflow contract;
         * the subsequent lookup is terminal rather than wrapping to zero. */
        Expr **result = get_expr_addr(address, size, allocate, &overflow);
        CHECK(result && *result == &seeds[4] && overflow == 1);
        address += size - overflow;
        result = get_expr_addr(address, overflow, allocate, &overflow);
        CHECK(!result && overflow == 0 && address == SHADOW_ADDRESS_LIMIT);
        check_unchanged(original_blocks);
    } else {
        CHECK(!strcmp(argv[1], "missing"));
        /* Both an entirely missing upper subtree and a missing leaf inside an
         * existing subtree must report a crossing before returning NULL. */
        size_t new_blocks = s_memory.table.entries[address >> 32] ? 1 : 2;
        Expr **result = get_expr_addr(address, size, allocate,
                                      with_overflow ? &overflow : NULL);
        if (with_overflow) CHECK(overflow == (size > 1 ? size - 1 : 0));
        if (allocate) {
            CHECK(result && !*result);
            CHECK(block_count == original_blocks + new_blocks);
            Expr replacement = {.opkind = IS_SYMBOLIC};
            *result = &replacement;
            Expr **again = get_expr_addr(address, 1, 0, NULL);
            CHECK(again && *again == &replacement);
        } else {
            CHECK(!result);
            check_unchanged(original_blocks);
        }
    }
    check_seeds();
    return 0;
}
''', encoding="ascii")
    driver = work / "lookup"
    subprocess.run(["cc", "-std=gnu11", "-O2", "-I", SYMBOLIC, source, "-o", driver],
                   check=True, capture_output=True, timeout=15)
    return driver


@pytest.mark.parametrize("allocate", [False, True], ids=["nonallocating", "allocating"])
@pytest.mark.parametrize("with_overflow", [False, True], ids=["null-overflow", "poisoned-overflow"])
@pytest.mark.parametrize("address,size", [
    pytest.param(1 << 48, 1, id="first-excluded"),
    pytest.param((1 << 48) + 0xffff, 2, id="excluded-leaf-crossing"),
    pytest.param((1 << 48) + 0xffffffff, 2, id="excluded-subtree-crossing"),
    pytest.param((1 << 64) - 1, 1, id="uintptr-max"),
    pytest.param((1 << 64) - 1, 2, id="uintptr-wrap"),
    pytest.param(0xffffffffffff0000, 0x20000, id="wide-wrap"),
    pytest.param(1 << 48, 0, id="first-excluded-empty"),
    pytest.param((1 << 48) + 0xffff, 0, id="excluded-leaf-empty"),
    pytest.param((1 << 48) + 0xffffffff, 0, id="excluded-subtree-empty"),
    pytest.param((1 << 64) - 1, 0, id="uintptr-max-empty"),
    pytest.param(0xffffffffffff0000, 0, id="wide-wrap-empty"),
])
def test_native_shadow_lookup_excluded_addresses(
        shadow_lookup_driver, address, size, allocate, with_overflow):
    result = subprocess.run(
        [shadow_lookup_driver, "excluded", str(address), str(size),
         str(int(allocate)), str(int(with_overflow))],
        capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("allocate", [False, True], ids=["nonallocating", "allocating"])
def test_native_shadow_lookup_stops_at_shadow_end(shadow_lookup_driver, allocate):
    result = subprocess.run(
        [shadow_lookup_driver, "tail", str((1 << 48) - 1), "2", str(int(allocate)), "1"],
        capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("allocate", [False, True], ids=["nonallocating", "allocating"])
@pytest.mark.parametrize("address", [
    pytest.param(0x1234ffff, id="missing-leaf"),
    pytest.param((7 << 32) + 0xffff, id="missing-upper-subtree"),
])
@pytest.mark.parametrize("size,with_overflow", [
    pytest.param(0, False, id="empty-null-overflow"),
    pytest.param(0, True, id="empty-poisoned-overflow"),
    pytest.param(1, False, id="exact-end-null-overflow"),
    pytest.param(1, True, id="exact-end-poisoned-overflow"),
    pytest.param(2, True, id="one-byte-overflow"),
    pytest.param(0x10002, True, id="multiple-leaf-overflow"),
])
def test_native_shadow_lookup_missing_subtree(
        shadow_lookup_driver, address, size, allocate, with_overflow):
    result = subprocess.run(
        [shadow_lookup_driver, "missing", str(address), str(size),
         str(int(allocate)), str(int(with_overflow))],
        capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr
