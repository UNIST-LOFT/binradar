/* Standalone C fixture; no guest memory is read at synthetic addresses. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Keep exhaustive range checks and intentional capacity pressure small. The
 * production header retains its own default when included by the plugin. */
#ifndef GPE_LIFETIME_CAPACITY
#define GPE_LIFETIME_CAPACITY 257u
#endif
#include "../resources/patches/br-lifetime.h"

#define CHECK(condition) do { if (!(condition)) { \
	fprintf(stderr, "lifetime check failed at line %d: %s\n", \
	        __LINE__, #condition); return 1; \
} } while (0)

/* Simulate a fresh plugin instance between independent cases. There is
 * deliberately no production reset API: loss is sticky for an execution. */
static void fresh_instance(void)
{
	gpe_lifetime_root = 0;
	gpe_lifetime_used = 0;
	gpe_lifetime_free = 0;
	gpe_lifetime_unavailable = 0;
}

#define WINDOW 257u
static uint8_t bytes[WINDOW];
static uint64_t window_base;
static uint64_t random_state = UINT64_C(0xb6387f412ce90a5d);

static uint64_t next_random(void)
{
	random_state ^= random_state << 13;
	random_state ^= random_state >> 7;
	random_state ^= random_state << 17;
	return random_state;
}

/* Independent dense byte oracle. It does not use endpoint addition, tree
 * ordering, range merging or a containing-object lookup. */
static int byte_query(uint64_t base, uint64_t length)
{
	if (!length) return 0;
	if (length - 1 > UINT64_MAX - base) return 2;
	for (unsigned i = 0; i < WINDOW; ++i) {
		uint64_t address = window_base + i;
		if (bytes[i] && address >= base && address - base < length)
			return 1;
	}
	return 0;
}

static int check_bytes(uint64_t base, uint64_t length)
{
	CHECK(gpe_query_freed(base, length) == byte_query(base, length));
	return 0;
}

static int change_bytes(unsigned offset, unsigned length, int freed)
{
	CHECK(offset <= WINDOW && length <= WINDOW - offset);
	for (unsigned i = offset; i < offset + length; ++i)
		bytes[i] = freed;
	CHECK((freed ? gpe_mark_freed(window_base + offset, length)
	             : gpe_clear_freed(window_base + offset, length)) == 0);
	return 0;
}

static int test_partial_reuse(void)
{
	fresh_instance();
	window_base = 0;
	memset(bytes, 0, sizeof(bytes));
	CHECK(change_bytes(96, 48, 1) == 0);
	CHECK(check_bytes(95, 1) == 0);
	CHECK(check_bytes(95, 2) == 0);
	CHECK(check_bytes(143, 1) == 0);
	CHECK(check_bytes(90, 64) == 0); /* Neither endpoint is marked. */
	CHECK(check_bytes(144, 1) == 0);
	CHECK(check_bytes(108, 0) == 0);
	CHECK(change_bytes(112, 16, 0) == 0);
	CHECK(check_bytes(112, 16) == 0);
	CHECK(check_bytes(111, 2) == 0);
	CHECK(check_bytes(127, 2) == 0);
	CHECK(change_bytes(96, 48, 0) == 0);
	CHECK(check_bytes(0, UINT64_MAX) == 0);

	/* Repeated splits, adjacent merge in both directions, bridging gaps,
	 * nested marks, exact endpoints, trims and clears across many nodes. */
	CHECK(change_bytes(10, 20, 1) == 0);
	CHECK(change_bytes(40, 20, 1) == 0);
	CHECK(change_bytes(30, 10, 1) == 0);
	CHECK(change_bytes(11, 48, 1) == 0);
	CHECK(change_bytes(9, 1, 1) == 0);
	CHECK(change_bytes(60, 1, 1) == 0);
	for (unsigned i = 12; i < 60; i += 3)
		CHECK(change_bytes(i, 1, 0) == 0);
	CHECK(change_bytes(8, 5, 0) == 0);
	CHECK(change_bytes(58, 6, 0) == 0);
	CHECK(change_bytes(15, 38, 0) == 0);
	for (unsigned a = 0; a < 72; ++a)
		for (unsigned n = 0; n < 72; ++n)
			CHECK(check_bytes(a, n) == 0);
	return 0;
}

static int test_byte_oracle(uint64_t anchor)
{
	fresh_instance();
	window_base = anchor;
	memset(bytes, 0, sizeof(bytes));
	for (unsigned step = 0; step < 2048; ++step) {
		unsigned offset = next_random() % WINDOW;
		unsigned length = next_random() % 65;
		if (length > WINDOW - offset) length = WINDOW - offset;
		CHECK(change_bytes(offset, length, next_random() & 1) == 0);
		for (unsigned j = 0; j < 6; ++j) {
			unsigned start = next_random() % WINDOW;
			uint64_t count = next_random() % (WINDOW + 32);
			CHECK(check_bytes(anchor + start, count) == 0);
		}
		if (!(step % 64)) {
			for (unsigned j = 0; j < WINDOW; ++j)
				CHECK(check_bytes(anchor + j, 1) == 0);
			CHECK(check_bytes(0, UINT64_MAX) == 0);
			CHECK(check_bytes(1, UINT64_MAX) == 0);
		}
	}
	CHECK(check_bytes(UINT64_MAX, 0) == 0);
	CHECK(check_bytes(UINT64_MAX, 1) == 0);
	CHECK(check_bytes(UINT64_MAX, 2) == 0);
	/* An overflowing query must not invalidate otherwise healthy history. */
	CHECK(check_bytes(anchor, WINDOW) == 0);
	return 0;
}

/* A second oracle handles spans too large for the dense map. It keeps the
 * unnormalized event history and asks the latest covering event at each
 * possible change point, rather than implementing another interval index. */
struct event {
	uint64_t base, length;
	int freed;
};
static struct event history[128];
static unsigned history_count;

static int history_byte(uint64_t address)
{
	for (unsigned i = history_count; i > 0; --i)
		if (address >= history[i - 1].base
		    && address - history[i - 1].base < history[i - 1].length)
			return history[i - 1].freed;
	return 0;
}

static int history_query(uint64_t base, uint64_t length)
{
	if (!length) return 0;
	if (length - 1 > UINT64_MAX - base) return 2;
	if (history_byte(base)) return 1;
	for (unsigned i = 0; i < history_count; ++i) {
		uint64_t start = history[i].base;
		if (start >= base && start - base < length && history_byte(start))
			return 1;
		/* State may change just after an event's final byte. */
		if (history[i].length <= UINT64_MAX - start) {
			uint64_t after = start + history[i].length;
			if (after >= base && after - base < length && history_byte(after))
				return 1;
		}
	}
	return 0;
}

static int check_history(uint64_t base, uint64_t length)
{
	CHECK(gpe_query_freed(base, length) == history_query(base, length));
	return 0;
}

static int change_history(uint64_t base, uint64_t length, int freed)
{
	CHECK(history_count < sizeof(history) / sizeof(*history));
	CHECK(length && length - 1 <= UINT64_MAX - base);
	history[history_count++] = (struct event){base, length, freed};
	CHECK((freed ? gpe_mark_freed(base, length)
	             : gpe_clear_freed(base, length)) == 0);
	for (unsigned i = 0; i < history_count; ++i) {
		CHECK(check_history(history[i].base, history[i].length) == 0);
		CHECK(check_history(history[i].base, 1) == 0);
		if (history[i].base)
			CHECK(check_history(history[i].base - 1, 2) == 0);
	}
	CHECK(check_history(0, UINT64_MAX) == 0);
	CHECK(check_history(1, UINT64_MAX) == 0);
	CHECK(check_history(UINT64_MAX, 1) == 0);
	return 0;
}

static int test_full_address_space(void)
{
	fresh_instance();
	history_count = 0;
	CHECK(change_history(0, UINT64_MAX, 1) == 0);
	CHECK(change_history(UINT64_MAX, 1, 1) == 0); /* Whole universe. */
	CHECK(change_history(1, UINT64_MAX - 1, 0) == 0); /* Only edge bytes. */
	CHECK(change_history(UINT64_MAX, 1, 0) == 0);
	CHECK(change_history(0, 1, 0) == 0);
	CHECK(change_history(UINT64_C(1) << 63, UINT64_C(1) << 63, 1) == 0);
	CHECK(change_history(0, UINT64_C(1) << 63, 1) == 0);
	CHECK(change_history(0, UINT64_MAX, 0) == 0);
	CHECK(change_history(UINT64_MAX, 1, 0) == 0);
	for (unsigned step = 0; step < 64; ++step) {
		uint64_t base = next_random();
		uint64_t length = (next_random() >> 2) + 1;
		if (length - 1 > UINT64_MAX - base) length = UINT64_MAX - base + 1;
		CHECK(change_history(base, length, next_random() & 1) == 0);
		CHECK(check_history(next_random(), next_random()) == 0);
	}
	return 0;
}

static int check_lost(void)
{
	CHECK(gpe_query_freed(0, 1) == 3);
	CHECK(gpe_query_freed(UINT64_MAX, 1) == 3);
	CHECK(gpe_query_freed(UINT64_MAX, 2) == 2); /* Overflow wins. */
	CHECK(gpe_query_freed(UINT64_MAX, 0) == 0);
	CHECK(gpe_mark_freed(UINT64_MAX, 0) == 0);
	CHECK(gpe_clear_freed(UINT64_MAX, 0) == 0);
	CHECK(gpe_mark_freed(0, 1) == -1);
	CHECK(gpe_clear_freed(0, UINT64_MAX) == -1);
	CHECK(gpe_clear_freed(UINT64_MAX, 1) == -1);
	CHECK(gpe_query_freed(0, 1) == 3);
	gpe_lifetime_lost();
	CHECK(gpe_query_freed(0, 1) == 3);
	return 0;
}

static int test_capacity(void)
{
	fresh_instance();
	/* Ascending insertions, then descending deletions and slot reuse. */
	for (uint64_t i = 0; i < GPE_LIFETIME_CAPACITY; ++i)
		CHECK(gpe_mark_freed(4 * i + 1, 2) == 0);
	for (uint64_t i = 0; i < GPE_LIFETIME_CAPACITY; ++i) {
		CHECK(gpe_query_freed(4 * i, 1) == 0);
		CHECK(gpe_query_freed(4 * i, 2) == 1);
		CHECK(gpe_query_freed(4 * i + 2, 1) == 1);
		CHECK(gpe_query_freed(4 * i + 3, 1) == 0);
		CHECK(gpe_mark_freed(4 * i + 1, 1) == 0); /* Full: no new node. */
	}
	/* Merging at capacity must reuse a removed slot, not report loss. */
	CHECK(gpe_mark_freed(3, 2) == 0);
	CHECK(gpe_mark_freed(UINT64_MAX, 1) == 0);
	CHECK(gpe_clear_freed(UINT64_MAX, 1) == 0);
	CHECK(gpe_clear_freed(3, 2) == 0); /* Split reuses the released slot. */
	for (uint64_t i = GPE_LIFETIME_CAPACITY; i > 0; --i)
		CHECK(gpe_clear_freed(4 * (i - 1) + 1, 2) == 0);
	CHECK(gpe_clear_freed(UINT64_MAX, 1) == 0);
	CHECK(gpe_query_freed(0, UINT64_MAX) == 0);
	for (uint64_t i = GPE_LIFETIME_CAPACITY; i > 0; --i)
		CHECK(gpe_mark_freed(4 * (i - 1) + 1, 2) == 0);
	CHECK(gpe_mark_freed(UINT64_MAX, 1) == -1);
	CHECK(check_lost() == 0);
	return 0;
}

static int test_split_capacity(void)
{
	fresh_instance();
	for (uint64_t i = 0; i < GPE_LIFETIME_CAPACITY; ++i)
		CHECK(gpe_mark_freed(4 * i, 3) == 0);
	/* Shrinking at either edge needs no capacity; restore before testing
	 * the one update that truly requires an additional disjoint range. */
	CHECK(gpe_clear_freed(0, 1) == 0);
	CHECK(gpe_mark_freed(0, 1) == 0);
	CHECK(gpe_clear_freed(2, 1) == 0);
	CHECK(gpe_mark_freed(2, 1) == 0);
	CHECK(gpe_clear_freed(UINT64_MAX, 1) == 0); /* Miss at capacity. */
	CHECK(gpe_clear_freed(1, 1) == -1);
	CHECK(check_lost() == 0);
	return 0;
}

static int test_other_loss(void)
{
	fresh_instance();
	CHECK(gpe_query_freed(UINT64_MAX, 2) == 2);
	CHECK(gpe_query_freed(0, UINT64_MAX) == 0);
	CHECK(gpe_mark_freed(UINT64_MAX, 2) == -1);
	CHECK(check_lost() == 0);
	fresh_instance();
	CHECK(gpe_mark_freed(100, 20) == 0);
	CHECK(gpe_clear_freed(UINT64_MAX - 1, 3) == -1);
	CHECK(check_lost() == 0);
	fresh_instance();
	gpe_lifetime_lost();
	CHECK(check_lost() == 0);
	return 0;
}

int main(void)
{
	CHECK(test_partial_reuse() == 0);
	CHECK(test_byte_oracle(0) == 0);
	CHECK(test_byte_oracle(UINT64_C(0x8123456789abc000)) == 0);
	CHECK(test_byte_oracle(UINT64_MAX - WINDOW + 1) == 0);
	CHECK(test_full_address_space() == 0);
	CHECK(test_capacity() == 0);
	CHECK(test_split_capacity() == 0);
	CHECK(test_other_loss() == 0);
	return 0;
}
