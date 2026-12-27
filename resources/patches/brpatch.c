/*
 * Dynamic patch
 * Copyright (C) 2024-2025  Nguyễn Gia Phong
 *
 * This file is part of taosc.
 *
 * Taosc is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Taosc is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with taosc.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "stdlib.c"
#include "br-observation.h"

#define MAGIC_VALUE_PATCH 123456
// patch_shm size is 8 bytes: patch_shm[0] is patch_id, patch_shm[1] is for index
static const uint32_t *patch_shm = NULL;
static uint32_t env_patch_id = 0;
static int patch_fd = 2;

/* Optional crash-safe shared-memory RLE log for single-execution runs
 * (PATCH_RLE_FD).  Each entry lives in MAP_SHARED memory so sudden guest
 * crashes (SIGSEGV / QASAN abort) preserve exact hit counts without a
 * syscall per hit.  Unset PATCH_RLE_FD or forkserver SHM mode preserves
 * legacy per-hit [patch] text logging on PATCH_FD. */
#define BR_RLE_MAGIC 0x4c525242u /* little-endian "BRRL" */
#define BR_RLE_VERSION 1u
#define BR_RLE_MAX_MAP_BYTES (16u * 1024u * 1024u)

struct br_rle_entry {
	uint32_t patch_id;
	uint32_t v;
	uint32_t branch;
	uint32_t reserved;
	uint64_t count;
};
_Static_assert(sizeof(struct br_rle_entry) == 24,
	"unexpected br_rle_entry layout");

struct br_rle_header {
	uint32_t magic;
	uint32_t version;
	uint32_t entry_count;
	uint32_t capacity;
	uint32_t overflow;
	uint32_t reserved;
	struct br_rle_entry entries[];
};
_Static_assert(sizeof(struct br_rle_header) == 24,
	"unexpected br_rle_header layout");

static struct br_rle_header *patch_rle = NULL;
static uint32_t patch_rle_cap = 0;

/*
 * Get an environment variable and parse as a number.
 * Return 0 on error.
 */
static uint64_t getenvull(const char *name)
{
	const char *const str = getenv(name);
	if (str == NULL)
		return 0ULL;
	errno = 0;
	const uint64_t ull = strtoull(str, NULL, 0);
	if (errno)
		return 0ULL;
	return ull;
}

static uint32_t getenvul(const char *name)
{
	const char *const str = getenv(name);
	if (str == NULL)
		return 0UL;
	errno = 0;
	const uint32_t ull = strtoul(str, NULL, 0);
	if (errno)
		return 0UL;
	return ull;
}

static void attach_patch_rle(void)
{
	if (env_patch_id == MAGIC_VALUE_PATCH)
		return;
	const uint32_t fd = getenvul("PATCH_RLE_FD");
	if (fd <= 2)
		return;
	struct stat st;
	if (fstat((int)fd, &st) < 0)
		return;
	if (st.st_size < (off_t)(sizeof(struct br_rle_header) + sizeof(struct br_rle_entry)))
		return;
	size_t map_size = (size_t)st.st_size;
	if (map_size > BR_RLE_MAX_MAP_BYTES)
		map_size = BR_RLE_MAX_MAP_BYTES;
	const uint32_t cap = (uint32_t)((map_size - sizeof(struct br_rle_header))
	                                / sizeof(struct br_rle_entry));
	if (!cap)
		return;
	void *p = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, (int)fd, 0);
	if (p == MAP_FAILED || (uintptr_t)p > (uintptr_t)-4096)
		return;
	struct br_rle_header *hdr = (struct br_rle_header *)p;
	hdr->version = BR_RLE_VERSION;
	hdr->entry_count = 0;
	hdr->capacity = cap;
	hdr->overflow = 0;
	hdr->reserved = 0;
	__atomic_store_n(&hdr->magic, BR_RLE_MAGIC, __ATOMIC_RELEASE);
	patch_rle = hdr;
	patch_rle_cap = cap;
}

void init(int argc, const char *const *argv, char **envp)
{
	environ = envp;
	brobs_init();
	env_patch_id = getenvul("PATCH_ID");
	uint32_t s = getenvul("PATCH_FD");
	if (s > 2) {
		patch_fd = (int)s;
	}
	if (env_patch_id != MAGIC_VALUE_PATCH) {
		attach_patch_rle();
		return;
	}
	const key_t patch_shm_key = getenvul("BINRADAR_PATCH_SHM_KEY");
	if (patch_shm_key) {
		const int patch_shm_id = shmget(patch_shm_key, 8, 0666);
		if (patch_shm_id >= 0)
			patch_shm = shmat(patch_shm_id, NULL, 0);
	}
}

static int64_t i64_from_bits(uint64_t bits)
{
	int64_t value;
	memcpy(&value, &bits, sizeof(value));
	return value;
}

static int64_t shift_right_arithmetic(int64_t value, uint64_t amount)
{
	if (amount == 0)
		return value;
	uint64_t bits = (uint64_t)value >> amount;
	if (value < 0)
		bits |= ~(uint64_t)0 << (64 - amount);
	return i64_from_bits(bits);
}

/* Match std.math.shl(i64): negative counts shift right, large counts saturate. */
static int64_t shift_left(int64_t value, int64_t amount)
{
	if (amount >= 64)
		return 0;
	if (amount <= -64)
		return value < 0 ? -1 : 0;
	if (amount >= 0)
		return i64_from_bits((uint64_t)value << (uint64_t)amount);
	return shift_right_arithmetic(value, (uint64_t)-amount);
}

/* Match std.math.shr(i64): negative counts shift left, large counts saturate. */
static int64_t shift_right(int64_t value, int64_t amount)
{
	if (amount >= 64)
		return value < 0 ? -1 : 0;
	if (amount <= -64)
		return 0;
	if (amount >= 0)
		return shift_right_arithmetic(value, (uint64_t)amount);
	return i64_from_bits((uint64_t)value << (uint64_t)-amount);
}

static void state_to_env(const struct STATE *state, int64_t env[16])
{
	const int64_t values[] = {
		state->rax, state->rbx, state->rcx, state->rdx,
		state->rsi, state->rdi, state->rsp, state->rbp,
		state->r8, state->r9, state->r10, state->r11,
		state->r12, state->r13, state->r14, state->r15,
	};
	memcpy(env, values, sizeof(values));
}

/* Shared immutable execution ABI, also emitted by binradar_setup.py. */
#define BR_MAX_DESCRIPTOR_BYTES 4095u
#define BR_MAX_EXPR_DEPTH 256u
/* Every node consumes at least one descriptor byte. */
#define BR_MAX_NODES BR_MAX_DESCRIPTOR_BYTES

enum br_predicate_kind { BR_PRED_FALSE, BR_PRED_GENERIC, BR_PRED_CWE805 };
enum br_cell_kind {
	BR_CELL_REGISTER, BR_CELL_STACK8, BR_CELL_STACK16,
	BR_CELL_STACK32, BR_CELL_STACK64, BR_CELL_OBSERVATION, BR_CELL_LITERAL,
};
struct br_node {
	uint8_t op, cell_kind, scale, inclusive;
	uint16_t left, right, cell_index, observation;
	uint8_t comparison;
	uint64_t literal;
};
struct br_predicate {
	enum br_predicate_kind kind;
	const struct br_node *nodes;
	uint16_t count, root;
	uint32_t stack_bytes;
};
struct br_parser {
	const char *cursor;
	struct br_node *nodes;
	uint16_t count, capacity;
	uint32_t stack_bytes;
};

/* Bounds are checked before arithmetic, including skipped operands. */
static int br_number(const char **cursor, uint64_t bound, uint64_t *out)
{
	const char *p = *cursor;
	uint64_t value = 0;
	if (*p < '0' || *p > '9')
		return -1;
	do {
		const unsigned digit = *p++ - '0';
		if (value > bound / 10 || (value == bound / 10 && digit > bound % 10))
			return -1;
		value = value * 10 + digit;
	} while (*p >= '0' && *p <= '9');
	*cursor = p;
	*out = value;
	return 0;
}

static int br_parse_node(struct br_parser *p, unsigned depth, int cwe,
                         uint16_t *index)
{
	if (depth > BR_MAX_EXPR_DEPTH || p->count >= p->capacity)
		return -1;
	struct br_node node = {0};
	char op = *p->cursor;
	if (!op)
		return -1;
	++p->cursor;
	uint64_t value;
	if (op == 'V' || (cwe ? op == 'I' : op == 'o')) {
		if (!BROBS_COUNT || br_number(&p->cursor, BROBS_COUNT ? BROBS_COUNT - 1 : 0, &value) < 0)
			return -1;
		node.op = op;
		node.cell_index = value;
	} else if (cwe && op == 'c') {
		char family = *p->cursor++;
		if (family == '5') {
			/* c5oN OP RHS: RHS is a register, observation or u64 literal. */
			if (*p->cursor++ != 'o' || !BROBS_COUNT ||
			    br_number(&p->cursor, BROBS_COUNT ? BROBS_COUNT - 1 : 0, &value) < 0)
				return -1;
			node.op = 'C';
			node.observation = value;
			node.comparison = *p->cursor++;
			if (!node.comparison || !strchr("=!<L>G", node.comparison))
				return -1;
		} else if (family == '1' || family == '2' || family == '4') {
			node.op = family == '1' ? 'P' : 'S';
			node.inclusive = family == '4';
		} else {
			return -1;
		}
		char cell = *p->cursor;
		if (!cell)
			return -1;
		++p->cursor;
		if (cell == 'p') {
			if (br_number(&p->cursor, 15, &value) < 0)
				return -1;
			node.cell_index = value;
		} else if (cell == 'o') {
			if (!BROBS_COUNT || br_number(&p->cursor, BROBS_COUNT ? BROBS_COUNT - 1 : 0, &value) < 0)
				return -1;
			node.cell_kind = BR_CELL_OBSERVATION;
			node.cell_index = value;
		} else if (cell == 'u' && node.op == 'C') {
			node.cell_kind = BR_CELL_LITERAL;
			if (br_number(&p->cursor, UINT64_MAX, &node.literal) < 0)
				return -1;
		} else if (cell == 's' && node.op != 'C') {
			if (br_number(&p->cursor, 64, &value) < 0 || *p->cursor != 'i')
				return -1;
			++p->cursor;
			unsigned width = value;
			switch (width) {
			case 8: node.cell_kind = BR_CELL_STACK8; break;
			case 16: node.cell_kind = BR_CELL_STACK16; break;
			case 32: node.cell_kind = BR_CELL_STACK32; break;
			case 64: node.cell_kind = BR_CELL_STACK64; break;
			default: return -1;
			}
			if (br_number(&p->cursor, 65535, &value) < 0)
				return -1;
			node.cell_index = value;
			uint32_t extent = (value + 1) * (width / 8);
			if (extent > p->stack_bytes)
				p->stack_bytes = extent;
		} else {
			return -1;
		}
		if (node.op == 'P' && node.cell_kind != BR_CELL_REGISTER
		    && node.cell_kind != BR_CELL_STACK64 && node.cell_kind != BR_CELL_OBSERVATION)
			return -1;
		if (node.op == 'S') {
			if (node.cell_kind == BR_CELL_STACK64 || *p->cursor != 'q')
				return -1;
			++p->cursor;
			if (br_number(&p->cursor, 8, &value) < 0
			    || (value != 1 && value != 2 && value != 4 && value != 8))
				return -1;
			node.scale = value;
		}
	} else if (!cwe && (op == 'p' || op == 'n' || op == 'v')) {
		if (br_number(&p->cursor, op == 'v' ? 15 : UINT64_MAX, &value) < 0)
			return -1;
		node.op = op == 'n' ? 'p' : op;
		if (op == 'v') node.cell_index = value;
		else node.literal = op == 'n' ? 0 - value : value;
	} else {
		if (cwe ? (op != 'A' && op != 'O')
		        : (strchr("~=!><+-*/%&|^lrAO", op) == NULL))
			return -1;
		node.op = op;
		if (!cwe && (op == '>' || op == '<') && *p->cursor == '=') {
			++p->cursor;
			node.op = op == '>' ? 'G' : 'L';
		}
		if (br_parse_node(p, depth + 1, cwe, &node.left) < 0)
			return -1;
		if (op != '~' && br_parse_node(p, depth + 1, cwe, &node.right) < 0)
			return -1;
	}
	if (p->count >= p->capacity)
		return -1;
	*index = p->count;
	p->nodes[p->count++] = node;
	return 0;
}

static int parse_predicate(const char *s, struct br_predicate *out,
                           struct br_node *arena, uint16_t capacity)
{
	*out = (struct br_predicate){0};
	if (s == NULL)
		return -1;
	unsigned length = 0;
	while (length <= BR_MAX_DESCRIPTOR_BYTES && s[length]) ++length;
	if (!length || length > BR_MAX_DESCRIPTOR_BYTES)
		return -1;
	if (strcmp(s, "p0") == 0)
		return 0;
	int cwe = s[0] == 'c';
	const char *cursor = s;
	if (cwe && s[1] == '3') {
		cursor += 2;
		if (*cursor != 'A' && *cursor != 'O' && *cursor != 'V' && *cursor != 'I')
			return -1;
	}
	struct br_parser parser = {
		.cursor = cursor, .nodes = arena, .capacity = capacity,
	};
	uint16_t root;
	if (br_parse_node(&parser, 1, cwe, &root) < 0 || *parser.cursor)
		return -1;
	*out = (struct br_predicate){
		.kind = cwe ? BR_PRED_CWE805 : BR_PRED_GENERIC,
		.nodes = arena, .count = parser.count, .root = root,
		.stack_bytes = parser.stack_bytes,
	};
	return 0;
}

static int64_t br_eval_node(const struct br_predicate *pred, uint16_t index,
                           const int64_t env[16], const struct brobs_capture *observations, int *crashed)
{
	if (*crashed) return 0;
	if (index >= pred->count) { *crashed = 1; return 0; }
	const struct br_node *node = &pred->nodes[index];
	if (node->op == 'p') return i64_from_bits(node->literal);
	if (node->op == 'o' || node->op == 'V') {
		uint64_t value;
		if (brobs_cell(observations, node->cell_index, node->op == 'V', &value)) {
			*crashed = 1;
			return 0;
		}
		return i64_from_bits(value);
	}
	if (node->op == 'v') {
		if (node->cell_index > 15) { *crashed = 1; return 0; }
		return env[node->cell_index];
	}
	int64_t a = br_eval_node(pred, node->left, env, observations, crashed);
	if (*crashed) return 0;
	if (node->op == '~') return ~a;
	if (node->op == 'A' && !a) return 0;
	if (node->op == 'O' && a) return 1;
	int64_t b = br_eval_node(pred, node->right, env, observations, crashed);
	if (*crashed) return 0;
	switch (node->op) {
	case 'A': case 'O': return b != 0;
	case '=': return a == b;
	case '!': return a != b;
	case '>': return a > b;
	case '<': return a < b;
	case 'G': return a >= b;
	case 'L': return a <= b;
	case '+': return i64_from_bits((uint64_t)a + (uint64_t)b);
	case '-': return i64_from_bits((uint64_t)a - (uint64_t)b);
	case '*': return i64_from_bits((uint64_t)a * (uint64_t)b);
	case '/': case '%':
		if (!b || (a == INT64_MIN && b == -1)) {
			*crashed = 1;
			return 0;
		}
		return node->op == '/' ? a / b : a % b;
	case '&': return a & b;
	case '|': return a | b;
	case '^': return a ^ b;
	case 'l': return shift_left(a, b);
	case 'r': return shift_right(a, b);
	default: *crashed = 1; return 0;
	}
}

/*
 * Shared patch selection and logging (used by dest and jnz): ordinary
 * execution reads PATCH_ID; PATCH_ID=123456 reads patch id and iteration
 * from patch_shm on every call; missing shared memory falls back to id 0.
 */
static uint32_t select_patch_id(uint32_t *v_out)
{
	uint32_t patch_id = env_patch_id;
	uint32_t v = 0;
	if (patch_id == MAGIC_VALUE_PATCH) {
		patch_id = patch_shm ? *patch_shm : 0;
		v = patch_shm ? *(patch_shm + 1) : 0;
	}
	if (v_out != NULL)
		*v_out = v;
	return patch_id;
}

static int write_patch_all(int fd, const char *buf, size_t count)
{
	while (count > 0) {
		const ssize_t n = write(fd, buf, count);
		if (n <= 0)
			return -1;
		buf += n;
		count -= (size_t)n;
	}
	return 0;
}

static int flush_patch_rle(void)
{
	if (patch_rle == NULL)
		return -1;
	const uint32_t count = patch_rle->entry_count;
	if (!count)
		return 0;
	if (patch_fd < 0)
		return -1;
	char out[4096];
	size_t used = 0;
	for (uint32_t i = 0; i < count; ++i) {
		const struct br_rle_entry *e = &patch_rle->entries[i];
		char line[96];
		int n = snprintf(line, sizeof(line),
			"[patch-rle] [id %u] [br %u] [v %u] [n %llu]\n",
			e->patch_id, e->branch, e->v,
			(unsigned long long)e->count);
		if (n <= 0 || (size_t)n >= sizeof(line))
			return -1;
		if (used + (size_t)n > sizeof(out)) {
			if (write_patch_all(patch_fd, out, used) < 0)
				return -1;
			used = 0;
		}
		memcpy(out + used, line, (size_t)n);
		used += (size_t)n;
	}
	if (used > 0 && write_patch_all(patch_fd, out, used) < 0)
		return -1;
	__atomic_store_n(&patch_rle->entry_count, 0, __ATOMIC_RELEASE);
	return 0;
}

static void log_patch(uint32_t patch_id, int branch_taken, uint32_t v)
{
	if (patch_rle != NULL) {
		if (patch_rle->overflow)
			return;
		uint32_t n = patch_rle->entry_count;
		if (n > 0) {
			struct br_rle_entry *last = &patch_rle->entries[n - 1];
			if (last->patch_id == patch_id
			    && last->branch == (uint32_t)branch_taken
			    && last->v == v
			    && last->count < UINT64_MAX) {
				last->count++;
				return;
			}
		}
		if (n >= patch_rle_cap) {
			if (flush_patch_rle() < 0) {
				__atomic_store_n(&patch_rle->overflow, 1, __ATOMIC_RELEASE);
				return;
			}
			n = 0;
		}
		struct br_rle_entry *e = &patch_rle->entries[n];
		e->patch_id = patch_id;
		e->v = v;
		e->branch = (uint32_t)branch_taken;
		e->reserved = 0;
		e->count = 1;
		__atomic_store_n(&patch_rle->entry_count, n + 1, __ATOMIC_RELEASE);
		return;
	}
	if (patch_fd < 0)
		return;
	char buf[64];
	int n = snprintf(buf, sizeof(buf),
		"[patch] [id %u] [br %d] [v %u]\n",
		patch_id, branch_taken, v);
	write(patch_fd, buf, n);
}

/* Call only after logging/capture: zero is Taosc's exit(128) action. */
static const void *repair_action(int branch, const void *destination)
{
	if (branch != 1)
		return NULL;
	if (destination == NULL)
		exit(128);
	return destination;
}

#ifdef BRPATCH_CWE805
#if !defined(BRPATCH_ALLOC_MALLOC) && !defined(BRPATCH_ALLOC_CALLOC) \
		&& !defined(BRPATCH_ALLOC_REALLOC)
#error "BRPATCH_CWE805 requires one of BRPATCH_ALLOC_MALLOC/CALLOC/REALLOC"
#endif

/*
 * CWE-805 allocation tracker (port of utils/taosc/CWE805/common.c): the
 * allocator call chain is instrumented with mark/set_size/set_base hooks
 * before the patch site, so the 256 clamps are history-dependent and cannot
 * be reconstructed from patch-site registers.
 */
static uint64_t trace;

struct clamp {
	uint64_t begin, end;
};

static struct clamp buffers[256];
static uint8_t next;

#ifdef BRPATCH_CWE805_PLT
static uint32_t cwe805_sync_gen;
static uint64_t cwe805_projection_generation;
static uint32_t cwe805_projection_objects[16];
static struct brobs_live_cache cwe805_register_cache[16];
/* Only positive full-access evidence is reusable here: unlike observation
 * lookup, the direct guard accepts any containing live object. Publish copied
 * bounds under brobs_mutex; atomic fields and a sequence protect readers from
 * concurrent publication without touching the mutable object table. */
static struct {
	uint64_t sequence, generation, begin, end;
} cwe805_access_cache;

/* Deterministically project the live PLT-tracked heap table into buffers[256]
 * before ERM predicate evaluation and BRCH v4 capture: first any live object
 * containing a current register pointer, then the most recent live allocations. */
static void cwe805_sync_live_buffers(const struct STATE *state)
{
	brobs_lock();
	int64_t regs[16];
	uint32_t objects[16];
	state_to_env(state, regs);
	int unchanged = cwe805_projection_generation == brobs_heap_generation;
	for (unsigned k = 0; k < 16; ++k) {
		struct brobs_object *object = brobs_live_containing((uint64_t)regs[k],
		                                                   &cwe805_register_cache[k]);
		objects[k] = object ? (uint32_t)(object - brobs_objects) + 1 : 0;
		if (objects[k] != cwe805_projection_objects[k]) unchanged = 0;
	}
	if (unchanged) {
		mutex_unlock(&brobs_mutex);
		return;
	}
	memcpy(cwe805_projection_objects, objects, sizeof(objects));
	cwe805_projection_generation = brobs_heap_generation;
	memset(buffers, 0, sizeof(buffers));
	uint32_t gen = ++cwe805_sync_gen;
	if (gen == 0) {
		for (uint32_t i = 0; i < brobs_object_count; ++i)
			brobs_objects[i].sync_gen = 0;
		gen = ++cwe805_sync_gen;
	}
	unsigned out_n = 0;
	for (unsigned k = 0; k < 16; ++k) {
		if (!objects[k]) continue;
		struct brobs_object *obj = &brobs_objects[objects[k] - 1];
		if (obj->sync_gen != gen) {
			obj->sync_gen = gen;
			buffers[out_n++] = (struct clamp){obj->begin, obj->begin + obj->size};
		}
	}
	const uint32_t head = brobs_recent_head;
	for (unsigned k = 0; k < 256 && out_n < 256; ++k) {
		const uint32_t link = brobs_recent[(head - 1u - k) & 255u];
		if (!link || link > brobs_object_count)
			continue;
		struct brobs_object *obj = &brobs_objects[link - 1];
		if (obj->state == 1 && obj->size > 0 && obj->sync_gen != gen) {
			obj->sync_gen = gen;
			buffers[out_n++] = (struct clamp){obj->begin, obj->begin + obj->size};
		}
	}
	for (uint32_t i = brobs_object_count; i > 0 && out_n < 256; --i) {
		struct brobs_object *obj = &brobs_objects[i - 1];
		if (obj->state == 1 && obj->size > 0 && obj->sync_gen != gen) {
			obj->sync_gen = gen;
			buffers[out_n++] = (struct clamp){obj->begin, obj->begin + obj->size};
		}
	}
	mutex_unlock(&brobs_mutex);
}

static int cwe805_plt_access_in_bounds(uint64_t address, uint64_t access_size)
{
	static struct brobs_live_cache cache;
	const uint64_t sequence = __atomic_load_n(&cwe805_access_cache.sequence,
	                                          __ATOMIC_SEQ_CST);
	if (access_size && !(sequence & 1)) {
		const uint64_t begin = __atomic_load_n(&cwe805_access_cache.begin,
		                                       __ATOMIC_SEQ_CST);
		const uint64_t end = __atomic_load_n(&cwe805_access_cache.end,
		                                     __ATOMIC_SEQ_CST);
		const uint64_t generation = __atomic_load_n(&cwe805_access_cache.generation,
		                                            __ATOMIC_SEQ_CST);
		if (address >= begin && address < end && access_size <= end - address
		    && generation == __atomic_load_n(&brobs_heap_generation, __ATOMIC_SEQ_CST)
		    && sequence == __atomic_load_n(&cwe805_access_cache.sequence,
		                                    __ATOMIC_SEQ_CST))
			return 1;
	}
	int ok = 0;
	const struct brobs_object *object = NULL;
	brobs_lock();
	if (address >= brobs_live_min && address < brobs_live_max) {
		object = brobs_live_containing(address, &cache);
		if (object && access_size <= object->size - (address - object->begin)) {
			ok = 1;
		} else if (object) {
			/* First-containing bounds may be too small while a later
			 * overlapping object still fits the complete access. */
			for (uint32_t i = 0; i < brobs_object_count; ++i) {
				const struct brobs_object *obj = &brobs_objects[i];
				if (obj->state == 1 && address >= obj->begin
				    && address - obj->begin < obj->size
				    && access_size <= obj->size - (address - obj->begin)) {
					object = obj;
					ok = 1;
					break;
				}
			}
		} else if (!access_size) {
			/* Preserve exact zero-size queries; jnz skips empty accesses. */
			const struct brobs_object *exact = brobs_exact(address);
			ok = exact && exact->state == 1;
		}
	}
	if (ok && access_size) {
		__atomic_add_fetch(&cwe805_access_cache.sequence, 1, __ATOMIC_SEQ_CST);
		__atomic_store_n(&cwe805_access_cache.begin, object->begin, __ATOMIC_SEQ_CST);
		__atomic_store_n(&cwe805_access_cache.end, object->begin + object->size,
		                   __ATOMIC_SEQ_CST);
		__atomic_store_n(&cwe805_access_cache.generation, brobs_heap_generation,
		                   __ATOMIC_SEQ_CST);
		__atomic_add_fetch(&cwe805_access_cache.sequence, 1, __ATOMIC_SEQ_CST);
	}
	mutex_unlock(&brobs_mutex);
	return ok;
}
#endif

void mark(uint8_t bit)
{
	const uint64_t mask = 1ULL << bit;
	trace &= ~mask;                        /* unset bit */
	trace |= mask - 1ULL;                  /* set lower bits */
}

void set_base(uint64_t rax)
{
	if (trace == 1) {
		buffers[next].begin = rax;
		buffers[next++].end += rax;
	}
}

#ifdef BRPATCH_ALLOC_MALLOC
void set_size(uint64_t rdi, uint64_t rsi)
{
	(void)rsi;
	if (trace == 1)
		buffers[next].end = rdi;
}
#elif defined(BRPATCH_ALLOC_CALLOC)
void set_size(uint64_t rdi, uint64_t rsi)
{
	if (trace == 1)
		buffers[next].end = rdi * rsi;
}
#elif defined(BRPATCH_ALLOC_REALLOC)
void set_size(uint64_t rdi, uint64_t rsi)
{
	(void)rdi;
	if (trace == 1)
		buffers[next].end = rsi;
}
#endif

static uint64_t read_cell(const struct STATE *state,
                          enum br_cell_kind kind, uint16_t index)
{
	switch (kind) {
	case BR_CELL_REGISTER:
		switch (index) {
		case 0: return (uint64_t)state->rax;
		case 1: return (uint64_t)state->rbx;
		case 2: return (uint64_t)state->rcx;
		case 3: return (uint64_t)state->rdx;
		case 4: return (uint64_t)state->rsi;
		case 5: return (uint64_t)state->rdi;
		case 6: return (uint64_t)state->rsp;
		case 7: return (uint64_t)state->rbp;
		case 8: return (uint64_t)state->r8;
		case 9: return (uint64_t)state->r9;
		case 10: return (uint64_t)state->r10;
		case 11: return (uint64_t)state->r11;
		case 12: return (uint64_t)state->r12;
		case 13: return (uint64_t)state->r13;
		case 14: return (uint64_t)state->r14;
		case 15: return (uint64_t)state->r15;
		}
		return 0;
	case BR_CELL_STACK8:
		return ((const uint8_t *)state->rsp)[index];
	case BR_CELL_STACK16:
		return ((const uint16_t *)state->rsp)[index];
	case BR_CELL_STACK32:
		return ((const uint32_t *)state->rsp)[index];
	case BR_CELL_STACK64:
		return ((const uint64_t *)state->rsp)[index];
	case BR_CELL_LITERAL:
	case BR_CELL_OBSERVATION: return 0; /* Not loaded from guest state. */
	}
	return 0;
}

static int br_compare_observation(const struct STATE *state, const struct br_node *node,
                                  const struct brobs_capture *observations, int *crashed)
{
	uint64_t left, right;
	if (brobs_cell(observations, node->observation, 0, &left))
		goto trap;
	if (node->cell_kind == BR_CELL_OBSERVATION) {
		if (brobs_cell(observations, node->cell_index, 0, &right))
			goto trap;
	} else if (node->cell_kind == BR_CELL_REGISTER && node->cell_index < 16) {
		right = read_cell(state, BR_CELL_REGISTER, node->cell_index);
	} else if (node->cell_kind == BR_CELL_LITERAL) {
		right = node->literal;
	} else {
		goto trap;
	}
	switch (node->comparison) {
	case '=': return left == right;
	case '!': return left != right;
	case '<': return left < right;
	case 'L': return left <= right;
	case '>': return left > right;
	case 'G': return left >= right;
	}
trap:
	*crashed = 1;
	return 0;
}

/* Values are cached only after first visit, and only for this hit. */
static int br_cwe_node(const struct STATE *state, const struct br_predicate *pred,
                       uint16_t index, const struct clamp *clamp,
                       uint64_t *values, uint8_t *visited,
                       const struct brobs_capture *observations, int *crashed)
{
	if (*crashed) return 0;
	if (index >= pred->count) { *crashed = 1; return 0; }
	const struct br_node *node = &pred->nodes[index];
	if (node->op == 'A' || node->op == 'O') {
		int left = br_cwe_node(state, pred, node->left, clamp, values,
		                       visited, observations, crashed);
		if (*crashed) return 0;
		if (node->op == 'A' && !left) return 0;
		if (node->op == 'O' && left) return 1;
		return br_cwe_node(state, pred, node->right, clamp, values,
		                   visited, observations, crashed);
	}
	if (node->op == 'V' || node->op == 'I') {
		uint64_t valid;
		if (brobs_cell(observations, node->cell_index, 1, &valid)) {
			*crashed = 1;
			return 0;
		}
		return node->op == 'V' ? valid != 0 : valid == 0;
	}
	if (node->op == 'C') {
		if (!visited[index]) {
			values[index] = br_compare_observation(state, node, observations, crashed);
			if (*crashed) return 0;
			visited[index] = 1;
		}
		return values[index] != 0;
	}
	if (node->op != 'P' && node->op != 'S') {
		*crashed = 1;
		return 0;
	}
	if (!visited[index]) {
		if (node->cell_kind > BR_CELL_OBSERVATION
		    || (node->cell_kind == BR_CELL_REGISTER && node->cell_index > 15)
		    || (node->op == 'P' && node->cell_kind != BR_CELL_REGISTER
		        && node->cell_kind != BR_CELL_STACK64
		        && node->cell_kind != BR_CELL_OBSERVATION)
		    || (node->op == 'S' && (node->cell_kind == BR_CELL_STACK64
		        || (node->scale != 1 && node->scale != 2
		            && node->scale != 4 && node->scale != 8)))) {
			*crashed = 1;
			return 0;
		}
		uint64_t value;
		if (node->cell_kind == BR_CELL_OBSERVATION) {
			if (brobs_cell(observations, node->cell_index, 0, &value)) {
				*crashed = 1;
				return 0;
			}
		} else {
			value = read_cell(state, node->cell_kind, node->cell_index);
		}
		if (node->op == 'S' && __builtin_mul_overflow(value,
		                                            node->scale, &value)) {
			*crashed = 1;
			return 0;
		}
		values[index] = value;
		visited[index] = 1;
	}
	uint64_t value = values[index];
	if (node->op == 'P')
		return value >= clamp->begin && value < clamp->end;
	if (node->inclusive)
		return clamp->begin < clamp->end && value <= clamp->end - clamp->begin;
	return value < clamp->end - clamp->begin;
}

static int CWE805_branch_taken(const struct STATE *state,
                               const struct br_predicate *pred,
                               const struct brobs_capture *observations)
{
	if (!pred->count || pred->count > BR_MAX_NODES || pred->root >= pred->count)
		return 2;
	/* Actual-node scratch only; never a maximum generic arena per hit. */
	uint64_t values[pred->count];
	uint8_t visited[pred->count];
	memset(visited, 0, sizeof(visited));
	int crashed = 0;
	for (int i = 255; i >= 0; --i) {
		int safe = br_cwe_node(state, pred, pred->root, &buffers[i],
		                       values, visited, observations, &crashed);
		if (crashed) return 2;
		if (safe) return 0;
	}
	return 1;
}

/* E9 supplies the effective address, including signed displacement, index
 * wrapping and RIP-relative addressing. A nonempty access must fit wholly in
 * one half-open clamp. Subtraction avoids overflow at the access end. */
const void *jnz(const void *effective_address, uint64_t access_size,
                const void *dest)
{
	uint32_t v = 0;
	const uint32_t patch_id = select_patch_id(&v);
	int branch_taken = 0;
	if (patch_id == 1 && access_size != 0) {
		const uint64_t address = (uint64_t)(uintptr_t)effective_address;
#ifdef BRPATCH_CWE805_PLT
		branch_taken = cwe805_plt_access_in_bounds(address, access_size) ? 0 : 1;
#else
		branch_taken = 1;
		for (int index = 255; index >= 0; --index) {
			const struct clamp *i = &buffers[index];
			if (address >= i->begin && address < i->end
			    && access_size <= i->end - address) {
				branch_taken = 0;
				break;
			}
		}
#endif
	}
	log_patch(patch_id, branch_taken, v);
	return repair_action(branch_taken, dest);
}
#endif /* BRPATCH_CWE805 */

static int evaluate_predicate(const struct STATE *state,
                              const struct br_predicate *pred,
                              const struct brobs_capture *observations, int *invalid)
{
	if (pred == NULL) { *invalid = 1; return 2; }
	if (pred->kind == BR_PRED_FALSE) return 0;
	if (!pred->nodes || !pred->count || pred->count > BR_MAX_NODES
	    || pred->root >= pred->count) {
		*invalid = 1;
		return 2;
	}
	if (pred->kind == BR_PRED_GENERIC) {
		int64_t env[16];
		state_to_env(state, env);
		int crashed = 0;
		int branch = br_eval_node(pred, pred->root, env, observations, &crashed) != 0;
		return crashed ? 2 : branch;
	}
#ifdef BRPATCH_CWE805
	if (pred->kind == BR_PRED_CWE805)
		return CWE805_branch_taken(state, pred, observations);
#endif
	*invalid = 1;
	return 2;
}

#ifndef BINRADAR_EVAL_ONLY
#include "brpatches.inc"

const void *dest(const struct STATE *state)
{
	uint32_t v = 0;
	const uint32_t patch_id = select_patch_id(&v);
	int invalid = 0;
	struct br_predicate predicate;
	get_patch_pred(patch_id, &predicate);
	struct brobs_capture captured;
	const struct brobs_capture *observations = NULL;
	/* The static runtime has no snapshot channel. Neutral hits only log. */
	if (predicate.kind != BR_PRED_FALSE) {
		brobs_capture(state, &captured);
		observations = &captured;
#ifdef BRPATCH_CWE805_PLT
		cwe805_sync_live_buffers(state);
#endif
	}
	const int branch_taken = evaluate_predicate(state, &predicate, observations, &invalid);
	log_patch(patch_id, branch_taken, v);
	return repair_action(branch_taken, (const void *)TAOSC_DEST);
}
#endif
