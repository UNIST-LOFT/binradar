/* General Patch Expression, GPE/1. An independent E9 call plugin.
 *
 * Generate br_general_plan.inc with binradar.general_patch.render_plan and
 * brobs_plan.inc with the observation planner. Build with -DTAOSC_DEST=...
 * and use exactly one of dest(state), dest_mem(state,&mem[0],mem[0].size,
 * mem[0].access), dest_mem2(state,...). Never pass a memory value eagerly.
 *
 * The program is an error condition, NOT a safe predicate. Only result 1
 * takes the edge. Program/collector errors are not expression traps.
 * Like the observation and capture runtimes, one guest thread owns a hit.
 */
#include "stdlib.c"

#ifndef TAOSC_DEST
#error "TAOSC_DEST must be the bound original-image destination (0 = exit 128)"
#endif

struct gpe_operand {
	uint8_t kind, width, index, shift;
	uint64_t value;
};
struct gpe_ref {
	uint8_t op, width;
	uint64_t value;
};
struct gpe_range { struct gpe_ref base, size; };
struct gpe_plan {
	uint64_t signed_observations;
	uint32_t stack_size;
	uint8_t observation_count, operand_count, memory_count, range_count;
	uint8_t heap_mask, denied_mask, freed_mask, projection;
	struct gpe_operand operands[8];
	struct gpe_range ranges[64];
};
_Static_assert(sizeof(struct gpe_operand) == 16 && sizeof(struct gpe_ref) == 16 &&
               offsetof(struct gpe_plan, operands) == 24 &&
               offsetof(struct gpe_plan, ranges) == 152 && sizeof(struct gpe_plan) == 2200,
               "BRGM plan layout");
#include "br_general_plan.inc"

#ifndef GPE_LIFETIME_QASAN
#define GPE_LIFETIME_QASAN 0
#endif
#define GPE_NEEDS_LOCAL_HEAP (GPE_NEEDS_HEAP && (!GPE_LIFETIME_QASAN || GPE_NEEDS_BOUNDS))
_Static_assert(!GPE_LIFETIME_QASAN || GPE_NEEDS_LIFETIME, "QASAN requires lifetime queries");
#define BROBS_STRICT_CHANNEL
#if GPE_NEEDS_PROBE
#define BROBS_REQUIRE_PROBE
#endif
#if GPE_NEEDS_LOCAL_HEAP
#define BRPATCH_CWE805
#ifdef GPE_TRACE_RING
#if GPE_NEEDS_LIFETIME && !GPE_LIFETIME_QASAN
#error "The allocation ring has no free events; use a lifetime provider"
#endif
#else
/* Reuse the PLT frame matcher and live table. The allocator kind for these
 * hooks arrives at each call; no legacy allocator instrumentation is used. */
#define BRPATCH_CWE805_PLT
#define BRPATCH_ALLOC_MALLOC
static int gpe_heap_lost;
#define BROBS_PLT_LOST() (gpe_heap_lost = 1)
#endif
#endif

#ifndef GPE_FREE_ALIGNMENT
#define GPE_FREE_ALIGNMENT 1u
#endif
#ifndef GPE_QUARANTINE_BYTES
#define GPE_QUARANTINE_BYTES 0u
#endif
#if GPE_NEEDS_LIFETIME && !GPE_LIFETIME_QASAN
#include "br-lifetime.h"
_Static_assert(GPE_FREE_ALIGNMENT > 0 && !(GPE_FREE_ALIGNMENT & (GPE_FREE_ALIGNMENT - 1)),
               "freed extent alignment must be a power of two");

/* Only use a rounded profile with an allocator that owns those padding bytes.
 * Retiring the observation table's oldest tombstone never evicts a mark. */
static void gpe_extent(uint64_t address, uint64_t size, int released)
{
	const uint64_t mask = GPE_FREE_ALIGNMENT - 1;
	if ((address & mask) || size > UINT64_MAX - mask) {
		gpe_lifetime_lost();
		return;
	}
	size = (size + mask) & ~mask;
	if (released) gpe_mark_freed(address, size);
	else gpe_clear_freed(address, size);
}
#define BROBS_PLT_RELEASE(p,n) gpe_extent(p, n, 1)
#define BROBS_PLT_ACQUIRE(p,n) gpe_extent(p, n, 0)
#define BROBS_PLT_LIFETIME_LOST() gpe_lifetime_lost()
#endif

/* Share the existing selection, text/RLE logging, action and input providers.
 * No legacy descriptor or predicate table participates in GPE execution. */
#define BINRADAR_EVAL_ONLY
#define init gpe_base_init
#include "brpatch.c"
#undef init
#if !GPE_NEEDS_LOCAL_HEAP
struct clamp { uint64_t begin, end; };
#endif

#if GPE_NEEDS_LIFETIME && !GPE_LIFETIME_QASAN
/* For allocator integrations that know the actual backing extent. These hooks
 * take exact byte ranges (no second alignment adjustment) and no payload. */
void gpe_release(uint64_t base, uint64_t size)
{
	brobs_lock();
	gpe_mark_freed(base, size);
	mutex_unlock(&brobs_mutex);
}

void gpe_replace(uint64_t base, uint64_t size)
{
	brobs_lock();
	gpe_clear_freed(base, size);
	mutex_unlock(&brobs_mutex);
}

void gpe_lost(void)
{
	brobs_lock();
	gpe_lifetime_lost();
	mutex_unlock(&brobs_mutex);
}

#if GPE_QUARANTINE_BYTES > 0
/* At ONE proved free entry use gpe_quarantine(&rdi) INSTEAD of the kind-3
 * hook. Retire logically now, and use this call to free NULL or an old block.
 * No calls back into libc. If one eviction cannot make room, bypass this
 * request. Delayed blocks are process-local and reclaimed at process exit. */
#ifndef GPE_QUARANTINE_SLOTS
#define GPE_QUARANTINE_SLOTS 4096u
#endif
_Static_assert(GPE_QUARANTINE_SLOTS > 0, "empty quarantine");
void gpe_quarantine(uint64_t *arg)
{
	static struct { uint64_t address, size; } fifo[GPE_QUARANTINE_SLOTS];
	static unsigned head, count;
	static uint64_t bytes;
	uint64_t address = *arg;
	if (!address) return;
	brobs_lock();
	const struct brobs_object *obj = brobs_exact(address);
	if (!obj || obj->state != 1) {
		/* A known retired block already has its lifetime mark and may be
		 * queued. Pass the duplicate through unchanged: neither hide the
		 * allocator's double free nor delay/enqueue the block again. */
		if (!obj || obj->state != 2) gpe_lifetime_lost();
		goto done;
	}
	uint64_t size = obj->size;
	gpe_extent(address, size, 1);
	brobs_retire(address);
	if (!size || size >= GPE_QUARANTINE_BYTES) goto done;
	uint64_t evict = 0;
	if (count == GPE_QUARANTINE_SLOTS || size > GPE_QUARANTINE_BYTES - bytes) {
		if (size > GPE_QUARANTINE_BYTES - (bytes - fifo[head].size)) goto done;
		evict = fifo[head].address;
		bytes -= fifo[head].size;
		head = (head + 1) % GPE_QUARANTINE_SLOTS;
		--count;
	}
	unsigned tail = (head + count) % GPE_QUARANTINE_SLOTS;
	fifo[tail].address = address;
	fifo[tail].size = size;
	++count;
	bytes += size;
	*arg = evict;
 done:
	mutex_unlock(&brobs_mutex);
}
#endif
#endif

enum gpe_tag {
	GP_FALSE, GP_TRUE, GP_UINT, GP_INT, GP_REG, GP_OPERAND, GP_OBS, GP_STACK,
	GP_ADDR, GP_SIZE, GP_ACCESS, GP_HEAP, GP_DENIED, GP_BEGIN, GP_END, GP_FITS,
	GP_VALID, GP_INVALID, GP_I64, GP_U64, GP_SEXT, GP_NOT, GP_INV, GP_FREED,
	GP_RANGE,
	GP_EQ = 0x20, GP_NE, GP_LT, GP_LE, GP_GT, GP_GE, GP_AND, GP_OR,
	GP_ADD, GP_SUB, GP_MUL, GP_DIV, GP_REM, GP_SHL, GP_SHR, GP_BAND,
	GP_XOR, GP_BOR, GP_CADD, GP_CSUB, GP_CMUL, GP_OADD, GP_OSUB, GP_OMUL,
	GP_ANY, GP_NONE,
};
enum gpe_type { GP_BAD, GP_BOOL, GP_UNSIGNED, GP_SIGNED };
enum gpe_result { GP_CONTINUE, GP_REPAIR, GP_TRAP, GP_UNAVAILABLE };
enum { GPE_LIMIT = 4096, GPE_HEADER = 4, GPE_DEPTH = 256 };

/* Prefix order makes the left child implicit. A right-child index skips the
 * entire left subtree. No pointer fixups, per-hit decoding or node copying. */
struct gpe_node {
	struct gpe_ref ref;
	uint16_t right;
	uint8_t type, depends_on_clamp, fact;
};
struct gpe_program {
	uint16_t count;
	struct gpe_node nodes[GPE_LIMIT - GPE_HEADER];
};
struct gpe_reader {
	const uint8_t *cursor, *end;
	struct gpe_program *program;
};

static int gpe_width(uint64_t n)
{
	return n == 1 || n == 2 || n == 4 || n == 8;
}

static unsigned gpe_memory_facts(void)
{
	return (gpe_plan.freed_mask & 1u) + ((gpe_plan.freed_mask >> 1) & 1u);
}

static int gpe_equal_ref(struct gpe_ref a, struct gpe_ref b)
{
	return a.op == b.op && a.width == b.width && a.value == b.value;
}

static int gpe_ref_type(struct gpe_ref r)
{
	uint64_t i = r.value;
	if (r.op != GP_STACK && r.width) return GP_BAD;
	switch (r.op) {
	case GP_UINT: return GP_UNSIGNED;
	case GP_INT: return GP_SIGNED;
	case GP_REG: return i < 16 ? GP_UNSIGNED : GP_BAD;
	case GP_OPERAND: return i < gpe_plan.operand_count ? GP_UNSIGNED : GP_BAD;
	case GP_OBS:
		if (i >= gpe_plan.observation_count) return GP_BAD;
		return (gpe_plan.signed_observations >> i) & 1 ? GP_SIGNED : GP_UNSIGNED;
	case GP_STACK:
		return gpe_width(r.width) && i <= gpe_plan.stack_size &&
		       r.width <= gpe_plan.stack_size - i ? GP_UNSIGNED : GP_BAD;
	case GP_ADDR: case GP_SIZE: case GP_ACCESS:
		return i < gpe_plan.memory_count ? GP_UNSIGNED : GP_BAD;
	default: return GP_BAD;
	}
}

static int gpe_range_source(struct gpe_ref r, int size)
{
	return gpe_ref_type(r) == GP_UNSIGNED &&
	       ((r.op >= GP_REG && r.op <= GP_STACK) ||
	        (size ? r.op == GP_UINT || r.op == GP_SIZE : r.op == GP_ADDR));
}

static int gpe_validate_plan(void)
{
	const struct gpe_plan *p = &gpe_plan;
	if (p->memory_count > 2 || p->memory_count != GPE_MEMORY_COUNT ||
	    p->operand_count > 8 || p->operand_count != GPE_OPERAND_COUNT ||
	    p->observation_count != BROBS_COUNT || p->range_count > 64 ||
	    p->stack_size != GPE_STACK_BYTES || p->stack_size > 1024 * 1024 ||
	    (p->heap_mask | p->denied_mask | p->freed_mask) >> p->memory_count ||
	    p->range_count + gpe_memory_facts() != GPE_LIFETIME_COUNT ||
	    (!!GPE_LIFETIME_COUNT) != GPE_NEEDS_LIFETIME || p->projection > 1 ||
	    (!!(p->projection || p->heap_mask || GPE_LIFETIME_COUNT)) != GPE_NEEDS_HEAP)
		return -1;
	uint64_t signed_slots = 0;
	for (unsigned i = 0; i < p->observation_count; ++i)
		if (brobs_slots[i].is_signed) signed_slots |= UINT64_C(1) << i;
	if (signed_slots != p->signed_observations) return -1;
	int need_probe = p->stack_size != 0;
	for (unsigned i = 0; i < p->operand_count; ++i) {
		const struct gpe_operand *o = &p->operands[i];
		if (!gpe_width(o->width)) return -1;
		switch (o->kind) {
		case 1:
			if (o->index >= 16 || o->value || (o->shift &&
			    (o->width != 1 || o->shift != 8 || o->index >= 4))) return -1;
			break;
		case 2:
			if (o->index >= p->memory_count || o->shift || o->value) return -1;
			need_probe = 1;
			break;
		case 3:
			if (o->index || o->shift || (o->width < 8 && o->value >> (8 * o->width)))
				return -1;
			break;
		default: return -1;
		}
	}
	for (unsigned i = 0; i < p->range_count; ++i) {
		const struct gpe_range *r = &p->ranges[i];
		if (!gpe_range_source(r->base, 0) || !gpe_range_source(r->size, 1)) return -1;
		for (unsigned j = 0; j < i; ++j)
			if (gpe_equal_ref(r->base, p->ranges[j].base) &&
			    gpe_equal_ref(r->size, p->ranges[j].size)) return -1;
	}
	return need_probe == GPE_NEEDS_PROBE ? 0 : -1;
}

static int gpe_uleb(struct gpe_reader *r, uint64_t *value)
{
	uint64_t x = 0;
	for (unsigned shift = 0; shift <= 63 && r->cursor < r->end; shift += 7) {
		uint8_t b = *r->cursor++;
		if (shift == 63 && b > 1) return -1;
		x |= (uint64_t)(b & 127) << shift;
		if (!(b & 128)) {
			if (shift && !b) return -1; /* Overlong final group. */
			*value = x;
			return 0;
		}
	}
	return -1;
}

static int gpe_decode_node(struct gpe_reader *r, unsigned depth, int bound)
{
	if (depth > GPE_DEPTH || r->cursor == r->end) return GP_BAD;
	struct gpe_program *p = r->program;
	struct gpe_node *n = &p->nodes[p->count++];
	*n = (struct gpe_node){.ref.op = *r->cursor++};
	unsigned op = n->ref.op;
	if (op == GP_TRUE || op == GP_FALSE) return n->type = GP_BOOL;
	if ((op >= GP_UINT && op <= GP_DENIED) || op == GP_FREED || op == GP_SEXT) {
		uint64_t v;
		if (gpe_uleb(r, &v)) return GP_BAD;
		n->ref.value = v;
		if (op == GP_STACK) {
			uint64_t width;
			if (gpe_uleb(r, &width) || !gpe_width(width)) return GP_BAD;
			n->ref.width = width;
		}
		if (op == GP_INT) n->ref.value = (v >> 1) ^ (0 - (v & 1));
		if (op <= GP_ACCESS) return n->type = gpe_ref_type(n->ref);
		if (op != GP_SEXT) {
			unsigned mask = op == GP_HEAP ? gpe_plan.heap_mask :
			                op == GP_DENIED ? gpe_plan.denied_mask : gpe_plan.freed_mask;
			if (v >= gpe_plan.memory_count || !(mask & (1u << v))) return GP_BAD;
			if (op == GP_FREED) n->fact = v && (mask & 1);
			return n->type = GP_BOOL;
		}
		if (!v || v > 64) return GP_BAD;
	}
	if (op == GP_BEGIN || op == GP_END) {
		n->depends_on_clamp = 1;
		return n->type = bound ? GP_UNSIGNED : GP_BAD;
	}
	int scan = op == GP_ANY || op == GP_NONE;
	if ((scan && (bound || !gpe_plan.projection)) || (op == GP_FITS && !bound) ||
	    (op > GP_RANGE && op < GP_EQ) || op > GP_NONE) return GP_BAD;
	const struct gpe_node *left = n + 1;
	int a = gpe_decode_node(r, depth + 1, bound || scan);
	if (a == GP_BAD) return GP_BAD;
	n->depends_on_clamp = left->depends_on_clamp;
	switch (op) {
	case GP_ANY: case GP_NONE: case GP_NOT:
		return n->type = a == GP_BOOL ? GP_BOOL : GP_BAD;
	case GP_VALID: case GP_INVALID:
		return n->type = left->ref.op >= GP_OPERAND && left->ref.op <= GP_STACK ? GP_BOOL : GP_BAD;
	case GP_I64: case GP_U64: case GP_INV:
		if (a == GP_BOOL) return GP_BAD;
		return n->type = op == GP_INV ? a : op == GP_I64 ? GP_SIGNED : GP_UNSIGNED;
	case GP_SEXT: return n->type = a == GP_UNSIGNED ? GP_SIGNED : GP_BAD;
	}
	n->right = p->count;
	int b = gpe_decode_node(r, depth + 1, bound);
	if (b == GP_BAD) return GP_BAD;
	const struct gpe_node *right = &p->nodes[n->right];
	n->depends_on_clamp |= right->depends_on_clamp;
	if (op == GP_SHL || op == GP_SHR)
		return n->type = a != GP_BOOL && b == GP_UNSIGNED ? a : GP_BAD;
	if (a != b) return GP_BAD;
	if (op == GP_EQ || op == GP_NE) return n->type = GP_BOOL;
	if (op == GP_AND || op == GP_OR) return n->type = a == GP_BOOL ? GP_BOOL : GP_BAD;
	if (a == GP_BOOL) return GP_BAD;
	if (op == GP_FITS) {
		n->depends_on_clamp = 1;
		return n->type = a == GP_UNSIGNED ? GP_BOOL : GP_BAD;
	}
	if (op == GP_RANGE) {
		for (unsigned i = 0; i < gpe_plan.range_count; ++i) {
			const struct gpe_range *pair = &gpe_plan.ranges[i];
			if (!gpe_equal_ref(pair->base, left->ref) || !gpe_equal_ref(pair->size, right->ref))
				continue;
			n->fact = gpe_memory_facts() + i;
			return n->type = GP_BOOL;
		}
		return GP_BAD;
	}
	if (op <= GP_GE || op >= GP_OADD) return n->type = GP_BOOL;
	return n->type = a;
}

static int gpe_compile(struct gpe_program *program, const uint8_t *bytes, size_t length)
{
	program->count = 0;
	if (!bytes || length <= GPE_HEADER || length > GPE_LIMIT || memcmp(bytes, "GPE\1", 4))
		return -1;
	/* Every node consumes a tag, so the descriptor limit bounds the arena. */
	struct gpe_reader r = {bytes + GPE_HEADER, bytes + length, program};
	if (gpe_decode_node(&r, 1, 0) != GP_BOOL || r.cursor != r.end) {
		program->count = 0;
		return -1;
	}
	return 0;
}

/* A hit owns its input cache. Live hits demand only visited leaves; a frozen
 * hit has no guest state and must never consult a live provider. */
struct gpe_memory { uint64_t address, size, access; };
struct gpe_frame {
	uint64_t regs[16];
	struct gpe_memory mem[GPE_MEMORY_COUNT ? GPE_MEMORY_COUNT : 1];
	uint64_t operands[GPE_OPERAND_COUNT ? GPE_OPERAND_COUNT : 1];
	struct brobs_capture obs;
	uint8_t status[GPE_OPERAND_COUNT ? GPE_OPERAND_COUNT : 1];
	uint8_t heap, denied;
	uint8_t life[(GPE_LIFETIME_COUNT + 3) / 4 + !GPE_LIFETIME_COUNT];
#if GPE_STACK_BYTES > 0
	uint8_t stack[GPE_STACK_BYTES];
#endif
};
struct gpe_hit {
	const struct STATE *state;
	const struct gpe_memory *mem;
	struct gpe_frame *frame;
	const struct clamp *clamps;
	uint64_t seen_obs, seen_life[2];
	unsigned seen_op, seen_heap, seen_denied;
	int fault;
};

#if GPE_NEEDS_LOCAL_HEAP
static int gpe_heap_ready(void)
{
#ifdef GPE_TRACE_RING
	return 1;
#else
	return !gpe_heap_lost && !cwe805_plt_depth;
#endif
}

static int gpe_outside(struct gpe_memory m)
{
#ifdef GPE_TRACE_RING
	for (unsigned i = 0; i < 256; ++i) {
		const struct clamp *c = &buffers[i];
		if (m.address >= c->begin && m.address < c->end && m.size <= c->end - m.address)
			return 0;
	}
	return 1;
#else
	return !cwe805_plt_access_in_bounds(m.address, m.size);
#endif
}
#endif

/* A broken probe is not an invalid data value that can satisfy invalid(x). */
#define GP_NO_DATA 255
static unsigned gpe_probe(uint64_t address, unsigned width, uint64_t *value)
{
#if GPE_NEEDS_PROBE
	int status = brobs_read(address, width, value);
	return brobs_channel_live ? status : GP_NO_DATA;
#else
	(void)address; (void)width; (void)value;
	return GP_NO_DATA;
#endif
}

static unsigned gpe_operand_value(struct gpe_hit *h, unsigned i, uint64_t *out)
{
	const struct gpe_operand *o = &gpe_plan.operands[i];
	if (o->kind == 2) {
		const struct gpe_memory *m = &h->mem[o->index];
		if (o->width != m->size || !(m->access & 1)) return GP_NO_DATA;
		return gpe_probe(m->address, o->width, out);
	}
	uint64_t x = o->kind == 1 ? brobs_register(h->state, o->index) >> o->shift : o->value;
	*out = o->width == 8 ? x : x & ((UINT64_C(1) << (8 * o->width)) - 1);
	return BR_OBS_OK;
}

static unsigned gpe_scalar(struct gpe_hit *h, struct gpe_ref ref, uint64_t *out)
{
	struct gpe_frame *f = h->frame;
	unsigned i = ref.value;
	switch (ref.op) {
	case GP_UINT: case GP_INT: *out = ref.value; return BR_OBS_OK;
	case GP_REG:
		*out = h->state ? brobs_register(h->state, i) : f->regs[i];
		return BR_OBS_OK;
	case GP_OPERAND:
		if (h->state && !(h->seen_op & (1u << i))) {
			uint64_t v = 0;
			f->status[i] = gpe_operand_value(h, i, &v);
			f->operands[i] = f->status[i] ? 0 : v;
			h->seen_op |= 1u << i;
		}
		*out = f->operands[i];
		return f->status[i];
#if BROBS_COUNT > 0
	case GP_OBS:
		if (h->state && !(h->seen_obs & (UINT64_C(1) << i))) {
			const struct brobs_slot *slot = &brobs_slots[i];
			uint64_t bias = (uint64_t)h->state->rip - BROBS_PATCH_LOCATION;
			uint64_t v = 0;
			brobs_lock();
			int status = brobs_slot_value(h->state, bias, slot, &v);
			if ((slot->kind == BROBS_DEREF_CHAIN || slot->kind == BROBS_HEAP_META) &&
			    (brobs_tracker_failed || brobs_call_overflow || brobs_pending_allocations
#if GPE_NEEDS_LOCAL_HEAP
			     || !gpe_heap_ready()
#endif
			    )) status = GP_NO_DATA;
			if (!brobs_channel_live && slot->kind != BROBS_REG &&
			    (slot->kind != BROBS_HEAP_META || slot->depth ||
			     slot->root_kind == BROBS_ROOT_GLOBAL || slot->root_kind == BROBS_ROOT_STACK))
				status = GP_NO_DATA;
			mutex_unlock(&brobs_mutex);
			f->obs.status[i] = status;
			f->obs.values[i] = status ? 0 : v;
			h->seen_obs |= UINT64_C(1) << i;
		}
		*out = f->obs.values[i];
		return f->obs.status[i];
#endif
#if GPE_STACK_BYTES > 0
	case GP_STACK:
		if (!h->state) {
			*out = 0;
			memcpy(out, f->stack + i, ref.width);
			return BR_OBS_OK;
		}
		if (i > UINT64_MAX - (uint64_t)h->state->rsp) return BR_OBS_UNMAPPED;
		return gpe_probe((uint64_t)h->state->rsp + i, ref.width, out);
#endif
	case GP_ADDR: *out = h->mem[i].address; return BR_OBS_OK;
	case GP_SIZE: *out = h->mem[i].size; return BR_OBS_OK;
	case GP_ACCESS: *out = h->mem[i].access; return BR_OBS_OK;
	default: return GP_NO_DATA;
	}
}

static uint64_t gpe_value(struct gpe_hit *h, struct gpe_ref ref, int validity)
{
	uint64_t value = 0;
	unsigned status = gpe_scalar(h, ref, &value);
	if (status > BR_OBS_OOB) h->fault = GP_UNAVAILABLE;
	else if (validity) return (status == BR_OBS_OK) == (validity == GP_VALID);
	else if (status != BR_OBS_OK) h->fault = GP_TRAP;
	return value;
}

/* Current Linux VMA permissions. Read the bounded line prefix only; path names
 * may be arbitrarily long. No guest writes, startup map or heap assumptions. */
static int gpe_denied(struct gpe_memory m)
{
	if (!m.size || !m.access) return 0;
	if (m.size > UINT64_MAX - m.address) return 1;
	static int mode;
	if (!mode) {
		const char *provider = getenv("BINRADAR_GPE_MAPPING_PROVIDER");
		mode = !provider ? 1 : !strcmp(provider, "guest-v1") ? 2 : -1;
		if (mode == 2) {
			long version;
			__asm__ volatile("syscall" : "=a"(version)
			                 : "a"(0xa2a6ul), "D"(1ul), "S"(0ul), "d"(0ul)
			                 : "rcx", "r11", "memory");
			if (version != 1) mode = -1;
		}
	}
	if (mode < 0) return GP_UNAVAILABLE;
	if (mode == 2) {
		long result;
		register uint64_t access __asm__("r10") = m.access;
		__asm__ volatile("syscall" : "=a"(result)
		                 : "a"(0xa2a6ul), "D"(0ul), "S"(m.address), "d"(m.size), "r"(access)
		                 : "rcx", "r11", "memory");
		return result == 0 || result == 1 ? (int)result : GP_UNAVAILABLE;
	}
	uint64_t end = m.address + m.size, previous = 0;
	int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC, 0);
	if (fd < 0) return GP_UNAVAILABLE;
	char buf[4096], line[64];
	size_t used = 0;
	int result = GP_UNAVAILABLE;
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf));
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) {
			if (!n && previous && !used) result = 1;
			break;
		}
		for (ssize_t j = 0; j < n; ++j) {
			if (buf[j] != '\n') {
				if (used + 1 < sizeof(line)) line[used++] = buf[j];
				continue;
			}
			line[used] = 0;
			used = 0;
			unsigned long lo, hi;
			char r, w;
			if (sscanf(line, "%lx-%lx %c%c", &lo, &hi, &r, &w) != 4 ||
			    lo >= hi || lo < previous || (r != 'r' && r != '-') ||
			    (w != 'w' && w != '-')) goto done;
			previous = hi;
			if (hi <= m.address) continue;
			if (lo > m.address || ((m.access & 1) && r != 'r') ||
			    ((m.access & 2) && w != 'w')) { result = 1; goto done; }
			if (end <= hi) { result = 0; goto done; }
			m.address = hi;
		}
	}
 done:
	close(fd);
	return result;
}

static int gpe_memory_test(struct gpe_hit *h, unsigned tag, unsigned i)
{
	unsigned bit = 1u << i;
	uint8_t *bits = tag == GP_HEAP ? &h->frame->heap : &h->frame->denied;
	unsigned *seen = tag == GP_HEAP ? &h->seen_heap : &h->seen_denied;
	if (h->state && !(*seen & bit)) {
		struct gpe_memory m = h->mem[i];
		int result;
		if (tag == GP_DENIED) result = gpe_denied(m);
#if GPE_NEEDS_LOCAL_HEAP
		else if (!m.size) result = 0;
		else if (gpe_heap_ready()) result = gpe_outside(m);
#endif
		else result = GP_UNAVAILABLE;
		if (result == GP_UNAVAILABLE) { h->fault = GP_UNAVAILABLE; return 0; }
		*bits = (*bits & ~bit) | (result ? bit : 0);
		*seen |= bit;
	}
	return !!(*bits & bit);
}

#if GPE_NEEDS_LIFETIME
#if GPE_LIFETIME_QASAN
/* Additive read-only ABI: unsupported native kernels/old peers return ENOSYS.
 * Query guest addresses as integers; neither the plugin nor this syscall
 * dereferences the queried bytes. Only engine HEAP_FREED poison counts. */
static long gpe_qasan_request(uint64_t operation, uint64_t address, uint64_t size)
{
	long result;
	__asm__ volatile("syscall" : "=a"(result)
	                 : "a"(0xa2a5ul), "D"(operation), "S"(address), "d"(size)
	                 : "rcx", "r11", "memory");
	return result;
}

static int gpe_qasan_freed(uint64_t address, uint64_t size)
{
	static int supported;
	if (!supported) supported = gpe_qasan_request(1, 0, 0) == 1 ? 1 : -1;
	if (supported < 0) return GP_UNAVAILABLE;
	long result = gpe_qasan_request(0, address, size);
	return result >= GP_CONTINUE && result <= GP_UNAVAILABLE ? (int)result : GP_UNAVAILABLE;
}
#endif
static int gpe_query(struct gpe_hit *h, unsigned fact)
{
	uint64_t a, n;
	unsigned direct = gpe_memory_facts();
	if (fact < direct) {
		const struct gpe_memory *m = &h->mem[fact + !(gpe_plan.freed_mask & 1)];
		if (!m->access) return 0;
		a = m->address;
		n = m->size;
	} else {
		const struct gpe_range *r = &gpe_plan.ranges[fact - direct];
		a = gpe_value(h, r->base, 0);
		if (h->fault) return h->fault;
		n = gpe_value(h, r->size, 0);
		if (h->fault) return h->fault;
	}
	if (!n) return 0;
	if (n - 1 > UINT64_MAX - a) return GP_TRAP;
#if GPE_LIFETIME_QASAN
	return gpe_qasan_freed(a, n);
#else
	brobs_lock();
	int result = gpe_heap_ready() ? gpe_query_freed(a, n) : GP_UNAVAILABLE;
	mutex_unlock(&brobs_mutex);
	return result;
#endif
}

static unsigned gpe_lifetime_fact(struct gpe_hit *h, unsigned fact)
{
	uint8_t *byte = &h->frame->life[fact / 4];
	unsigned shift = (fact % 4) * 2;
	uint64_t bit = UINT64_C(1) << (fact % 64);
	if (h->state && !(h->seen_life[fact / 64] & bit)) {
		int result = gpe_query(h, fact);
		/* Collection records a deferred trap, not a branch. */
		h->fault = 0;
		*byte = (*byte & ~(3u << shift)) | ((unsigned)result << shift);
		h->seen_life[fact / 64] |= bit;
	}
	return (*byte >> shift) & 3;
}
#endif

static int gpe_projection(struct gpe_hit *h)
{
	if (h->clamps) return 0;
#if GPE_NEEDS_LOCAL_HEAP
	if (h->state && gpe_heap_ready()) {
#ifdef BRPATCH_CWE805_PLT
		cwe805_sync_live_buffers(h->state);
#endif
		h->clamps = buffers;
		return 0;
	}
#endif
	h->fault = GP_UNAVAILABLE;
	return -1;
}

static uint64_t gpe_arithmetic(struct gpe_hit *h, unsigned tag, int sign, uint64_t a, uint64_t b)
{
	int64_t x = i64_from_bits(a), y = i64_from_bits(b);
	switch (tag) {
	case GP_EQ: return a == b;
	case GP_NE: return a != b;
	case GP_LT: return sign ? x < y : a < b;
	case GP_LE: return sign ? x <= y : a <= b;
	case GP_GT: return sign ? x > y : a > b;
	case GP_GE: return sign ? x >= y : a >= b;
	case GP_AND: case GP_OR: return b;
	case GP_ADD: return a + b;
	case GP_SUB: return a - b;
	case GP_MUL: return a * b;
	case GP_DIV: case GP_REM:
		if (!b || (sign && x == INT64_MIN && y == -1)) { h->fault = GP_TRAP; return 0; }
		if (sign) return (uint64_t)(tag == GP_DIV ? x / y : x % y);
		return tag == GP_DIV ? a / b : a % b;
	case GP_SHL: return b < 64 ? a << b : 0;
	case GP_SHR:
		if (b >= 64) return sign && x < 0 ? UINT64_MAX : 0;
		return sign ? (uint64_t)shift_right_arithmetic(x, b) : a >> b;
	case GP_BAND: return a & b;
	case GP_BOR: return a | b;
	case GP_XOR: return a ^ b;
	}
	int overflow;
	/* Both typed operations write the same complete 64-bit result. GNU C
	 * union access preserves signed result bits without an uninitialized arm. */
	union { uint64_t u; int64_t s; } result;
	switch (tag) {
	case GP_CADD: case GP_OADD:
		overflow = sign ? __builtin_add_overflow(x, y, &result.s) : __builtin_add_overflow(a, b, &result.u);
		break;
	case GP_CSUB: case GP_OSUB:
		overflow = sign ? __builtin_sub_overflow(x, y, &result.s) : __builtin_sub_overflow(a, b, &result.u);
		break;
	default:
		overflow = sign ? __builtin_mul_overflow(x, y, &result.s) : __builtin_mul_overflow(a, b, &result.u);
	}
	if (tag >= GP_OADD) return overflow;
	if (overflow) h->fault = GP_TRAP;
	return result.u;
}

/* Only clamp-invariant subtrees need memoization. Epochs make the cost of
 * clearing the visited set independent of program size on ordinary hits. */
struct gpe_eval {
	const struct gpe_node *nodes;
	uint32_t epoch, seen[GPE_LIMIT];
	uint64_t values[GPE_LIMIT];
};
static uint64_t gpe_run_node(struct gpe_eval *, struct gpe_hit *, unsigned, const struct clamp *);

static uint64_t gpe_compute(struct gpe_eval *e, struct gpe_hit *h, unsigned index,
                            const struct clamp *c)
{
	const struct gpe_node *n = &e->nodes[index];
	unsigned tag = n->ref.op;
	if (tag <= GP_TRUE) return tag;
	if (tag <= GP_ACCESS) return gpe_value(h, n->ref, 0);
	switch (tag) {
	case GP_VALID: case GP_INVALID: return gpe_value(h, n[1].ref, tag);
	case GP_BEGIN: return c->begin;
	case GP_END: return c->end;
	case GP_HEAP: case GP_DENIED: return gpe_memory_test(h, tag, n->ref.value);
#if GPE_NEEDS_LIFETIME
	case GP_FREED: case GP_RANGE: {
		unsigned result = gpe_lifetime_fact(h, n->fact);
		if (result >= GP_TRAP) h->fault = result;
		return result == GP_REPAIR;
	}
#endif
	case GP_ANY: case GP_NONE:
		if (gpe_projection(h)) return 0;
		for (int i = 255; i >= 0; --i) {
			const struct clamp *slot = &h->clamps[i];
			if (i < 255 && slot->begin == slot[1].begin && slot->end == slot[1].end)
				continue;
			uint64_t match = gpe_run_node(e, h, index + 1, slot);
			if (h->fault) return 0;
			if (match) return tag == GP_ANY;
		}
		return tag == GP_NONE;
	}
	uint64_t a = gpe_run_node(e, h, index + 1, c);
	if (h->fault) return 0;
	switch (tag) {
	case GP_NOT: return !a;
	case GP_INV: return ~a;
	case GP_I64: case GP_U64: return a;
	case GP_SEXT: {
		uint64_t sign = UINT64_C(1) << (n->ref.value - 1);
		return (a & (sign - 1)) - (a & sign);
	}
	case GP_AND: if (!a) return 0; break;
	case GP_OR: if (a) return 1; break;
	}
	uint64_t b = gpe_run_node(e, h, n->right, c);
	if (h->fault) return 0;
	if (tag == GP_FITS) return b && a >= c->begin && a < c->end && b <= c->end - a;
	return gpe_arithmetic(h, tag, n[1].type == GP_SIGNED, a, b);
}

static uint64_t gpe_run_node(struct gpe_eval *e, struct gpe_hit *h, unsigned index,
                             const struct clamp *c)
{
	if (!c || e->nodes[index].depends_on_clamp) return gpe_compute(e, h, index, c);
	if (e->seen[index] != e->epoch) {
		e->values[index] = gpe_compute(e, h, index, c);
		e->seen[index] = e->epoch;
	}
	return e->values[index];
}

static int gpe_evaluate(const struct gpe_program *program, struct gpe_hit *h)
{
	static struct gpe_eval eval;
	if (!program->count) return GP_UNAVAILABLE;
	if (++eval.epoch == 0) {
		memset(eval.seen, 0, sizeof(eval.seen));
		++eval.epoch;
	}
	eval.nodes = program->nodes;
	uint64_t result = gpe_run_node(&eval, h, 0, NULL);
	return h->fault ? h->fault : (int)result;
}

/* Standalone, little-endian GPE capture, deliberately not a BRCH v4 stream.
 * Bind the plan and observation recipes once. Each record ends with just the
 * nonzero projected slots. Offline callers must separately bind the original,
 * artifact, input and actual selector; equal bits alone never prove a repair. */
#ifndef GPE_EXECUTION_SHA256
#define GPE_EXECUTION_SHA256 "0000000000000000000000000000000000000000000000000000000000000000"
#endif
struct gpe_binding {
	uint8_t magic[4];
#ifdef GPE_BRGC
	uint32_t version, header_bytes;
#endif
	uint32_t frame_size;
	uint64_t location, destination, alignment, quarantine_bytes;
	uint32_t provider, lifetime_capacity, quarantine_slots, reserved;
	char plan[64], observations[64];
#ifdef GPE_BRGC
	char execution[64];
#endif
};
#ifdef GPE_BRGC
_Static_assert(sizeof(struct gpe_binding) == 256, "BRGC binding layout");
#endif
static const struct gpe_binding gpe_binding = {
#ifdef GPE_BRGC
	.magic = {'B','R','G','C'}, .version = 1, .header_bytes = 256,
	.execution = GPE_EXECUTION_SHA256,
#else
	.magic = {'G','P','H',1},
#endif
	.frame_size = sizeof(struct gpe_frame),
	.location = BROBS_PATCH_LOCATION, .destination = TAOSC_DEST,
#if GPE_LIFETIME_QASAN
	.provider = 3,
#elif defined(BRPATCH_CWE805_PLT)
	.provider = 1,
#elif defined(GPE_TRACE_RING)
	.provider = 2,
#endif
#if GPE_NEEDS_LIFETIME && !GPE_LIFETIME_QASAN
	.alignment = GPE_FREE_ALIGNMENT, .lifetime_capacity = GPE_LIFETIME_CAPACITY,
#if GPE_QUARANTINE_BYTES > 0
	.quarantine_bytes = GPE_QUARANTINE_BYTES, .quarantine_slots = GPE_QUARANTINE_SLOTS,
#endif
#endif
	.plan = GPE_PLAN_SHA256, .observations = BROBS_PLAN_SHA256,
};
struct gpe_sparse {
	uint32_t index;
	uint64_t begin, end;
} __attribute__((packed));
struct gpe_record {
	uint32_t bytes, id, iteration, branch, count, reserved;
	struct gpe_frame frame;
	struct gpe_sparse slots[256];
};
#define GPE_RECORD_BASE offsetof(struct gpe_record, slots)
static struct gpe_record gpe_record;

static int gpe_collect(struct gpe_hit *h, struct gpe_record *rec)
{
	struct gpe_frame *f = h->frame;
	for (unsigned i = 0; i < 16; ++i) f->regs[i] = brobs_register(h->state, i);
	for (unsigned i = 0; i < gpe_plan.memory_count; ++i) f->mem[i] = h->mem[i];
	uint64_t v;
	for (unsigned i = 0; i < gpe_plan.operand_count; ++i)
		if (gpe_scalar(h, (struct gpe_ref){GP_OPERAND, 0, i}, &v) == GP_NO_DATA) return -1;
	for (unsigned i = 0; i < gpe_plan.observation_count; ++i)
		if (gpe_scalar(h, (struct gpe_ref){GP_OBS, 0, i}, &v) == GP_NO_DATA) return -1;
#if GPE_STACK_BYTES > 0
	for (unsigned i = 0; i < GPE_STACK_BYTES;) {
		unsigned remaining = GPE_STACK_BYTES - i;
		unsigned width = remaining >= 8 ? 8 : remaining >= 4 ? 4 : remaining >= 2 ? 2 : 1;
		if (gpe_scalar(h, (struct gpe_ref){GP_STACK, width, i}, &v) != BR_OBS_OK) return -1;
		memcpy(f->stack + i, &v, width);
		i += width;
	}
#endif
	for (unsigned i = 0; i < gpe_plan.memory_count; ++i) {
		if (gpe_plan.heap_mask & (1u << i)) gpe_memory_test(h, GP_HEAP, i);
		if (gpe_plan.denied_mask & (1u << i)) gpe_memory_test(h, GP_DENIED, i);
		if (h->fault) return -1;
	}
#if GPE_NEEDS_LIFETIME
	for (unsigned i = 0; i < GPE_LIFETIME_COUNT; ++i)
		if (gpe_lifetime_fact(h, i) == GP_UNAVAILABLE) return -1;
#endif
	rec->count = 0;
	if (gpe_plan.projection) {
		if (gpe_projection(h)) return -1;
		for (unsigned i = 0; i < 256; ++i) {
			const struct clamp *c = &h->clamps[i];
			if (c->begin || c->end)
				rec->slots[rec->count++] = (struct gpe_sparse){i, c->begin, c->end};
		}
	}
	rec->bytes = GPE_RECORD_BASE + rec->count * sizeof(struct gpe_sparse);
	/* Use the exact frozen values for the recorded decision. */
	h->state = NULL;
	h->mem = f->mem;
	return 0;
}

static int gpe_check_memory(const struct gpe_memory *mem, unsigned count)
{
	if (count != gpe_plan.memory_count) return -1;
	for (unsigned i = 0; i < count; ++i)
		if (mem[i].access > 3) return -1;
	for (unsigned i = 0; i < gpe_plan.operand_count; ++i) {
		const struct gpe_operand *op = &gpe_plan.operands[i];
		if (op->kind == 2 && (op->width != mem[op->index].size ||
		    !(mem[op->index].access & 1))) return -1;
	}
	return 0;
}

#ifdef GPE_BRGC
static int gpe_zero(const void *data, size_t length)
{
	const uint8_t *bytes = data;
	for (size_t i = 0; i < length; ++i)
		if (bytes[i]) return 0;
	return 1;
}

static int gpe_frame_canonical(const struct gpe_frame *f)
{
#if GPE_MEMORY_COUNT == 0
	if (!gpe_zero(f->mem, sizeof(f->mem))) return 0;
#endif
#if GPE_OPERAND_COUNT == 0
	if (!gpe_zero(f->operands, sizeof(f->operands)) || f->status[0]) return 0;
#endif
#if BROBS_COUNT > 0
	if (!gpe_zero(f->obs.status + BROBS_COUNT, BROBS_STATUS_BYTES - BROBS_COUNT)) return 0;
#endif
#if GPE_LIFETIME_COUNT == 0
	if (f->life[0]) return 0;
#endif
	size_t end = offsetof(struct gpe_frame, life) + sizeof(f->life) + GPE_STACK_BYTES;
	return gpe_zero((const uint8_t *)f + end, sizeof(*f) - end);
}
#endif

static int gpe_replay(const struct gpe_program *program, const struct gpe_binding *binding,
                      struct gpe_record *rec, size_t length)
{
	if (memcmp(binding, &gpe_binding, sizeof(*binding)) || length < GPE_RECORD_BASE ||
	    length != rec->bytes || rec->reserved || rec->branch > GP_TRAP ||
	    (!rec->id && rec->branch) || rec->count > (gpe_plan.projection ? 256u : 0u) ||
	    length != GPE_RECORD_BASE + rec->count * sizeof(struct gpe_sparse)) return GP_UNAVAILABLE;
	struct gpe_frame *f = &rec->frame;
#ifdef GPE_BRGC
	if (!gpe_frame_canonical(f)) return GP_UNAVAILABLE;
#endif
	if (gpe_check_memory(f->mem, gpe_plan.memory_count) ||
	    (f->heap & ~gpe_plan.heap_mask) || (f->denied & ~gpe_plan.denied_mask))
		return GP_UNAVAILABLE;
	for (unsigned i = 0; i < gpe_plan.operand_count; ++i)
		if (f->status[i] > BR_OBS_OOB || (f->status[i] && f->operands[i])) return GP_UNAVAILABLE;
#if BROBS_COUNT > 0
	for (unsigned i = 0; i < BROBS_COUNT; ++i)
		if (f->obs.status[i] > BR_OBS_OOB || (f->obs.status[i] && f->obs.values[i]))
			return GP_UNAVAILABLE;
#endif
#if GPE_NEEDS_LIFETIME
	for (unsigned i = 0; i < GPE_LIFETIME_COUNT; ++i)
		if (((f->life[i / 4] >> (2 * (i % 4))) & 3) == GP_UNAVAILABLE) return GP_UNAVAILABLE;
#if GPE_LIFETIME_COUNT % 4
	if (f->life[GPE_LIFETIME_COUNT / 4] >> (2 * (GPE_LIFETIME_COUNT % 4))) return GP_UNAVAILABLE;
#endif
#endif
	struct gpe_hit h = {.mem=f->mem, .frame=f};
	struct clamp projection[256];
	if (gpe_plan.projection) {
		memset(projection, 0, sizeof(projection));
		for (unsigned i = 0; i < rec->count; ++i) {
			struct gpe_sparse *s = &rec->slots[i];
			if (s->index >= 256 || (!s->begin && !s->end) ||
			    (i && s->index <= rec->slots[i - 1].index)) return GP_UNAVAILABLE;
			projection[s->index] = (struct clamp){s->begin, s->end};
		}
		h.clamps = projection;
	}
	return gpe_evaluate(program, &h);
}

/* The first two words retain the E9 selector convention. Length counts raw
 * binary bytes, including embedded zeroes; iteration 0 is unpublished. */
struct gpe_selector {
	uint32_t id, iteration, length, capacity;
	uint8_t bytes[];
};
_Static_assert(sizeof(struct gpe_selector) == 16, "binary selector layout");
struct shmid_ds {
	uint8_t permission[48];
	size_t shm_segsz;
	uint8_t remainder[56];
};
#ifndef IPC_STAT
#define IPC_STAT 2
#endif
static const struct gpe_selector *gpe_selector;
static size_t gpe_capacity;
static struct gpe_program gpe_selected;
static uint32_t gpe_id, gpe_iteration;
static int gpe_fd = -1, gpe_started;
static uint64_t gpe_budget = 8 * 1024 * 1024, gpe_hits = 65536;

static void gpe_stop_capture(void)
{
	/* A zero record length invalidates the prefix, never an empty vector.
	 * If the capture channel itself broke, report that independently: a
	 * binding-only prefix must not masquerade as complete zero-hit evidence. */
	const uint32_t marker = 0;
	if (write_patch_all(gpe_fd, (const char *)&marker, sizeof(marker))) {
		static const char error[] = "[gpe-capture-error] incomplete capture\n";
		if (patch_fd < 0 || write_patch_all(patch_fd, error, sizeof(error) - 1))
			(void)write_patch_all(2, error, sizeof(error) - 1);
	}
	gpe_fd = -1;
}

static __attribute__((noreturn)) void gpe_fail(const char *reason)
{
	if (gpe_fd >= 0) gpe_stop_capture();
	char line[160];
	int n = snprintf(line, sizeof(line), "[gpe-error] %s\n", reason);
	if (n > 0 && (size_t)n < sizeof(line))
		write_patch_all(patch_fd >= 0 ? patch_fd : 2, line, n);
	exit(125);
}

static int gpe_hex(const char *s)
{
	uint8_t bytes[GPE_LIMIT];
	unsigned digits = 0;
	for (; *s; ++s) {
		if (digits == GPE_LIMIT * 2) return -1;
		unsigned x;
		if (*s >= '0' && *s <= '9') x = *s - '0';
		else if (*s >= 'a' && *s <= 'f') x = *s - 'a' + 10;
		else return -1;
		if (digits & 1) bytes[digits / 2] |= x;
		else bytes[digits / 2] = x << 4;
		++digits;
	}
	return (digits & 1) ? -1 : gpe_compile(&gpe_selected, bytes, digits / 2);
}

void init(int argc, const char *const *argv, char **envp)
{
	gpe_base_init(argc, argv, envp);
	if (getenvul("PATCH_FD") <= 2) patch_fd = -1;
	const char *id_text = getenv("PATCH_ID");
	if (id_text) {
		uint64_t id;
		if (br_number(&id_text, UINT32_MAX, &id) || *id_text || id != env_patch_id)
			gpe_fail("invalid patch id");
	}
	if (gpe_validate_plan()) gpe_fail("inconsistent site plan");
	uint32_t fd = getenvul("PATCH_CACHED_FD");
	if (fd > 2) gpe_fd = (int)fd;
	if (gpe_fd >= 0 && gpe_fd == patch_fd) gpe_fail("shared capture and log channels");
#ifdef GPE_BRGC
	/* Standalone zero-hit evidence can carry its binding immediately. Shared
	 * selectors initialize before a forkserver snapshot: each child must emit
	 * its own first-hit header, never inherit an already-started stream. */
	if (gpe_fd >= 0 && env_patch_id != MAGIC_VALUE_PATCH) {
		if (write_patch_all(gpe_fd, (const char *)&gpe_binding, sizeof(gpe_binding)))
			gpe_stop_capture();
		gpe_started = 1;
	}
#endif
	uint64_t limit = getenvull("BRCACHE_MAX_BYTES");
	if (limit) gpe_budget = limit;
	limit = getenvull("BRCACHE_MAX_HITS");
	if (limit) gpe_hits = limit;
	if (env_patch_id == MAGIC_VALUE_PATCH) {
		key_t key = (key_t)getenvul("BINRADAR_PATCH_SHM_KEY");
		int id = key ? shmget(key, 1, 0666) : -1;
		struct shmid_ds info;
		if (id < 0 || !patch_shm || patch_shm == (void *)-1 || shmctl(id, IPC_STAT, &info) ||
		    info.shm_segsz < sizeof(struct gpe_selector)) gpe_fail("missing binary selector");
		gpe_selector = (const struct gpe_selector *)patch_shm;
		gpe_capacity = info.shm_segsz - sizeof(struct gpe_selector);
		return;
	}
#ifdef GPE_SELECTABLE
	/* A generation embeds no positive candidate. Never substitute its
	 * neutral descriptor for a missing selection, even for ID 1. */
	gpe_id = id_text ? env_patch_id : 0;
#else
	gpe_id = id_text ? env_patch_id : 1;
#endif
	const char *hex = getenv("TAOSC_PRED");
	if (!gpe_id) {
		if (hex && strcmp(hex, "4750450100")) gpe_fail("nonneutral id zero");
		return;
	}
#ifndef GPE_SELECTABLE
	if (!hex && gpe_id == 1 &&
	    !gpe_compile(&gpe_selected, gpe_default, sizeof(gpe_default))) return;
#endif
	if (!hex || gpe_hex(hex)) gpe_fail("invalid GPE/1 descriptor");
}

static int gpe_select(void)
{
	const struct gpe_selector *s = gpe_selector;
	if (!s) return 1;
	uint32_t iteration = __atomic_load_n(&s->iteration, __ATOMIC_ACQUIRE);
	if (!iteration) return 0;
	if (iteration == gpe_iteration && s->id == gpe_id) return 1;
	if (s->capacity > gpe_capacity || s->length > s->capacity ||
	    gpe_compile(&gpe_selected, s->bytes, s->length) ||
	    (!s->id && gpe_selected.nodes[0].ref.op != GP_FALSE))
		gpe_fail("invalid published selector");
	gpe_id = s->id;
	gpe_iteration = iteration;
	return 1;
}

static const void *gpe_dispatch(const struct STATE *state, const struct gpe_memory *mem,
                                unsigned count)
{
	if (!gpe_select()) return NULL;
	if (gpe_check_memory(mem, count)) gpe_fail("site operand mismatch");
	struct gpe_hit hit = {.state=state, .mem=mem, .frame=&gpe_record.frame};
	if (gpe_fd >= 0) {
		if (!gpe_started) {
			if (write_patch_all(gpe_fd, (const char *)&gpe_binding, sizeof(gpe_binding)))
				gpe_stop_capture();
			gpe_started = 1;
		}
		if (gpe_fd >= 0 && (!gpe_hits || gpe_budget < GPE_RECORD_BASE ||
		    gpe_collect(&hit, &gpe_record) || gpe_record.bytes > gpe_budget)) {
			gpe_stop_capture();
			hit.fault = 0; /* Only a visited input failure affects the actual decision. */
		}
	}
	int branch = gpe_id ? gpe_evaluate(&gpe_selected, &hit) : GP_CONTINUE;
	if (branch == GP_UNAVAILABLE) gpe_fail("required input unavailable");
	log_patch(gpe_id, branch, gpe_iteration);
	if (gpe_fd >= 0) {
		gpe_record.id = gpe_id;
		gpe_record.iteration = gpe_iteration;
		gpe_record.branch = branch;
		if (write_patch_all(gpe_fd, (const char *)&gpe_record, gpe_record.bytes))
			gpe_stop_capture();
		--gpe_hits;
		gpe_budget -= gpe_record.bytes;
	}
	const uint64_t bias = (uint64_t)state->rip - BROBS_PATCH_LOCATION;
	return repair_action(branch, TAOSC_DEST ? (const void *)(uintptr_t)(TAOSC_DEST + bias) : NULL);
}

const void *dest(const struct STATE *state)
{
	return gpe_dispatch(state, NULL, 0);
}

const void *dest_mem(const struct STATE *state, const void *addr, uint64_t size, uint8_t access)
{
	/* E9 adds 0x80 to distinguish a present operand from an absent one.
	 * Strip only that marker; other invalid bits still fail plan validation. */
	const struct gpe_memory mem = {(uintptr_t)addr, size, access & 0x7fu};
	return gpe_dispatch(state, &mem, 1);
}

const void *dest_mem2(const struct STATE *state, const void *a, uint64_t an, uint8_t af,
                      const void *b, uint64_t bn, uint8_t bf)
{
	const struct gpe_memory mem[] = {{(uintptr_t)a, an, af & 0x7fu}, {(uintptr_t)b, bn, bf & 0x7fu}};
	return gpe_dispatch(state, mem, 2);
}

#ifdef GPE_WRAPPER
/* Only a proved versioned libc call authorizes these SysV argument recipes.
 * These are requested ranges, not a claim that a short read/write touched all
 * bytes or that a main-image allocator hook observes DSO allocation routes. */
_Static_assert(GPE_WRAPPER >= 1 && GPE_WRAPPER <= 5, "unsupported wrapper recipe");
const void *dest_wrapper(const struct STATE *state)
{
	const uint64_t size = state->rdx;
#if GPE_WRAPPER <= 2
	const struct gpe_memory mem[] = {{state->rsi, size, 1}, {state->rdi, size, 2}};
	return gpe_dispatch(state, mem, 2);
#elif GPE_WRAPPER == 3
	const struct gpe_memory mem = {state->rdi, size, 2};
	return gpe_dispatch(state, &mem, 1);
#else
	const struct gpe_memory mem = {state->rsi, size, GPE_WRAPPER == 4 ? 2 : 1};
	return gpe_dispatch(state, &mem, 1);
#endif
}
#endif

#ifdef GPE_STRING_WIDTH
_Static_assert(GPE_STRING_WIDTH == 1 || GPE_STRING_WIDTH == 2 ||
               GPE_STRING_WIDTH == 4 || GPE_STRING_WIDTH == 8, "string element width");
_Static_assert(GPE_STRING_ADDRESS_BITS == 32 || GPE_STRING_ADDRESS_BITS == 64,
               "string address width");

/* A wrap splits a string into disjoint ranges, which this two-access plan
 * cannot encode. Report unavailable rather than publishing a fabricated span.
 * Zero count is genuinely empty, even with unusable source/destination pointers.
 * A descending string includes the whole final element, not just its address. */
static int gpe_string_range(struct gpe_memory *mem, uint64_t pointer,
                            uint64_t count, uint64_t flags, uint64_t access)
{
#if GPE_STRING_ADDRESS_BITS == 32
	pointer = (uint32_t)pointer;
	count = (uint32_t)count;
#endif
	mem->address = pointer;
	mem->size = 0;
	mem->access = access;
	if (!count) return 0;
	if (count > UINT64_MAX / GPE_STRING_WIDTH) return -1;
	const uint64_t size = count * GPE_STRING_WIDTH;
	if (flags & (1u << 10)) {
		const uint64_t back = size - GPE_STRING_WIDTH;
		if (pointer < back) return -1;
		mem->address = pointer - back;
	}
	if (size - 1 > UINT64_MAX - mem->address) return -1;
#if GPE_STRING_ADDRESS_BITS == 32
	/* Address size wraps successive element starts, not the bytes inside
	 * the last element. A single element may straddle the 4 GiB boundary. */
	if (!(flags & (1u << 10)) && size - GPE_STRING_WIDTH > UINT32_MAX - pointer)
		return -1;
#endif
	mem->size = size;
	return 0;
}

const void *dest_string(const struct STATE *state, uint64_t rflags)
{
	const uint64_t count = GPE_STRING_REP ? (uint64_t)state->rcx : 1;
	struct gpe_memory mem[GPE_STRING_MOVS ? 2 : 1];
#if GPE_STRING_MOVS
	if (gpe_string_range(&mem[0], state->rsi, count, rflags, 1) ||
	    gpe_string_range(&mem[1], state->rdi, count, rflags, 2))
		gpe_fail("string range wraps address space; required input unavailable");
#else
	if (gpe_string_range(&mem[0], state->rdi, count, rflags, 2))
		gpe_fail("string range wraps address space; required input unavailable");
#endif
	return gpe_dispatch(state, mem, GPE_STRING_MOVS ? 2 : 1);
}
#endif
