/* Shared, allocation-free observation runtime for both E9 patch plugins. */
#ifndef BINRADAR_BR_OBSERVATION_H
#define BINRADAR_BR_OBSERVATION_H

enum brobs_status { BR_OBS_OK, BR_OBS_NULL, BR_OBS_UNMAPPED, BR_OBS_FREED, BR_OBS_OOB };
enum brobs_kind { BROBS_REG, BROBS_GLOBAL, BROBS_DEREF_CHAIN, BROBS_HEAP_META, BROBS_RSP_SCALAR };
enum brobs_root { BROBS_ROOT_REG, BROBS_ROOT_STACK, BROBS_ROOT_GLOBAL, BROBS_ROOT_ALLOC_SITE };
enum brobs_meta { BROBS_OBJ_SIZE, BROBS_OBJ_REMAINING, BROBS_IS_LIVE, BROBS_OBJ_OFFSET };
struct brobs_slot {
	uint8_t kind, root_kind, width, is_signed, depth, meta_op;
	uint16_t root_index;
	uint64_t root_rva;
	int32_t offsets[4];
};

/* Setup emits this even for the canonical empty plan. */
#include "brobs_plan.inc"
_Static_assert(BROBS_COUNT <= 64, "too many observation slots");
#define BROBS_STATUS_BYTES ((BROBS_COUNT + 7u) & ~7u)
struct brobs_capture {
#if BROBS_COUNT > 0
	uint8_t status[BROBS_STATUS_BYTES];
	uint64_t values[BROBS_COUNT];
#endif
};

#if BROBS_COUNT > 0 || defined(BRPATCH_CWE805_PLT)
#define BROBS_OBJECT_CAPACITY 65536u
#define BROBS_CALL_DEPTH 32u
struct brobs_object {
	uint64_t begin, size, extent;
	uint32_t site;
	/* Links are index+1; zero terminates a bucket/retirement queue. */
	uint32_t hash_next, hash_prev, retired_next, retired_prev;
	uint32_t sync_gen;
	uint8_t state; /* 0 empty, 1 live, 2 freed, 3 unobserved realloc result. */
};
struct brobs_call {
	uint64_t old, size, stack_pointer;
	uint32_t site, kind;
	uint8_t invalid;
};
/* Writers hold brobs_mutex and increment atomically before changing a lifetime.
 * Locked lookup/projection readers and the direct guard's atomic bounds snapshot
 * share this generation; no lock-free reader may access the mutable table. */
static uint64_t brobs_heap_generation = 1;
struct brobs_live_cache {
	uint64_t generation, begin, end;
	struct brobs_object *object;
};
static struct brobs_object brobs_objects[BROBS_OBJECT_CAPACITY];
static uint32_t brobs_buckets[BROBS_OBJECT_CAPACITY];
static uint32_t brobs_object_count, brobs_retired_head, brobs_retired_tail;
static uint32_t brobs_recent[256];
static uint32_t brobs_recent_head;
static uint64_t brobs_live_min = UINT64_MAX;
static uint64_t brobs_live_max;
static mutex_t brobs_mutex = MUTEX_INITIALIZER;
#if BROBS_COUNT > 0
static uint64_t brobs_last[BROBS_ALLOC_SITE_COUNT ? BROBS_ALLOC_SITE_COUNT : 1];
static int brobs_tracker_failed;
#endif

static void brobs_lock(void)
{
	while (mutex_lock(&brobs_mutex) < 0);
}

static unsigned brobs_bucket(uint64_t begin)
{
	return (unsigned)((begin >> 4) ^ (begin >> 20)) & (BROBS_OBJECT_CAPACITY - 1);
}

static struct brobs_object *brobs_exact(uint64_t begin)
{
	for (uint32_t link = brobs_buckets[brobs_bucket(begin)]; link;
	     link = brobs_objects[link - 1].hash_next) {
		struct brobs_object *object = &brobs_objects[link - 1];
		if (object->begin == begin) return object;
	}
	return NULL;
}

/* Caller holds brobs_mutex. Exact bases always take priority, even inside a
 * cached interval. A scanned hit is reusable only up to the nearest earlier
 * live interval: crossing that boundary can change the first containing
 * object without changing the heap. Misses cache the corresponding gap. */
static struct brobs_object *brobs_live_containing(uint64_t address,
                                                struct brobs_live_cache *cache)
{
	if (address < brobs_live_min || address >= brobs_live_max)
		return NULL;
	struct brobs_object *exact = brobs_exact(address);
	if (exact && exact->state == 1 && exact->size > 0)
		return exact;
	if (cache->generation == brobs_heap_generation
	    && address >= cache->begin && address < cache->end)
		return cache->object;
	uint64_t begin = brobs_live_min, end = brobs_live_max;
	struct brobs_object *found = NULL;
	for (uint32_t i = 0; i < brobs_object_count; ++i) {
		struct brobs_object *object = &brobs_objects[i];
		if (object->state != 1 || !object->size) continue;
		const uint64_t limit = object->begin + object->size;
		if (address < object->begin) {
			if (object->begin < end) end = object->begin;
		} else if (address >= limit) {
			if (limit > begin) begin = limit;
		} else {
			if (object->begin > begin) begin = object->begin;
			if (limit < end) end = limit;
			found = object;
			break;
		}
	}
	*cache = (struct brobs_live_cache){brobs_heap_generation, begin, end, found};
	return found;
}

static void brobs_unretire(struct brobs_object *object)
{
	if (object->retired_prev)
		brobs_objects[object->retired_prev - 1].retired_next = object->retired_next;
	else brobs_retired_head = object->retired_next;
	if (object->retired_next)
		brobs_objects[object->retired_next - 1].retired_prev = object->retired_prev;
	else brobs_retired_tail = object->retired_prev;
	object->retired_next = object->retired_prev = 0;
}

/* No table scan on allocation/churn. Exact lookup follows one hash bucket;
 * at capacity unlink the oldest retired entry in O(1), never a live object.
 * Its old FREED evidence is then forgotten, not claimed as a live lifetime. */
static struct brobs_object *brobs_object_slot(uint64_t begin)
{
	/* Invalidate copied bounds before exact-base replacement or slot reuse,
	 * not after the caller has already written the new lifetime. A failed
	 * capacity request may conservatively invalidate caches as well. */
	__atomic_add_fetch(&brobs_heap_generation, 1, __ATOMIC_SEQ_CST);
	struct brobs_object *object = brobs_exact(begin);
	if (object) {
		if (object->state >= 2) brobs_unretire(object);
		return object;
	}
	uint32_t link;
	if (brobs_object_count < BROBS_OBJECT_CAPACITY) {
		link = ++brobs_object_count;
		object = &brobs_objects[link - 1];
	} else {
		link = brobs_retired_head;
		if (!link) return NULL;
		object = &brobs_objects[link - 1];
		brobs_unretire(object);
		if (object->hash_prev)
			brobs_objects[object->hash_prev - 1].hash_next = object->hash_next;
		else brobs_buckets[brobs_bucket(object->begin)] = object->hash_next;
		if (object->hash_next)
			brobs_objects[object->hash_next - 1].hash_prev = object->hash_prev;
	}
	unsigned bucket = brobs_bucket(begin);
	object->begin = begin;
	object->state = 0;
	object->sync_gen = 0;
	object->hash_prev = 0;
	object->hash_next = brobs_buckets[bucket];
	if (object->hash_next) brobs_objects[object->hash_next - 1].hash_prev = link;
	brobs_buckets[bucket] = link;
	return object;
}

static void brobs_retire(uint64_t begin)
{
	if (!begin) return;
	struct brobs_object *object = brobs_exact(begin);
	if (!object) return;
	if (object->state == 3) {
		__atomic_add_fetch(&brobs_heap_generation, 1, __ATOMIC_SEQ_CST);
		object->state = 2; /* Already queued, now genuinely proved freed. */
		return;
	}
	if (object->state != 1) return;
	__atomic_add_fetch(&brobs_heap_generation, 1, __ATOMIC_SEQ_CST);
	object->state = 2;
	uint32_t link = (uint32_t)(object - brobs_objects) + 1;
	object->retired_prev = brobs_retired_tail;
	if (brobs_retired_tail) brobs_objects[brobs_retired_tail - 1].retired_next = link;
	else brobs_retired_head = link;
	brobs_retired_tail = link;
}

/* An allocator entry with no main return can still invalidate a known old
 * realloc object. Forget its liveness locally, without inventing FREED or a
 * successful size and without poisoning unrelated tracked objects. */
static void brobs_forget_realloc(uint64_t begin)
{
	struct brobs_object *object = brobs_exact(begin);
	if (!object || object->state != 1) return;
	brobs_retire(begin);
	object->state = 3;
}

static void brobs_note_live_object(struct brobs_object *object)
{
	/* brobs_object_slot invalidated the preceding lifetime before writes. */
	const uint32_t link = (uint32_t)(object - brobs_objects) + 1;
	brobs_recent[brobs_recent_head++ & 255u] = link;
	if (object->begin < brobs_live_min)
		brobs_live_min = object->begin;
	const uint64_t end = object->begin + object->size;
	if (end > brobs_live_max)
		brobs_live_max = end;
}
#endif

#ifdef BRPATCH_CWE805_PLT
/* An unknown released extent loses freed-range history, not other live bounds.
 * Callers without a separate lifetime provider retain their loss policy. */
#ifndef BROBS_PLT_LIFETIME_LOST
#define BROBS_PLT_LIFETIME_LOST() BROBS_PLT_LOST()
#endif
struct cwe805_plt_call {
	uint64_t entry_addr, ret_addr, post_ret_rsp, old, size, old_size, old_extent;
	uint32_t kind, old_site;
	uint8_t invalid, had_old;
};
static struct cwe805_plt_call cwe805_plt_calls[BROBS_CALL_DEPTH];
static unsigned cwe805_plt_depth;

void cwe805_alloc_entry(uint64_t entry_addr, uint32_t kind, uint64_t rdi,
                        uint64_t rsi, uint64_t stack_pointer)
{
	brobs_lock();
	if (kind == 3) {
#ifdef BROBS_PLT_RELEASE
		/* A second PLT entry for this free may see the retired slot. */
		const struct brobs_object *old = rdi ? brobs_exact(rdi) : NULL;
		if (rdi && (!old || old->state == 3)) BROBS_PLT_LIFETIME_LOST();
		if (old && old->state == 1) BROBS_PLT_RELEASE(rdi, old->size);
#endif
		brobs_retire(rdi);
		mutex_unlock(&brobs_mutex);
		return;
	}
	if (stack_pointer > UINT64_MAX - 8) {
#ifdef BROBS_PLT_LOST
		BROBS_PLT_LOST();
#endif
		if (kind == 2) brobs_forget_realloc(rdi);
		mutex_unlock(&brobs_mutex);
		return;
	}
	const uint64_t ret_addr = *(const uint64_t *)(uintptr_t)stack_pointer;
	const uint64_t post_ret_rsp = stack_pointer + 8;
	/* Lazy PLT.sec -> PLT crosses distinct entries for the same allocator.
	 * Reusing the same entry/return/SP after an unwind is a fresh call. */
	if (cwe805_plt_depth > 0
	    && cwe805_plt_calls[cwe805_plt_depth - 1].entry_addr != entry_addr
	    && cwe805_plt_calls[cwe805_plt_depth - 1].kind == kind
	    && cwe805_plt_calls[cwe805_plt_depth - 1].post_ret_rsp == post_ret_rsp
	    && cwe805_plt_calls[cwe805_plt_depth - 1].ret_addr == ret_addr) {
		mutex_unlock(&brobs_mutex);
		return;
	}
#ifdef BROBS_PLT_LOST
	if (cwe805_plt_depth && (cwe805_plt_depth == BROBS_CALL_DEPTH ||
	    cwe805_plt_calls[cwe805_plt_depth - 1].post_ret_rsp <= post_ret_rsp))
		BROBS_PLT_LOST();
#endif
	while (cwe805_plt_depth > 0
	       && cwe805_plt_calls[cwe805_plt_depth - 1].post_ret_rsp <= post_ret_rsp)
		--cwe805_plt_depth;
	if (cwe805_plt_depth == BROBS_CALL_DEPTH) {
		memmove(&cwe805_plt_calls[0], &cwe805_plt_calls[1],
		        (BROBS_CALL_DEPTH - 1) * sizeof(cwe805_plt_calls[0]));
		--cwe805_plt_depth;
	}
	struct cwe805_plt_call call = {
		.entry_addr = entry_addr,
		.ret_addr = ret_addr,
		.post_ret_rsp = post_ret_rsp,
		.kind = kind,
		.invalid = kind > 2,
	};
	switch (kind) {
	case 0: call.size = rdi; break;
	case 1: call.invalid |= __builtin_mul_overflow(rdi, rsi, &call.size); break;
	case 2: {
		call.old = rdi;
		call.size = rsi;
		const struct brobs_object *old = brobs_exact(rdi);
		if (old && old->state == 1) {
			call.had_old = 1;
			call.old_size = old->size;
			call.old_extent = old->extent;
			call.old_site = old->site;
		}
		/* A missing return (e.g. a DSO boundary or unwind) must not leave
		 * the old bounds live. Only an observed positive-size failure may
		 * restore them; successful returns install the new bounds below. */
		brobs_forget_realloc(rdi);
		break;
	}
	}
	cwe805_plt_calls[cwe805_plt_depth++] = call;
	mutex_unlock(&brobs_mutex);
}

void cwe805_alloc_leave(uint32_t site, uint64_t ret_addr, uint64_t rax,
                        uint64_t stack_pointer)
{
	/* Fast lock-free exit for unrelated indirect call returns when no
	 * main-binary allocator PLT call is currently in flight. */
	if (!__atomic_load_n(&cwe805_plt_depth, __ATOMIC_ACQUIRE))
		return;
	brobs_lock();
	while (cwe805_plt_depth > 0
	       && cwe805_plt_calls[cwe805_plt_depth - 1].post_ret_rsp < stack_pointer) {
#ifdef BROBS_PLT_LOST
		BROBS_PLT_LOST();
#endif
		--cwe805_plt_depth;
	}
	if (!cwe805_plt_depth
	    || cwe805_plt_calls[cwe805_plt_depth - 1].post_ret_rsp != stack_pointer
	    || cwe805_plt_calls[cwe805_plt_depth - 1].ret_addr != ret_addr) {
		mutex_unlock(&brobs_mutex);
		return;
	}
	const struct cwe805_plt_call call = cwe805_plt_calls[--cwe805_plt_depth];
	if (call.invalid) {
#ifdef BROBS_PLT_LOST
		if (rax || call.kind > 2) BROBS_PLT_LOST();
#endif
		goto done;
	}
	if (call.kind == 2 && !rax && call.size) {
		if (call.had_old) {
			struct brobs_object *old = brobs_object_slot(call.old);
			if (!old) goto lost;
			old->size = call.old_size;
			old->extent = call.old_extent;
			old->site = call.old_site;
			old->state = 1;
			brobs_note_live_object(old);
		}
		goto done;
	}
#ifdef BROBS_PLT_RELEASE
	/* Failed positive-size realloc returned above. Shrink in place is
	 * an extent change, not proof that the removed tail was freed. */
	if (call.kind == 2 && call.old && call.old != rax) {
		if (call.had_old) BROBS_PLT_RELEASE(call.old, call.old_size);
		else BROBS_PLT_LIFETIME_LOST();
	}
#endif
	if (call.kind == 2) brobs_retire(call.old);
	if (!rax) goto done;
	if (rax > UINT64_MAX - call.size) goto lost;
	struct brobs_object *object = brobs_object_slot(rax);
	if (!object) goto lost;
	uint64_t extent = call.size;
	if (call.kind == 2 && call.old == rax && call.old_extent > extent)
		extent = call.old_extent;
	object->size = call.size;
	object->extent = extent;
	object->site = site;
	object->state = 1;
	brobs_note_live_object(object);
#ifdef BROBS_PLT_ACQUIRE
	BROBS_PLT_ACQUIRE(rax, call.size);
#endif
#if BROBS_COUNT > 0 && BROBS_ALLOC_SITE_COUNT > 0
	if (site < BROBS_ALLOC_SITE_COUNT)
		brobs_last[site] = rax;
#endif
	goto done;
 lost:
#ifdef BROBS_PLT_LOST
	BROBS_PLT_LOST();
#endif
#if BROBS_COUNT > 0
	brobs_tracker_failed = 1;
#endif
 done:
	mutex_unlock(&brobs_mutex);
}
#endif

#if BROBS_COUNT > 0 || defined(BROBS_REQUIRE_PROBE)
/* SysV args: nr,rdi,rsi,rdx. Raw Linux result (-errno on failure).
 * The unique legal eight-byte NOP marks the syscall PC at marker+8.
 * No ambient-FD or broad E9 authorization is used. */
extern long brobs_probe_syscall(long, long, long, long);
__asm__(".text\n.globl brobs_probe_syscall\n.hidden brobs_probe_syscall\n"
	".type brobs_probe_syscall,@function\nbrobs_probe_syscall:\n"
	"mov %rdi,%rax\nmov %rsi,%rdi\nmov %rdx,%rsi\nmov %rcx,%rdx\n"
	".byte 0x0f,0x1f,0x84,0x00,0x42,0x52,0x4f,0x42\n"
	"syscall\nret\n.size brobs_probe_syscall,.-brobs_probe_syscall\n");
#define BROBS_F_GETFD 1
#define BROBS_F_GETFL 3
#define BROBS_FD_CLOEXEC 1
static int brobs_pipe[2] = {-1, -1};
static struct stat brobs_pipe_identity;
static long brobs_pipe_flags[2];
static int brobs_channel_live, brobs_init_attempted;

#if BROBS_COUNT > 0
static struct brobs_call brobs_calls[BROBS_CALL_DEPTH];
static unsigned brobs_call_depth, brobs_call_overflow, brobs_pending_allocations;
static uint64_t brobs_overflow_stack_pointer;
static uint32_t brobs_overflow_site;
#define BROBS_NOT_ENTERED 4u

static int brobs_site_valid(uint32_t site)
{
#if BROBS_ALLOC_SITE_COUNT > 0
	return site < BROBS_ALLOC_SITE_COUNT;
#else
	(void)site;
	return 0;
#endif
}

/* Supported execution model: single guest thread, bounded nested calls.
 * Lost live capacity/nesting poisons tracking: unknown lifetimes cannot be
 * recovered by reclaiming tombstones after an allocation was missed. */
void brobs_alloc_arm(uint32_t site, uint64_t stack_pointer)
{
	brobs_lock();
	if (brobs_call_depth == BROBS_CALL_DEPTH || brobs_call_overflow) {
		if (!brobs_call_overflow) {
			brobs_overflow_stack_pointer = stack_pointer;
			brobs_overflow_site = site;
		}
		++brobs_call_overflow;
		brobs_tracker_failed = 1;
		mutex_unlock(&brobs_mutex);
		return;
	}
	brobs_calls[brobs_call_depth++] = (struct brobs_call){
		.site = site, .kind = BROBS_NOT_ENTERED, .stack_pointer = stack_pointer};
	mutex_unlock(&brobs_mutex);
}

void brobs_alloc_entry(uint32_t kind, uint64_t rdi, uint64_t rsi,
                       uint64_t stack_pointer)
{
	brobs_lock();
	/* A canonical non-PIE PLT address can also be called from inside libc.
	 * Only a matching armed main CALL has an observable return boundary.
	 * Setup arms proved direct/wrapper routes and exact required indirect
	 * returns, not every indirect CALL. An unarmed entry is not dead-object
	 * evidence: never adopt a DSO-internal entry or its caller's RAX. */
	if (kind == 3) brobs_retire(rdi);
	if (stack_pointer > UINT64_MAX - 8 || brobs_call_overflow || !brobs_call_depth) {
		if (kind == 2) brobs_forget_realloc(rdi);
		mutex_unlock(&brobs_mutex);
		return;
	}
	struct brobs_call *call = &brobs_calls[brobs_call_depth - 1];
	if (call->stack_pointer != stack_pointer + 8) {
		if (kind == 2) brobs_forget_realloc(rdi);
		mutex_unlock(&brobs_mutex);
		return;
	}
	if (call->kind != BROBS_NOT_ENTERED) {
		mutex_unlock(&brobs_mutex);
		return;
	}
	/* Arguments here are the actual request, after wrapper transformations.
	 * Match post-RET SP without reading or rewriting the return address. */
	call->kind = kind;
	call->invalid = kind > 3;
	switch (kind) {
	case 0: call->size = rdi; break;
	case 1: call->invalid |= __builtin_mul_overflow(rdi, rsi, &call->size); break;
	case 2: call->old = rdi; call->size = rsi; break;
	case 3: break; /* Retired at entry even for an unarmed DSO caller. */
	}
	++brobs_pending_allocations;
	if (kind > 3) brobs_tracker_failed = 1;
	mutex_unlock(&brobs_mutex);
}

void brobs_alloc_leave(uint32_t site, uint64_t rax, uint64_t stack_pointer)
{
	brobs_lock();
	if (!brobs_site_valid(site)) {
		mutex_unlock(&brobs_mutex);
		return;
	}
	if (brobs_call_overflow) {
		/* Arbitrary return/join hooks inside the overflowing frame do not
		 * consume it. Its exact outer boundary restores frame accounting. */
		if (stack_pointer == brobs_overflow_stack_pointer && site == brobs_overflow_site)
			brobs_call_overflow = 0;
		mutex_unlock(&brobs_mutex);
		return;
	}
	/* A return PC can also be a branch join that skipped this CALL. Match
	 * both its armed site and original SP, including recursive frames.
	 * An armed wrapper that never reached an allocator simply pops here. */
	if (!brobs_call_depth || brobs_calls[brobs_call_depth - 1].site != site
	    || brobs_calls[brobs_call_depth - 1].stack_pointer != stack_pointer) {
		mutex_unlock(&brobs_mutex);
		return;
	}
	const struct brobs_call call = brobs_calls[--brobs_call_depth];
	if (call.kind == BROBS_NOT_ENTERED) goto done;
	--brobs_pending_allocations;
	if (call.invalid || call.kind == 3) goto done;
	struct brobs_object *old = call.kind == 2 ? brobs_exact(call.old) : NULL;
	uint64_t previous_extent = old && old->state == 1 ? old->extent : 0;
	/* Linux/glibc realloc(p,0) retires p on NULL too. Positive-size failure
	 * preserves the old object, prefix and last successful site pointer. */
	if (call.kind == 2 && (rax || !call.size)) brobs_retire(call.old);
	if (!rax) goto done;
	if (rax > UINT64_MAX - call.size) {
		brobs_tracker_failed = 1;
		goto done;
	}
	struct brobs_object *object = brobs_object_slot(rax);
	if (!object) {
		brobs_tracker_failed = 1;
		goto done;
	}
	uint64_t extent = call.size;
	/* Retain an in-place shrink's previous extent as OOB evidence. */
	if (call.kind == 2 && call.old == rax && previous_extent > extent)
		extent = previous_extent;
	object->size = call.size;
	object->extent = extent;
	object->site = site;
	object->state = 1;
	brobs_note_live_object(object);
	if (brobs_site_valid(site))
		brobs_last[site] = rax;
 done:
	mutex_unlock(&brobs_mutex);
}

#endif /* BROBS_COUNT > 0 */

static int brobs_validate_channel(void)
{
	if (!brobs_channel_live) return 0;
	for (unsigned i = 0; i < 2; ++i) {
		struct stat info;
		long flags = brobs_probe_syscall(SYS_fcntl, brobs_pipe[i], BROBS_F_GETFL, 0);
		long fdflags = brobs_probe_syscall(SYS_fcntl, brobs_pipe[i], BROBS_F_GETFD, 0);
		if (flags != brobs_pipe_flags[i] || fdflags != BROBS_FD_CLOEXEC
		    || brobs_probe_syscall(SYS_fstat, brobs_pipe[i], (long)&info, 0) != 0
		    || (info.st_mode & S_IFMT) != S_IFIFO
		    || info.st_dev != brobs_pipe_identity.st_dev
		    || info.st_ino != brobs_pipe_identity.st_ino
		    || info.st_rdev != brobs_pipe_identity.st_rdev) {
			brobs_channel_live = 0;
			return 0;
		}
	}
	return 1;
}

/* Bounded drain; the tracer also drains before fork and after child reap. */
static int brobs_drain(void)
{
	uint64_t discard;
	for (unsigned n = 0; n < 8193; ++n) {
		long got = brobs_probe_syscall(SYS_read, brobs_pipe[0], (long)&discard, 8);
		if (got == -EAGAIN) return 1;
		if (got <= 0) break;
	}
	brobs_channel_live = 0;
	return 0;
}

static void brobs_init(void)
{
	if (brobs_init_attempted) return;
	brobs_init_attempted = 1;
	if (brobs_probe_syscall(SYS_pipe2, (long)brobs_pipe, O_NONBLOCK | O_CLOEXEC, 0)) return;
	struct stat other;
	if (brobs_probe_syscall(SYS_fstat, brobs_pipe[0], (long)&brobs_pipe_identity, 0)
	    || brobs_probe_syscall(SYS_fstat, brobs_pipe[1], (long)&other, 0)) return;
	if ((brobs_pipe_identity.st_mode & S_IFMT) != S_IFIFO
	    || (other.st_mode & S_IFMT) != S_IFIFO
	    || other.st_dev != brobs_pipe_identity.st_dev
	    || other.st_ino != brobs_pipe_identity.st_ino) return;
	for (unsigned i = 0; i < 2; ++i) {
		long flags = brobs_probe_syscall(SYS_fcntl, brobs_pipe[i], BROBS_F_GETFL, 0);
		if (flags < 0 || !(flags & O_NONBLOCK)
		    || (flags & O_ACCMODE) != (i ? O_WRONLY : O_RDONLY)) return;
		brobs_pipe_flags[i] = flags;
	}
	brobs_channel_live = 1;
	(void)brobs_validate_channel();
}
#endif /* probe channel */

static uint64_t brobs_register(const struct STATE *state, unsigned index)
{
	switch (index) {
	case 0: return state->rax; case 1: return state->rbx;
	case 2: return state->rcx; case 3: return state->rdx;
	case 4: return state->rsi; case 5: return state->rdi;
	case 6: return state->rsp; case 7: return state->rbp;
	case 8: return state->r8; case 9: return state->r9;
	case 10: return state->r10; case 11: return state->r11;
	case 12: return state->r12; case 13: return state->r13;
	case 14: return state->r14; case 15: return state->r15;
	default: return 0;
	}
}

#if BROBS_COUNT > 0 || defined(BROBS_REQUIRE_PROBE)
static int brobs_address(uint64_t address, size_t width)
{
	if (address < 0x10000) return BR_OBS_NULL;
	if (address >= 0x0000800000000000ULL || width > 0x0000800000000000ULL - address)
		return BR_OBS_UNMAPPED;
	return BR_OBS_OK;
}

#if BROBS_COUNT > 0
static int brobs_add(uint64_t base, int32_t offset, uint64_t *out)
{
	if (offset >= 0) {
		if (base > UINT64_MAX - (uint64_t)offset) return BR_OBS_UNMAPPED;
		*out = base + (uint64_t)offset;
	} else {
		uint64_t distance = 0 - (uint64_t)offset;
		if (base < distance) return BR_OBS_UNMAPPED;
		*out = base - distance;
	}
	return BR_OBS_OK;
}

static struct brobs_object *brobs_containing(uint64_t address)
{
	static struct brobs_live_cache cache;
	/* Lifetime extents include the one-past address for OOB evidence.
	 * Keep an inclusive last address so UINT64_MAX is representable. */
	static struct {
		uint64_t generation, begin, last;
		struct brobs_object *object;
	} retired_cache;
	struct brobs_object *exact = brobs_exact(address);
	if (exact && (exact->state == 1 || exact->state == 3)) return exact;
	/* A live split/reused allocation always supersedes cached tombstones. */
	struct brobs_object *live = brobs_live_containing(address, &cache);
	if (live) return live;
	if (retired_cache.generation == brobs_heap_generation
	    && address >= retired_cache.begin && address <= retired_cache.last)
		return retired_cache.object;

	uint64_t begin = 0, last = UINT64_MAX;
	struct brobs_object *retired = NULL;
	for (unsigned i = 0; i < brobs_object_count; ++i) {
		struct brobs_object *object = &brobs_objects[i];
		if (!object->state) continue;
		if (address < object->begin) {
			if (object->begin - 1 < last) last = object->begin - 1;
		} else if (address - object->begin > object->extent) {
			/* This end is below address, so adding one cannot wrap. */
			uint64_t after = object->begin + object->extent + 1;
			if (after > begin) begin = after;
		} else {
			if (object->begin > begin) begin = object->begin;
			uint64_t end = object->begin + object->extent;
			if (end < last) last = end;
			retired = object;
		}
	}
	/* No extent changes membership inside this window. Preserve the last
	 * matching lifetime, or a genuine miss, without another table scan. */
	retired_cache.generation = brobs_heap_generation;
	retired_cache.begin = begin;
	retired_cache.last = last;
	retired_cache.object = retired;
	return retired;
}

static int brobs_object_range(const struct brobs_object *object, uint64_t address, size_t width)
{
	if (object->state == 2) return BR_OBS_FREED;
	if (object->state == 3) return BR_OBS_UNMAPPED;
	if (address < object->begin || address - object->begin > object->size
	    || width > object->size - (address - object->begin)) return BR_OBS_OOB;
	return BR_OBS_OK;
}

static int brobs_global_range(uint64_t bias, uint64_t address, size_t width)
{
	if (bias > UINT64_MAX - BROBS_GLOBAL_END) return 0;
	uint64_t begin = bias + BROBS_GLOBAL_BEGIN, end = bias + BROBS_GLOBAL_END;
	return address >= begin && address <= end && width <= end - address;
}

#endif /* BROBS_COUNT > 0 */

/* All actual loads use the kernel, including ELF globals and stack roots. */
static int brobs_read(uint64_t address, unsigned width, uint64_t *value)
{
	int status = brobs_address(address, width);
	if (status) return status;
	if (!brobs_validate_channel() || !brobs_drain()) return BR_OBS_UNMAPPED;
	long sent = brobs_probe_syscall(SYS_write, brobs_pipe[1], (long)address, width);
	if (sent != (long)width) {
#ifdef BROBS_STRICT_CHANNEL
		if (sent != -EFAULT) brobs_channel_live = 0;
#endif
		(void)brobs_drain();
		return BR_OBS_UNMAPPED;
	}
	uint64_t bits = 0;
	long got = brobs_probe_syscall(SYS_read, brobs_pipe[0], (long)&bits, width);
	if (got != (long)width) {
		(void)brobs_drain();
		brobs_channel_live = 0;
		return BR_OBS_UNMAPPED;
	}
	*value = bits;
	return BR_OBS_OK;
}

#endif /* probe channel */

#if BROBS_COUNT > 0
static int brobs_stack_range(const struct STATE *state, uint64_t address, size_t width)
{
	uint64_t begin = (uint64_t)state->rsp;
	return BROBS_STACK_SIZE <= UINT64_MAX - begin && address >= begin
		&& address - begin <= BROBS_STACK_SIZE
		&& width <= BROBS_STACK_SIZE - (address - begin);
}

static int brobs_checked_read(const struct STATE *state, uint64_t bias, uint64_t address,
                              unsigned width, int payload, uint64_t *value)
{
	int status = brobs_address(address, width);
	if (status) return status;
	struct brobs_object *object = brobs_containing(address);
	if (object) {
		/* Known FREED/OOB takes priority even while tracking is pending/failed. */
		status = brobs_object_range(object, address, width);
		if (status) return status;
		if (brobs_tracker_failed || brobs_pending_allocations || brobs_call_overflow)
			return BR_OBS_UNMAPPED;
	} else if (!brobs_global_range(bias, address, width)
	           && !brobs_stack_range(state, address, width)) {
		/* Only deref_chain payloads may probe untracked mapped storage.
		 * The exact private syscall capability is already kernel/QASAN-safe;
		 * readable bytes do not establish object bounds or initialization. */
		if (!payload || brobs_tracker_failed || brobs_pending_allocations || brobs_call_overflow)
			return BR_OBS_UNMAPPED;
	}
	return brobs_read(address, width, value);
}

static int brobs_root_pointer(const struct STATE *state, uint64_t bias,
                              const struct brobs_slot *slot, uint64_t *out)
{
	uint64_t address;
	switch (slot->root_kind) {
	case BROBS_ROOT_REG:
		if (slot->root_index > 15) return BR_OBS_UNMAPPED;
		*out = brobs_register(state, slot->root_index);
		return BR_OBS_OK;
	case BROBS_ROOT_STACK:
		if (slot->root_rva > BROBS_STACK_SIZE || 8 > BROBS_STACK_SIZE - slot->root_rva
		    || (uint64_t)state->rsp > UINT64_MAX - slot->root_rva) return BR_OBS_OOB;
		return brobs_read((uint64_t)state->rsp + slot->root_rva, 8, out);
	case BROBS_ROOT_GLOBAL:
		if (bias > UINT64_MAX - slot->root_rva) return BR_OBS_UNMAPPED;
		address = bias + slot->root_rva;
		if (!brobs_global_range(bias, address, 8)) return BR_OBS_OOB;
		return brobs_read(address, 8, out);
	case BROBS_ROOT_ALLOC_SITE:
		if (!brobs_site_valid(slot->root_index) || brobs_tracker_failed)
			return BR_OBS_UNMAPPED;
		*out = brobs_last[slot->root_index];
		return BR_OBS_OK;
	default: return BR_OBS_UNMAPPED;
	}
}

static int brobs_hop(const struct STATE *state, uint64_t bias, uint64_t base,
                     int32_t offset, unsigned width, int payload, uint64_t *out)
{
	int status = brobs_address(base, 1);
	if (status) return status;
	uint64_t address;
	if (brobs_add(base, offset, &address)) return BR_OBS_UNMAPPED;
	/* Offsetting cannot escape known heap, stack or global source bounds. */
	struct brobs_object *object = brobs_containing(base);
	if (object) {
		status = brobs_object_range(object, address, width);
		if (status) return status;
		if (brobs_tracker_failed || brobs_pending_allocations || brobs_call_overflow)
			return BR_OBS_UNMAPPED;
		return brobs_read(address, width, out);
	}
	if (brobs_stack_range(state, base, 0)) {
		if (!brobs_stack_range(state, address, width)) return BR_OBS_OOB;
	} else if (brobs_global_range(bias, base, 0)) {
		if (!brobs_global_range(bias, address, width)) return BR_OBS_OOB;
	}
	return brobs_checked_read(state, bias, address, width, payload, out);
}

static int brobs_slot_value(const struct STATE *state, uint64_t bias,
                            const struct brobs_slot *slot, uint64_t *out)
{
	if ((slot->width != 1 && slot->width != 2 && slot->width != 4 && slot->width != 8)
	    || slot->is_signed > 1 || slot->depth > 4) return BR_OBS_UNMAPPED;
	uint64_t value = 0;
	int status;
	if (slot->kind == BROBS_REG) {
		if (slot->root_index > 15) return BR_OBS_UNMAPPED;
		value = brobs_register(state, slot->root_index);
	} else if (slot->kind == BROBS_RSP_SCALAR) {
		/* A single pre-hit RSP displacement, not a pointer read from the stack. */
		uint64_t address;
		if (brobs_add((uint64_t)state->rsp, slot->offsets[0], &address) ||
		    !brobs_stack_range(state, address, slot->width)) return BR_OBS_OOB;
		status = brobs_read(address, slot->width, &value);
		if (status) return status;
	} else if (slot->kind == BROBS_GLOBAL) {
		if (bias > UINT64_MAX - slot->root_rva) return BR_OBS_UNMAPPED;
		uint64_t address = bias + slot->root_rva;
		if (!brobs_global_range(bias, address, slot->width)) return BR_OBS_OOB;
		status = brobs_read(address, slot->width, &value);
		if (status) return status;
	} else {
		if (slot->kind != BROBS_DEREF_CHAIN && slot->kind != BROBS_HEAP_META)
			return BR_OBS_UNMAPPED;
		status = brobs_root_pointer(state, bias, slot, &value);
		if (status) return status;
		if (slot->kind == BROBS_DEREF_CHAIN && !slot->depth) return BR_OBS_UNMAPPED;
		for (unsigned i = 0; i < slot->depth; ++i) {
			unsigned width = slot->kind == BROBS_DEREF_CHAIN && i + 1 == slot->depth ? slot->width : 8;
			status = brobs_hop(state, bias, value, slot->offsets[i], width,
			                   slot->kind == BROBS_DEREF_CHAIN, &value);
			if (status) return status;
		}
		if (slot->kind == BROBS_HEAP_META) {
			status = brobs_address(value, 1);
			if (status) return status;
			struct brobs_object *object = brobs_containing(value);
			if (!object) return BR_OBS_UNMAPPED;
			status = brobs_object_range(object, value, 1);
			if (status) return status;
			if (brobs_tracker_failed || brobs_pending_allocations || brobs_call_overflow)
				return BR_OBS_UNMAPPED;
			switch (slot->meta_op) {
			case BROBS_OBJ_SIZE: value = object->size; break;
			case BROBS_OBJ_REMAINING: value = object->size - (value - object->begin); break;
			case BROBS_IS_LIVE: value = 1; break;
			case BROBS_OBJ_OFFSET: value -= object->begin; break;
			default: return BR_OBS_UNMAPPED;
			}
		}
	}
	if (slot->width < 8) {
		unsigned bits = slot->width * 8;
		value &= (1ULL << bits) - 1;
		if (slot->is_signed && (value & (1ULL << (bits - 1)))) value |= UINT64_MAX << bits;
	}
	*out = value;
	return BR_OBS_OK;
}

#define BROBS_ALL (UINT64_MAX >> (64 - BROBS_COUNT))

/* A partial view is private to one decision, never a BRCH payload. Keep
 * ascending plan order and the same checked reads for every requested slot. */
static void brobs_capture_mask(const struct STATE *state, struct brobs_capture *capture,
                               uint64_t mask)
{
	brobs_lock();
	memset(capture->status, mask == BROBS_ALL ? 0 : BR_OBS_UNMAPPED, sizeof(capture->status));
	uint64_t bias = (uint64_t)state->rip - BROBS_PATCH_LOCATION;
	while (mask) {
		unsigned i = __builtin_ctzll(mask);
		mask &= mask - 1;
		uint64_t value = 0;
		int status = brobs_slot_value(state, bias, &brobs_slots[i], &value);
		capture->status[i] = status;
		capture->values[i] = status ? 0 : value;
	}
	mutex_unlock(&brobs_mutex);
}

static void brobs_capture(const struct STATE *state, struct brobs_capture *capture)
{
	brobs_capture_mask(state, capture, BROBS_ALL);
}
#else
#ifndef BROBS_REQUIRE_PROBE
#define brobs_init() ((void)0)
#endif
#define brobs_capture(state, capture) ((void)0)
#endif

static int brobs_cell(const struct brobs_capture *capture, unsigned index, int validity, uint64_t *out)
{
#if BROBS_COUNT > 0
	if (!capture || index >= BROBS_COUNT) return -1;
	if (validity) {
		*out = capture->status[index] == BR_OBS_OK;
		return 0;
	}
	if (capture->status[index] != BR_OBS_OK) return -1;
	*out = capture->values[index];
	return 0;
#else
	(void)capture; (void)index; (void)validity; (void)out;
	return -1;
#endif
}
#endif
