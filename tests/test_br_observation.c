/* Real guest runtime/writer fixture, no replacement safe-read or evaluator.
 * cc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-function \
 *   -Wno-unused-parameter -Wno-missing-field-initializers \
 *   -Wno-implicit-fallthrough -Iutils/e9patch/examples \
 *   -Itests/fixtures/brobs tests/test_br_observation.c -o /tmp/test_br_observation
 * test_observation_runtime.py::test_shared_guest_capture_contract also builds
 * the CWE-805 variant with an emitted brpatches.inc for static/cached parity.
 */
#define TAOSC_DEST 0x1234
/* Keep the plugin's private stdlib allocator distinct from the target's real
 * libc allocator: the hooks below must exercise actual Linux allocator edges. */
#define malloc fixture_plugin_malloc
#define calloc fixture_plugin_calloc
#define realloc fixture_plugin_realloc
#define free fixture_plugin_free
#include "../resources/patches/brpatch-cached.c"
#ifdef BRPATCH_CWE805
#include "brpatches.inc"
#endif
#undef malloc
#undef calloc
#undef realloc
#undef free
extern void *malloc(size_t);
extern void *calloc(size_t, size_t);
extern void *realloc(void *, size_t);
extern void free(void *);
#define CHECK(condition) do { if (!(condition)) { \
	printf("observation check failed at line %d\n", __LINE__); return __LINE__; \
} } while (0)

struct fixture_node { uint64_t next; uint32_t value, padding; };
struct fixture_record {
	struct brcache_snapshot_header header;
#ifdef BRPATCH_CWE805
	struct clamp clamps[256];
#endif
	uint64_t regs[16], stack;
	uint8_t status[BROBS_STATUS_BYTES];
	uint64_t values[BROBS_COUNT];
};
_Static_assert(sizeof(struct fixture_record) == 40 + 128 + 8 + 16 + 14 * 8
#ifdef BRPATCH_CWE805
	+ 256 * 16
#endif
	, "decoded fixture layout changed");

static char descriptor_env[256] = "TAOSC_PRED=p0";
static char *fixture_env[] = {descriptor_env, "PATCH_ID=1", "BRCACHE_STACK_SIZE=8", NULL};

static void *tracked_malloc(size_t size)
{
	char frame;
	brobs_alloc_arm(0, (uintptr_t)&frame);
	brobs_alloc_entry(0, size, 0, (uintptr_t)&frame - 8);
	void *result = malloc(size);
	brobs_alloc_leave(0, (uintptr_t)result, (uintptr_t)&frame);
	return result;
}
static void *tracked_calloc(size_t n, size_t size)
{
	char frame;
	brobs_alloc_arm(1, (uintptr_t)&frame);
	brobs_alloc_entry(1, n, size, (uintptr_t)&frame - 8);
	void *result = calloc(n, size);
	brobs_alloc_leave(1, (uintptr_t)result, (uintptr_t)&frame);
	return result;
}
static void *tracked_realloc(void *pointer, size_t size)
{
	char frame;
	brobs_alloc_arm(2, (uintptr_t)&frame);
	brobs_alloc_entry(2, (uintptr_t)pointer, size, (uintptr_t)&frame - 8);
	void *result = realloc(pointer, size);
	brobs_alloc_leave(2, (uintptr_t)result, (uintptr_t)&frame);
	return result;
}
static void tracked_free(void *pointer)
{
	char frame;
	/* Proved free routes retire at entry; no result/frame join is needed. */
	brobs_alloc_entry(3, (uintptr_t)pointer, 0, (uintptr_t)&frame - 8);
	free(pointer);
}

static int read_bytes(int fd, void *buffer, size_t remaining)
{
	char *out = buffer;
	while (remaining) {
		ssize_t n = read(fd, out, remaining);
		if (n <= 0) return -1;
		out += n;
		remaining -= n;
	}
	return 0;
}

static int read_record(int fd, struct fixture_record *record)
{
	if (read_bytes(fd, &record->header, sizeof(record->header)) < 0) return -1;
#ifdef BRPATCH_CWE805
	uint32_t count;
	if (read_bytes(fd, &count, sizeof(count)) < 0 || count > 256) return -1;
	memset(record->clamps, 0, sizeof(record->clamps));
	for (uint32_t i = 0; i < count; i++) {
		uint8_t entry[20];
		uint32_t index;
		if (read_bytes(fd, entry, sizeof(entry)) < 0) return -1;
		memcpy(&index, entry, sizeof(index));
		if (index >= 256) return -1;
		memcpy(&record->clamps[index], entry + 4, sizeof(struct clamp));
	}
#endif
	return read_bytes(fd, record->regs,
		sizeof(*record) - offsetof(struct fixture_record, regs));
}

static int check_descriptor(const struct STATE *state, const char *descriptor,
                            int branch, int status)
{
	CHECK(strlen(descriptor) + 12 < sizeof(descriptor_env));
	strcpy(descriptor_env + 11, descriptor);
	selected_invalid = 0;
	compile_selected_descriptor(descriptor);
	int fds[2];
	CHECK(pipe(fds) == 0);
	cache_fd = fds[1];
	const void *result = dest(state);
	CHECK(result == (branch == 1 ? (const void *)TAOSC_DEST : NULL));
	close(fds[1]);
	struct fixture_record record;
	CHECK(read_record(fds[0], &record) == 0);
	close(fds[0]);
	cache_fd = -1;
	CHECK(record.header.magic == BRCACHE_SNAPSHOT_MAGIC);
	CHECK(record.header.branch == (uint32_t)branch);
	CHECK(record.header.obs_count == BROBS_COUNT);
	CHECK(record.header.obs_plan_crc32 == BROBS_PLAN_CRC32);
	CHECK(record.header.flags == (BRCACHE_FLAG_HAS_OBS
#ifdef BRPATCH_CWE805
		| BRCACHE_FLAG_CWE805
#endif
	));
	CHECK(record.status[2] == status);
	CHECK(record.status[14] == 0 && record.status[15] == 0);
	for (unsigned i = 0; i < BROBS_COUNT; ++i)
		CHECK(record.status[i] == BR_OBS_OK || record.values[i] == 0);
	return 0;
}

static int check_channel_faults(uint64_t address)
{
	for (unsigned mode = 0; mode < 4; ++mode) {
		pid_t child = fork();
		CHECK(child >= 0);
		if (!child) {
			uint64_t value = 0;
			long saved = brobs_pipe_flags[1];
			int fds[2];
			if (mode < 3 && pipe(fds)) exit(1);
			if (mode == 0) brobs_pipe[1] = fds[1]; /* forged naked fd */
			if (mode == 1) { /* closed/reused descriptor, same number */
				close(brobs_pipe[1]);
				if (dup2(fds[1], brobs_pipe[1]) < 0) exit(2);
			}
			if (mode == 2) brobs_pipe[0] = fds[0]; /* mismatched endpoint */
			if (mode == 3 && fcntl(brobs_pipe[1], 4, saved & ~O_NONBLOCK)) exit(3);
			int status = brobs_read(address, 4, &value);
			if (mode == 3 && fcntl(brobs_pipe[1], 4, saved)) exit(4);
			exit(status == BR_OBS_UNMAPPED && !brobs_channel_live ? 0 : 5);
		}
		int status;
		CHECK(waitpid(child, &status, 0) == child && status == 0);
	}
	/* A cancelled/partial predecessor cannot supply the next scalar. */
	uint64_t garbage = 0xdeadbeef, value = 0;
	CHECK(brobs_probe_syscall(SYS_write, brobs_pipe[1], (long)&garbage, 4) == 4);
	CHECK(brobs_read(address, 4, &value) == BR_OBS_OK);
	CHECK(value == (uint32_t)-7);
	uint8_t *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
	                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(pages != MAP_FAILED);
	CHECK(mprotect(pages + 4096, 4096, PROT_NONE) == 0);
	CHECK(brobs_read((uintptr_t)(pages + 4092), 8, &value) == BR_OBS_UNMAPPED);
	CHECK(brobs_read(address, 4, &value) == BR_OBS_OK && value == (uint32_t)-7);
	CHECK(munmap(pages, 8192) == 0);
	return 0;
}

static void *nested_allocation(unsigned depth)
{
	char frame;
	brobs_alloc_arm(0, (uintptr_t)&frame);
	brobs_alloc_entry(0, 8, 0, (uintptr_t)&frame - 8);
	if (brobs_call_overflow) {
		brobs_alloc_leave(1, 0, (uintptr_t)&frame - 16);
		if (!brobs_call_overflow) exit(1);
	}
	void *inner = depth ? nested_allocation(depth - 1) : NULL;
	void *result = malloc(8);
	brobs_alloc_leave(0, (uintptr_t)result, (uintptr_t)&frame);
	if (inner) tracked_free(inner);
	return result;
}

static int check_unmatched_return(void)
{
	char frame, other_frame;
	brobs_alloc_leave(0, 0, (uintptr_t)&frame);
	brobs_alloc_arm(0, (uintptr_t)&frame);
	brobs_alloc_entry(0, 8, 0, (uintptr_t)&frame - 8);
	brobs_alloc_leave(0, 0, (uintptr_t)&other_frame);
	brobs_alloc_leave(BROBS_ALLOC_SITE_COUNT, 0, (uintptr_t)&frame);
	uint64_t *object = malloc(8);
	CHECK(object != NULL);
	brobs_alloc_leave(0, (uintptr_t)object, (uintptr_t)&frame);
	*object = 19;
	uint64_t value = 0;
	CHECK(brobs_hop(&(const struct STATE){0}, 0, (uintptr_t)object, 0, 8, 1, &value) == BR_OBS_OK && value == 19);
	tracked_free(object);
	return 0;
}

static int check_entry_frames(void)
{
	/* PLT entry arguments have already been transformed by a tail wrapper.
	 * Return site is selected by the matched hook, not by an entry guess. */
	uint64_t outer = 0x3100000000ULL, inner = outer + 4096, value = 0;
	struct STATE state = {.rdi = outer + 3};
	struct brobs_slot slot = {.kind = BROBS_HEAP_META, .root_kind = BROBS_ROOT_REG,
	                         .root_index = 5, .width = 8, .meta_op = BROBS_OBJ_REMAINING};
	brobs_alloc_arm(2, 0x1000);
	brobs_alloc_entry(0, 17, 0, 0x1000 - 8);
	brobs_alloc_leave(1, 0, 0x1000 - 16); /* branch join in a deeper frame */
	brobs_alloc_arm(1, 0x1000 - 32);
	brobs_alloc_entry(1, 3, 8, 0x1000 - 32 - 8);
	brobs_alloc_leave(0, outer, 0x1000); /* cannot pop the recursive inner frame */
	brobs_alloc_leave(1, inner, 0x1000 - 32);
	brobs_alloc_leave(2, outer, 0x1000);
	CHECK(!brobs_call_depth && !brobs_tracker_failed);
	CHECK(brobs_last[2] == outer && brobs_last[1] == inner);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 14);
	slot.meta_op = BROBS_OBJ_SIZE;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 17);
	state.rdi = inner;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 24);
	/* A main indirect call may reach strdup rather than malloc. Its libc
	 * allocation can enter the canonical main PLT, but returns inside libc:
	 * that deeper SP must neither consume the arm nor block known objects. */
	brobs_alloc_arm(0, 0x1000);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 24);
	brobs_alloc_entry(0, 4096, 0, 0xf00 - 8);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 24);
	brobs_alloc_leave(1, inner, 0x1000); /* same-SP join, wrong call site */
	brobs_alloc_leave(0, inner, 0x1000); /* no allocator entry: ignore RAX */
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 24);
	/* The skipped call's arm is gone; an unarmed canonical-PLT entry must
	 * not reuse it or turn a mapped DSO allocation into proved metadata. */
	brobs_alloc_entry(0, 4096, 0, 0x1000 - 8);
	brobs_alloc_leave(0, inner, 0x1000);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 24);
	brobs_alloc_arm(3, 0x1000);
	brobs_alloc_entry(3, outer, 0, 0x1000 - 8);
	brobs_alloc_leave(3, 0, 0x1000);
	state.rdi = outer;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_FREED);
	/* An unobserved DSO realloc cannot leave a false live size. It makes
	 * only its old object unknown; a later actual free still proves FREED. */
	brobs_alloc_entry(2, inner, 4096, 0xf00 - 8);
	state.rdi = inner;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_UNMAPPED);
	brobs_alloc_entry(3, inner, 0, 0xf00 - 8);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_FREED);
	brobs_alloc_arm(1, 0x1000);
	brobs_alloc_entry(1, 3, 8, 0x1000 - 8);
	brobs_alloc_leave(1, inner, 0x1000);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 24);
	brobs_alloc_arm(3, 0x1000);
	brobs_alloc_entry(3, inner, 0, 0x1000 - 8);
	brobs_alloc_leave(3, 0, 0x1000);
	return 0;
}

static int check_nesting(void)
{
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		void *result = nested_allocation(BROBS_CALL_DEPTH);
		int failed = brobs_tracker_failed && !brobs_call_depth && !brobs_call_overflow;
		free(result);
		exit(failed ? 0 : 1);
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child && status == 0);
	return 0;
}

static int check_capacity(void)
{
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		void *objects[BROBS_OBJECT_CAPACITY + 1];
		for (unsigned i = 0; i < BROBS_OBJECT_CAPACITY + 1; ++i) {
			objects[i] = tracked_malloc(8);
			if (!objects[i]) exit(1);
		}
		uint64_t value;
		int status = brobs_hop(&(const struct STATE){0}, 0, (uintptr_t)objects[0], 0, 8, 1, &value);
		exit(brobs_tracker_failed && status == BR_OBS_UNMAPPED ? 0 : 2);
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child && status == 0);
	return 0;
}

/* Deterministic allocator notifications supplement the real libc cases: no
 * dependency on whether a particular libc realloc moves or shrinks in place. */
static void allocator_event(unsigned kind, uint64_t first, uint64_t second, uint64_t result)
{
	char frame;
	brobs_alloc_arm(kind, (uintptr_t)&frame);
	brobs_alloc_entry(kind, first, second, (uintptr_t)&frame - 8);
	brobs_alloc_leave(kind, result, (uintptr_t)&frame);
}

static int check_stack_reads(uint64_t tracked)
{
	uint8_t *page = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
	                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(page != MAP_FAILED);
	uint64_t begin = (uintptr_t)(page + 16), value = 0;
	*(uint64_t *)(page + 16) = (uintptr_t)(page + 64);
	*(uint64_t *)(page + 64) = 73;
	*(uint64_t *)(page + 128) = (uintptr_t)(page + 64);
	struct STATE state = {.rsp = begin, .rbp = (uintptr_t)(page + 128),
	                      .rdi = (uintptr_t)(page + 64)};
	struct brobs_slot slot = {.kind = BROBS_DEREF_CHAIN, .root_kind = BROBS_ROOT_REG,
	                         .width = 8, .depth = 1, .root_index = 5};
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 73);
	slot.root_index = 6; /* rsp pointer cell, then stack-local payload. */
	slot.depth = 2;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 73);
	slot.root_index = 7; /* rbp pointer cell follows the same bounded path. */
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 73);
	slot.root_kind = BROBS_ROOT_STACK;
	slot.depth = 1;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 73);
	/* The observation window is independent of the eight-byte BRCH prefix. */
	*(uint64_t *)(page + 16 + 512) = (uintptr_t)(page + 64);
	slot.root_rva = 512;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 73);
	*(uint64_t *)(page + 16 + BROBS_STACK_SIZE - 8) = (uintptr_t)(page + 64);
	slot.root_rva = BROBS_STACK_SIZE - 8;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 73);
	slot.root_rva++;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OOB);
	slot.root_kind = BROBS_ROOT_REG;
	slot.root_index = 5;
	slot.offsets[0] = -49; /* Readable mapping, but before the source stack window. */
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OOB);
	slot.offsets[0] = BROBS_STACK_SIZE - 48;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OOB);
	slot.offsets[0] = 0;
	state.rdi = begin + BROBS_STACK_SIZE - 4;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OOB);
	state.rdi = begin + BROBS_STACK_SIZE - 8;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK
	      && value == (uintptr_t)(page + 64));
	/* Stack storage is not a heap object, but may contain a tracked pointer. */
	slot.kind = BROBS_HEAP_META;
	slot.depth = 0;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_UNMAPPED);
	*(uint64_t *)(page + 128) = tracked;
	slot.root_index = 7;
	slot.depth = 1;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 16);
	/* Stack-window overflow cannot wrap into another mapped region. */
	state.rsp = UINT64_MAX - 8;
	CHECK(!brobs_stack_range(&state, UINT64_MAX - 8, 1));
	CHECK(munmap(page, 8192) == 0);
	return 0;
}

static int check_untracked_payload(void)
{
	uint8_t *page = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
	                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(page != MAP_FAILED);
	*(uint64_t *)page = 73;
	struct STATE state = {.rdi = (uintptr_t)page};
	struct brobs_slot slot = {.kind = BROBS_DEREF_CHAIN, .root_kind = BROBS_ROOT_REG,
	                         .root_index = 5, .width = 8, .depth = 1};
	uint64_t value = 0;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 73);
	slot.kind = BROBS_HEAP_META;
	slot.depth = 0;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_UNMAPPED);
	slot.depth = 1;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_UNMAPPED);
	slot.kind = BROBS_DEREF_CHAIN;
	slot.depth = 2;
	*(uint64_t *)page = (uintptr_t)(page + 8);
	*(uint64_t *)(page + 8) = 91;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 91);
	slot.depth = 1;
	/* Retained lifetime evidence wins over a readable mapping and over an
	 * unusable channel/tracker. A probe here would return UNMAPPED instead. */
	allocator_event(0, 16, 0, (uintptr_t)(page + 64));
	allocator_event(0, 8, 0, (uintptr_t)(page + 96));
	allocator_event(3, (uintptr_t)(page + 64), 0, 0);
	int channel_live = brobs_channel_live;
	brobs_channel_live = 0;
	brobs_tracker_failed = 1;
	state.rdi = (uintptr_t)(page + 64);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_FREED);
	state.rdi = (uintptr_t)(page + 96);
	slot.offsets[0] = 8;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OOB);
	/* An untracked source cannot offset into a known retired destination. */
	state.rdi = (uintptr_t)(page + 32);
	slot.offsets[0] = 32;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_FREED);
	brobs_tracker_failed = 0;
	brobs_channel_live = channel_live;
	/* A live split/reused allocation supersedes an overlapping tombstone. */
	allocator_event(0, 8, 0, (uintptr_t)(page + 72));
	*(uint64_t *)(page + 72) = 119;
	state.rdi = (uintptr_t)(page + 72);
	slot.offsets[0] = 0;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 119);
	allocator_event(3, (uintptr_t)(page + 72), 0, 0);
	allocator_event(3, (uintptr_t)(page + 96), 0, 0);
	state.rdi = (uintptr_t)page;
	CHECK(mprotect(page + 4096, 4096, PROT_NONE) == 0);
	state.rdi = (uintptr_t)(page + 4092);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_UNMAPPED);
	state.rdi = (uintptr_t)(page + 4096);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_UNMAPPED);
	CHECK(munmap(page, 8192) == 0);
	state.rdi = (uintptr_t)page;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_UNMAPPED);
	return 0;
}

static int check_realloc_notifications(void)
{
	uint64_t old = 0x3000000000ULL, moved = old + 4096, value = 0;
	struct STATE state = {.rdi = old};
	struct brobs_slot slot = {.kind = BROBS_HEAP_META, .root_kind = BROBS_ROOT_REG,
	                         .root_index = 5, .width = 8, .meta_op = BROBS_OBJ_SIZE};
	allocator_event(0, 64, 0, old);
	allocator_event(0, 64, 0, moved);
	allocator_event(3, moved, 0, 0);
	uint64_t last = brobs_last[2];
	allocator_event(2, old, 128, 0);
	CHECK(brobs_last[2] == last);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 64);
	allocator_event(2, old, 16, old);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 16);
	state.rdi = old + 40;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OOB);
	allocator_event(2, old, 32, moved); /* Destination reuses an exact tombstone. */
	state.rdi = old;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_FREED);
	state.rdi = moved;
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 32);
	allocator_event(2, moved, 0, 0);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_FREED);
	allocator_event(2, 0, 8, moved); /* realloc(NULL,n) creates a live object. */
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 8);
	allocator_event(2, moved, 0, moved); /* Non-NULL zero-size result has no readable byte. */
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OOB);
	allocator_event(3, moved, 0, 0);
	return 0;
}

static int check_churn_child(void)
{
	uint64_t *live = tracked_malloc(8);
	CHECK(live != NULL);
	*live = 173;
	/* Collision chain: retiring/removing its non-head entry must not hide
	 * the live allocation sharing the same bucket. */
	uint64_t retired = 0x2000000000ULL, collision = retired + 0x100010;
	CHECK(brobs_bucket(retired) == brobs_bucket(collision));
	allocator_event(0, 8, 0, retired);
	allocator_event(0, 8, 0, collision);
	allocator_event(3, retired, 0, 0);
	struct STATE state = {.rdi = collision};
	struct brobs_slot slot = {.kind = BROBS_HEAP_META, .root_kind = BROBS_ROOT_REG,
	                         .root_index = 5, .width = 8};
	uint64_t value = 0, recent = 0;
	for (unsigned i = 0; i < 2 * BROBS_OBJECT_CAPACITY + 4097; ++i) {
		recent = 0x4000000000ULL + (uint64_t)i * 16;
		allocator_event(0, 8, 0, recent);
		allocator_event(3, recent, 0, 0);
		if (!(i % 4096)) {
			CHECK(!brobs_tracker_failed);
			CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 8);
			CHECK(brobs_hop(&state, 0, (uintptr_t)live, 0, 8, 1, &value) == BR_OBS_OK
			      && value == 173);
		}
	}
	/* Revive both tail and head tombstones, then churn again; queue links
	 * must survive exact-base reuse as well as recycled hash entries. */
	allocator_event(0, 16, 0, recent);
	allocator_event(3, recent, 0, 0);
	uint64_t oldest = brobs_objects[brobs_retired_head - 1].begin;
	allocator_event(0, 32, 0, oldest);
	allocator_event(3, oldest, 0, 0);
	allocator_event(0, 8, 0, 0x5000000000ULL);
	CHECK(!brobs_tracker_failed);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_OK && value == 8);
	/* Retire through the preserved collision lookup, not a linear fallback. */
	allocator_event(3, collision, 0, 0);
	CHECK(brobs_slot_value(&state, 0, &slot, &value) == BR_OBS_FREED);
	CHECK(brobs_hop(&state, 0, (uintptr_t)live, 0, 8, 1, &value) == BR_OBS_OK && value == 173);
	tracked_free(live);
	return 0;
}

static int check_churn(void)
{
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) exit(check_churn_child() ? 1 : 0);
	int status;
	CHECK(waitpid(child, &status, 0) == child && status == 0);
	return 0;
}

/* Unused p0 state must not even drain the observation channel. A queued
 * partial predecessor is otherwise drained by every real memory probe. */
static int check_neutral_observation_skip(const struct STATE *state)
{
	int logs[2];
	CHECK(pipe(logs) == 0);
	const int saved_patch_fd = patch_fd;
	patch_fd = logs[1];
	selected_invalid = 0;
	compile_selected_descriptor("p0");
	for (unsigned truncated = 0; truncated < 2; ++truncated) {
		int capture[2];
		cache_fd = -1;
		cache_truncated = truncated;
		if (truncated) {
			CHECK(pipe(capture) == 0);
			cache_fd = capture[1];
		}
		const uint64_t pending = 0x123456789abcdef0ULL;
		uint64_t observed = 0;
		CHECK(write(brobs_pipe[1], &pending, sizeof(pending)) == sizeof(pending));
		CHECK(dest(state) == NULL);
		CHECK(read(brobs_pipe[0], &observed, sizeof(observed)) == sizeof(observed));
		CHECK(observed == pending);
		if (truncated) {
			close(capture[1]);
			uint8_t extra;
			CHECK(read(capture[0], &extra, 1) == 0);
			close(capture[0]);
		}
	}
	cache_fd = -1;
	cache_truncated = 0;
	/* Re-enabled capture must obtain real state rather than stale/no data. */
	CHECK(check_descriptor(state, "p0", 0, BR_OBS_OK) == 0);
	close(logs[1]);
	char rows[256] = {0};
	const char *expected =
		"[patch] [id 1] [br 0] [v 0]\n"
		"[patch] [id 1] [br 0] [v 0]\n"
		"[patch] [id 1] [br 0] [v 0]\n";
	CHECK(read(logs[0], rows, sizeof(rows) - 1) == (ssize_t)strlen(expected));
	CHECK(strcmp(rows, expected) == 0);
	close(logs[0]);
	patch_fd = saved_patch_fd;
	return 0;
}

static int check_decision_observations(struct STATE *state, struct fixture_node *root)
{
	const int saved_patch_fd = patch_fd;
	patch_fd = cache_fd = -1;
	const uint64_t pending = 0x123456789abcdef0ULL;
	uint64_t received = 0;
	/* Only register-backed slots 0 and 13 are needed. An unrelated kernel
	 * probe would drain the queued word, even if the decision looked right. */
	CHECK(write(brobs_pipe[1], &pending, sizeof(pending)) == sizeof(pending));
#ifdef BRPATCH_CWE805
	compile_selected_descriptor("c3AV13c5o0Go13");
	CHECK(dest(state) == NULL);
	state->rax = 0;
	CHECK(dest(state) == (const void *)TAOSC_DEST);
#else
	compile_selected_descriptor("AV13>o13o0");
	CHECK(dest(state) == (const void *)TAOSC_DEST);
	state->rax = 1;
	CHECK(dest(state) == (const void *)TAOSC_DEST);
	state->rbx = 0;
	CHECK(dest(state) == NULL);
	state->rbx = -1;
#endif
	state->rax = -1;
	CHECK(read(brobs_pipe[0], &received, sizeof(received)) == sizeof(received));
	CHECK(received == pending);
	/* Even after truncation, requested payloads come from this hit. */
	cache_truncated = 1;
#ifdef BRPATCH_CWE805
	compile_selected_descriptor("c3AV2c5o2!u42");
#else
	compile_selected_descriptor("AV2=o2p42");
#endif
	CHECK(dest(state) == (const void *)TAOSC_DEST);
	root->value = 43;
	CHECK(dest(state) == NULL);
	root->value = 42;
	cache_truncated = 0;
	patch_fd = saved_patch_fd;
	return 0;
}

int main(void)
{
	init(0, NULL, fixture_env);
	CHECK(brobs_channel_live && brobs_validate_channel());
	uint64_t *globals = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
	                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(globals != MAP_FAILED);
	struct fixture_node *leaf = tracked_calloc(1, sizeof(*leaf));
	struct fixture_node *root = tracked_malloc(sizeof(*root));
	CHECK(leaf && root);
	leaf->value = 73;
	root->next = (uintptr_t)leaf;
	root->value = 42;
	globals[0] = (uint32_t)-7;
	globals[1] = (uintptr_t)root;
	globals[2] = UINT64_MAX;
	uint64_t stack = (uintptr_t)root;
	struct STATE state = {
		.rax = -1, .rbx = -1, .rdi = (uintptr_t)root,
		.rsi = (uintptr_t)root + 4, .rsp = (uintptr_t)&stack,
		.rip = (uintptr_t)globals + BROBS_PATCH_LOCATION,
	};
	struct brobs_capture capture;
	brobs_capture(&state, &capture);
	const uint64_t expected[BROBS_COUNT] = {
		UINT64_MAX, (uint64_t)-7, 42, 42, 42, 42, 73,
		16, 12, 1, 4, 16, UINT64_MAX, UINT32_MAX,
	};
	for (unsigned i = 0; i < BROBS_COUNT; ++i) {
		CHECK(capture.status[i] == BR_OBS_OK);
		CHECK(capture.values[i] == expected[i]);
	}
	CHECK(check_neutral_observation_skip(&state) == 0);
	CHECK(check_decision_observations(&state, root) == 0);
	CHECK(check_stack_reads((uintptr_t)root) == 0);
	CHECK(check_channel_faults((uintptr_t)globals) == 0);
	uint64_t value;
	CHECK(brobs_hop(&state, (uintptr_t)globals, (uintptr_t)root, -1, 1, 1, &value) == BR_OBS_OOB);
	CHECK(brobs_hop(&state, (uintptr_t)globals, (uintptr_t)root, 16, 1, 1, &value) == BR_OBS_OOB);

#ifdef BRPATCH_CWE805
	memset(buffers, 0, sizeof(buffers));
	CHECK(check_descriptor(&state, "c4p3q1", 1, BR_OBS_OK) == 0); /* 0 <= empty */
	CHECK(check_descriptor(&state, "c3AV1c5o1Gp3", 0, BR_OBS_OK) == 0);
	CHECK(check_descriptor(&state, "c3I2", 1, BR_OBS_OK) == 0);
	CHECK(check_descriptor(&state, "c5o0=u18446744073709551615", 0, BR_OBS_OK) == 0);
	CHECK(check_descriptor(&state, "c5o2!u42", 1, BR_OBS_OK) == 0);
	CHECK(check_descriptor(&state, "c5o2<o0", 0, BR_OBS_OK) == 0);
	CHECK(check_descriptor(&state, "c5o2Lu42", 0, BR_OBS_OK) == 0);
	CHECK(check_descriptor(&state, "c5o0>o2", 0, BR_OBS_OK) == 0);
	CHECK(check_descriptor(&state, "c3Oc4o0q2c5o0Gu724", 2, BR_OBS_OK) == 0);
	CHECK(check_descriptor(&state, "c3Oc5o0Gu724c4o0q2", 0, BR_OBS_OK) == 0);
	buffers[255] = (struct clamp){10, 34};
	cwe805_buffers_changed();
	CHECK(check_descriptor(&state, "c4o8q2", 0, BR_OBS_OK) == 0);
	CHECK(check_descriptor(&state, "c2o8q2", 1, BR_OBS_OK) == 0);
	struct br_predicate emitted;
	get_patch_pred(1, &emitted);
	CHECK(CWE805_branch_taken(&state, &emitted, &capture) == 0);
	state.rdx = -1;
	CHECK(CWE805_branch_taken(&state, &emitted, &capture) == 1);
	state.rdx = 0;
	buffers[255] = (struct clamp){10, 20};
	cwe805_buffers_changed();
	CHECK(CWE805_branch_taken(&state, &emitted, &capture) == 1);
	buffers[254] = (struct clamp){100, 200};
	cwe805_buffers_changed();
	CHECK(check_descriptor(&state, "c3Ac1o7c2o8q1", 1, BR_OBS_OK) == 0);
	buffers[255].end = 100;
	cwe805_buffers_changed();
	CHECK(check_descriptor(&state, "c3Ac1o7c2o8q1", 0, BR_OBS_OK) == 0);
	/* !valid(o2) || (o2 >= s->rdx): a valid value must reach the comparison. */
	get_patch_pred(2, &emitted);
	state.rdx = 42;
	CHECK(CWE805_branch_taken(&state, &emitted, &capture) == 0);
	CHECK(check_descriptor(&state, "c3OI2c5o2Gp3", 0, BR_OBS_OK) == 0);
	state.rdx = 43;
	CHECK(CWE805_branch_taken(&state, &emitted, &capture) == 1);
	CHECK(check_descriptor(&state, "c3OI2c5o2Gp3", 1, BR_OBS_OK) == 0);
#else
	CHECK(check_descriptor(&state, "=o2p42", 1, BR_OBS_OK) == 0);
#endif
	state.rdi = 0;
#ifdef BRPATCH_CWE805
	CHECK(check_descriptor(&state, "c3AV2c1o2", 1, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "c1o2", 2, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "c3OV0c1o2", 0, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "c3AV2c5o2Gp3", 1, BR_OBS_NULL) == 0);
	brobs_capture(&state, &capture);
	CHECK(CWE805_branch_taken(&state, &emitted, &capture) == 0);
	CHECK(check_descriptor(&state, "c3I2", 0, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "c3OI2c5o2Gp3", 0, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "c3Oc5o2Gp3I2", 2, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "c5o2Gp3", 2, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "c3Oc5o0=o2V0", 2, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "c3OV0c5o0=o2", 0, BR_OBS_NULL) == 0);
#else
	CHECK(check_descriptor(&state, "AV2=o2p42", 0, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "=o2p42", 2, BR_OBS_NULL) == 0);
	CHECK(check_descriptor(&state, "Op1=o2p42", 1, BR_OBS_NULL) == 0);
	compile_selected_descriptor("c3I2");
	CHECK(selected_invalid);
#endif
	struct br_node nodes[BR_MAX_NODES];
	struct br_predicate predicate;
	CHECK(parse_predicate("Op1o14", &predicate, nodes, BR_MAX_NODES) < 0);
	CHECK(parse_predicate("I2", &predicate, nodes, BR_MAX_NODES) < 0);
	CHECK(parse_predicate("Op1I2", &predicate, nodes, BR_MAX_NODES) < 0);
	CHECK(parse_predicate("c3OV0c1o14", &predicate, nodes, BR_MAX_NODES) < 0);
	const char *invalid_cwe[] = {
		"c3OV0I14", "c3I", "c3I-1", "c3I18446744073709551616", "c3!V0",
		"c3OV0c5o14Gu0", "c3OV0c5o0Go14", "c3OV0c5o0Gp16", "c3OV0c4o14q1",
		"c5o0Gu18446744073709551616", "c5o0Gs8i0", "c5o0+o0", "c5p0Gu1",
		"c4s64i0q1", "c4u0q1", "c4p0q3", "c5o0Gu1q1", "c5o0",
	};
	for (unsigned i = 0; i < sizeof(invalid_cwe) / sizeof(*invalid_cwe); i++)
		CHECK(parse_predicate(invalid_cwe[i], &predicate, nodes, BR_MAX_NODES) < 0);
	state.rdi = 0x600000000000ULL;
	brobs_capture(&state, &capture);
	CHECK(capture.status[2] == BR_OBS_UNMAPPED && capture.values[2] == 0);
	state.rdi = (uintptr_t)root;
	CHECK(mprotect(globals, 4096, PROT_NONE) == 0);
	brobs_capture(&state, &capture);
	CHECK(capture.status[1] == BR_OBS_UNMAPPED && capture.status[3] == BR_OBS_UNMAPPED);
	CHECK(mprotect(globals, 4096, PROT_READ | PROT_WRITE) == 0);

	/* Evaluation and serialization reuse exactly the same immutable hit. */
	brobs_capture(&state, &capture);
	root->value = 99;
	CHECK(parse_predicate("=o2p42", &predicate, nodes, BR_MAX_NODES) == 0);
	int invalid = 0;
	CHECK(evaluate_predicate(&state, &predicate, &capture, &invalid) == 1 && !invalid);
	int fds[2];
	CHECK(pipe(fds) == 0);
	cache_fd = fds[1];
	capture_snapshot(&state, 3, 1, 0, &capture);
	close(fds[1]);
	struct fixture_record record;
	CHECK(read_record(fds[0], &record) == 0 && record.values[2] == 42);
	close(fds[0]);
	cache_fd = -1;

	/* A live root pointing at a retired leaf never probes freed bytes. */
	uintptr_t leaf_address = (uintptr_t)leaf;
	tracked_free(leaf);
	brobs_capture(&state, &capture);
	CHECK(capture.status[2] == BR_OBS_OK);
	CHECK(capture.status[6] == BR_OBS_FREED && capture.status[11] == BR_OBS_FREED);

	/* Real overflow/failure leave pre-existing allocations usable. */
	volatile size_t huge = SIZE_MAX;
	CHECK(tracked_calloc(huge, 2) == NULL && !brobs_tracker_failed);
	CHECK(tracked_realloc(root, huge) == NULL);
	CHECK(brobs_hop(&state, (uintptr_t)globals, (uintptr_t)root, 8, 4, 1, &value) == BR_OBS_OK && value == 99);
	uintptr_t old_root = (uintptr_t)root;
	struct fixture_node *moved = tracked_realloc(root, 4096);
	CHECK(moved && moved->value == 99);
	if ((uintptr_t)moved != old_root)
		CHECK(brobs_hop(&state, (uintptr_t)globals, old_root, 0, 1, 1, &value) == BR_OBS_FREED);
	root = moved;
	void *shrunk = tracked_realloc(root, 8);
	CHECK(shrunk);
	CHECK(brobs_hop(&state, (uintptr_t)globals, (uintptr_t)shrunk, 8, 1, 1, &value) == BR_OBS_OOB);
	uintptr_t old_shrunk = (uintptr_t)shrunk;
	void *zero = tracked_realloc(shrunk, 0);
	if (zero) {
		CHECK(brobs_hop(&state, (uintptr_t)globals, (uintptr_t)zero, 0, 1, 1, &value) == BR_OBS_OOB);
		tracked_free(zero);
	} else {
		CHECK(brobs_hop(&state, (uintptr_t)globals, old_shrunk, 0, 1, 1, &value) == BR_OBS_FREED);
	}
	tracked_free(NULL);
	state.rdi = leaf_address;
	brobs_capture(&state, &capture);
	CHECK(capture.status[2] == BR_OBS_FREED && capture.values[2] == 0);
	CHECK(munmap(globals, 4096) == 0);
	brobs_capture(&state, &capture);
	CHECK(capture.status[1] == BR_OBS_UNMAPPED);
	CHECK(check_untracked_payload() == 0);
	CHECK(check_realloc_notifications() == 0);
	CHECK(check_unmatched_return() == 0);
	CHECK(check_entry_frames() == 0);
	CHECK(check_nesting() == 0);
	CHECK(check_churn() == 0);
	CHECK(check_capacity() == 0);
	return 0;
}
