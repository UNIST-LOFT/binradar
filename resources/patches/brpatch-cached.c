/*
 * Multi-predicate execution cache for BinRadar's concrete verifier.
 *
 * The concrete verifier selects one runtime predicate per process through
 * TAOSC_PRED.  The BinRadar tracer selects a runtime id and descriptor through
 * the extended BINRADAR_PATCH_SHM_KEY segment when PATCH_ID=123456.  Both modes
 * execute the predicate exactly as brpatch.c does, write the ordinary text
 * patch row on PATCH_FD, and record every pre-branch state plus the selected
 * branch on the separate binary PATCH_CACHED_FD channel.  Other predicates
 * may reuse the process result only when their complete branch vectors match.
 *
 * Both ERM families record the 16 register slots and BRCACHE_STACK_SIZE bytes
 * from state->rsp.  BRPATCH_CWE805 builds additionally record the 256 allocation
 * clamps populated by the same mark/set_size/set_base instrumentation as the
 * final .brpatched artifact.
 */

#define BINRADAR_EVAL_ONLY
#define init brpatch_base_init
#include "brpatch.c"
#undef init

/* e9patch's freestanding stdlib only forward-declares shmid_ds.  BinRadar's
 * patch runtime is x86-64 Linux; this layout matches its ipc64 ABI and lets
 * init verify the actual segment extent before reading the flexible payload. */
#ifndef IPC_STAT
#define IPC_STAT 2
#endif
struct shmid_ds {
	uint8_t shm_perm[48];
	size_t shm_segsz;
	uint8_t remainder[56];
};
_Static_assert(sizeof(struct shmid_ds) == 112,
	"unexpected x86-64 Linux shmid_ds layout");

#ifndef TAOSC_DEST
#error "TAOSC_DEST must be the patch destination address"
#endif

#define BRCACHE_SNAPSHOT_MAGIC 0x48435242u /* little-endian bytes "BRCH" */
#define BRCACHE_SNAPSHOT_VERSION 4u
#define BRCACHE_FLAG_TRUNCATED 1u
#define BRCACHE_FLAG_CWE805 2u
#define BRCACHE_FLAG_INVALID 4u
#define BRCACHE_FLAG_HAS_OBS 8u
#define BRCACHE_DEFAULT_MAX_HITS 65536u
#define BRCACHE_DEFAULT_MAX_BYTES (8u * 1024u * 1024u)
#define BRCACHE_MAX_STACK_SIZE (1024u * 1024u)

/* The first two words are the legacy brpatch.c patch-id/iteration ABI. */
struct brcache_patch_selector {
	uint32_t patch_id;
	uint32_t iteration;
	uint32_t descriptor_length;
	uint32_t descriptor_capacity;
	char descriptor[];
};

_Static_assert(offsetof(struct brcache_patch_selector, descriptor) == 16,
	"cached selector header layout changed");

struct brcache_snapshot_header {
	uint32_t magic;
	uint32_t version;
	uint32_t patch_id;
	uint32_t branch;
	uint64_t stack_size;
	uint64_t flags;
	uint32_t obs_count;
	uint32_t obs_plan_crc32;
};

_Static_assert(sizeof(struct brcache_snapshot_header) == 40,
	"cached snapshot header layout changed");

static uint64_t cache_stack_size;
static uint64_t cache_max_hits = BRCACHE_DEFAULT_MAX_HITS;
static uint64_t cache_max_bytes = BRCACHE_DEFAULT_MAX_BYTES;
static uint64_t cache_hit_count;
static uint64_t cache_captured_bytes;
static int cache_truncated;
static int cache_fd = -1;
static const struct brcache_patch_selector *cache_selector;
static size_t cache_selector_size;
static mutex_t cache_mutex = MUTEX_INITIALIZER;
static int selected_initialized;
static int selected_invalid;
static uint32_t selected_patch_id;
static uint32_t selected_iteration;
static struct br_predicate selected_predicate;

/* Selected descriptor is compiled once in this child-owned bounded arena. */
static struct br_node selected_nodes[BR_MAX_NODES];

static void attach_cache_selector(void)
{
	if (env_patch_id != MAGIC_VALUE_PATCH || patch_shm == NULL)
		return;
	const key_t key = (key_t)getenvul("BINRADAR_PATCH_SHM_KEY");
	if (!key)
		return;
	const int shmid = shmget(key, 1, 0666);
	if (shmid < 0)
		return;
	struct shmid_ds info;
	if (shmctl(shmid, IPC_STAT, &info) < 0
			|| info.shm_segsz < sizeof(struct brcache_patch_selector))
		return;
	cache_selector = (const struct brcache_patch_selector *)patch_shm;
	cache_selector_size = info.shm_segsz;
}

static void compile_selected_descriptor(const char *encoded);

void init(int argc, const char *const *argv, char **envp)
{
	brpatch_base_init(argc, argv, envp);
	if (getenvul("PATCH_FD") <= 2)
		patch_fd = -1;
	const uint32_t fd = getenvul("PATCH_CACHED_FD");
	if (fd > 2)
		cache_fd = (int)fd;
	attach_cache_selector();
	const uint64_t stack_size = getenvull("BRCACHE_STACK_SIZE");
	if (stack_size <= BRCACHE_MAX_STACK_SIZE)
		cache_stack_size = stack_size;
	const uint64_t max_hits = getenvull("BRCACHE_MAX_HITS");
	if (max_hits > 0)
		cache_max_hits = max_hits;
	const uint64_t max_bytes = getenvull("BRCACHE_MAX_BYTES");
	if (max_bytes > 0)
		cache_max_bytes = max_bytes;
	/* Guest code may overwrite envp or unset TAOSC_PRED before the first
	 * instrumented hit.  Concrete selection must own its parsed nodes now.
	 * SHM selection stays deferred until the child observes publication. */
	if (env_patch_id != MAGIC_VALUE_PATCH) {
		selected_patch_id = env_patch_id;
		compile_selected_descriptor(getenv("TAOSC_PRED"));
	}
}

static int write_all(int fd, const void *buf, size_t count)
{
	const char *p = buf;
	while (count > 0) {
		const ssize_t n = write(fd, p, count);
		if (n <= 0)
			return -1;
		p += n;
		count -= (size_t)n;
	}
	return 0;
}

/* Gather one concrete record, never buffer across hits. The forkserver
 * traces individual write payloads (not writev) for snapshot provenance.
 * A short writev resumes at its exact byte offset using the same scalar path. */
static int write_record_parts(const struct iovec *parts, unsigned count, size_t size)
{
	size_t skip = 0;
	if (env_patch_id != MAGIC_VALUE_PATCH) {
		ssize_t n = syscall(SYS_writev, cache_fd, parts, count);
		if (n <= 0) return -1;
		if ((size_t)n == size) return 0;
		skip = n;
	}
	for (unsigned i = 0; i < count; ++i) {
		size_t bytes = parts[i].iov_len;
		if (skip >= bytes) {
			skip -= bytes;
			continue;
		}
		const uint8_t *base = parts[i].iov_base;
		if (write_all(cache_fd, base + skip, bytes - skip) < 0) return -1;
		skip = 0;
	}
	return 0;
}

#ifdef BRPATCH_CWE805
struct brcache_entry {
	uint32_t index;
	uint64_t begin, end;
} __attribute__((packed));
_Static_assert(sizeof(struct brcache_entry) == 20, "unexpected sparse clamp layout");

/* Serialized by cache_mutex. Only the clamp bytes can repeat; every record
 * still contains a fresh header, registers, stack and complete observations. */
static struct iovec sparse_clamps(void)
{
	static uint64_t generation;
	static struct {
		uint32_t count;
		struct brcache_entry entries[256];
	} sparse;
	if (generation != cwe805_layout_generation) {
		sparse.count = 0;
#ifdef BRPATCH_CWE805_PLT
		const unsigned limit = cwe805_projection_count;
#else
		const unsigned limit = 256;
#endif
		for (unsigned i = 0; i < limit; ++i) {
			if (!buffers[i].begin && !buffers[i].end) continue;
			sparse.entries[sparse.count++] = (struct brcache_entry){
				i, buffers[i].begin, buffers[i].end};
		}
		generation = cwe805_layout_generation;
	}
	return (struct iovec){&sparse, sizeof(sparse.count) + sparse.count * sizeof(*sparse.entries)};
}
#endif

static void write_marker(uint32_t patch_id, int branch, uint64_t flags)
{
	const struct brcache_snapshot_header header = {
		.magic = BRCACHE_SNAPSHOT_MAGIC,
		.version = BRCACHE_SNAPSHOT_VERSION,
		.patch_id = patch_id,
		.branch = (uint32_t)branch,
		.stack_size = 0,
		.flags = flags | (BROBS_COUNT ? BRCACHE_FLAG_HAS_OBS : 0),
		.obs_count = BROBS_COUNT,
		.obs_plan_crc32 = BROBS_PLAN_CRC32,
	};
	(void)write_all(cache_fd, &header, sizeof(header));
}

static void capture_snapshot(const struct STATE *state, uint32_t patch_id,
                             int branch, int invalid,
                             const struct brobs_capture *observations)
{
	if (cache_fd < 0 || cache_truncated)
		return;
	while (mutex_lock(&cache_mutex) < 0);
	if (cache_truncated) {
		mutex_unlock(&cache_mutex);
		return;
	}

	uint64_t flags = 0;
#ifdef BRPATCH_CWE805
	flags |= BRCACHE_FLAG_CWE805;
#endif
	if (invalid) {
		write_marker(patch_id, branch, flags | BRCACHE_FLAG_INVALID);
		mutex_unlock(&cache_mutex);
		return;
	}

	if (cache_hit_count >= cache_max_hits) goto truncated;
	uint64_t record_size = sizeof(struct brcache_snapshot_header)
		+ 16 * sizeof(uint64_t) + cache_stack_size
		+ BROBS_STATUS_BYTES + BROBS_COUNT * sizeof(uint64_t);
#ifdef BRPATCH_CWE805
	struct iovec sparse = sparse_clamps();
	record_size += sparse.iov_len;
#endif
	if (cache_captured_bytes > cache_max_bytes || record_size > cache_max_bytes - cache_captured_bytes)
		goto truncated;

	const struct brcache_snapshot_header header = {
		.magic = BRCACHE_SNAPSHOT_MAGIC,
		.version = BRCACHE_SNAPSHOT_VERSION,
		.patch_id = patch_id,
		.branch = (uint32_t)branch,
		.stack_size = cache_stack_size,
		.flags = flags | (BROBS_COUNT ? BRCACHE_FLAG_HAS_OBS : 0),
		.obs_count = BROBS_COUNT,
		.obs_plan_crc32 = BROBS_PLAN_CRC32,
	};
	int64_t regs[16];
	state_to_env(state, regs);
	const struct iovec parts[] = {
		{(void *)&header, sizeof(header)},
#ifdef BRPATCH_CWE805
		sparse,
#endif
		{regs, sizeof(regs)},
		{(void *)state->rsp, cache_stack_size},
#if BROBS_COUNT > 0
		{(void *)observations->status, sizeof(observations->status)},
		{(void *)observations->values, sizeof(observations->values)},
#endif
	};
	if (write_record_parts(parts, sizeof(parts) / sizeof(*parts), record_size) < 0) {
		cache_truncated = 1;
	} else {
		cache_captured_bytes += record_size;
		cache_hit_count++;
	}
	mutex_unlock(&cache_mutex);
	return;

truncated:
	cache_truncated = 1;
	write_marker(patch_id, branch, flags | BRCACHE_FLAG_TRUNCATED);
	mutex_unlock(&cache_mutex);
}

static const char *select_descriptor(uint32_t *patch_id,
                                     uint32_t *iteration, int *invalid,
                                     int *unpublished)
{
	*patch_id = env_patch_id;
	*iteration = 0;
	*unpublished = 0;
	if (cache_selector == NULL) {
		*patch_id = 0;
		*invalid = 1;
		return NULL;
	}
	*patch_id = cache_selector->patch_id;
	*iteration = cache_selector->iteration;
	if (*iteration == 0) {
		/* The patched call can precede the tracer entrypoint.  Iteration 0
		 * is the publication sentinel; preserve original control flow and
		 * leave selection uninitialized for the forkserver child. */
		*unpublished = 1;
		return NULL;
	}
	const uint32_t length = cache_selector->descriptor_length;
	const uint32_t capacity = cache_selector->descriptor_capacity;
	const size_t header_size = offsetof(struct brcache_patch_selector,
	                                    descriptor);
	if (capacity == 0 || capacity > cache_selector_size - header_size
			|| length >= capacity
			|| cache_selector->descriptor[length] != '\0'
			|| memchr(cache_selector->descriptor, '\0', length) != NULL) {
		*invalid = 1;
		return NULL;
	}
	return cache_selector->descriptor;
}

static void compile_selected_descriptor(const char *encoded)
{
	if (!selected_invalid &&
	    (encoded == NULL ||
	     parse_predicate(encoded, &selected_predicate, selected_nodes,
	                     BR_MAX_NODES) < 0))
		selected_invalid = 1;
	if (!selected_invalid &&
	    selected_predicate.stack_bytes > cache_stack_size)
		selected_invalid = 1;
#ifndef BRPATCH_CWE805
	if (!selected_invalid && selected_predicate.kind == BR_PRED_CWE805)
		selected_invalid = 1;
#else
	/* The reserved p0 parses as BR_PRED_FALSE in either family. */
	if (!selected_invalid && selected_predicate.kind == BR_PRED_GENERIC)
		selected_invalid = 1;
#endif
	if (!selected_invalid) br_prepare_inputs(&selected_predicate);
	selected_initialized = 1;
}

/* E9 action: if dest(state)@brpatch-cached goto */
const void *dest(const struct STATE *state)
{
	if (!selected_initialized) {
		int unpublished = 0;
		const char *encoded = select_descriptor(&selected_patch_id,
		                                      &selected_iteration,
		                                      &selected_invalid,
		                                      &unpublished);
		if (unpublished)
			return NULL;
		compile_selected_descriptor(encoded);
	}
	int invalid = selected_invalid;
	struct brobs_capture captured;
	/* The single guest thread owns capture state. The writer still emits
	 * the first limit/invalid marker before any repair action. */
	const int recording = cache_fd >= 0 && !cache_truncated;
	const int branch = invalid ? 0
		: br_decide(state, &selected_predicate, &captured, recording, &invalid);
	log_patch(selected_patch_id, branch, selected_iteration);
	if (recording)
		capture_snapshot(state, selected_patch_id, branch, invalid, &captured);
	return repair_action(branch, (const void *)TAOSC_DEST);
}
