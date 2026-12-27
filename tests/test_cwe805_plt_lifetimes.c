/* Exercise the real guard, projection and writer without dereferencing any
 * synthetic heap interval. Also built with the canonical empty plan. */
#define TAOSC_DEST 0x1234
#include "../resources/patches/brpatch-cached.c"
#define CHECK(condition) do { if (!(condition)) { \
    printf("PLT runtime check failed at line %d\n", __LINE__); return 1; \
} } while (0)

static uint8_t arena[128];
static uint64_t frame = 0x401000;

static void entry(unsigned kind, uint64_t first, uint64_t second)
{
    cwe805_alloc_entry(0x400000, kind, first, second, (uintptr_t)&frame);
}

static void leave(uint64_t result)
{
    cwe805_alloc_leave(0, frame, result, (uintptr_t)&frame + 8);
}

/* Independent, uncached oracle for the original projection's exact-base,
 * first-containing, register order, dedup and latest-allocation rules. */
static struct brobs_object *reference_object(uint64_t address)
{
    struct brobs_object *exact = brobs_exact(address);
    if (exact && exact->state == 1 && exact->size) return exact;
    for (uint32_t i = 0; i < brobs_object_count; ++i) {
        struct brobs_object *object = &brobs_objects[i];
        if (object->state == 1 && address >= object->begin
            && address - object->begin < object->size) return object;
    }
    return NULL;
}

static void reference_append(struct clamp expected[256], unsigned *count,
                             struct brobs_object *object)
{
    if (!object || object->state != 1 || !object->size || *count == 256) return;
    for (unsigned i = 0; i < *count; ++i)
        if (expected[i].begin == object->begin) return;
    expected[(*count)++] = (struct clamp){object->begin, object->begin + object->size};
}

static void reference_projection(const struct STATE *state, struct clamp expected[256])
{
    memset(expected, 0, 256 * sizeof(*expected));
    unsigned count = 0;
    int64_t regs[16];
    state_to_env(state, regs);
    for (unsigned k = 0; k < 16; ++k)
        reference_append(expected, &count, reference_object((uint64_t)regs[k]));
    for (unsigned k = 0; k < 256; ++k) {
        uint32_t link = brobs_recent[(brobs_recent_head - 1u - k) & 255u];
        if (link) reference_append(expected, &count, &brobs_objects[link - 1]);
    }
    for (uint32_t i = brobs_object_count; i > 0 && count < 256; --i)
        reference_append(expected, &count, &brobs_objects[i - 1]);
}

static int check_projection(const struct STATE *state)
{
    struct clamp expected[256];
    reference_projection(state, expected);
    cwe805_sync_live_buffers(state);
    CHECK(memcmp(buffers, expected, sizeof(expected)) == 0);
    return 0;
}

static int check_lifetimes(void)
{
    const uint64_t old = (uintptr_t)arena;
    const uint64_t moved = (uintptr_t)(arena + 64);
    struct STATE state = {.rax = old + 20, .rdi = old};
    entry(0, 32, 0);
    leave(old);
    CHECK(cwe805_plt_access_in_bounds(old + 1, 8));
    CHECK(cwe805_plt_access_in_bounds(old + 31, 1));
    CHECK(!cwe805_plt_access_in_bounds(old + 31, 2));
    CHECK(!cwe805_plt_access_in_bounds(old + 32, 1));
    CHECK(!cwe805_plt_access_in_bounds(old + 1, UINT64_MAX));
    CHECK(check_projection(&state) == 0);

    /* Pending or unobserved realloc is UNKNOWN, never stale live bounds. */
    entry(2, old, 8);
    CHECK(!cwe805_plt_access_in_bounds(old + 20, 1));
    CHECK(check_projection(&state) == 0);
#if BROBS_COUNT > 0
    CHECK(brobs_object_range(brobs_exact(old), old, 1) == BR_OBS_UNMAPPED);
#endif
    /* A second PLT trampoline must retain the original failure snapshot. */
    cwe805_alloc_entry(0x400010, 2, old, 8, (uintptr_t)&frame);
    cwe805_alloc_leave(0, frame + 1, 0, (uintptr_t)&frame + 8);
    CHECK(!cwe805_plt_access_in_bounds(old + 20, 1));
    leave(0); /* Observed positive-size failure restores old bounds. */
    CHECK(cwe805_plt_access_in_bounds(old + 31, 1));
    CHECK(check_projection(&state) == 0);

    entry(2, old, 8);
    leave(old); /* In-place shrink must remove the old tail clamp. */
    CHECK(cwe805_plt_access_in_bounds(old + 7, 1));
    CHECK(!cwe805_plt_access_in_bounds(old + 7, 2));
    CHECK(!cwe805_plt_access_in_bounds(old + 8, 1));
    CHECK(check_projection(&state) == 0);
#if BROBS_COUNT > 0
    CHECK(brobs_object_range(brobs_exact(old), old + 8, 1) == BR_OBS_OOB);
#endif

    entry(2, old, 48);
    leave(moved);
    CHECK(!cwe805_plt_access_in_bounds(old, 1));
    CHECK(cwe805_plt_access_in_bounds(moved + 47, 1));
    CHECK(check_projection(&state) == 0);
#if BROBS_COUNT > 0
    CHECK(brobs_object_range(brobs_exact(old), old, 1) == BR_OBS_FREED);
    CHECK(brobs_last[0] == moved);
#endif

    entry(2, moved, 0);
    leave(0);
    CHECK(!cwe805_plt_access_in_bounds(moved, 1));
    CHECK(check_projection(&state) == 0);
#if BROBS_COUNT > 0
    CHECK(brobs_object_range(brobs_exact(moved), moved, 1) == BR_OBS_FREED);
#endif
    entry(1, 4, 8); /* calloc success and reuse of a retired exact base. */
    leave(old);
    CHECK(cwe805_plt_access_in_bounds(old + 31, 1));
    CHECK(check_projection(&state) == 0);
    entry(2, old, 0);
    leave(old); /* Non-NULL zero-size result still has no accessible byte. */
    CHECK(!cwe805_plt_access_in_bounds(old, 1));
    CHECK(check_projection(&state) == 0);

    entry(0, 32, 0);
    leave(old);
    entry(2, old, 8); /* Missing return, followed by another call. */
    entry(0, 16, 0);
    leave(moved);
    CHECK(!cwe805_plt_access_in_bounds(old, 1));
    CHECK(cwe805_plt_access_in_bounds(moved + 15, 1));
    entry(0, 8, 0); /* Missing return, same allocator/site/SP again. */
    entry(0, 24, 0);
    leave(old);
    CHECK(cwe805_plt_access_in_bounds(old + 23, 1));
    CHECK(!cwe805_plt_access_in_bounds(old + 24, 1));
    entry(3, old, 0);
    CHECK(!cwe805_plt_access_in_bounds(old + 1, 1));
    CHECK(check_projection(&state) == 0);
    return 0;
}

static int check_projection_motion_and_overlap(void)
{
    const uint64_t base = 0x2000000000ULL;
    /* More objects than clamps: register selection affects actual output. */
    for (unsigned i = 0; i < 272; ++i) {
        entry(0, 64, 0);
        leave(base + i * 128);
    }
    struct STATE state = {.rax = base + 1, .rdx = base + 2,
                          .r13 = base + 3, .rdi = base + 129};
    for (unsigned i = 1; i < 64; ++i) {
        state.rax = base + i;
        state.rdx = base + 64 - i;
        state.r13 = base + i;
        CHECK(cwe805_plt_access_in_bounds(base + i, 64 - i));
        CHECK(!cwe805_plt_access_in_bounds(base + i, 65 - i));
        CHECK(check_projection(&state) == 0);
        CHECK(buffers[0].begin == base && buffers[1].begin == base + 128);
    }
    state.rax = base + 257;
    CHECK(check_projection(&state) == 0);
    CHECK(buffers[0].begin == base + 256 && buffers[1].begin == base);
    state.rdi = 0; /* A removed selection must not leave a clamp behind. */
    CHECK(check_projection(&state) == 0);

    const uint64_t overlap = base + 0x100000;
    entry(0, 16, 0); leave(overlap + 32); /* Earlier small interval. */
    entry(0, 96, 0); leave(overlap);      /* Later enclosing interval. */
    entry(0, 8, 0); leave(overlap + 8);   /* Exact base inside the enclosing one. */
    const uint64_t offsets[] = {1, 24, 33, 47, 48, 8, 9, 32, 95, 96, 1};
    struct brobs_live_cache cache = {0};
    for (unsigned i = 0; i < sizeof(offsets) / sizeof(*offsets); ++i) {
        state.rax = overlap + offsets[i];
        CHECK(brobs_live_containing(state.rax, &cache) == reference_object(state.rax));
#if BROBS_COUNT > 0
        if (reference_object(state.rax))
            CHECK(brobs_containing(state.rax) == reference_object(state.rax));
#endif
        CHECK(check_projection(&state) == 0);
    }
    CHECK(cwe805_plt_access_in_bounds(overlap + 33, 63)); /* Full-fit fallback. */
    CHECK(!cwe805_plt_access_in_bounds(overlap + 33, 64));
    CHECK(cwe805_plt_access_in_bounds(overlap + 8, 88)); /* Too-small exact object. */
    CHECK(cwe805_plt_access_in_bounds(overlap + 95, 1));
    CHECK(!cwe805_plt_access_in_bounds(overlap + 95, 2));
    entry(3, overlap, 0);
    CHECK(!cwe805_plt_access_in_bounds(overlap + 95, 1));
    CHECK(check_projection(&state) == 0);

    entry(0, 64, 0); leave(UINT64_MAX - 64);
    CHECK(cwe805_plt_access_in_bounds(UINT64_MAX - 2, 2));
    CHECK(cwe805_plt_access_in_bounds(UINT64_MAX - 1, 1));
    CHECK(!cwe805_plt_access_in_bounds(UINT64_MAX - 1, 2));
    CHECK(!cwe805_plt_access_in_bounds(UINT64_MAX, 1));
    CHECK(!cwe805_plt_access_in_bounds(UINT64_MAX - 2, UINT64_MAX));
    return 0;
}

static int read_bytes(int fd, void *buffer, size_t size)
{
    return read(fd, buffer, size) == (ssize_t)size ? 0 : -1;
}

static int check_capture(int fd, const struct STATE *state)
{
    struct brcache_snapshot_header header;
    struct clamp captured[256] = {{0}}, expected[256];
    uint32_t count;
    CHECK(read_bytes(fd, &header, sizeof(header)) == 0);
    CHECK(header.magic == BRCACHE_SNAPSHOT_MAGIC && header.branch == 0);
    CHECK(header.flags == (BRCACHE_FLAG_CWE805 | (BROBS_COUNT ? BRCACHE_FLAG_HAS_OBS : 0)));
    CHECK(header.obs_count == BROBS_COUNT && header.obs_plan_crc32 == BROBS_PLAN_CRC32);
    CHECK(read_bytes(fd, &count, sizeof(count)) == 0 && count <= 256);
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t encoded[20];
        uint32_t index;
        CHECK(read_bytes(fd, encoded, sizeof(encoded)) == 0);
        memcpy(&index, encoded, sizeof(index));
        CHECK(index < 256);
        memcpy(&captured[index], encoded + 4, sizeof(struct clamp));
    }
    reference_projection(state, expected);
    CHECK(memcmp(captured, expected, sizeof(expected)) == 0);
    int64_t regs[16], expected_regs[16];
    CHECK(read_bytes(fd, regs, sizeof(regs)) == 0);
    state_to_env(state, expected_regs);
    CHECK(memcmp(regs, expected_regs, sizeof(regs)) == 0);
#if BROBS_COUNT > 0
    struct brobs_capture observed;
    CHECK(read_bytes(fd, observed.status, sizeof(observed.status)) == 0);
    CHECK(read_bytes(fd, observed.values, sizeof(observed.values)) == 0);
    CHECK(observed.status[7] == BR_OBS_OK && observed.values[7] == 32);
    CHECK(observed.status[9] == BR_OBS_OK && observed.values[9] == 1);
#endif
    return 0;
}

static int check_erm_fast_paths(void)
{
    const uint64_t hot = 0x7600000000ULL;
    const void *repair = (const void *)TAOSC_DEST;
    uint64_t pointer = hot + 127;
    struct STATE state = {.rax = hot, .rbx = 128, .rsp = (uintptr_t)&pointer,
                          .rip = BROBS_PATCH_LOCATION};
    patch_fd = cache_fd = -1;
    selected_invalid = 0;
    entry(0, 128, 0); leave(hot);
    compile_selected_descriptor("c1p0");
    CHECK(dest(&state) == NULL);
    /* A warmed register walk must not reacquire the heap/observation mutex. */
    brobs_lock();
    for (unsigned i = 1; i < 128; ++i) {
        state.rax = hot + i;
        CHECK(dest(&state) == NULL);
    }
    mutex_unlock(&brobs_mutex);
    state.rax = hot + 128;
    CHECK(dest(&state) == repair);
    state.rax = hot + 100;
    entry(2, hot, 32);
    CHECK(dest(&state) == repair); /* pending realloc is not live */
    leave(0);
    CHECK(dest(&state) == NULL);   /* failed realloc restored the old bounds */
    entry(2, hot, 32); leave(hot);
    CHECK(dest(&state) == repair);
    entry(3, hot, 0);
    entry(0, 128, 0); leave(hot);
    CHECK(dest(&state) == NULL);

    /* The hot object falls out of the bounded tail. Only a matching register
     * brings it back; a pointer read from the stack is not a PLT witness. */
    for (unsigned i = 0; i < 270; ++i) {
        entry(0, 16, 0); leave(hot + 4096 + 32 * i);
    }
    state.rax = 0;
    cache_stack_size = sizeof(pointer);
    compile_selected_descriptor("c1s64i0");
    CHECK(dest(&state) == repair);
    state.r15 = hot;
    CHECK(dest(&state) == NULL);
    state.r15 = 0;
    CHECK(dest(&state) == repair);
    compile_selected_descriptor("c4p1q1");
    CHECK(dest(&state) == repair);
    state.r15 = hot;
    CHECK(dest(&state) == NULL); /* exact fit */
    compile_selected_descriptor("c2p1q1");
    CHECK(dest(&state) == repair);
    state.rbx--;
    CHECK(dest(&state) == NULL);
    state.r15 = 0;
    CHECK(dest(&state) == repair);
    cache_stack_size = 0;
    return 0;
}

static int check_cached_destination(void)
{
    const uint64_t object = (uintptr_t)arena;
    struct STATE state = {.rax = object + 1, .rdi = object, .rip = BROBS_PATCH_LOCATION};
    int logs[2], capture[2];
    CHECK(pipe(logs) == 0);
    patch_fd = logs[1];
    selected_patch_id = 7;
    selected_iteration = 3;
    selected_invalid = 0;
    compile_selected_descriptor("p0");
    cache_fd = -1;
    CHECK(dest(&state) == NULL); /* No fd: still emit the neutral branch row. */

    const uint64_t other = 0x7800000000ULL;
    entry(0, 16, 0); leave(other);
    entry(0, 32, 0); leave(object);
    CHECK(pipe(capture) == 0);
    cache_fd = capture[1];
    cache_stack_size = 0;
    CHECK(dest(&state) == NULL); /* Active p0 must capture current live bounds. */
    CHECK(check_capture(capture[0], &state) == 0);

    /* Active nonneutral hits must carry the full current projection even
     * when only the register selection, not the heap generation, changes. */
    compile_selected_descriptor("c1p0");
    const uint64_t positions[] = {object + 31, other + 1, other + 2, object + 2};
    for (unsigned i = 0; i < sizeof(positions) / sizeof(*positions); ++i) {
        state.rax = positions[i];
        CHECK(dest(&state) == NULL);
        CHECK(check_capture(capture[0], &state) == 0);
    }
    compile_selected_descriptor("p0");
    cache_max_hits = cache_hit_count;
    entry(3, object, 0);
    CHECK(dest(&state) == NULL); /* First exhaustion still emits its marker. */
    struct brcache_snapshot_header marker;
    CHECK(read_bytes(capture[0], &marker, sizeof(marker)) == 0);
    CHECK(marker.branch == 0 && marker.flags == (BRCACHE_FLAG_CWE805
          | BRCACHE_FLAG_TRUNCATED | (BROBS_COUNT ? BRCACHE_FLAG_HAS_OBS : 0)));
    CHECK(dest(&state) == NULL); /* Already truncated p0: no extra snapshot. */

    compile_selected_descriptor("c1p0");
    CHECK(dest(&state) == (const void *)TAOSC_DEST); /* Freed, even after truncation. */
    entry(0, 32, 0); leave(object);
    CHECK(dest(&state) == NULL); /* Reuse must remove the stale freed decision. */
    entry(2, object, 1); leave(object);
    CHECK(dest(&state) == (const void *)TAOSC_DEST); /* Shrink excludes rax. */
    close(capture[1]);
    uint8_t extra;
    CHECK(read(capture[0], &extra, 1) == 0);
    close(capture[0]);

    cache_fd = -1;
    entry(2, object, 32); leave(object);
    CHECK(dest(&state) == NULL); /* Nonneutral no-fd also sees the new bounds. */
    CHECK(pipe(capture) == 0);
    cache_fd = capture[1];
    cache_truncated = 0;
    selected_invalid = 0;
    compile_selected_descriptor("invalid");
    CHECK(dest(&state) == NULL);
    CHECK(read_bytes(capture[0], &marker, sizeof(marker)) == 0);
    CHECK(marker.branch == 0 && marker.flags == (BRCACHE_FLAG_CWE805
          | BRCACHE_FLAG_INVALID | (BROBS_COUNT ? BRCACHE_FLAG_HAS_OBS : 0)));
    close(capture[1]); close(capture[0]);
    cache_fd = -1;

    close(logs[1]);
    char actual[1024] = {0};
    ssize_t length = read(logs[0], actual, sizeof(actual) - 1);
    close(logs[0]);
    const char *expected =
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 1] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 1] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n"
        "[patch] [id 7] [br 0] [v 3]\n";
    CHECK(length == (ssize_t)strlen(expected) && strcmp(actual, expected) == 0);
    patch_fd = -1;
    return 0;
}

#if BROBS_COUNT > 0
/* Full observation lookup differs from live projection: exact live/unknown
 * bases win, otherwise live containment wins, then the last inclusive extent. */
static struct brobs_object *reference_containing(uint64_t address)
{
    struct brobs_object *exact = brobs_exact(address);
    if (exact && (exact->state == 1 || exact->state == 3)) return exact;
    struct brobs_object *retired = NULL;
    for (unsigned i = 0; i < brobs_object_count; ++i) {
        struct brobs_object *object = &brobs_objects[i];
        if (!object->state || address < object->begin
            || address - object->begin > object->extent) continue;
        if (object->state == 1 && address - object->begin < object->size) return object;
        retired = object;
    }
    return retired;
}

static int check_lookup(uint64_t address, size_t width, int status)
{
    struct brobs_object *object = brobs_containing(address);
    CHECK(object == reference_containing(address));
    CHECK((object ? brobs_object_range(object, address, width) : BR_OBS_UNMAPPED) == status);
    return 0;
}

static int check_observation_lookup_cache(void)
{
    const uint64_t base = 0x3000000000ULL;
    for (unsigned i = 0; i < 66; ++i)
        CHECK(check_lookup(base + i, 1, BR_OBS_UNMAPPED) == 0);
    entry(0, 64, 0); leave(base); /* Invalidate the warmed miss. */
    CHECK(check_lookup(base + 63, 1, BR_OBS_OK) == 0);
    CHECK(check_lookup(base + 63, 2, BR_OBS_OOB) == 0);
    CHECK(check_lookup(base + 64, 1, BR_OBS_OOB) == 0);
    CHECK(check_lookup(base + 65, 1, BR_OBS_UNMAPPED) == 0);
    entry(2, base, 16); leave(base);
    for (unsigned i = 16; i <= 64; ++i)
        CHECK(check_lookup(base + i, 1, BR_OBS_OOB) == 0);
    CHECK(check_lookup(base + 15, 1, BR_OBS_OK) == 0);
    entry(3, base, 0);
    for (unsigned i = 0; i <= 64; ++i)
        CHECK(check_lookup(base + i, 1, BR_OBS_FREED) == 0);
    CHECK(check_lookup(base + 65, 1, BR_OBS_UNMAPPED) == 0);

    entry(0, 16, 0); leave(base + 16); /* Live split supersedes a cached tombstone. */
    CHECK(check_lookup(base + 17, 1, BR_OBS_OK) == 0);
    CHECK(check_lookup(base + 15, 1, BR_OBS_FREED) == 0);
    entry(3, base + 16, 0);
    const unsigned offsets[] = {17, 31, 32, 33, 15, 16, 64, 33, 32, 17};
    for (unsigned i = 0; i < sizeof(offsets) / sizeof(*offsets); ++i)
        CHECK(check_lookup(base + offsets[i], 1, BR_OBS_FREED) == 0);
    CHECK(brobs_containing(base + 17) == brobs_exact(base + 16));
    CHECK(brobs_containing(base + 33) == brobs_exact(base));

    entry(0, 48, 0); leave(base + 8);
    entry(2, base + 8, 64); /* Unobserved result makes only this object unknown. */
    CHECK(check_lookup(base + 9, 1, BR_OBS_UNMAPPED) == 0);
    entry(0, 64, 0); leave(base + 4);
    CHECK(check_lookup(base + 9, 1, BR_OBS_OK) == 0);
    CHECK(check_lookup(base + 8, 1, BR_OBS_UNMAPPED) == 0); /* Exact unknown wins. */
    entry(3, base + 8, 0);
    CHECK(check_lookup(base + 8, 1, BR_OBS_OK) == 0); /* Now the live overlap wins. */
    entry(3, base + 4, 0);
    CHECK(check_lookup(base + 8, 1, BR_OBS_FREED) == 0);

    entry(0, 0, 0); leave(base + 256);
    CHECK(check_lookup(base + 256, 0, BR_OBS_OK) == 0);
    CHECK(check_lookup(base + 256, 1, BR_OBS_OOB) == 0);
    entry(3, base + 256, 0);
    CHECK(check_lookup(base + 256, 1, BR_OBS_FREED) == 0);
    CHECK(check_lookup(base + 255, 1, BR_OBS_UNMAPPED) == 0);
    CHECK(check_lookup(base + 257, 1, BR_OBS_UNMAPPED) == 0);

    /* An inclusive one-past extent at UINT64_MAX must not wrap to zero. */
    CHECK(check_lookup(UINT64_MAX, 1, BR_OBS_OOB) == 0);
    CHECK(check_lookup(UINT64_MAX, 0, BR_OBS_OK) == 0);
    entry(3, UINT64_MAX - 64, 0);
    CHECK(check_lookup(UINT64_MAX, 1, BR_OBS_FREED) == 0);
    CHECK(check_lookup(UINT64_MAX - 1, 1, BR_OBS_FREED) == 0);
    CHECK(check_lookup(0, 1, BR_OBS_UNMAPPED) == 0);
    return 0;
}
#endif

static int check_retired_slot_reuse(void)
{
    const uint64_t victim = 0x4000000000ULL;
    struct STATE state = {.rax = victim + 1};
    entry(0, 32, 0); leave(victim);
    CHECK(cwe805_plt_access_in_bounds(victim + 1, 1));
    CHECK(check_projection(&state) == 0);
    struct brobs_object *slot = brobs_exact(victim);
    entry(3, victim, 0);
    while (brobs_object_count < BROBS_OBJECT_CAPACITY) {
        uint64_t address = 0x5000000000ULL + (uint64_t)brobs_object_count * 128;
        entry(0, 0, 0); leave(address);
    }
#if BROBS_COUNT > 0
    CHECK(check_lookup(victim + 1, 1, BR_OBS_FREED) == 0);
#endif
    /* Reclaim in retirement order until the warmed slot itself is reused. */
    for (unsigned i = 0; brobs_exact(victim); ++i) {
        CHECK(i < BROBS_OBJECT_CAPACITY);
        entry(0, 32, 0); leave(0x6000000000ULL + (uint64_t)i * 128);
    }
    CHECK(slot->state == 1 && slot->begin != victim);
    CHECK(!cwe805_plt_access_in_bounds(victim + 1, 1));
    CHECK(cwe805_plt_access_in_bounds(slot->begin + 31, 1));
#if BROBS_COUNT > 0
    CHECK(check_lookup(victim + 1, 1, BR_OBS_UNMAPPED) == 0);
    CHECK(check_lookup(slot->begin + 31, 1, BR_OBS_OK) == 0);
#endif
    CHECK(check_projection(&state) == 0);
    return 0;
}

int main(void)
{
    brobs_init();
    int result = check_lifetimes();
    if (!result) result = check_projection_motion_and_overlap();
#if BROBS_COUNT > 0
    if (!result) result = check_observation_lookup_cache();
#endif
    if (!result) result = check_erm_fast_paths();
    if (!result) result = check_cached_destination();
    if (!result) result = check_retired_slot_reuse();
    return result;
}
