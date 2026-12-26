/* Exercise allocator event boundaries against the real guard and shared heap.
 * Objects are backed by an arena; no invalid memory is dereferenced. */
#define TAOSC_DEST 0x1234
#define BINRADAR_EVAL_ONLY
#include "../resources/patches/brpatch.c"
#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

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

int main(void)
{
    const uint64_t old = (uintptr_t)arena;
    const uint64_t moved = (uintptr_t)(arena + 64);
    entry(0, 32, 0);
    leave(old);
    CHECK(cwe805_plt_access_in_bounds(old + 31, 1));

    /* Pending or unobserved realloc is UNKNOWN, never stale live bounds. */
    entry(2, old, 8);
    CHECK(!cwe805_plt_access_in_bounds(old + 20, 1));
    CHECK(brobs_object_range(brobs_exact(old), old, 1) == BR_OBS_UNMAPPED);
    /* A second PLT trampoline must retain the original failure snapshot. */
    cwe805_alloc_entry(0x400010, 2, old, 8, (uintptr_t)&frame);
    /* A branch join with the wrong return PC must not restore the object. */
    cwe805_alloc_leave(0, frame + 1, 0, (uintptr_t)&frame + 8);
    CHECK(!cwe805_plt_access_in_bounds(old + 20, 1));
    leave(0); /* Observed positive-size failure restores old bounds. */
    CHECK(cwe805_plt_access_in_bounds(old + 31, 1));

    entry(2, old, 8);
    leave(old); /* In-place shrink. */
    CHECK(cwe805_plt_access_in_bounds(old + 7, 1));
    CHECK(!cwe805_plt_access_in_bounds(old + 8, 1));
    CHECK(brobs_object_range(brobs_exact(old), old + 8, 1) == BR_OBS_OOB);

    entry(2, old, 48);
    leave(moved); /* Moved successful realloc. */
    CHECK(!cwe805_plt_access_in_bounds(old, 1));
    CHECK(cwe805_plt_access_in_bounds(moved + 47, 1));
    CHECK(brobs_object_range(brobs_exact(old), old, 1) == BR_OBS_FREED);
    CHECK(brobs_last[0] == moved);

    entry(2, moved, 0);
    leave(0); /* glibc zero-size release. */
    CHECK(!cwe805_plt_access_in_bounds(moved, 1));
    CHECK(brobs_object_range(brobs_exact(moved), moved, 1) == BR_OBS_FREED);

    entry(0, 32, 0);
    leave(old);
    entry(2, old, 8); /* Missing return followed by another allocator call. */
    entry(0, 16, 0);
    leave(moved);
    CHECK(!cwe805_plt_access_in_bounds(old, 1));
    CHECK(cwe805_plt_access_in_bounds(moved + 15, 1));
    entry(0, 8, 0); /* Missing return, then the same allocator/site/SP again. */
    entry(0, 24, 0);
    leave(old);
    CHECK(cwe805_plt_access_in_bounds(old + 23, 1));
    CHECK(!cwe805_plt_access_in_bounds(old + 24, 1));
    return 0;
}
