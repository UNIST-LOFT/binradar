#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <malloc.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "qasan.h"

static long query(uint64_t address, uint64_t size) {
  return syscall(QASAN_LIFETIME_SYS_NR, QASAN_LIFETIME_QUERY, address, size);
}

static void common_queries(void) {
  assert(syscall(QASAN_LIFETIME_SYS_NR, QASAN_LIFETIME_VERSION, 0, 0) == 1);
  assert(query(UINT64_MAX, 0) == 0);
  assert(query(UINT64_MAX, 1) == 3);
  assert(query(UINT64_MAX, 2) == 2);
  assert(query(UINT64_MAX - 7, 9) == 2);
  assert(syscall(QASAN_LIFETIME_SYS_NR, 9, 0, 0) == 3);
}

static void inspect_and_release(void *allocation, size_t size, size_t alignment) {
  assert(allocation);
  unsigned char *p = allocation;
  uintptr_t address = (uintptr_t)p;
  assert(address % alignment == 0);
  assert(malloc_usable_size(p) == size);
  assert(query(address, size) == 0);
  assert(query(address - 1, 1) == 0); /* Left redzone is not freed. */
  assert(query(address + size, 128) == 0); /* Nor is the right redzone. */
  for (size_t i = 0; i < size; ++i) p[i] = (unsigned char)i;
  for (size_t i = 0; i < size; ++i) assert(p[i] == (unsigned char)i);
  errno = EDOM;
  free(p);
  assert(errno == EDOM);
  assert(query(address, 0) == 0);
  size_t alignment_mask = _Alignof(max_align_t) - 1;
  size_t extent = (size + alignment_mask) & ~alignment_mask;
  for (size_t i = 0; i < extent; ++i) assert(query(address + i, 1) == 1);
  assert(query(address - 1, 1) == 0);
  if (extent) {
    assert(query(address - 1, 2) == 1);
    assert(query(address + extent - 1, 1) == 1);
  }
  assert(query(address + extent, 1) == 0);
}

static void allocation_routes(void) {
  const size_t sizes[] = {0, 1, 7, 8, 9, 15, 16, 17, 33, 129};
  for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
    size_t n = sizes[i];
    inspect_and_release(malloc(n), n, _Alignof(max_align_t));
    unsigned char *p = calloc(n, 1);
    assert(p);
    for (size_t j = 0; j < n; ++j) assert(p[j] == 0);
    inspect_and_release(p, n, _Alignof(max_align_t));
  }
  for (size_t alignment = sizeof(void *); alignment <= 65536; alignment *= 2) {
    const size_t lengths[] = {0, 1, 127, 129, alignment - 1, alignment, alignment + 1};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
      void *p = NULL;
      assert(posix_memalign(&p, alignment, lengths[i]) == 0);
      inspect_and_release(p, lengths[i], alignment);
    }
    inspect_and_release(aligned_alloc(alignment, alignment), alignment, alignment);
  }
  inspect_and_release(memalign(1, 17), 17, 1);
  size_t page = (size_t)sysconf(_SC_PAGESIZE);
  inspect_and_release(valloc(17), 17, page);
  inspect_and_release(pvalloc(page), page, page);
  inspect_and_release(pvalloc(page + 1), page * 2, page);
  inspect_and_release(pvalloc(0), page, page);

  char *a = strdup("bounded");
  assert(a && strcmp(a, "bounded") == 0);
  inspect_and_release(a, 8, 1);
  char source[3] = {'a', 'b', 'c'}; /* No terminator is needed within the bound. */
  char *b = strndup(source, sizeof(source));
  assert(b && memcmp(b, "abc", 4) == 0);
  inspect_and_release(b, 4, 1);
  b = strndup("abc", 99);
  assert(b && strcmp(b, "abc") == 0);
  inspect_and_release(b, 4, 1);
  b = strndup(source, 0);
  assert(b && b[0] == 0);
  inspect_and_release(b, 1, 1);
}

static void defined_failures(void) {
  volatile size_t huge = SIZE_MAX;
  errno = 0;
  assert(malloc(huge) == NULL && errno == ENOMEM);
  errno = 0;
  assert(calloc(huge, 2) == NULL && errno == ENOMEM);
  void *empty = calloc(0, huge);
  free(empty);
  empty = calloc(huge, 0);
  free(empty);

  unsigned char *p = malloc(17);
  assert(p);
  memset(p, 0x5a, 17);
  errno = 0;
  assert(realloc(p, huge) == NULL && errno == ENOMEM);
  errno = 0;
  assert(reallocarray(p, huge, 2) == NULL && errno == ENOMEM);
  assert(query((uintptr_t)p, 17) == 0);
  for (size_t i = 0; i < 17; ++i) assert(p[i] == 0x5a);
  p = realloc(p, 33);
  assert(p);
  for (size_t i = 0; i < 17; ++i) assert(p[i] == 0x5a);
  p = reallocarray(p, 4, 4);
  assert(p);
  for (size_t i = 0; i < 16; ++i) assert(p[i] == 0x5a);
  uintptr_t address = (uintptr_t)p;
  assert(realloc(p, 0) == NULL);
  assert(query(address, 16) == 1);
  inspect_and_release(realloc(NULL, 19), 19, _Alignof(max_align_t));
  inspect_and_release(reallocarray(NULL, 3, 7), 21, _Alignof(max_align_t));

  const size_t bad_alignments[] = {0, 3, 24};
  for (size_t i = 0; i < sizeof(bad_alignments) / sizeof(bad_alignments[0]); ++i) {
    void *unchanged = (void *)(uintptr_t)0x1234;
    errno = EDOM;
    assert(posix_memalign(&unchanged, bad_alignments[i], 17) == EINVAL);
    assert(unchanged == (void *)(uintptr_t)0x1234 && errno == EDOM);
  }
  void *unchanged = (void *)(uintptr_t)0x1234;
  errno = EDOM;
  assert(posix_memalign(&unchanged, (size_t)1 << 63, 1) == ENOMEM);
  assert(unchanged == (void *)(uintptr_t)0x1234 && errno == EDOM);
  errno = 0;
  assert(aligned_alloc(0, 0) == NULL && errno == EINVAL);
  errno = 0;
  assert(aligned_alloc(64, 65) == NULL && errno == EINVAL);
  errno = 0;
  assert(pvalloc(huge) == NULL && errno == ENOMEM);
}

static void shadow_queries(void) {
  unsigned char *p = memalign(64, 192);
  assert(p);
  uintptr_t address = (uintptr_t)p;
  assert(query(0x1000, 1) == 0); /* Shadow-only: no guest mapping is read. */
  assert(query(UINT64_C(1) << 48, 1) == 3);
  assert(query(address, UINT64_MAX - address + 1) == 3);
  QASAN_POISON(p + 64, 8, ASAN_HEAP_FREED); /* Synthetic shadow metadata only. */
  assert(query(address + 63, 1) == 0);
  assert(query(address + 63, 2) == 1);
  assert(query(address + 64, 1) == 1);
  assert(query(address + 71, 1) == 1);
  assert(query(address + 72, 1) == 0);
  assert(query(address + 72, 0) == 0);
  assert(query(address, 64) == 0);
  assert(query(address, 65) == 1);
  assert(query(address + 65, 127) == 1);
  QASAN_UNPOISON(p + 64, 8);
  const unsigned char nonfreed[] = {ASAN_USER, ASAN_HEAP_LEFT_RZ,
      ASAN_HEAP_RIGHT_RZ, ASAN_STACK_FREED};
  for (size_t i = 0; i < sizeof(nonfreed); ++i) {
    QASAN_POISON(p + 64, 8, nonfreed[i]);
    assert(query(address, 192) == 0);
  }
  QASAN_UNPOISON(p + 64, 8);
  free(p);
}

/* Synthetic addresses are never dereferenced. One shadow page covers 32 KiB
   of guest addresses; distant writes leave intermediate native pages absent. */
static void shadow_metadata(void) {
  const uintptr_t base = UINT64_C(1) << 45;
  const size_t page = 4096 * 8;
  const uintptr_t limit = UINT64_C(1) << 47;
  QASAN_UNPOISON((void *)base, 8 * page);
  assert(query(base + 3, 8 * page - 6) == 0);
  assert(!QASAN_IS_POISON((void *)(base + 3), 8 * page - 6));

  QASAN_POISON((void *)(base + page - 8), 8, ASAN_HEAP_FREED);
  QASAN_POISON((void *)(base + 5 * page + 16), 24, ASAN_HEAP_FREED);
  assert(query(base + page - 9, 1) == 0);
  assert(query(base + page - 9, 2) == 1);
  assert(query(base + page - 1, 1) == 1);
  assert(query(base + page, 1) == 0);
  assert(query(base + page, 4 * page + 16) == 0);
  assert(query(base + page + 1, 4 * page + 16) == 1);
  assert(query(base + 5 * page + 17, 22) == 1);
  assert(query(base + 5 * page + 39, 1) == 1);
  assert(query(base + 5 * page + 40, 3 * page - 40) == 0);
  assert(QASAN_IS_POISON((void *)(base + page - 1), 2));
  assert(QASAN_IS_POISON((void *)(base + page + 1), 4 * page + 16));

  /* An unaligned poison produces a prefix count, not freed poison, in its
     first granule. Its incomplete trailing granule remains addressable. */
  QASAN_POISON((void *)(base + page + 3), 18, ASAN_HEAP_FREED);
  assert(query(base + page, 8) == 0);
  assert(query(base + page + 7, 2) == 1);
  assert(query(base + page + 15, 1) == 1);
  assert(query(base + page + 16, 5) == 0);
  assert(!QASAN_IS_POISON((void *)(base + page), 3));
  assert(QASAN_IS_POISON((void *)(base + page + 2), 2));
  assert(!QASAN_IS_POISON((void *)(base + page + 16), 5));
  QASAN_UNPOISON((void *)(base + page), 16);
  QASAN_POISON((void *)(base + 3 * page), 2 * page, ASAN_USER);
  assert(query(base + page, 4 * page + 16) == 0);
  assert(QASAN_IS_POISON((void *)(base + page), 4 * page + 16));

  /* The final granule and last-byte query must not read past the shadow end. */
  QASAN_POISON((void *)(limit - 8), 8, ASAN_HEAP_FREED);
  assert(query(limit - 9, 1) == 0);
  assert(query(limit - 9, 2) == 1);
  assert(query(limit - 7, 7) == 1);
  assert(query(limit - 1, 1) == 1);
  assert(query(limit - 1, 2) == 3);
  QASAN_UNPOISON((void *)(limit - 8), 8);
  assert(query(limit - 1, 1) == 0);
  QASAN_UNPOISON((void *)base, 8 * page);
  assert(query(base + 3, 8 * page - 6) == 0);
}

static void dso_routes(const char *path) {
  void *dso = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  assert(dso);
  void *(*allocate)(int, size_t *) = dlsym(dso, "lifetime_dso_allocate");
  assert(allocate);
  for (int route = 0; route < 6; ++route) {
    size_t size = 0;
    void *p = allocate(route, &size);
    inspect_and_release(p, size, route == 3 ? 4096 : 1);
  }
  assert(dlclose(dso) == 0);
}

int main(int argc, char **argv) {
  common_queries();
  if (argc > 1 && strcmp(argv[1], "unavailable") == 0) {
    assert(query(0x1000, 1) == 3);
    return 0;
  }
  assert(argc == 2);
  if (strcmp(argv[1], "metadata") == 0) {
    shadow_metadata();
    return 0;
  }
  allocation_routes();
  defined_failures();
  shadow_queries();
  dso_routes(argv[1]);
  return 0;
}
