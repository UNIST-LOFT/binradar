/* Deterministic metadata-only FIFO exercise. No invalid memory accesses and no
   guest QASAN instructions: only the real allocator's queue code is exercised. */
#include "../../utils/binradar-aflplusplus/qemu_mode/libqasan/libqasan.h"
#undef QASAN_LOAD
#undef QASAN_STORE
#undef QASAN_ALLOC
#undef QASAN_DEALLOC
#undef QASAN_POISON
#undef QASAN_UNPOISON
#undef QASAN_SWAP
#define QASAN_LOAD(...) ((void)0)
#define QASAN_STORE(...) ((void)0)
#define QASAN_ALLOC(...) ((void)0)
#define QASAN_DEALLOC(...) ((void)0)
#define QASAN_POISON(...) ((void)0)
#define QASAN_UNPOISON(...) ((void)0)
#define QASAN_SWAP(...) 0
#define QUARANTINE_MAX_BYTES 1024
#include "../../utils/binradar-aflplusplus/qemu_mode/libqasan/malloc.c"
#include <assert.h>

int __qasan_debug;
int __qasan_log;
static void *released[32];
static size_t released_count;

/* Synthetic backing identities are recorded, never passed to libc free. */
static void record_release(void *ptr) {
  assert(released_count < sizeof(released) / sizeof(released[0]));
  released[released_count++] = ptr;
}

static void assert_fifo(struct chunk_begin **newest_first, size_t count,
                        size_t bytes) {
  assert(quarantine_bytes == bytes);
  assert(quarantine_bytes <= QUARANTINE_MAX_BYTES);
  assert(quarantine_top == (count ? newest_first[0] : NULL));
  assert(quarantine_end == (count ? newest_first[count - 1] : NULL));
  struct chunk_begin *p = quarantine_top;
  for (size_t i = 0; i < count; ++i) {
    assert(p == newest_first[i]);
    assert(p->prev == (i ? newest_first[i - 1] : NULL));
    p = p->next;
  }
  assert(p == NULL);
}

int main(void) {
  LOCK_INIT(&quarantine_lock, PTHREAD_PROCESS_PRIVATE);
  __lq_libc_free = record_release;
  unsigned char aligned_base;
  struct chunk_begin a = {.requested_size = 1, .backing_size = 320};
  struct chunk_begin b = {.requested_size = 2, .backing_size = 320,
                           .aligned_orig = &aligned_base};
  struct chunk_begin c = {.requested_size = 3, .backing_size = 320};
  struct chunk_begin d = {.requested_size = 4, .backing_size = 700};
  struct chunk_begin exact = {.requested_size = 5, .backing_size = 1024};
  struct chunk_begin large = {.requested_size = 6, .backing_size = 1025};
  struct chunk_begin zero[4] = {{.backing_size = 320}, {.backing_size = 320},
                               {.backing_size = 320}, {.backing_size = 320}};
  struct chunk_begin *order[4];
  assert_fifo(order, 0, 0);
  assert(quarantine_push(&a));
  order[0] = &a;
  assert_fifo(order, 1, 320);
  assert(quarantine_push(&b));
  assert(quarantine_push(&c));
  order[0] = &c; order[1] = &b; order[2] = &a;
  assert_fifo(order, 3, 960);

  assert(quarantine_push(&d)); /* More than one oldest entry must be evicted. */
  assert(released_count == 2 && released[0] == &a && released[1] == &aligned_base);
  order[0] = &d; order[1] = &c;
  assert_fifo(order, 2, 1020);
  assert(quarantine_push(&exact)); /* Equality retains the complete incoming entry. */
  assert(released_count == 4 && released[2] == &c && released[3] == &d);
  order[0] = &exact;
  assert_fifo(order, 1, 1024);

  assert(!quarantine_push(&large));
  assert_fifo(order, 1, 1024);
  assert(LOCK_TRY(&quarantine_lock) == 0);
  assert(!quarantine_push(&zero[0]));
  assert_fifo(order, 1, 1024);
  LOCK_UNLOCK(&quarantine_lock);
  assert(released_count == 4);

  /* Zero requested bytes still retain backing storage and consume the budget. */
  for (size_t i = 0; i < 4; ++i) assert(quarantine_push(&zero[i]));
  assert(released_count == 6 && released[4] == &exact && released[5] == &zero[0]);
  order[0] = &zero[3]; order[1] = &zero[2]; order[2] = &zero[1];
  assert_fifo(order, 3, 960);

  /* Exercise the caller's direct-release path for oversized and lock bypass,
     including the original (not interior aligned metadata) backing identity. */
  large.requested_size = 0;
  large.aligned_orig = &aligned_base;
  __libqasan_free(&large + 1);
  assert(released_count == 7 && released[6] == &aligned_base);
  assert_fifo(order, 3, 960);
  assert(LOCK_TRY(&quarantine_lock) == 0);
  __libqasan_free(&a + 1);
  LOCK_UNLOCK(&quarantine_lock);
  assert(released_count == 8 && released[7] == &a);
  assert_fifo(order, 3, 960);
  return 0;
}
