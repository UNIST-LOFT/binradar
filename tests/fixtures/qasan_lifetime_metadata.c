/* Host-only allocation metadata and guarded shadow ranges; no guest accesses. */
#define _GNU_SOURCE
#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Supply only the QEMU platform types used by the real inline implementation. */
#define __AFL_QEMU_COMMON
#define GUEST_ADDR_MAX ((UINT64_C(1) << 47) - 1)
#define TARGET_FMT_lx PRIx64
#define TARGET_FMT_ld PRId64
typedef uint64_t target_ulong;
typedef int64_t target_long;
typedef int CPUArchState;
#define PC_GET(env) ((target_ulong)0)
#define BP_GET(env) ((target_ulong)0)
#define SP_GET(env) ((target_ulong)0)
static uintptr_t guest_base;
#define AFL_G2H(addr) ((void *)(uintptr_t)((addr) + guest_base))

static struct {
  void *pointer;
  size_t size;
} owned[256];
static size_t live;

static void *metadata_calloc(size_t count, size_t size) {
  void *pointer = calloc(count, size);
  assert(pointer);
  for (size_t i = 0; i < sizeof(owned) / sizeof(owned[0]); ++i) {
    if (!owned[i].pointer) {
      owned[i].pointer = pointer;
      owned[i].size = count * size;
      ++live;
      return pointer;
    }
  }
  abort();
}

static void metadata_free(void *pointer) {
  if (!pointer) return;
  for (size_t i = 0; i < sizeof(owned) / sizeof(owned[0]); ++i) {
    if (owned[i].pointer == pointer) {
      memset(pointer, 0xa5, owned[i].size);
      owned[i].pointer = NULL;
      --live;
      free(pointer);
      return;
    }
  }
  abort(); /* An unowned/double release is a metadata lifetime error. */
}

#define calloc metadata_calloc
#define free metadata_free
#include "qemuafl/asan-giovese-inl.h"
#undef calloc
#undef free
#include "qemuafl/interval-tree/rbtree.inl"

static struct call_context *context(target_ulong pc) {
  struct call_context *ctx = metadata_calloc(1, sizeof(*ctx));
  ctx->addresses = metadata_calloc(2, sizeof(*ctx->addresses));
  ctx->size = 2;
  ctx->tid = 7;
  ctx->addresses[0] = pc;
  ctx->addresses[1] = pc + 1;
  return ctx;
}

static void allocation_replacement(void) {
  const target_ulong base = 0x1000;
  for (unsigned i = 0; i < 31; ++i) {
    unsigned index = (i * 13) % 31;
    target_ulong start = base + index * 64;
    asan_giovese_alloc_insert(start, start + 16, context(index));
    if (index & 1)
      asan_giovese_alloc_search(start)->free_ctx = context(100 + index);
  }
  assert(live == 31 * 3 + 15 * 2);
  asan_giovese_alloc_insert(base + 8 * 64, base + 23 * 64 + 16,
                           context(1000));
  assert(live == 62); /* Sixteen replaced nodes and all nested contexts freed. */
  for (unsigned i = 0; i < 31; ++i) {
    struct chunk_info *info = asan_giovese_alloc_search(base + i * 64);
    assert(info);
    if (i >= 8 && i <= 23) {
      assert(info->start == base + 8 * 64);
      assert(info->end == base + 23 * 64 + 16);
      assert(info->alloc_ctx->addresses[0] == 1000);
      assert(!info->free_ctx);
    } else {
      assert(info->start == base + i * 64);
      assert(info->alloc_ctx->size == 2 && info->alloc_ctx->tid == 7);
      assert(info->alloc_ctx->addresses[0] == i);
      assert(info->alloc_ctx->addresses[1] == i + 1);
      if (i & 1) {
        assert(info->free_ctx && info->free_ctx->size == 2);
        assert(info->free_ctx->addresses[0] == 100 + i);
        assert(info->free_ctx->addresses[1] == 101 + i);
      } else {
        assert(!info->free_ctx);
      }
    }
  }
  /* Replace a rotated tree in full, then repeatedly replace its sole node. */
  for (unsigned i = 0; i < 16; ++i) {
    asan_giovese_alloc_insert(base, base + 31 * 64, context(2000 + i));
    assert(live == 3);
    assert(!asan_giovese_alloc_search(base)->free_ctx);
    asan_giovese_alloc_search(base)->free_ctx = context(3000 + i);
    assert(live == 5);
  }
  struct alloc_tree_node *node = alloc_tree_iter_first(&root, base, base);
  alloc_tree_remove(node, &root);
  metadata_free(node->ckinfo.alloc_ctx->addresses);
  metadata_free(node->ckinfo.alloc_ctx);
  metadata_free(node->ckinfo.free_ctx->addresses);
  metadata_free(node->ckinfo.free_ctx);
  metadata_free(node);
  assert(RB_EMPTY_ROOT(&root) && live == 0);
}

static void guarded_shadow(void) {
  size_t page = (size_t)sysconf(_SC_PAGESIZE);
  void *mapping = mmap(LOW_SHADOW_ADDR, 3 * page, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  assert(mapping == LOW_SHADOW_ADDR);
  uint8_t *shadow = (uint8_t *)mapping + page;
  assert(mprotect(shadow, page, PROT_READ | PROT_WRITE) == 0);
  __ag_low_shadow = shadow;
  __ag_high_shadow = shadow;
  uint64_t base = ((uintptr_t)shadow - SHADOW_OFFSET) << 3;
  uint64_t end = base + page * 8;
  assert(asan_giovese_guest_freed(base, page * 8) == 0);
  shadow[0] = ASAN_HEAP_FREED;
  shadow[page - 1] = ASAN_HEAP_FREED;
  assert(asan_giovese_guest_freed(base, 1) == 1);
  assert(asan_giovese_guest_freed(base + 7, 1) == 1);
  assert(asan_giovese_guest_freed(base + 8, page * 8 - 16) == 0);
  assert(asan_giovese_guest_freed(end - 9, 1) == 0);
  assert(asan_giovese_guest_freed(end - 9, 2) == 1);
  assert(asan_giovese_guest_freed(end - 1, 1) == 1);
  shadow[page - 1] = ASAN_PARTIAL3;
  assert(asan_giovese_guest_freed(end - 7, 7) == 0);
  shadow[0] = ASAN_USER;
  assert(asan_giovese_guest_freed(base, page * 8) == 0);
  assert(asan_giovese_guest_freed(UINT64_MAX, 0) == 0);
  assert(asan_giovese_guest_freed(UINT64_MAX, 2) == 2);
  assert(asan_giovese_guest_freed(GUEST_ADDR_MAX + 1, 1) == 3);
  /* Translation overflow is unavailable before any shadow is consulted. */
  guest_base = UINTPTR_MAX - base;
  assert(asan_giovese_guest_freed(base, 2) == 3);
  assert(munmap(mapping, 3 * page) == 0);
}

int main(void) {
  allocation_replacement();
  guarded_shadow();
  return 0;
}
