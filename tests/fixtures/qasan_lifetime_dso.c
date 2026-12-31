#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>

/* These are ordinary externally bound libc calls, not hidden/custom allocators. */
void *lifetime_dso_allocate(int route, size_t *size) {
  *size = 37;
  switch (route) {
    case 0: return malloc(*size);
    case 1: return calloc(*size, 1);
    case 2: return reallocarray(NULL, *size, 1);
    case 3: {
      void *p = NULL;
      return posix_memalign(&p, 4096, *size) ? NULL : p;
    }
    case 4:
      *size = 4;
      return strdup("dso");
    case 5:
      *size = 3;
      return strndup("dso", 2);
  }
  return NULL;
}
