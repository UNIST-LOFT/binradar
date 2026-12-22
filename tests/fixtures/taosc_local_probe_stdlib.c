/* Test-only libc/E9 type adapter; the real common.c and patch.c are compiled. */
#ifndef TAOSC_LOCAL_PROBE_STDLIB_C
#define TAOSC_LOCAL_PROBE_STDLIB_C
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/shm.h>
#include <sys/types.h>
#include <unistd.h>

struct STATE {
    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rsp, rbp;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
};
typedef pthread_mutex_t mutex_t;
#define MUTEX_INITIALIZER PTHREAD_MUTEX_INITIALIZER
static int mutex_lock(mutex_t *mutex) { return pthread_mutex_lock(mutex); }
static int mutex_unlock(mutex_t *mutex) { return pthread_mutex_unlock(mutex); }
extern char **environ;
#endif
