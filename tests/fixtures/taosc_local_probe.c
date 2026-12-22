/* Only owned anonymous mappings are probed; no target program is executed. */
#define _GNU_SOURCE
#include "stdlib.c"
#include <stdarg.h>
#include <sys/resource.h>

static const char *scenario;
static int probe_pipe[2] = {-1, -1};
static unsigned write_calls, read_calls;
static unsigned partial_writes, partial_reads, write_eintr, read_eintr;

int __real_pipe(int descriptors[2]);
ssize_t __real_write(int fd, const void *buffer, size_t size);
ssize_t __real_read(int fd, void *buffer, size_t size);
FILE *__real_fopen(const char *path, const char *mode);

static bool is_scenario(const char *name) { return strcmp(scenario, name) == 0; }
static bool prefix(const char *name) {
    return strncmp(scenario, name, strlen(name)) == 0;
}

int __wrap_pipe(int descriptors[2]) {
    if (is_scenario("pipe-error") || is_scenario("zero-width") ||
        is_scenario("no-access") || is_scenario("overflow")) {
        errno = EMFILE;
        return -1;
    }
    int result = __real_pipe(descriptors);
    if (result == 0) {
        probe_pipe[0] = descriptors[0];
        probe_pipe[1] = descriptors[1];
    }
    return result;
}

ssize_t __wrap_write(int fd, const void *buffer, size_t size) {
    if (fd != probe_pipe[1])
        return __real_write(fd, buffer, size);
    ++write_calls;
    if (is_scenario("write-error")) { errno = EIO; return -1; }
    if (is_scenario("write-zero")) return 0;
    if ((prefix("fallback-") || prefix("maps-")) && write_calls == 1) {
        errno = EFAULT;
        return -1;
    }
    if (prefix("progress-fallback-") && write_calls == 2) {
        errno = EFAULT;
        return -1;
    }
    if (is_scenario("partial-eintr") && write_eintr == 0) {
        ++write_eintr;
        errno = EINTR;
        return -1;
    }
    if ((is_scenario("partial-eintr") || prefix("progress-fallback-")) &&
        size > 73) {
        size = 73;
        ++partial_writes;
    }
    return __real_write(fd, buffer, size);
}

ssize_t __wrap_read(int fd, void *buffer, size_t size) {
    if (fd != probe_pipe[0])
        return __real_read(fd, buffer, size);
    ++read_calls;
    if (is_scenario("read-error")) { errno = EIO; return -1; }
    if (is_scenario("read-zero")) return 0;
    if (is_scenario("read-efault")) { errno = EFAULT; return -1; }
    if (is_scenario("partial-eintr") && read_eintr == 0) {
        ++read_eintr;
        errno = EINTR;
        return -1;
    }
    if (is_scenario("partial-eintr") && size > 31) {
        size = 31;
        ++partial_reads;
    }
    return __real_read(fd, buffer, size);
}

/* Deterministic contents expose the old entropy-write fallback as corruption. */
ssize_t __wrap_getrandom(void *buffer, size_t size, unsigned flags) {
    (void)flags;
    memset(buffer, 0xa5, size);
    return (ssize_t)size;
}

static ssize_t maps_read_error(void *cookie, char *buffer, size_t size) {
    (void)cookie; (void)buffer; (void)size;
    errno = EIO;
    return -1;
}

static ssize_t maps_read_midline_error(void *cookie, char *buffer, size_t size) {
    static const char line[] = "10-20 rw-p";
    size_t *offset = cookie;
    const size_t remaining = sizeof(line) - 1 - *offset;
    if (remaining == 0) { errno = EIO; return -1; }
    if (size > remaining) size = remaining;
    memcpy(buffer, line + *offset, size);
    *offset += size;
    return (ssize_t)size;
}

FILE *__wrap_fopen(const char *path, const char *mode) {
    if (strcmp(path, "/proc/self/maps") != 0)
        return __real_fopen(path, mode);
    if (is_scenario("maps-open-error")) { errno = EMFILE; return NULL; }
    if (is_scenario("maps-read-error")) {
        cookie_io_functions_t io = {.read = maps_read_error};
        return fopencookie(NULL, "r", io);
    }
    if (is_scenario("maps-midline-error")) {
        static size_t offset;
        offset = 0;
        cookie_io_functions_t io = {.read = maps_read_midline_error};
        return fopencookie(&offset, "r", io);
    }
    if (is_scenario("maps-partial-error")) {
        static char partial[] = "10-20 r";
        return fmemopen(partial, sizeof(partial) - 1, "r");
    }
    if (is_scenario("maps-parse-error")) {
        static char malformed[] = "not-a-mapping\n";
        return fmemopen(malformed, sizeof(malformed) - 1, "r");
    }
    if (is_scenario("maps-reversed-error")) {
        static char reversed[] = "20-10 rw-p 00000000 00:00 0\n";
        return fmemopen(reversed, sizeof(reversed) - 1, "r");
    }
    return __real_fopen(path, mode);
}

/* Includes the unchanged patch and its unchanged common.c dependency. */
#include "cwe823/patch.c"

static void require(bool condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "probe harness setup failed: %s\n", message);
        exit(70);
    }
}

int main(int argc, char **argv) {
    require(argc == 5, "expected scenario, access, extent and caller");
    scenario = argv[1];
    const struct rlimit no_core = {0, 0};
    require(setrlimit(RLIMIT_CORE, &no_core) == 0, "disable core dumps");
    const long page_value = sysconf(_SC_PAGESIZE);
    require(page_value > 0 && page_value <= SIZE_MAX / 5, "page size");
    const size_t page = (size_t)page_value;
    const size_t length = 3 * page;
    unsigned char *reservation = mmap(NULL, length + 2 * page, PROT_NONE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(reservation != MAP_FAILED, "reserve guarded owned range");
    unsigned char *memory = reservation + page;
    require(mprotect(memory, length, PROT_READ | PROT_WRITE) == 0,
            "make owned data writable");
    if (is_scenario("fallback-adjacent")) {
        /* Shared/private mappings cannot merge, yet have adjacent writable VMAs. */
        require(mmap(memory + 2 * page, page, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0) ==
                memory + 2 * page, "split adjacent writable VMAs");
    }
    unsigned char *before = malloc(length);
    require(before != NULL, "allocate comparison contents");
    for (size_t i = 0; i < length; ++i)
        before[i] = memory[i] = (unsigned char)(i * 37 + i / 251);

    int8_t access = strcmp(argv[2], "read") == 0 ? PROT_READ :
                    strcmp(argv[2], "write") == 0 ? PROT_WRITE :
                    PROT_READ | PROT_WRITE;
    int protection = access;
    if (is_scenario("readonly-destination") || is_scenario("fallback-readonly"))
        protection = PROT_READ;
    require(mprotect(memory, length, protection) == 0, "set data protections");
    uint64_t address = (uint64_t)(uintptr_t)memory;
    size_t width;
    if (strcmp(argv[3], "small") == 0) width = 31;
    else if (strcmp(argv[3], "large") == 0) width = 2 * page + 137;
    else {
        address += 19;
        width = length - 19;  /* Ends exactly at the inaccessible guard. */
    }
    if (is_scenario("zero-width")) { address = UINT64_MAX; width = 0; }
    if (is_scenario("no-access")) {
        address = UINT64_MAX; width = 16; access = PROT_EXEC;
    }
    if (is_scenario("overflow")) { address = UINT64_MAX - 7; width = 16; }
    if (is_scenario("guard")) {
        address = (uint64_t)(uintptr_t)(memory + length); width = 1;
    }
    if (is_scenario("cross-guard") || is_scenario("fallback-cross-guard") ||
        is_scenario("progress-fallback-cross-guard")) {
        address = (uint64_t)(uintptr_t)memory; width = length + 1;
    }

    /* Exercise the real consumer entry and branch logger, not just a C boolean. */
    patch_fd = STDOUT_FILENO;
    env_patch_id = 1;
    prog = "owned-probe";
    const void *destination = before;
    const struct STATE state = {.rax = address, .rbx = width};
    const void *result = strcmp(argv[4], "no_call") == 0
        ? no_call(&state, destination)
        : jsegv(address, width, access, destination);
    require(result == NULL || result == destination, "guard return destination");
    require(mprotect(memory, length, PROT_READ | PROT_WRITE) == 0,
            "restore comparison access");
    printf("result=%d preserved=%d write_partial=%u read_partial=%u "
           "write_eintr=%u read_eintr=%u\n", result == destination,
           memcmp(memory, before, length) == 0, partial_writes, partial_reads,
           write_eintr, read_eintr);
    free(before);
    require(munmap(reservation, length + 2 * page) == 0, "unmap owned range");
    return 0;
}
