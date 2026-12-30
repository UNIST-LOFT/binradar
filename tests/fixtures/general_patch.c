/* One actual allocation, its optional release, and a direct or libc access.
 * Only run a released path with the guard or memory checker active. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern void *allocate(size_t);
extern void release(void *);
extern int use_byte(void *);
extern int copy_bytes(void *, const void *, size_t);
__asm__(
    ".text\n"
    ".globl allocate, allocation_entry, allocation_return\n"
    "allocate: sub $8,%rsp; call allocation_entry\n"
    "allocation_return: add $8,%rsp; ret\n"
    "allocation_entry: jmp malloc@PLT\n"
    ".globl release, use_byte, byte_error\n"
    "release: jmp free@PLT\n"
    "use_byte: movzbl 16(%rdi),%eax; nop; nop; ret\n"
    "byte_error: mov $42,%eax; ret\n"
    ".globl copy_bytes, copy_site, copy_error\n"
    "copy_bytes: sub $8,%rsp\n"
    "copy_site: call memcpy@PLT; mov $7,%eax; add $8,%rsp; ret\n"
    "copy_error: mov $42,%eax; add $8,%rsp; ret\n");

int main(int argc, char **argv)
{
    if (argc != 2) return 99;
    unsigned char other[32] = {0};
    void *p = allocate(sizeof(other));
    if (!p) return 98;
    memset(p, 7, sizeof(other));
    uintptr_t saved = (uintptr_t)p;
    if (argv[1][1] == 'f') release(p);
    switch (argv[1][0]) {
    case 'b': return use_byte((void *)saved);
    case 's': return copy_bytes(other, (void *)saved, sizeof(other));
    case 'd': return copy_bytes((void *)saved, other, sizeof(other));
    default: return 97;
    }
}
