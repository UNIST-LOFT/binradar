/* Owned-memory operands for the local Taosc/E9 integration regression. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

const unsigned char taosc_e9_byte = 0xa7;
const uint64_t taosc_e9_wide = UINT64_C(0x1726354453627180);

extern uint64_t taosc_e9_stack_load(uintptr_t *address);
__asm__(
    ".text\n"
    ".globl taosc_e9_stack_load\n"
    ".type taosc_e9_stack_load,@function\n"
    "taosc_e9_stack_load:\n"
    "sub $24,%rsp\n"
    "movabs $0x1020304050607080,%rax\n"
    "mov %rax,8(%rsp)\n"
    "lea 8(%rsp),%rax\n"
    "mov %rax,(%rdi)\n"
    ".globl taosc_e9_rsp\n"
    "taosc_e9_rsp:\n"
    "mov 8(%rsp),%rax\n"
    "add $24,%rsp\n"
    "ret\n"
    ".size taosc_e9_stack_load,.-taosc_e9_stack_load\n");

static uint64_t initial(size_t index)
{
    return UINT64_C(0x3141592600000000) + index;
}

static void expect(FILE *stream, uintptr_t address, size_t size, int access)
{
    fprintf(stream, "%" PRIxPTR " %zu %d\n", address, size, access);
}

int main(void)
{
    FILE *expected = fopen(getenv("TAOSC_E9_EXPECT"), "w");
    if (!expected)
        return 90;
    uint64_t arena[64];
    for (size_t i = 0; i < 64; ++i)
        arena[i] = initial(i);
    const uint64_t *base = arena + 16;
    uint64_t value, index;

    __asm__ volatile(".globl taosc_e9_negative\n"
                     "taosc_e9_negative: movq -16(%1),%0"
                     : "=r"(value) : "r"(base) : "memory");
    expect(expected, (uintptr_t)&arena[14], 8, 1);
    if (value != initial(14)) return 31;

    index = 5;
    __asm__ volatile(".globl taosc_e9_indexed\n"
                     "taosc_e9_indexed: movq -12(%1,%2,4),%0"
                     : "=r"(value) : "r"(base), "r"(index) : "memory");
    expect(expected, (uintptr_t)&arena[17], 8, 1);
    if (value != initial(17)) return 32;

    /* The CPU's scaled-index arithmetic wraps; the effective address does not
       leave arena. Computing this via signed C multiplication is undefined. */
    index = UINT64_C(0x8000000000000003);
    __asm__ volatile(".globl taosc_e9_wrapping\n"
                     "taosc_e9_wrapping: movq -8(%1,%2,8),%0"
                     : "=r"(value) : "r"(base), "r"(index) : "memory");
    expect(expected, (uintptr_t)&arena[18], 8, 1);
    if (value != initial(18)) return 33;

    index = UINT64_MAX;
    __asm__ volatile(".globl taosc_e9_negative_index\n"
                     "taosc_e9_negative_index: movq (%1,%2,8),%0"
                     : "=r"(value) : "r"(base), "r"(index) : "memory");
    expect(expected, (uintptr_t)&arena[15], 8, 1);
    if (value != initial(15)) return 34;

    unsigned int byte;
    __asm__ volatile(".globl taosc_e9_rip_byte\n"
                     "taosc_e9_rip_byte: movzbl taosc_e9_byte(%%rip),%0"
                     : "=r"(byte) : : "memory");
    expect(expected, (uintptr_t)&taosc_e9_byte, 1, 1);
    if (byte != 0xa7) return 35;

    __asm__ volatile(".globl taosc_e9_rip_wide\n"
                     "taosc_e9_rip_wide: movq taosc_e9_wide(%%rip),%0"
                     : "=r"(value) : : "memory");
    expect(expected, (uintptr_t)&taosc_e9_wide, 8, 1);
    if (value != UINT64_C(0x1726354453627180)) return 36;

    uintptr_t stack_address;
    value = taosc_e9_stack_load(&stack_address);
    expect(expected, stack_address, 8, 1);
    if (value != UINT64_C(0x1020304050607080)) return 37;

    value = UINT64_C(0x123456789abcdef0);
    __asm__ volatile(".globl taosc_e9_store\n"
                     "taosc_e9_store: movq %0,-8(%1)"
                     : : "r"(value), "r"(base) : "memory");
    expect(expected, (uintptr_t)&arena[15], 8, 2);

    __asm__ volatile(".globl taosc_e9_readwrite\n"
                     "taosc_e9_readwrite: addq $3,-8(%0)"
                     : : "r"(base) : "memory", "cc");
    expect(expected, (uintptr_t)&arena[15], 8, 3);
    for (size_t i = 0; i < 64; ++i)
        if (arena[i] != (i == 15 ? value + 3 : initial(i)))
            return 38;
    if (fclose(expected)) return 91;
    puts("owned-memory outputs preserved");
    return 0;
}
