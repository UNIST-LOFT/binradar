/* All measured RSP values stay within this fixture's allocated stack area. */
.text
.globl _start
.type _start,@function
_start:
    sub $512,%rsp
.globl taosc_e9_unset
 taosc_e9_unset:
    mov $1,%eax
    mov $1,%edi
    lea unset_ok(%rip),%rsi
    mov $9,%edx
    syscall
.globl taosc_e9_entry
 taosc_e9_entry:
    mov $0,%eax
    add $64,%rsp
.globl taosc_e9_above
 taosc_e9_above:
    mov $1,%eax
    mov $1,%edi
    lea above_ok(%rip),%rsi
    mov $9,%edx
    syscall
    sub $96,%rsp
.globl taosc_e9_valid
 taosc_e9_valid:
    mov $60,%eax
    mov $92,%edi
    syscall
.size _start,.-_start
.section .rodata
unset_ok: .ascii "unset ok\n"
above_ok: .ascii "above ok\n"
.section .note.GNU-stack,"",@progbits
