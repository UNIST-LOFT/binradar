"""Benign raw-brk guests against the built tracer, without replay or a solver."""

import os
from pathlib import Path
import struct
import subprocess

import pytest

from binradar import paths


# Every load/store is within a successful brk or mmap allocation. Read-only
# segment markers are copied with write(2), so a missing mapping is a syscall
# failure rather than a deliberate faulting guest access. Exit codes identify
# the failed stage; no guest libc, corpus, shared memory, or external solver.
_GUEST = r"""
.global _start
.text
_start:
    lea _start(%rip),%r14
    movabs $_start,%rax
    sub %rax,%r14
    mov $10,%ebx
    mov $12,%eax
    xor %edi,%edi
    syscall
    mov %rax,%r12
    lea heap_start(%rip),%rdx
    cmp %rdx,%rax
    jne fail
    cmpb $0x55,low_marker(%rip)
    jne fail
    cmpq $0,low_bss(%rip)
    jne fail

    mov $11,%ebx
    lea 0x2101(%r12),%rdi
    mov %rdi,%r13
    mov $12,%eax
    syscall
    cmp %r13,%rax
    jne fail
    cmpb $0,0x100(%r12)
    jne fail
    cmpb $0,0xfff(%r12)
    jne fail
    cmpb $0,0x1000(%r12)
    jne fail
    cmpb $0,0x2100(%r12)
    jne fail
    movb $0x11,0x100(%r12)
    movb $0x22,0x1800(%r12)
    movb $0x33,0x2100(%r12)

    # Shrink and regrow within the already allocated final page.
    mov $12,%ebx
    lea 0x2080(%r12),%rdi
    mov %rdi,%r15
    mov $12,%eax
    syscall
    cmp %r15,%rax
    jne fail
    mov %r13,%rdi
    mov $12,%eax
    syscall
    cmp %r13,%rax
    jne fail
    cmpb $0,0x2100(%r12)
    jne fail

    # Then shrink across pages and regrow beyond the old allocation.
    mov $13,%ebx
    lea 0x80(%r12),%rdi
    mov %rdi,%r15
    mov $12,%eax
    syscall
    cmp %r15,%rax
    jne fail
    lea 0x4101(%r12),%rdi
    mov %rdi,%r13
    mov $12,%eax
    syscall
    cmp %r13,%rax
    jne fail
    cmpb $0,0x100(%r12)
    jne fail
    cmpb $0,0x1800(%r12)
    jne fail
    cmpb $0,0x4100(%r12)
    jne fail
    movb $0x44,0x4100(%r12)

    # An ordinary anonymous page in the gap is not loader-owned space.
    mov $14,%ebx
    lea 0x8000(%r12),%r15
    mov %r15,%rdi
    mov $4096,%esi
    mov $3,%edx
    mov $0x32,%r10d
    mov $-1,%r8
    xor %r9d,%r9d
    mov $9,%eax
    syscall
    cmp %r15,%rax
    jne fail
    movb $0x66,(%r15)
    mov %r15,%rdi
    mov $4096,%esi
    xor %edx,%edx
    mov $10,%eax
    syscall
    test %rax,%rax
    jne fail

    mov $15,%ebx
    lea 0x9000(%r12),%rdi
    mov $12,%eax
    syscall
    cmp %r13,%rax
    jne fail
    xor %edi,%edi
    mov $12,%eax
    syscall
    cmp %r13,%rax
    jne fail
    cmpb $0x44,0x4100(%r12)
    jne fail
    # Restore permissions only after brk has refused the PROT_NONE page.
    mov %r15,%rdi
    mov $4096,%esi
    mov $3,%edx
    mov $10,%eax
    syscall
    test %rax,%rax
    jne fail
    cmpb $0x66,(%r15)
    jne fail
    mov %r15,%rdi
    mov $4096,%esi
    mov $11,%eax
    syscall
    test %rax,%rax
    jne fail
    lea 0x9000(%r12),%rdi
    mov %rdi,%r13
    mov $12,%eax
    syscall
    cmp %r13,%rax
    jne fail
    cmpb $0,0x8000(%r12)
    jne fail

    SEGMENT_COLLISION

    # A no-permission PT_LOAD is owned, not an unused reservation. Changing
    # its permissions must succeed before its marker can be read normally.
    mov $17,%ebx
    movabs $last_marker,%rdi
    add %r14,%rdi
    and $-4096,%rdi
    mov $4096,%esi
    mov $1,%edx
    mov $10,%eax
    syscall
    test %rax,%rax
    jne fail

    # Check every member of the overlapping/unsorted PT_LOAD union.
    movabs $outer_marker,%rsi
    call emit_marker
    movabs $shared_marker,%rsi
    call emit_marker
    movabs $tail_marker,%rsi
    call emit_marker
    movabs $last_marker,%rsi
    call emit_marker
    cmpb $0x55,low_marker(%rip)
    jne fail
    xor %edi,%edi
    mov $60,%eax
    syscall
fail:
    mov %ebx,%edi
    mov $60,%eax
    syscall
emit_marker:
    add %r14,%rsi
    mov $1,%edi
    mov $8,%edx
    mov $1,%eax
    syscall
    cmp $8,%rax
    jne fail
    ret
.data
low_marker: .byte 0x55
.bss
.balign 8
low_bss: .skip 32
.section .outer,"a",@progbits
outer_marker: .ascii "OUTER123"
.section .shared,"a",@progbits
shared_marker: .ascii "SHARED12"
.section .tail,"a",@progbits
tail_marker: .ascii "TAIL1234"
.section .last,"a",@progbits
last_marker: .ascii "LAST1234"
.section .note.GNU-stack,"",@progbits
"""

_SEGMENT_COLLISION = r"""
    # This fixture's high segment is only 1 MiB away: a failed overlapping
    # request stays cheap and cannot allocate page tables over the 8 GiB gap.
    mov $16,%ebx
    movabs $outer_marker,%rdi
    add %r14,%rdi
    add $4096,%rdi
    mov $12,%eax
    syscall
    cmp %r13,%rax
    jne fail
"""


@pytest.fixture(scope="module")
def elf_brk_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built x86_64 tracer required")
    work = tmp_path_factory.mktemp("tracer-elf-brk")
    guests = {}

    def build(layout):
        if layout in guests:
            return guests[layout]
        compact = layout == "compact"
        dynamic = layout == "dyn-overlap-unsorted"
        high = 0x401000 if compact else 0x500000 if dynamic else 0x20E9E9000
        data = 0x40A000 if compact else 0x402000
        source = work / f"{layout}.S"
        source.write_text(_GUEST.replace("SEGMENT_COLLISION", _SEGMENT_COLLISION if dynamic else ""),
                          encoding="ascii")
        script = work / f"{layout}.ld"
        script.write_text(f"""
ENTRY(_start)
PHDRS {{
    text PT_LOAD FILEHDR PHDRS FLAGS(5);
    data PT_LOAD FLAGS(6);
    outer PT_LOAD FLAGS(5);
    shared PT_LOAD FLAGS(5);
    last PT_LOAD FLAGS(0);
}}
SECTIONS {{
    . = 0x400000 + SIZEOF_HEADERS;
    .text : {{ *(.text) }} :text
    . = {data:#x};
    .data : {{ *(.data) }} :data
    .bss (NOLOAD) : {{ *(.bss) }} :data
    heap_start = ALIGN(0x1000);
    . = {high:#x};
    .outer : {{ *(.outer) }} :outer
    . = {high + 0x1800:#x};
    .shared : {{ *(.shared) }} :outer :shared
    . = {high + 0x2800:#x};
    .tail : {{ *(.tail) }} :outer
    . = {high + 0x6000:#x};
    .last : {{ *(.last) }} :last
    /DISCARD/ : {{ *(.note*) *(.eh_frame*) }}
}}
""", encoding="ascii")
        guest = work / layout
        subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-Wl,--build-id=none",
                        f"-Wl,-T,{script}", "-o", str(guest), str(source)],
                       check=True, capture_output=True, timeout=10)
        if dynamic:
            # The guest computes its own load bias, so this static image needs
            # no interpreter or dynamic relocations when loaded as ET_DYN.
            # Deliberately exercise PT_LOAD headers not sorted by virtual address.
            image = bytearray(guest.read_bytes())
            struct.pack_into("<H", image, 16, 3)
            phoff = struct.unpack_from("<Q", image, 32)[0]
            entsize, count = struct.unpack_from("<HH", image, 54)
            assert count == 5 and entsize == 56
            headers = [image[phoff + i * entsize:phoff + (i + 1) * entsize]
                       for i in range(count)]
            image[phoff:phoff + count * entsize] = b"".join(headers[i] for i in (0, 4, 2, 1, 3))
            guest.write_bytes(image)
        guests[layout] = guest
        return guest

    return build


@pytest.mark.parametrize("symbolic", [False, True], ids=["plain", "local-symbolic"])
@pytest.mark.parametrize(("layout", "options"), [
    pytest.param("compact", (), id="compact"),
    pytest.param("sparse-exec", (), id="sparse-exec"),
    pytest.param("sparse-exec", ("-B", "0x100000000000"), id="sparse-explicit-base"),
    pytest.param("sparse-exec", ("-R", "16G"), id="sparse-reserved-va"),
    pytest.param("dyn-overlap-unsorted", (), id="dyn-overlap-unsorted"),
    pytest.param("dyn-overlap-unsorted", ("-R", "16G"), id="dyn-reserved-va"),
])
def test_real_elf_brk_preserves_mapped_segments(tmp_path, elf_brk_guest, layout, options, symbolic):
    _run_elf_brk_guest(tmp_path, elf_brk_guest(layout), options=options, symbolic=symbolic)


@pytest.mark.parametrize("locale", [None, "C", "C.UTF-8", "en_US.UTF-8"],
                         ids=["unset", "ascii", "c-utf8", "en-us-utf8"])
def test_real_symbolic_sparse_brk_is_locale_independent(tmp_path, elf_brk_guest, locale):
    # These are guest environment values, not host setlocale requests. Raw
    # allocation must work even when the named locale database is unavailable.
    _run_elf_brk_guest(tmp_path, elf_brk_guest("sparse-exec"), symbolic=True, locale=locale)


def _run_elf_brk_guest(tmp_path, guest, *, options=(), symbolic=False, locale=None):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"")
    env = {
        "PATH": os.environ["PATH"], "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "0", "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_MEMCHECK_ENABLE": "0", "BINRADAR_TRACE_FILE": "none",
        "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"), "PLT_INFO_FILE": "",
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE", "SYMBOLIC_TESTCASE_NAME": str(testcase),
    }
    if locale is not None:
        env["LC_ALL"] = locale
    command = [paths.TRACER_BIN, *options]
    if symbolic:
        command.append("-symbolic")
    result = subprocess.run([*command, str(guest)], env=env, cwd=tmp_path,
                            capture_output=True, timeout=10, check=False)
    log = tmp_path / "tracer.log"
    diagnostics = result.stderr.decode(errors="replace")
    if log.exists():
        diagnostics += log.read_text(errors="replace")[-8192:]
    assert result.returncode == 0, f"guest stage/exit {result.returncode}: {diagnostics}"
    assert result.stdout == b"OUTER123SHARED12TAIL1234LAST1234"
