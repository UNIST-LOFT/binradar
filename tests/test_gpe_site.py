"""Exercise original-image site capabilities on real AMD64 ELF instructions."""
from dataclasses import FrozenInstanceError
from pathlib import Path
import os
import shutil
import subprocess

from elftools.elf.elffile import ELFFile
import pytest

from binradar.general_patch import Operand, Plan, compile_patch
from binradar.gpe_site import decode_site, libc_plt_symbols


_ASSEMBLY = """
.text
.globl main
main: xor %eax,%eax
ret
.globl site_div, site_idiv, site_slice, site_word, site_low_byte
site_div: div %cl
site_idiv: idivq -8(%rbp)
site_slice: mov %ah,%bl
site_word: mov %r9w,%cx
site_low_byte: mov %dil,%r10b
.globl site_load, site_store, site_rmw, site_rip, site_rsp
site_load: movzbl -4(%rdi,%rcx,2),%eax
site_store: movw %cx,2(%rdi)
site_rmw: addq %rbx,8(%rax,%rcx,4)
site_rip: mov data(%rip),%eax
site_rsp: movq 8(%rsp),%r11
.globl site_imm8, site_imm32, site_imm64, site_three
site_imm8: addq $-1,%rax
site_imm32: movq $-1,%rax
site_imm64: movabs $0x1122334455667788,%rax
site_three: imulq $7,(%rdi),%r8
.globl site_lea, site_segment, site_addr32, site_repeat, site_bit
site_lea: leaq 4(%rax),%rbx
site_segment: mov %fs:8(%rax),%eax
site_addr32: mov (%eax),%ebx
site_repeat: rep movsb
site_bit: btsq %rcx,(%rax)
.globl site_flat_segment, site_popcnt, site_crc32, site_bit_imm, site_bt_imm
site_flat_segment: .byte 0x3e
mov (%rax),%ebx
site_popcnt: popcntq (%rdi),%rax
site_crc32: crc32b (%rdi),%eax
site_bit_imm: btsq $65,(%rax)
site_bt_imm: btq $65,(%rax)
.globl site_pop_rsp, site_pop_mem, site_push_mem, site_xchg, site_cmpxchg
site_pop_rsp: popq 8(%rsp)
site_pop_mem: popq (%rdi)
site_push_mem: pushq 8(%rsp)
site_xchg: xchgq %rax,(%rdi)
site_cmpxchg: cmpxchgq %rcx,(%rdi)
.globl site_shift_one, site_shift_cl, site_mul, site_cqo, site_movss, site_movsd
site_shift_one: shlq $1,%rax
site_shift_cl: shrw %cl,%dx
site_mul: mulq %rdi
site_cqo: cqo
site_movss: movss (%rdi),%xmm0
site_movsd: movsd (%rdi),%xmm0
.globl site_imm16, site_relative8, site_relative32, site_call_relative, site_ret_imm
site_ret_imm: ret $16
site_imm16: addw $0x1234,%ax
site_relative8: .byte 0xeb,0xfe
site_relative32: .byte 0xe9,0xfb,0xff,0xff,0xff
site_call_relative: .byte 0xe8,0xfb,0xff,0xff,0xff
.globl site_wide, site_vector_store, site_prefetch, site_unknown, site_nop
site_wide: movdqu (%rdi),%xmm0
site_vector_store: movq %xmm0,(%rdi)
site_prefetch: prefetcht0 (%rax)
site_unknown: vzeroupper
site_nop: nopl (%rax)
.globl site_avx_load, site_avx_store, site_sse_add, site_sse_compare, site_avx_compare
site_avx_load: vmovups (%rdi),%ymm0
site_avx_store: vmovdqu %ymm0,(%rdi)
site_sse_add: addss (%rdi),%xmm0
site_sse_compare: cmpps $0,(%rdi),%xmm0
site_avx_compare: vcmpps $3,(%rdi),%ymm0,%ymm1
.globl site_x87_load, site_x87_store, site_x87_add, site_x87_int
site_x87_load: fldt (%rdi)
site_x87_store: fstpl (%rdi)
site_x87_add: fadds (%rdi)
site_x87_int: fildl (%rdi)
.globl site_repeat_wide, site_repeat_addr32, site_stos, site_string_once
site_repeat_wide: rep movsq
site_repeat_addr32: addr32 rep movsw
site_stos: rep stosq
site_string_once: movsb
.globl site_jump, site_indirect, site_indirect_mem, site_tail, site_invalid
site_jump: jmp main
site_indirect: call *%rax
site_indirect_mem: call *8(%rsp)
site_tail: jmp memcpy@PLT
site_invalid: .byte 0x06
.globl site_memcpy, site_memmove, site_memset, site_read, site_write, site_prefixed_copy
site_prefixed_copy: .byte 0x67,0x3e
call memcpy@PLT
site_memcpy: call memcpy@PLT
site_memmove: call memmove@PLT
site_memset: call memset@PLT
site_read: call read@PLT
site_write: call write@PLT
.globl site_malloc, site_calloc, site_realloc, site_free, site_local
site_malloc: call malloc@PLT
site_calloc: call calloc@PLT
site_realloc: call realloc@PLT
site_free: call free@PLT
site_local: call local_copy
local_copy: ret
.data
.globl data
data: .quad 0
.section .note.GNU-stack,"",@progbits
"""


def _build(source: Path, output: Path, *options):
    subprocess.run(["cc", *options, str(source), "-o", str(output)],
                   check=True, capture_output=True, timeout=10)


def _symbols(image):
    with image.open("rb") as stream:
        elf = ELFFile(stream)
        return {symbol.name: symbol["st_value"]
                for symbol in elf.get_section_by_name(".symtab").iter_symbols()}


@pytest.fixture(scope="module", params=["exec", "pie", "cet"])
def native_image(request, tmp_path_factory):
    root = tmp_path_factory.mktemp("gpe-site-" + request.param)
    source, image = root / "sites.S", root / "original"
    source.write_text(_ASSEMBLY)
    options = ["-pie"] if request.param == "pie" else ["-no-pie"]
    if request.param == "cet":
        options.append("-Wl,-z,ibtplt")
    _build(source, image, *options)
    return image, _symbols(image)


def _site(native_image, name):
    image, symbols = native_image
    return decode_site(image, symbols["site_" + name])


@pytest.mark.parametrize(("name", "encoded", "operands"), [
    ("div", "f6f1", (Operand("reg", 1, 2),)),
    ("mul", "48f7e7", (Operand("reg", 8, 5),)),
    ("shift_one", "48d1e0", (Operand("imm", 1, value=1), Operand("reg", 8, 0))),
    ("shift_cl", "66d3ea", (Operand("reg", 1, 2), Operand("reg", 2, 3))),
    ("imm16", "66053412", (Operand("imm", 2, value=0x1234), Operand("reg", 2, 0))),
    ("ret_imm", "c21000", (Operand("imm", 2, value=16),)),
    ("relative8", "ebfe", (Operand("imm", 1, value=0xfe),)),
    ("relative32", "e9fbffffff", (Operand("imm", 4, value=0xfffffffb),)),
    ("call_relative", "e8fbffffff", (Operand("imm", 4, value=0xfffffffb),)),
    ("slice", "88e3", (Operand("reg", 1, 0, 8), Operand("reg", 1, 1))),
    ("word", "664489c9", (Operand("reg", 2, 9), Operand("reg", 2, 2))),
    ("low_byte", "4188fa", (Operand("reg", 1, 5), Operand("reg", 1, 10))),
    ("imm8", "4883c0ff", (Operand("imm", 1, value=255), Operand("reg", 8, 0))),
    ("imm32", "48c7c0ffffffff", (Operand("imm", 4, value=0xffffffff), Operand("reg", 8, 0))),
    ("imm64", "48b88877665544332211", (Operand("imm", 8, value=0x1122334455667788), Operand("reg", 8, 0))),
])
def test_e9_operand_order_width_and_slices(native_image, name, encoded, operands):
    site = _site(native_image, name)
    assert site.encoded == bytes.fromhex(encoded)
    assert site.operands == operands
    assert site.memory_count == 0
    plan = Plan(operands=site.operands)
    compile_patch("if (op[0] == 0) goto error_handling;", plan)
    with pytest.raises(FrozenInstanceError):
        site.callee = "read"


@pytest.mark.parametrize(("name", "width", "access", "operands"), [
    ("idiv", 8, 1, (Operand("mem", 8),)),
    ("load", 1, 1, (Operand("mem", 1), Operand("reg", 4, 0))),
    ("store", 2, 2, (Operand("reg", 2, 2),)),
    ("rmw", 8, 3, (Operand("reg", 8, 1), Operand("mem", 8))),
    ("rip", 4, 1, (Operand("mem", 4), Operand("reg", 4, 0))),
    ("rsp", 8, 1, (Operand("mem", 8), Operand("reg", 8, 11))),
    ("three", 8, 1, (Operand("imm", 1, value=7), Operand("mem", 8), Operand("reg", 8, 8))),
    ("wide", 16, 1, ()),
    ("vector_store", 8, 2, ()),
    ("indirect_mem", 8, 1, (Operand("mem", 8),)),
    ("addr32", 4, 1, (Operand("mem", 4), Operand("reg", 4, 1))),
    ("flat_segment", 4, 1, (Operand("mem", 4), Operand("reg", 4, 1))),
    ("popcnt", 8, 1, (Operand("mem", 8), Operand("reg", 8, 0))),
    ("crc32", 1, 1, (Operand("mem", 1), Operand("reg", 4, 0))),
    ("bit_imm", 8, 3, (Operand("imm", 1, value=65), Operand("mem", 8))),
    ("bt_imm", 8, 1, (Operand("imm", 1, value=65), Operand("mem", 8))),
    ("push_mem", 8, 1, (Operand("mem", 8),)),
    ("pop_mem", 8, 2, ()),
    ("xchg", 8, 3, (Operand("reg", 8, 0), Operand("mem", 8))),
    ("cmpxchg", 8, 3, (Operand("reg", 8, 2), Operand("mem", 8))),
    ("movss", 4, 1, (Operand("mem", 4),)),
    ("movsd", 8, 1, (Operand("mem", 8),)),
    ("avx_load", 32, 1, ()),
    ("avx_store", 32, 2, ()),
    ("sse_add", 4, 1, (Operand("mem", 4),)),
    ("sse_compare", 16, 1, ()),
    ("avx_compare", 32, 1, ()),
    ("x87_load", 10, 1, ()),
    ("x87_store", 8, 2, ()),
    ("x87_add", 4, 1, (Operand("mem", 4),)),
    ("x87_int", 4, 1, (Operand("mem", 4),)),
])
def test_real_accesses_have_separate_memory_ordinals(native_image, name, width, access, operands):
    site = _site(native_image, name)
    assert site.memory_count == 1
    assert site.memory_widths == (width,)
    assert site.memory_access == (access,)
    assert site.operands == operands
    assert site.callee is None
    assert site.ranges == ()
    plan = Plan(memory_count=site.memory_count, operands=site.operands, freed_mask=1)
    compile_patch("if (freed(mem[0])) goto error_handling;", plan)
    if name == "store":
        # The scalar prefix retains source op[0], not a fabricated or eagerly
        # loaded value for the write-only destination op[1].
        with pytest.raises(ValueError):
            compile_patch("if (op[1] == 0) goto error_handling;", plan)


@pytest.mark.parametrize("name", ["lea", "segment", "prefetch", "unknown", "nop", "bit", "pop_rsp"])
def test_unsupported_memory_leaves_scalar_guards_eligible(native_image, name):
    site = _site(native_image, name)
    assert site.gaps
    assert site.memory_count == 0
    assert site.memory_widths == site.memory_access == ()
    assert site.ranges == ()
    if name == "bit":
        assert site.operands == (Operand("reg", 8, 2),)
    else:
        assert site.operands == ()
    plan = Plan(operands=site.operands)
    compile_patch("if (rax == 0) goto error_handling;", plan)
    with pytest.raises(ValueError):
        compile_patch("if (false && freed(mem[0])) goto error_handling;", plan)


@pytest.mark.parametrize(("name", "ranges"), [
    ("memcpy", (("rsi", "rdx"), ("rdi", "rdx"))),
    ("memmove", (("rsi", "rdx"), ("rdi", "rdx"))),
    ("memset", (("rdi", "rdx"),)),
    ("read", (("rsi", "rdx"),)),
    ("write", (("rsi", "rdx"),)),
])
def test_only_proven_libc_calls_authorize_ordered_ranges(native_image, name, ranges):
    site = _site(native_image, name)
    assert site.callee == name
    assert site.ranges == ranges
    assert site.memory_kind == 'wrapper'
    assert site.memory_count == len(ranges)
    assert site.memory_widths == (0,) * len(ranges)
    assert site.memory_access == ((1, 2) if name in ('memcpy', 'memmove') else
                                  (1,) if name == 'write' else (2,))
    plan = Plan(ranges=site.ranges)
    for base, size in ranges:
        compile_patch(f"if (freed_range({base}, {size})) goto error_handling;", plan)
    with pytest.raises(ValueError):
        compile_patch("if (freed_range(rax, rdx)) goto error_handling;", plan)


def test_near_call_prefixes_preserve_proven_wrapper_ranges(native_image):
    site = _site(native_image, "prefixed_copy")
    assert site.callee == "memcpy"
    assert site.ranges == (("rsi", "rdx"), ("rdi", "rdx"))
    assert site.memory_count == 2 and site.memory_kind == 'wrapper'


@pytest.mark.parametrize("name", ["jump", "tail", "indirect", "local", "malloc"])
def test_no_invented_callee_or_call_memory(native_image, name):
    site = _site(native_image, name)
    assert site.callee is None
    assert site.ranges == ()
    assert site.memory_count == 0


@pytest.mark.parametrize(('name', 'width', 'count', 'bits', 'repeated'), [
    ('repeat', 1, 2, 64, True), ('repeat_wide', 8, 2, 64, True),
    ('repeat_addr32', 2, 2, 32, True), ('stos', 8, 1, 64, True),
    ('string_once', 1, 2, 64, False),
])
def test_string_accesses_have_runtime_range_recipes(native_image, name, width, count, bits, repeated):
    site = _site(native_image, name)
    assert site.memory_count == count
    assert site.memory_widths == (width,) * count
    assert site.memory_access == ((1, 2) if count == 2 else (2,))
    assert site.memory_kind == ('movs' if count == 2 else 'stos')
    assert site.string_width == width and site.address_bits == bits
    assert site.repeated is repeated and site.operands == ()
    assert not site.gaps


def test_hidden_operands_do_not_shift_e9_ordinals(native_image):
    site = _site(native_image, "cqo")
    assert site.operands == ()
    assert site.memory_count == 0
    plan = Plan(operands=site.operands)
    compile_patch("if (rax == 0) goto error_handling;", plan)
    with pytest.raises(ValueError):
        compile_patch("if (op[0] == 0) goto error_handling;", plan)


@pytest.mark.parametrize('name', ['malloc', 'calloc', 'realloc', 'free'])
def test_allocator_call_abi_is_independent_from_wrapper_ranges(native_image, name):
    site = _site(native_image, name)
    assert site.allocator_callee == name
    assert site.callee is None and site.ranges == ()


def test_batched_plt_proof_includes_allocators_not_call_addresses(native_image):
    image, symbols = native_image
    names = ("memcpy", "memmove", "memset", "read", "write", "malloc", "calloc", "realloc", "free")
    entries = {}
    for name in names:
        address = symbols["site_" + name]
        encoded = decode_site(image, address).encoded
        entries[address + len(encoded) + int.from_bytes(encoded[-4:], "little", signed=True)] = name
    requested = set(entries) | {symbols["site_local"], symbols["site_memcpy"], symbols["data"], 0}
    assert libc_plt_symbols(image, requested) == entries


@pytest.mark.parametrize("kind", ["local", "unversioned", "wrong-provider"])
def test_same_named_non_libc_function_is_not_a_wrapper(tmp_path, kind):
    image = tmp_path / "original"
    source = tmp_path / "main.S"
    source.write_text(".text\n.globl main, site\nmain: xor %eax,%eax\nret\n"
                      "site: call memcpy@PLT\nret\n" +
                      (".globl memcpy\nmemcpy: ret\n" if kind == "local" else "") +
                      '.section .note.GNU-stack,"",@progbits\n')
    options = ["-no-pie"]
    if kind != "local":
        library_source, library = tmp_path / "library.c", tmp_path / "libother.so"
        library_source.write_text("void *memcpy(void *d, const void *s, unsigned long n) { return d; }\n")
        library_options = ["-shared", "-fPIC", "-nostdlib", "-Wl,-soname,libother.so"]
        if kind == "wrong-provider":
            versions = tmp_path / "versions"
            versions.write_text("GLIBC_2.2.5 { global: memcpy; };\n")
            library_options.append(f"-Wl,--version-script={versions}")
        _build(library_source, library, *library_options)
        options.extend([f"-L{tmp_path}", "-Wl,--no-as-needed", "-lother"])
    _build(source, image, *options)
    address = _symbols(image)["site"]
    site = decode_site(image, address)
    assert site.callee is None
    assert site.ranges == ()
    target = address + len(site.encoded) + int.from_bytes(site.encoded[-4:], "little", signed=True)
    assert libc_plt_symbols(image, {target}) == {}


@pytest.mark.parametrize('kind', ['static', 'musl-style-unversioned', 'dso-glibc-label'])
def test_unproved_allocator_bindings_remove_only_dependent_capabilities(tmp_path, kind):
    from binradar import gpe_generation as generation
    from binradar.gpe_selection import fixed_templates
    image, source = tmp_path / 'original', tmp_path / 'main.S'
    assembly = ('.text\n.globl main, site_memory, site_allocate, site_copy\n'
                'main: xor %eax,%eax\nret\nsite_memory: mov (%rdi),%eax\nret\n'
                'site_allocate: call malloc@PLT\nret\nsite_copy: call memcpy@PLT\nret\n')
    options = ['-no-pie']
    if kind == 'static':
        assembly += ('.globl malloc, memcpy\n.type malloc,@function\nmalloc: ret\n'
                     '.type memcpy,@function\nmemcpy: ret\n')
        options += ['-nostdlib', '-static', '-Wl,-e,main']
    else:
        library_source, library = tmp_path / 'library.c', tmp_path / 'libother.so'
        library_source.write_text('void *malloc(unsigned long n) { return (void *)0; }\n'
                                  'void *memcpy(void *d,const void *s,unsigned long n) { return d; }\n')
        soname = 'libc.musl-x86_64.so.1' if kind == 'musl-style-unversioned' else 'libother.so'
        library_options = ['-shared', '-fPIC', '-nostdlib', '-Wl,-soname,' + soname]
        if kind == 'dso-glibc-label':
            versions = tmp_path / 'versions'
            versions.write_text('GLIBC_2.2.5 { global: malloc; memcpy; };\n')
            library_options.append('-Wl,--version-script=' + str(versions))
        _build(library_source, library, *library_options)
        options += ['-L' + str(tmp_path), '-Wl,--no-as-needed', '-lother']
    source.write_text(assembly + '.section .note.GNU-stack,"",@progbits\n')
    _build(source, image, *options)
    symbols = _symbols(image)
    assert decode_site(image, symbols['site_allocate']).allocator_callee is None
    assert decode_site(image, symbols['site_copy']).callee is None
    site = decode_site(image, symbols['site_memory'])
    inputs = generation.Inputs(heap='plt', projection=True, lifetime=True)
    plan, _, _, providers = generation._instrument(tmp_path, image, symbols['site_memory'],
        inputs.resolve(site, []), inputs, generation.observations.ObservationLayout())
    assert plan.memory_count == 1 and not (plan.heap_mask or plan.freed_mask or plan.projection)
    assert providers['allocator'] is None
    assert providers['allocator_availability']['status'] == 'unavailable'
    assert providers['unavailable_coverage']
    frozen = generation.Generation('unproved-binding', image, plan, 0,
        manifest={'providers': providers, 'site': {'memory_count': 1}})
    assert not fixed_templates('CWE-805', frozen) and not fixed_templates('CWE-416', frozen)
    compile_patch('if (rax == 0) goto error_handling;', plan)


@pytest.mark.parametrize("address", [-1, 1 << 64, True, "0x10"])
def test_rejects_invalid_address(native_image, address):
    with pytest.raises(ValueError, match="address"):
        decode_site(native_image[0], address)


def test_rejects_non_executable_and_invalid_instruction(native_image):
    image, symbols = native_image
    with pytest.raises(ValueError, match="executable"):
        decode_site(image, symbols["data"])
    with pytest.raises(ValueError, match="invalid|decode"):
        decode_site(image, symbols["site_invalid"])


def test_site_cache_redecodes_changed_native_instruction(native_image, tmp_path):
    original, symbols = native_image
    image = tmp_path / 'changed-original'
    shutil.copyfile(original, image)
    address = symbols['site_div']
    assert decode_site(image, address).operands == (Operand('reg', 1, 2),)
    state = image.stat()
    with image.open('r+b') as stream:
        elf = ELFFile(stream)
        segment = next(segment for segment in elf.iter_segments()
                       if segment['p_type'] == 'PT_LOAD'
                       and segment['p_vaddr'] <= address < segment['p_vaddr'] + segment['p_filesz'])
        stream.seek(segment['p_offset'] + address - segment['p_vaddr'])
        stream.write(bytes.fromhex('f6f2'))  # div dl, not the original div cl.
    os.utime(image, ns=(state.st_atime_ns, state.st_mtime_ns + 1))
    assert decode_site(image, address).operands == (Operand('reg', 1, 3),)


def test_rejects_non_amd64_image(native_image, tmp_path):
    data = bytearray(native_image[0].read_bytes())
    data[18:20] = (183).to_bytes(2, "little")  # EM_AARCH64
    image = tmp_path / "other-architecture"
    image.write_bytes(data)
    with pytest.raises(ValueError, match="AMD64"):
        decode_site(image, 0)
