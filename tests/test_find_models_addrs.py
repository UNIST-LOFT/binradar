"""Model metadata must survive an empty PATH and preserve dispatch offsets."""

import os
from pathlib import Path
import shutil
import subprocess

from elftools.elf.elffile import ELFFile
import pytest

from binradar import paths


@pytest.fixture
def native_tools(monkeypatch):
    for name in ("objdump", "nm", "ldd"):
        executable = shutil.which(name)
        assert executable is not None, f"test requires {name}"
        monkeypatch.setattr(paths, name.upper() + "_BIN", executable)


def _startup_relocations(elf):
    for section in elf.iter_sections():
        if section["sh_type"] not in ("SHT_REL", "SHT_RELA"):
            continue
        symbols = elf.get_section(section["sh_link"])
        for relocation in section.iter_relocations():
            if (relocation["r_info_type"] in (6, 7) and
                    symbols.get_symbol(relocation["r_info_sym"]).name == "__libc_start_main"):
                yield relocation


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    root = tmp_path_factory.mktemp("model-images")
    source = root / "guest.c"
    source.write_text("""
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    void *p = malloc(32);
    free(p);
    return strlen(argv[0]) == argc;
}
""")
    guest = root / "-guest space;$(touch injected)"
    subprocess.run(["cc", "-fno-builtin", "-no-pie", str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=10)
    with guest.open("rb") as stream:
        elf = ELFFile(stream)
        base = elf.get_section_by_name(".init")["sh_addr"]
        plt = elf.get_section_by_name(".plt.sec")
        resolver_entries = 0
        if plt is None:
            plt = elf.get_section_by_name(".plt")
            resolver_entries = 1
        dynsym = elf.get_section_by_name(".dynsym")
        expected = {
            dynsym.get_symbol(relocation["r_info_sym"]).name:
                plt["sh_addr"] + (index + resolver_entries) * plt["sh_entsize"] - base
            for index, relocation in enumerate(
                elf.get_section_by_name(".rela.plt").iter_relocations())
        }
        startup, = _startup_relocations(elf)
        expected["__libc_start_main_got"] = startup["r_offset"] - base

    source = root / "libc.c"
    source.write_text("""
void *malloc(unsigned long n) { return (void *)n; }
__attribute__((weak)) void free(void *p) {}
int fgetc(void *stream) { return -1; }
unsigned long fread(void *dst, unsigned long size, unsigned long n, void *stream) { return 0; }
int printf(const char *fmt, ...) { return 0; }
extern __typeof(printf) _IO_printf __attribute__((alias("printf")));
int fprintf(void *stream, const char *fmt, ...) { return 0; }
extern __typeof(fprintf) _IO_fprintf __attribute__((alias("fprintf")));
int fputc(int c, void *stream) { return c; }
extern __typeof(fputc) _IO_putc __attribute__((alias("fputc")));
void *stdin;
static unsigned long implementation(const char *s) { return 0; }
static void *resolver(void) { return implementation; }
unsigned long strlen(const char *) __attribute__((ifunc("resolver")));
int strcmp;
""")
    versions = root / "versions"
    versions.write_text("TEST_1 { global: malloc; free; fgetc; fread; stdin; "
                        "printf; _IO_printf; fprintf; _IO_fprintf; fputc; _IO_putc; "
                        "strlen; strcmp; local: *; };\n")
    library = root / "libc.so.models"
    subprocess.run(["cc", "-fno-builtin", "-shared", "-nostdlib", "-fPIC",
                    str(source), f"-Wl,--version-script={versions}", "-o", str(library)],
                   check=True, capture_output=True, timeout=10)
    with library.open("rb") as stream:
        elf = ELFFile(stream)
        base = elf.get_section_by_name(".text")["sh_addr"]
        definitions = {
            "__binradar_stdin" if symbol.name == "stdin" else symbol.name:
                symbol["st_value"] - base
            for symbol in elf.get_section_by_name(".dynsym").iter_symbols()
            if symbol.name in ("malloc", "free", "fgetc", "fread", "stdin", "printf",
                               "_IO_printf", "fprintf", "_IO_fprintf", "fputc", "_IO_putc")
        }
    return guest, expected, library, definitions


def _rows(text):
    return {(image, name): int(address, 16)
            for image, name, address in (line.split(",") for line in text.splitlines())}


@pytest.mark.parametrize("isolated", [False, True])
def test_cli_without_path_preserves_plt_and_libc_models(
        tmp_path, native_tools, images, isolated):
    guest, expected, _, _ = images
    target = tmp_path / guest.name
    shutil.copyfile(guest, target)
    table = tmp_path / "models.txt"
    result = subprocess.run(paths.find_models_command(target.name, str(table), isolated=isolated),
                            cwd=tmp_path, env={**os.environ, "PATH": ""},
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    rows = _rows(table.read_text())
    assert {name: rows[(target.name, name)] for name in expected} == expected
    assert any(image.startswith("libc.so") and name == "malloc" for image, name in rows)
    assert not (tmp_path / "injected").exists()


@pytest.mark.parametrize("pie", [False, True], ids=["exec", "pie"])
@pytest.mark.parametrize("indirect", [False, True], ids=["jump-slot", "glob-dat"])
def test_startup_got_metadata_matches_actual_relocation(tmp_path, native_tools, pie, indirect):
    source = tmp_path / "startup.S"
    call = "call *__libc_start_main@GOTPCREL(%rip)" if indirect else "call __libc_start_main@PLT"
    source.write_text(
        '.global _start, main\n.text\n_start:\n'
        'lea main(%rip),%rdi\n'
        'mov (%rsp),%rsi\n'
        'lea 8(%rsp),%rdx\n' + call + '\nud2\n'
        'main: xor %eax,%eax\nret\n'
        '.section .note.GNU-stack,"",@progbits\n')
    guest = tmp_path / "startup"
    subprocess.run(["cc", "-nostartfiles", "-pie" if pie else "-no-pie",
                    str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=10)
    with guest.open("rb") as stream:
        elf = ELFFile(stream)
        base = min(segment["p_vaddr"] for segment in elf.iter_segments()
                   if segment["p_type"] == "PT_LOAD" and segment["p_flags"] & 1)
        relocation, = _startup_relocations(elf)
        assert relocation["r_info_type"] == (6 if indirect else 7)
        expected = relocation["r_offset"] - base
    table = tmp_path / "models.txt"
    result = subprocess.run(paths.find_models_command(str(guest), str(table), isolated=True),
                            env={**os.environ, "PATH": ""}, capture_output=True,
                            text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    rows = _rows(table.read_text())
    assert rows[(guest.name, "__libc_start_main_got")] == expected
    assert (guest.name, "__libc_start_main") not in rows


def test_versioned_weak_symbols_but_not_ifunc_resolvers(tmp_path, native_tools, images):
    _, _, library, expected = images
    table = tmp_path / "models.txt"
    command = paths.find_models_command(str(library), str(table))
    result = subprocess.run(command, env={**os.environ, "PATH": ""},
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert _rows(table.read_text()) == {(library.name, name): address
                                      for name, address in expected.items()}
    # The standalone stdout interface uses the same record format.
    index = command.index("-o")
    del command[index:index + 2]
    result = subprocess.run(command, env={**os.environ, "PATH": ""},
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout == table.read_text()


@pytest.mark.parametrize("tool", ["OBJDUMP_BIN", "NM_BIN", "LDD_BIN"])
def test_tool_failure_preserves_published_table(tmp_path, native_tools, images, monkeypatch, tool):
    library = images[2]
    table = tmp_path / "models.txt"
    table.write_text("previous complete table\n")
    monkeypatch.setattr(paths, tool, str(tmp_path / "missing-tool"))
    result = subprocess.run(paths.find_models_command(str(library), str(table)),
                            capture_output=True, text=True, timeout=10)
    assert result.returncode != 0
    assert "missing-tool" in result.stderr
    assert table.read_text() == "previous complete table\n"
    assert not list(tmp_path.glob("*.part"))


@pytest.mark.parametrize("pic", [False, True], ids=["copy", "got"])
def test_stdio_plt_and_stdin_pointer_metadata(tmp_path, native_tools, pic):
    source = tmp_path / "stdio.c"
    source.write_text(r'''
#define _LARGEFILE64_SOURCE
#include <stdarg.h>
#include <stdio.h>
static void variadic(FILE *f, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vfprintf(f, fmt, args);
    va_end(args);
}
int main(void) {
    char buf[8];
    printf("hello"); fprintf(stdout, "hello"); variadic(stdout, "hello");
    puts("hello"); putchar('x'); fputc('x', stdout); fwrite(buf, 1, 1, stdout);
    fflush(stdout); perror("hello");
    fgetc(stdin); getc(stdin); getchar(); fread(buf, 1, 1, stdin);
    fgets(buf, sizeof(buf), stdin); ungetc('x', stdin);
    ftell(stdin); ftello(stdin); ftello64(stdin);
    fseek(stdin, 0, SEEK_END); fseeko(stdin, 0, SEEK_END); fseeko64(stdin, 0, SEEK_END);
    return 0;
}
''')
    guest = tmp_path / "stdio"
    flags = ["-fPIC", "-pie"] if pic else ["-fno-pie", "-no-pie"]
    subprocess.run(["cc", "-O0", "-fno-builtin", *flags, str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=10)
    table = tmp_path / "stdio.models"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=10)
    rows = _rows(table.read_text())
    names = {name for image, name in rows if image == guest.name}
    assert {"printf", "fprintf", "vfprintf", "puts", "putchar", "fputc", "fwrite",
            "fflush", "perror", "fgetc", "getc", "getchar", "fread", "fgets",
            "ungetc", "ftell", "ftello", "ftello64", "fseek", "fseeko", "fseeko64"} <= names
    with guest.open("rb") as stream:
        elf = ELFFile(stream)
        base = elf.get_section_by_name(".init")["sh_addr"]
        relocation = next(r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                          if elf.get_section_by_name(".dynsym").get_symbol(
                              r["r_info_sym"]).name == "stdin")
        name = "__binradar_stdin_got" if pic else "__binradar_stdin"
        assert rows[(guest.name, name)] == relocation["r_offset"] - base


def test_no_modeled_plt_is_successful_empty_table(tmp_path, native_tools):
    source = tmp_path / "static.S"
    source.write_text('.global _start\n.text\n_start: ret\n.section .note.GNU-stack,"",@progbits\n')
    guest = tmp_path / "static"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", str(source), "-o", str(guest)],
                   check=True, capture_output=True, timeout=10)
    table = tmp_path / "models.txt"
    result = subprocess.run(paths.find_models_command(str(guest), str(table)),
                            env={**os.environ, "PATH": ""}, capture_output=True,
                            text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert table.read_text() == ""


def test_metadata_generation_inside_observation_worker(tmp_path, native_tools, images):
    from binradar.plan_observations import _run_worker

    guest, expected, _, _ = images
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    shutil.copyfile(guest, scratch / "subject.orig")
    command = paths.find_models_command("subject.orig", "models.txt", isolated=True)
    status = _run_worker(command, scratch,
                         {"PATH": "", "HOME": str(scratch), "TMPDIR": str(scratch)},
                         10, tmp_path / "models")
    assert status == 0, (tmp_path / "models.stderr").read_text()
    rows = _rows((scratch / "models.txt").read_text())
    assert {name: rows[("subject.orig", name)] for name in expected} == expected
