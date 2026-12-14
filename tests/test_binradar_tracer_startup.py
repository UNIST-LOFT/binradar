"""Native x86-64 startup state and mutation boundaries (no E9 or solver)."""

import os
import re
import struct
import subprocess
from pathlib import Path

import pytest

from binradar import binradar_runtime as runtime
from binradar import binradar_taosc_predicates as predicates
from binradar import paths


# Carry the candidate addresses in registers across the snapshot. Only the
# specified loads execute in the child, then a raw exit (no libc teardown).
# A mutation of a control cell cannot change which subsequent cells are read.
_GUEST = r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static uint64_t global;
static _Thread_local uint64_t tls[2048];
static void *cells[13];

/* Find actual zero-valued runtime words (eligible primitive reads) without
 * requiring debug symbols, fixed addresses, or a particular glibc version. */
static void *zero_word(uintptr_t lo, uintptr_t hi)
{
    for (uintptr_t p = (lo + 7) & ~7UL; p + 8 <= hi; p += 8)
        if (!*(volatile uint64_t *)p) return (void *)p;
    return NULL;
}

static int runtime_words(struct dl_phdr_info *obj, size_t size, void *unused)
{
    uintptr_t base = obj->dlpi_addr, relro_end = 0;
    int ld = base == getauxval(AT_BASE);
    if (!ld && !strstr(obj->dlpi_name, "/libc.so.") &&
        !strstr(obj->dlpi_name, "/libc-")) return 0;
    for (int i = 0; i < obj->dlpi_phnum; i++) {
        const Elf64_Phdr *p = &obj->dlpi_phdr[i];
        if (p->p_type == PT_GNU_RELRO)
            relro_end = base + p->p_vaddr + p->p_memsz;
    }
    for (int i = 0; i < obj->dlpi_phnum; i++) {
        const Elf64_Phdr *p = &obj->dlpi_phdr[i];
        if (p->p_type != PT_LOAD || !(p->p_flags & PF_W)) continue;
        uintptr_t start = base + p->p_vaddr;
        uintptr_t writable = start > relro_end ? start : relro_end;
        if (ld) cells[8] = zero_word(writable, start + p->p_memsz);
        else {
            cells[9] = zero_word(writable, start + p->p_filesz);
            cells[10] = zero_word((start + p->p_filesz + 4095) & ~4095UL,
                                  start + p->p_memsz);
        }
    }
    return 0;
}

extern void load_cells(void **) __attribute__((noreturn));
__asm__(".text\nload_cells:\n"
        "mov 0(%rdi),%rbx; mov 8(%rdi),%rcx; mov 16(%rdi),%rdx;"
        "mov 24(%rdi),%rsi; mov 32(%rdi),%rbp; mov 40(%rdi),%r8;"
        "mov 48(%rdi),%r9; mov 56(%rdi),%r10; mov 64(%rdi),%r11;"
        "mov 72(%rdi),%r12; mov 80(%rdi),%r13; mov 88(%rdi),%r14;"
        "mov 96(%rdi),%r15; jmp snapshot_site\n"
        ".globl snapshot_site\nsnapshot_site:\n"
        "mov (%rbx),%rax; mov (%rcx),%rax; mov (%rdx),%rax;"
        "mov (%rsi),%rax; mov (%rbp),%rax; mov (%r8),%rax;"
        "mov (%r9),%rax; mov (%r10),%rax; mov (%r11),%rax;"
        "mov (%r12),%rax; mov (%r13),%rax; mov (%r14),%rax;"
        "mov (%r15),%rax; xor %edi,%edi; mov $60,%eax; syscall; ud2\n");

int main(int argc, char **argv, char **envp)
{
    uint64_t local = 0;
    struct stat st;
    if (fstat(2, &st) || !S_ISCHR(st.st_mode) || major(st.st_rdev) != 1 ||
        minor(st.st_rdev) != 3 || write(2, "guest-noise", 11) != 11) return 1;
    const char *key = getenv("BINRADAR_PATCH_SHM_KEY");
    if (!key || strlen(key) != 10 || strncmp(key, "0x", 2) ||
        !getenv("PATCH_FD") || !getenv("PATCH_CACHED_FD") ||
        !getenv("PATCH_ID") || !getenv("BRCACHE_STACK_SIZE") ||
        !getenv("TAOSC_PRED") || !getenv("GUEST_TEXT")) return 2;
    char **p = envp;
    for (; *p; p++) {
        if ((!strncmp(*p, "BINRADAR_", 9) && strncmp(*p, "BINRADAR_PATCH_SHM_KEY=", 23)) ||
            !strncmp(*p, "QEMU_", 5) || !strncmp(*p, "SYMBOLIC_", 9) ||
            !strncmp(*p, "OSPREY_", 7) || !strncmp(*p, "E9_", 3)) return 3;
    }
    if (getenv("PLT_INFO_FILE") || getenv("NO_EXTERNAL_SOLVER") ||
        getenv("EXPR_POOL_SHM_KEY") || getenv("QUERY_SHM_KEY") ||
        getenv("BITMAP_SHM_KEY")) return 4;
    cells[0] = &global; cells[1] = &local; cells[2] = calloc(1, 8);
    cells[3] = &argv[1]; cells[4] = &envp[0];
    for (Elf64_auxv_t *a = (void *)(p + 1); a->a_type; a++)
        if (a->a_type == AT_RANDOM) cells[5] = &a->a_un.a_val;
    cells[6] = argv[1]; cells[7] = getenv("GUEST_TEXT");
    /* Mark real string bytes as eligible without changing their contents. */
    int input = open(argv[1], O_RDONLY);
    if (read(input, cells[6], 8) != 8 || read(input, cells[7], 8) != 8) return 5;
    close(input);
    dl_iterate_phdr(runtime_words, NULL);
    cells[11] = &tls[0]; cells[12] = __builtin_thread_pointer();
    for (int i = 0; i < 13; i++) if (!cells[i]) return 6;
    int report = open("startup", O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (write(report, cells, sizeof(cells)) != sizeof(cells) ||
        write(report, (void *)getauxval(AT_RANDOM), 16) != 16) return 7;
    close(report);
    load_cells(cells);
}
'''


@pytest.fixture
def startup_run(tmp_path):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built x86_64 tracer required")
    guest = tmp_path / "guest"
    subprocess.run(["cc", "-O0", "-no-pie", "-x", "c", "-", "-o", guest],
                   input=_GUEST, text=True, check=True, timeout=15)
    symbols = subprocess.check_output(["nm", guest], text=True, timeout=5)
    entrypoint = next(row.split()[0] for row in symbols.splitlines()
                      if row.endswith(" snapshot_site"))
    testcase = tmp_path / "input"
    testcase.write_bytes(os.fsencode(testcase)[:8] + b"external")

    def run(label, *, opt_out=False, seed=None):
        out = tmp_path / label
        out.mkdir()
        manifest = out / predicates.RUNTIME_MANIFEST_NAME
        predicates.write_runtime_predicates(
            manifest, predicates.PredicateFamily("generic-erm"), [])
        log = out / "tracer.log"
        env = {
            "PATH": os.environ["PATH"], "NO_EXTERNAL_SOLVER": "1",
            "BINRADAR_FORKSERVER_ENABLE": "1", "BINRADAR_ENTRYPOINT": entrypoint,
            "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "5", "BINRADAR_OSPREY_ENABLE": "0",
            "BINRADAR_TRACE_FILE": "none", "BINRADAR_TRACER_LOG_FILE": str(log),
            "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE", "SYMBOLIC_TESTCASE_NAME": str(testcase),
            "BINRADAR_PATCH_CNT": "0", "BINRADAR_PATCH_CACHE_ENABLE": "1",
            "BINRADAR_PATCH_MANIFEST": str(manifest), "BINRADAR_EVIDENCE_FILE": str(out / "br"),
            "BINRADAR_SYMBOLIC_MUTATION_MODE": "boundary", "BRCACHE_STACK_SIZE": "0",
            "PATCH_ID": "123456", "TAOSC_PRED": "p0", "GUEST_TEXT": "external",
            "OSPREY_HOST_OPTION": str(out), "E9_HOST_OPTION": str(out), "PLT_INFO_FILE": "",
        }
        if seed is not None:
            env["QEMU_RAND_SEED"] = seed
        if opt_out:
            env["BINRADAR_PROTECT_STARTUP"] = "0"
        with runtime.PhaseSession("binradar", 20) as session:
            session.shared_memory(env, include_patch_key=True)
            # Exercise the native normalizer even when the launcher already
            # supplied a fixed-width key. The numeric SysV key is unchanged.
            env["BINRADAR_PATCH_SHM_KEY"] = env["BINRADAR_PATCH_SHM_KEY"][2:]
            executor = session.start_tracer(
                mode="binradar", env=env, workdir=str(out), rundir=str(out),
                binary=str(guest), test_cmd="@@", testcase=str(testcase))
            baseline = executor.run()
            assert baseline.attempt_result == runtime.AttemptResult.COMPLETED
            summary = baseline
            while summary.stop_reason == runtime.StopReason.CONTINUE:
                summary = executor.run()
            assert summary.stop_reason == runtime.StopReason.EXHAUSTED
        text = log.read_text()
        assert "[analyze] [normal] [exit 0]" in text
        cells = struct.unpack("<13Q16s", (out / "startup").read_bytes())
        observed = {int(value, 16) for value in re.findall(
            r"\[analyze\] \[(?:primitive|pointer)\] \[index \d+\] \[addr ([0-9a-f]+)\]", text)}
        modified = {int(value, 16) for value in re.findall(r"\[mod\] \[addr ([0-9a-f]+)\]", text)}
        assert set(cells[:13]) <= observed
        assert modified == set(cells[:8 if opt_out else 3])
        stderr = Path(executor.stderr_path).read_text(errors="replace")
        assert "guest-noise" not in stderr
        stack = re.search(r"start_stack\s+0x([0-9a-f]+)", stderr).group(1)
        digest = re.search(r"\[plan-content-digest ([0-9a-f]+)\]", text).group(1)
        return stack, cells[-1], digest

    return run


def test_stable_guest_layout_random_and_plans(startup_run):
    assert startup_run("x") == startup_run("a-much-longer-output-directory-name")


def test_empty_seed_uses_system_random_without_changing_layout(startup_run):
    first = startup_run("unseeded-a", seed="")
    second = startup_run("unseeded-b", seed="")
    assert first[0] == second[0]
    assert first[1] != second[1]  # ELF AT_RANDOM, 128 bits


def test_startup_opt_out_keeps_runtime_exclusions(startup_run):
    startup_run("argv-subject", opt_out=True)
