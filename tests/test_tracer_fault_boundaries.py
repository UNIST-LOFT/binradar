"""Engine faults cannot supply guest evidence; real guest faults still can."""

import os
import re
import signal
import subprocess
from pathlib import Path

import pytest

from binradar import binradar_runtime, paths
from test_binradar_forkserver_protocol import (
    _audit_guest_syscall,
    _audit_log_events,
    _empty_manifest,
    resident_audit_guest,
    zero_plan_guest,
)


@pytest.fixture(scope="module")
def host_fault_preload(tmp_path_factory):
    work = tmp_path_factory.mktemp("host-fault-preload")
    source = work / "fault.c"
    source.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
pid_t fork(void) {
    pid_t (*real_fork)(void) = dlsym(RTLD_NEXT, "fork");
    pid_t pid = real_fork();
    if (pid == 0) {
        const char *kind = getenv("BINRADAR_TEST_HOST_FAULT");
        if (kind && kind[0] == 'p') {
            sigset_t set, current;
            sigemptyset(&set);
            sigaddset(&set, SIGABRT);
            sigprocmask(SIG_BLOCK, &set, NULL);
            sigqueue(getpid(), SIGABRT, (union sigval){.sival_int = 17});
            sigprocmask(SIG_UNBLOCK, &set, NULL);
            sigprocmask(SIG_SETMASK, NULL, &current);
            if (sigismember(&current, SIGABRT)) _exit(92);
            abort();
        }
        if (kind && kind[0] == 'a') abort();
        if (kind && kind[0] == 'k') kill(getpid(), SIGABRT);
        if (kind && kind[0] == 's') *(volatile int *)(unsigned long)1 = 7;
    }
    return pid;
}
''', encoding="ascii")
    library = work / "fault.so"
    subprocess.run(["cc", "-shared", "-fPIC", "-O0", "-o", str(library),
                    str(source), "-ldl"], check=True, capture_output=True, timeout=10)
    return library


@pytest.mark.parametrize("kind,host_signal", [("abort", signal.SIGABRT),
                                               ("kill-abort", signal.SIGABRT),
                                               ("pending-abort", signal.SIGABRT),
                                               ("segv", signal.SIGSEGV)])
def test_host_fork_helper_fault_is_resource_failure(
        tmp_path, zero_plan_guest, host_fault_preload, kind, host_signal):
    guest, entrypoint = zero_plan_guest
    log = tmp_path / "tracer.log"
    env = {
        "PATH": os.environ["PATH"],
        "LD_PRELOAD": str(host_fault_preload),
        "BINRADAR_TEST_HOST_FAULT": kind,
        "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "1",
        "BINRADAR_ENTRYPOINT": entrypoint,
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "3",
        "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_TRACE_FILE": "none",
        "BINRADAR_TRACER_LOG_FILE": str(log),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "SYMBOLIC_TESTCASE_NAME": "/dev/null",
        "BINRADAR_PATCH_CNT": "0",
        "BINRADAR_PATCH_CACHE_ENABLE": "1",
        "BINRADAR_PATCH_MANIFEST": str(_empty_manifest(tmp_path)),
        "BINRADAR_EVIDENCE_FILE": str(tmp_path / "binradar.br"),
        "BRCACHE_STACK_SIZE": "0",
    }
    with binradar_runtime.PhaseSession("binradar", 10) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(
            mode="binradar", env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd="", testcase="/dev/null")
        summary = executor.run()
        assert summary.attempt_result == binradar_runtime.AttemptResult.UNUSABLE_EXIT
        assert summary.stop_reason == binradar_runtime.StopReason.RESOURCE_FAILURE
        assert executor.process is not None
        assert executor.process.wait(timeout=3) == 0
    text = log.read_text()
    discarded, = _audit_log_events(text, "binradar", "attempt-discarded")
    assert int(discarded["signal"]) == host_signal
    assert not _audit_log_events(text, "analyze", "crash"), text
    assert not _audit_log_events(text, "snapshot", "crash"), text
    assert "[tracer] [host-fault]" in text


@pytest.mark.parametrize("access", ["mov (%rax), %rax", "fldt (%rax)",
                                    "lock cmpxchg8b (%rax)"])
def test_guest_data_fault_keeps_access_address(resident_audit_guest, access):
    text = resident_audit_guest("", f"mov $0x123, %rax\n{access}\n",
                                expected_signal=signal.SIGSEGV)
    crashes = _audit_log_events(text, "snapshot", "fault-address")
    assert any(int(row.get("guest_fault_addr", "0"), 16) == 0x123
               for row in crashes), text


@pytest.mark.parametrize("readable,expected_signal", [
    (0, signal.SIGSEGV), (4, signal.SIGSEGV), (8, signal.SIGSEGV),
    (4, signal.SIGBUS),
])
def test_guest_xmm_load_fault_ordering(tmp_path, resident_audit_guest, readable,
                                       expected_signal):
    # Fail at the first byte, within one qemu_ld lane (also crossing a
    # 64-KiB shadow leaf), or after the first lane has succeeded.
    boundary = 0x20010000
    base = boundary - 4096
    if expected_signal == signal.SIGBUS:
        # Both pages are readable by permission, but the second is past EOF.
        (tmp_path / "input").write_bytes(bytes(4096))
        body = (_audit_guest_syscall(2, "$named_path", "$0") +
                "test %rax,%rax\njs audit_fail\n" +
                _audit_guest_syscall(9, f"${base}", "$8192", "$1", "$2",
                                     "%rax", "$0", result=base))
    else:
        body = (_audit_guest_syscall(9, f"${base}", "$8192", "$3", "$0x22",
                                     "$-1", "$0", result=base) +
                _audit_guest_syscall(10, f"${boundary}", "$4096", "$0", result=0))
    body += f"mov ${boundary - readable}, %rax\nmovdqu (%rax), %xmm0\n"
    text = resident_audit_guest("", body, resident=False,
                                expected_signal=expected_signal)
    faults = _audit_log_events(text, "snapshot", "fault-address")
    assert any(int(row["guest_fault_addr"], 16) == boundary for row in faults), text
    assert "[tracer] [host-fault]" not in text


@pytest.mark.parametrize("sender,code", [(62, 0), (200, -6), (234, -6)])
def test_guest_blocked_abort_signalfd_hides_internal_tags(
        resident_audit_guest, sender, code):
    body = ("movq $32, before_stat(%rip)\n" +
            _audit_guest_syscall(14, "$0", "$before_stat", "$0", "$8", result=0) +
            _audit_guest_syscall(289, "$-1", "$before_stat", "$8", "$0") +
            "test %rax,%rax\njs audit_fail\nmov %rax,%r12\n" +
            _audit_guest_syscall(39) + "mov %rax,%r13\n" +
            _audit_guest_syscall(186) + "mov %rax,%r14\n")
    args = {62: ("%r13", "$6"), 200: ("%r14", "$6"),
            234: ("%r13", "%r14", "$6")}[sender]
    body += (_audit_guest_syscall(sender, *args, result=0) +
             _audit_guest_syscall(0, "%r12", "$buffer", "$128", result=128) +
             "cmpl $6,buffer(%rip)\njne audit_fail\n" +
             f"cmpl ${code},buffer+8(%rip)\njne audit_fail\n" +
             "cmp %r13d,buffer+12(%rip)\njne audit_fail\n")
    resident_audit_guest("", body, resident=False)


def _assemble(tmp_path, body):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    source = tmp_path / "guest.S"
    source.write_text(".text\n.globl _start\n_start:\n" + body +
                      '\n.section .note.GNU-stack,"",@progbits\n', encoding="ascii")
    guest = tmp_path / "guest"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest),
                    str(source)], check=True, capture_output=True, timeout=10)
    return guest


@pytest.mark.parametrize("address", [0x123, 0x8000000000000000])
def test_guest_instruction_fetch_fault_is_not_engine_failure(tmp_path, address):
    guest = _assemble(tmp_path, f"movabs ${address}, %rax\njmp *%rax\n")
    log = tmp_path / "tracer.log"
    result = subprocess.run([paths.TRACER_BIN, str(guest)], env={
        "PATH": os.environ["PATH"], "BINRADAR_FORKSERVER_ENABLE": "0",
        "BINRADAR_OSPREY_ENABLE": "0", "BINRADAR_MEMCHECK_ENABLE": "0",
        "BINRADAR_TRACE_FILE": "none", "BINRADAR_TRACER_LOG_FILE": str(log),
    }, capture_output=True, timeout=5)
    assert result.returncode in (-signal.SIGSEGV, 128 + signal.SIGSEGV)
    assert b"[tracer] [host-fault]" not in result.stderr, result.stderr
    assert _audit_log_events(log.read_text(), "snapshot", "crash")


@pytest.mark.parametrize("load", ["mov (%rsp),%rax", "mov (%rsp),%eax"])
def test_symbolic_dead_load_preserves_next_live_load(tmp_path, load):
    # The first load must execute (it can fault), but the second overwrites
    # its result within the same TB. Only the instrumentation needs that value.
    guest = _assemble(tmp_path, f"push $37\npush $19\n{load}\n"
                      "mov 8(%rsp),%rax\nmov %eax,%edi\nmov $60,%eax\nsyscall\n")
    result = subprocess.run([paths.TRACER_BIN, "-symbolic", str(guest)], env={
        "PATH": os.environ["PATH"], "NO_EXTERNAL_SOLVER": "1",
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE", "SYMBOLIC_TESTCASE_NAME": "/dev/null",
        "BINRADAR_FORKSERVER_ENABLE": "0", "BINRADAR_OSPREY_ENABLE": "1",
        "BINRADAR_TRACE_FILE": "none",
        "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
    }, capture_output=True, timeout=10)
    assert result.returncode == 37, result.stderr


def test_instrumented_simd_block_splits_without_offset_assertion(tmp_path):
    # One branch-free basic block, longer than a fully instrumented host TB.
    guest = _assemble(tmp_path, "pxor %xmm0,%xmm0\n.rept 200\n"
                      "movdqa %xmm0,%xmm1\npaddw %xmm1,%xmm0\n.endr\n"
                      "jmp finished\nfinished:\n"
                      "movd %xmm0,%edi\nmov $60,%eax\nsyscall\n")
    log = tmp_path / "tcg.log"
    result = subprocess.run([
        paths.TRACER_BIN, "-symbolic", "-d", "in_asm,out_asm", "-D", str(log),
        str(guest)], env={
            "PATH": os.environ["PATH"], "NO_EXTERNAL_SOLVER": "1",
            "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
            "SYMBOLIC_TESTCASE_NAME": "/dev/null",
            "BINRADAR_FORKSERVER_ENABLE": "0", "BINRADAR_OSPREY_ENABLE": "1",
            "BINRADAR_TRACE_FILE": "none",
            "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
        }, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr
    translated = log.read_text()
    sizes = [int(value) for value in re.findall(r"OUT: \[size=(\d+)\]", translated)]
    assert sizes and max(sizes) < 65535, sizes
    # A frontend instruction cap alone must not pass the overflow regression.
    assert "TB split: pc=" in translated, sizes
