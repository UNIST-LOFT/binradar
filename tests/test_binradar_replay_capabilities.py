"""Freestanding x86-64 guests exercising the real resident syscall boundary."""

import os
import shlex
import signal

import pytest

from binradar import paths

from test_binradar_forkserver_protocol import (
    _assert_resident_audit_supported,
    _audit_guest_syscall as call,
    _audit_log_events as events,
    _audit_open as opened,
    resident_audit_guest as resident_audit_guest,
)


def _refused(text, nr, reason):
    rows = events(text, "replay", "unsupported-syscall")
    assert [(int(row["nr"]), row["reason"]) for row in rows] == [(nr, reason)], text


def _map(size=15, *, prot=1, flags=1, offset=0, fd="%r12"):
    return call(9, "$0", f"${size}", f"${prot}", f"${flags}", fd, f"${offset}")


@pytest.mark.parametrize("flags", [1, 2], ids=["shared", "private"])
def test_resident_maps_testcase_after_openat_dup_and_empty_stat(
        tmp_path, resident_audit_guest, flags):
    testcase = tmp_path / "input"
    testcase.write_bytes(bytes(4096) + b"immutable input")
    os.utime(testcase, ns=(1_000_000_000, 2_000_000_000))
    body = (opened("named_path", os.O_CLOEXEC, dirfd=-100) +
            call(5, "%r12", "$before_stat", result=0) +
            call(72, "%r12", "$1030", "$64") +
            "test %rax,%rax\njs audit_fail\nmov %rax,%r13\n" +
            call(3, "%r12", result=0) +
            call(0, "%r13", "$buffer", "$1", result=1) +
            # Path and output overlap. This must use the pre-copy empty name,
            # not the live device number subsequently written at that address.
            call(262, "%r13", "$after_stat", "$after_stat", "$0x1000", result=0) +
            "mov $before_stat,%rsi\nmov $after_stat,%rdi\n"
            "mov $18,%ecx\ncld\nrepe cmpsq\njne audit_fail\n" +
            _map(flags=flags, offset=4096, fd="%r13") +
            "test %rax,%rax\njs audit_fail\nmov %rax,%r14\n" +
            call(3, "%r13", result=0) +
            "cmpb $105,(%r14)\njne audit_fail\ncmpb $116,14(%r14)\njne audit_fail\n" +
            call(11, "%r14", "$15", result=0))
    _assert_resident_audit_supported(resident_audit_guest("", body, testcase=str(testcase)))


@pytest.mark.parametrize("mapping,reason", [
    (_map(prot=3, flags=2), "child-file-or-shared-mapping"),
    (_map(prot=5), "child-file-or-shared-mapping"),
    (_map(flags=0x40000001), "child-file-or-shared-mapping"),
], ids=["write", "exec", "masked-flag"])
def test_resident_rejects_nonimmutable_mapping(tmp_path, resident_audit_guest,
                                              mapping, reason):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    text = resident_audit_guest("", opened("named_path") + mapping, testcase=str(testcase))
    _refused(text, 9, reason)


@pytest.mark.parametrize("size,offset,fd,errno", [
    (0, 0, "%r12", 22), (4096, 1, "%r12", 22), (4096, 0, "$-1", 9),
    (-4095, 0, "%r12", 12), (4097, -4096, "%r12", 75),
], ids=["zero-length", "unaligned", "bad-fd", "length-overflow", "offset-wrap"])
def test_failed_file_map_installs_no_state(tmp_path, resident_audit_guest, size, offset, fd, errno):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    body = (opened("named_path") + _map(size, offset=offset, fd=fd) +
            f"cmp $-{errno},%rax\njne audit_fail\n" + call(3, "%r12", result=0))
    _assert_resident_audit_supported(resident_audit_guest("", body, testcase=str(testcase)))


@pytest.mark.parametrize("flags", [1, 2, 1 | 0x8000, 2 | 0x4000, 1 | 0x800, 2 | 0xc800])
def test_page_sized_file_mapping_keeps_zero_tail(tmp_path, resident_audit_guest, flags):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"i")
    body = (opened("named_path") + _map(4096, flags=flags) +
            "test %rax,%rax\njs audit_fail\ncmpb $105,(%rax)\njne audit_fail\n"
            "cmpb $0,4095(%rax)\njne audit_fail\n")
    _assert_resident_audit_supported(resident_audit_guest("", body, testcase=str(testcase)))


@pytest.mark.parametrize("flags", [1, 2])
def test_unbacked_file_page_is_guest_sigbus(tmp_path, resident_audit_guest, flags):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"i")
    body = (opened("named_path") + _map(8192, flags=flags) +
            "test %rax,%rax\njs audit_fail\nmov 4096(%rax),%rcx\nud2\n")
    text = resident_audit_guest("", body, testcase=str(testcase), expected_signal=signal.SIGBUS)
    _assert_resident_audit_supported(text)


def test_resident_mapping_needs_canonical_identity_not_just_read_access(
        tmp_path, resident_audit_guest):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    (tmp_path / "alias").write_bytes(testcase.read_bytes())
    text = resident_audit_guest(opened("alias_path"), _map(), testcase=str(testcase))
    _refused(text, 9, "child-map-not-immutable-testcase")


def test_resident_rechecks_name_after_mapped_fd_close(tmp_path, resident_audit_guest):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    body = (opened("named_path") + _map() +
            "test %rax,%rax\njs audit_fail\nmov %rax,%r14\n" +
            call(3, "%r12", result=0) +
            call(82, "$named_path", "$alias_path", result=0) +
            "cmpb $105,(%r14)\njne audit_fail\n")
    text = resident_audit_guest("", body, testcase=str(testcase))
    assert events(text, "replay", "unsupported-syscall")[0]["nr"] == "82"
    assert events(text, "replay", "restore-failed")[0]["reason"] == "named-testcase-changed"


@pytest.mark.parametrize("flags,nr,args,reason", [
    (1, 10, ("$1", "$3"), "immutable-map-permission"),
    (2, 10, ("$1", "$5"), "immutable-map-permission"),
    (2, 25, ("$4096", "$8192", "$1"), "immutable-map-remap"),
    (1, 10, ("$-4095", "$3"), "mapping-range-overflow"),
    (1, 25, ("$-1", "$4096", "$1"), "mapping-range-overflow"),
    (1, 9, ("$-1", "$3", "$0x32", "$-1", "$0"), "mapping-range-overflow"),
], ids=["shared-write", "private-exec", "private-remap", "protect-wrap", "remap-wrap", "fixed-wrap"])
def test_resident_protects_surviving_partial_map_after_hole(
        tmp_path, resident_audit_guest, flags, nr, args, reason):
    testcase = tmp_path / "input"
    testcase.write_bytes(bytes(8192) + b"i")
    # Reusing the middle page must preserve the tail's original mapping type
    # after the last descriptor vanishes and the original range is split.
    body = (opened("named_path") + _map(8193, flags=flags) +
            "test %rax,%rax\njs audit_fail\nlea 4096(%rax),%r14\n" +
            call(3, "%r12", result=0) + call(11, "%r14", "$4096", result=0) +
            call(9, "%r14", "$4096", "$3", "$0x32", "$-1", "$0") +
            "cmp %rax,%r14\njne audit_fail\nadd $4096,%r14\n" +
            call(nr, "%r14", *args, result=-13) +
            "cmpb $105,(%r14)\njne audit_fail\n")
    text = resident_audit_guest("", body, testcase=str(testcase))
    _refused(text, nr, reason)


@pytest.mark.parametrize("flags", [1, 2])
def test_private_fixed_replacement_forgets_only_replaced_pages(tmp_path, resident_audit_guest, flags):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"i" * 8192)
    body = (opened("named_path") + _map(8192, flags=flags) +
            "test %rax,%rax\njs audit_fail\nmov %rax,%r14\n" +
            call(9, "%r14", "$1", "$1", "$0x32", "$-1", "$0") +
            "cmp %rax,%r14\njne audit_fail\ncmpb $0,(%r14)\njne audit_fail\n" +
            call(10, "%r14", "$1", "$3", result=0) +
            "movb $65,(%r14)\nadd $4096,%r14\ncmpb $105,(%r14)\njne audit_fail\n" +
            call(10, "%r14", "$1", "$3", result=-13 if flags == 1 else 0))
    if flags == 2:
        body += ("movb $66,(%r14)\n" + call(17, "%r12", "$buffer", "$1", "$4096", result=1) +
                 "cmpb $105,buffer(%rip)\njne audit_fail\n")
    text = resident_audit_guest("", body, testcase=str(testcase))
    if flags == 1:
        _refused(text, 10, "immutable-map-permission")
    else:
        _assert_resident_audit_supported(text)
    assert testcase.read_bytes() == b"i" * 8192


def test_fixed_remap_rejects_wrapped_destination_length(resident_audit_guest):
    body = (call(9, "$0", "$4096", "$3", "$0x22", "$-1", "$0") +
            "test %rax,%rax\njs audit_fail\n" +
            call(25, "%rax", "$4096", "$-4095", "$3", "$0x20000000", result=-13))
    _refused(resident_audit_guest("", body), 25, "mapping-range-overflow")


@pytest.mark.parametrize("flags", [os.O_NOCTTY, os.O_NONBLOCK, os.O_NOFOLLOW,
                                   os.O_CLOEXEC | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW])
def test_regular_readonly_open_modifiers(tmp_path, resident_audit_guest, flags):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"i")
    mask = os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW
    body = (opened("named_path", flags, dirfd=-100) + call(72, "%r12", "$3") +
            f"and ${mask},%eax\ncmp ${flags & mask & ~os.O_NOCTTY},%eax\njne audit_fail\n" +
            call(0, "%r12", "$buffer", "$1", result=1) + "cmpb $105,buffer(%rip)\njne audit_fail\n")
    _assert_resident_audit_supported(resident_audit_guest("", body, testcase=str(testcase)))


def test_resident_statat_rejects_nonempty_path_even_on_audited_fd(resident_audit_guest):
    body = call(262, "$2", "$null_path", "$after_stat", "$0x1000", result=0)
    _refused(resident_audit_guest("", body), 262, "post-snapshot-path-lookup")


def test_resident_null_modifiers_preserve_append_status(resident_audit_guest):
    body = ""
    for modifier in (os.O_CREAT, os.O_TRUNC, os.O_APPEND, os.O_NOCTTY,
                     os.O_APPEND | os.O_CREAT | os.O_NOCTTY | os.O_TRUNC):
        body += (opened("null_path", os.O_WRONLY | modifier, dirfd=-100) +
                 call(72, "%r12", "$3") +
                 f"and ${os.O_APPEND},%eax\ncmp ${modifier & os.O_APPEND},%eax\njne audit_fail\n" +
                 call(1, "%r12", "$buffer", "$1", result=1) +
                 call(3, "%r12", result=0))
    _assert_resident_audit_supported(resident_audit_guest("", body))


@pytest.mark.parametrize("sink", ["pipe", "log"])
@pytest.mark.parametrize("operation", ["write", "stat", "rebound"])
def test_direct_stderr_is_only_an_output_channel(
        tmp_path, monkeypatch, resident_audit_guest, sink, operation):
    # Keep the real forkserver transport but launch QEMU without the private
    # diagnostic option, as a standalone caller with stderr redirected would.
    launch = tmp_path / "direct-qemu"
    redirect = '2>&"$BINRADAR_TRACER_STDERR_FD"' if sink == "pipe" else "2>stderr.log"
    launch.write_text(f"#!/bin/bash\nexec {redirect}\nunset BINRADAR_TRACER_STDERR_FD\n"
                      f'exec {shlex.quote(str(paths.TRACER_BIN))} "$@"\n')
    launch.chmod(0o700)
    monkeypatch.setattr(paths, "TRACER_BIN", str(launch))
    prefix = ""
    if operation == "rebound":
        prefix = (call(22, "$pipe_fds", result=0) + "mov pipe_fds+4(%rip),%r12d\n" +
                  call(33, "%r12", "$2", result=2) + call(3, "%r12", result=0))
    if operation == "stat":
        _refused(resident_audit_guest(prefix, call(5, "$2", "$before_stat", result=0)),
                 5, "unaudited-fd")
    else:
        body = call(1, "$2", "$buffer", "$1", result=1) + call(20, "$2", "$iov", "$1", result=1)
        text = resident_audit_guest(prefix, body)
        if operation == "rebound":
            _refused(text, 1, "unaudited-fd")
        else:
            _assert_resident_audit_supported(text)


def test_resident_stderr_duplicates_rebind_with_new_flags_and_identity(
        tmp_path, resident_audit_guest):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    body = (call(5, "$2", "$before_stat", result=0) +
            "cmpq $259,before_stat+40(%rip)\njne audit_fail\n" +  # st_rdev = 1:3
            call(8, "$2", "$0", "$0", result=0) +
            call(32, "$2") + "test %rax,%rax\njs audit_fail\nmov %rax,%r14\n" +
            call(1, "%r14", "$buffer", "$1", result=1) +
            opened("named_path", os.O_CLOEXEC) +
            call(292, "%r12", "%r14", f"${os.O_CLOEXEC}") +
            "cmp %r14,%rax\njne audit_fail\n" +
            call(33, "%r14", "%r14") + call(72, "%r14", "$1", result=1) +
            call(72, "%r14", "$0", "$64") +
            "test %rax,%rax\njs audit_fail\nmov %rax,%r15\n" +
            call(72, "%r15", "$1", result=0) +
            call(0, "%r15", "$buffer", "$1", result=1) +
            "cmpb $105,buffer(%rip)\njne audit_fail\n" +
            call(8, "%r12", "$0", "$1", result=1) +
            call(33, "$2", "%r14") + call(72, "%r14", "$1", result=0) +
            call(1, "%r14", "$buffer", "$1", result=1) +
            call(5, "%r14", "$after_stat", result=0) +
            "cmpq $259,after_stat+40(%rip)\njne audit_fail\n" +
            call(0, "%r15", "$buffer", "$1", result=1) +
            "cmpb $109,buffer(%rip)\njne audit_fail\n")
    _assert_resident_audit_supported(resident_audit_guest("", body, testcase=str(testcase)))


def test_resident_dup_from_unaudited_pipe_cannot_replace_capability(resident_audit_guest):
    # A prefix pipe has no replay input capability. The first child operation
    # must reject dup2 rather than trusting the previous /dev/null binding.
    prefix = call(22, "$pipe_fds", result=0) + "mov pipe_fds(%rip),%r12d\n"
    body = call(33, "%r12", "$2", result=2) + call(5, "$2", "$after_stat", result=0)
    _refused(resident_audit_guest(prefix, body), 33, "unaudited-fd")


def test_resident_setfl_via_prefix_alias_invalidates_shared_description(
        tmp_path, resident_audit_guest):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    prefix = (opened("named_path") + call(32, "%r12") +
              "test %rax,%rax\njs audit_fail\nmov %rax,%r14\n")
    body = (call(72, "%r14", "$4", f"${os.O_NONBLOCK}", result=0) +
            call(72, "%r12", "$3") + f"test ${os.O_NONBLOCK},%eax\njz audit_fail\n" +
            call(72, "%r12", "$4", "$0", result=0) + call(5, "%r14", "$after_stat", result=0))
    _refused(resident_audit_guest(prefix, body, testcase=str(testcase)),
             72, "fd-rebound-or-flags-changed")


def _identities():
    return call(39) + "mov %rax,%r12\n" + call(186) + "mov %rax,%r13\n"


def _send(nr, signo):
    args = {62: ("%r12",), 200: ("%r13",), 234: ("%r12", "%r13")}
    return call(nr, *args[nr], f"${int(signo)}", result=0)


@pytest.mark.parametrize("nr,args", [(62, ("%r12",)), (200, ("%r13",)), (234, ("%r12", "%r13"))])
def test_invalid_self_signal_is_local_einval(resident_audit_guest, nr, args):
    body = call(nr, *args, "$65", result=-22)
    _assert_resident_audit_supported(resident_audit_guest(_identities(), body))


def test_resident_identity_matches_prefix_and_signal_zero(resident_audit_guest):
    body = (call(39) + "cmp %r12,%rax\njne audit_fail\n" +
            call(186) + "cmp %r13,%rax\njne audit_fail\n" +
            _send(62, 0) + _send(200, 0) + _send(234, 0) +
            call(62, "$0", "$0", result=0))
    _assert_resident_audit_supported(resident_audit_guest(_identities(), body))


@pytest.mark.parametrize("resident", [False, True])
def test_guest_abort_is_not_an_engine_fault(resident_audit_guest, resident):
    text = resident_audit_guest("", _identities() + _send(234, signal.SIGABRT) + "ud2\n",
                                resident=resident, expected_signal=signal.SIGABRT)
    if resident:
        _assert_resident_audit_supported(text)
    assert not events(text, "tracer", "host-fault")


def test_resident_self_kill_is_not_engine_failure(resident_audit_guest):
    text = resident_audit_guest(_identities(), _send(62, signal.SIGKILL) + "ud2\n",
                                expected_signal=signal.SIGKILL)
    _assert_resident_audit_supported(text)


@pytest.mark.parametrize("nr,args", [(62, ("$-1",)), (200, ("$-1",)),
                                     (234, ("%r12", "$-1")), (234, ("$-1", "%r13"))])
def test_resident_refuses_nonself_before_dispatch(resident_audit_guest, nr, args):
    # Signal 0 makes these probes harmless even against a broken implementation.
    text = resident_audit_guest(_identities(), call(nr, *args, "$0", result=-1))
    _refused(text, nr, "thread-directed-signal")


@pytest.mark.parametrize("nr", [62, 200, 234])
def test_resident_self_abort_siginfo_and_ignore(resident_audit_guest, nr):
    code = 0 if nr == 62 else -6
    body = ("movq $1,buffer(%rip)\n" +  # SIG_IGN
            call(13, "$6", "$buffer", "$0", "$8", result=0) +
            _send(nr, signal.SIGABRT) +
            "movq $sig_handler,buffer(%rip)\nmovq $0x4000004,buffer+8(%rip)\n"
            "movq $restorer,buffer+16(%rip)\n" +
            call(13, "$6", "$buffer", "$0", "$8", result=0) +
            _send(nr, signal.SIGABRT) +
            "ud2\nrestorer:\nmov $15,%eax\nsyscall\nud2\nsig_handler:\n"
            "cmpl $6,%edi\njne audit_fail\ncmpl %r12d,16(%rsi)\njne audit_fail\n"
            f"cmpl ${code},8(%rsi)\njne audit_fail\n")
    _assert_resident_audit_supported(resident_audit_guest(_identities(), body))


@pytest.mark.parametrize("resident", [False, True])
def test_guest_pending_abort_is_kernel_visible_and_normalized(resident_audit_guest, resident):
    body = (_identities() + "movq $32,buffer(%rip)\n" +
            call(14, "$0", "$buffer", "$0", "$8", result=0))
    for nr in (62, 200, 234):
        code = 0 if nr == 62 else -6
        body += (_send(nr, signal.SIGABRT) +
                 call(127, "$before_stat", "$8", result=0) +
                 "testq $32,before_stat(%rip)\njz audit_fail\n" +
                 call(128, "$buffer", "$after_stat", "$buffer+16", "$8", result=6) +
                 f"cmpl ${code},after_stat+8(%rip)\njne audit_fail\n"
                 "cmpl %r12d,after_stat+16(%rip)\njne audit_fail\n")
    text = resident_audit_guest("", body, resident=resident)
    if resident:
        # The send and PID are reproducible. General pending-state observation
        # and timed waits still do not grant replay authority.
        _refused(text, 127, "unsupported-syscall-family")
