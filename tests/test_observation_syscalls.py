"""Real raw-syscall guests: successful byte effects and conservative gaps."""

import os
from pathlib import Path
import subprocess

import pytest

from binradar import paths
from binradar.observation_analysis import plan_observations
from binradar.plan_observations import _read_trace


@pytest.fixture(scope="module")
def syscall_guest(tmp_path_factory):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    work = tmp_path_factory.mktemp("observation-syscalls")
    table = work / "empty.plt"
    table.write_text("", encoding="ascii")
    guests = {}

    def build(kind):
        if kind in guests:
            return guests[kind]
        operations = {
            "readv": "mov $19,%eax; xor %edi,%edi; lea vectors(%rip),%rsi; mov $2,%edx; syscall",
            "preadv": "mov $295,%eax; xor %edi,%edi; lea vectors(%rip),%rsi; mov $2,%edx; mov $1,%r10d; xor %r8d,%r8d; syscall",
            "poll": "mov $7,%eax; lea polls(%rip),%rdi; mov $3,%esi; xor %edx,%edx; syscall",
            "ppoll": "mov $271,%eax; lea polls(%rip),%rdi; mov $3,%esi; lea timeout(%rip),%rdx; xor %r10d,%r10d; mov $8,%r8d; syscall",
            "clock": "mov $228,%eax; mov $1,%edi; lea timeout(%rip),%rsi; syscall",
            "stat": "mov $5,%eax; xor %edi,%edi; lea statbuf(%rip),%rsi; syscall",
            "return_dead": "mov $3,%eax; mov $-1,%edi; syscall",
            "return_used": "mov $3,%eax; mov $-1,%edi; syscall",
            "unaudited": "mov $63,%eax; lea unamebuf(%rip),%rdi; syscall",
            "mapping": "mov $9,%eax; xor %edi,%edi; mov $4096,%esi; mov $3,%edx; mov $34,%r10d; mov $-1,%r8; xor %r9d,%r9d; syscall",
            "helper": "xor %eax,%eax; verr %ax",
            "process": "mov $56,%eax; xor %edi,%edi; syscall",
            "access": "mov $21,%eax; lea dot(%rip),%rdi; xor %esi,%esi; syscall",
            "faccessat": "mov $269,%eax; mov $-100,%edi; lea dot(%rip),%rsi; xor %edx,%edx; syscall",
            "fcntl": "mov $72,%eax; xor %edi,%edi; mov $3,%esi; syscall",
            "flock": "mov $72,%eax; xor %edi,%edi; mov $5,%esi; lea flock(%rip),%rdx; syscall",
            "ioctl": "mov $16,%eax; xor %edi,%edi; mov $0x541b,%esi; lea first(%rip),%rdx; syscall",
            "umask": "mov $95,%eax; mov $18,%edi; syscall",
            "getcwd": "mov $79,%eax; lea unamebuf(%rip),%rdi; mov $390,%esi; syscall",
            "sigaction": "mov $13,%eax; mov $10,%edi; xor %esi,%esi; lea statbuf(%rip),%rdx; mov $8,%r10d; syscall",
            "sigprocmask": "mov $14,%eax; xor %edi,%edi; xor %esi,%esi; lea statbuf(%rip),%rdx; mov $8,%r10d; syscall",
            "getrlimit": "mov $97,%eax; mov $7,%edi; lea statbuf(%rip),%rsi; syscall",
            "prlimit": "mov $302,%eax; xor %edi,%edi; mov $7,%esi; xor %edx,%edx; lea statbuf(%rip),%r10; syscall",
            "archget": "mov $158,%eax; mov $0x1003,%edi; lea statbuf(%rip),%rsi; syscall",
            "brk": "mov $12,%eax; xor %edi,%edi; syscall; mov %rax,%rdi; add $4096,%rdi; mov $12,%eax; syscall",
        }
        transitions = {
            "mprotect": "mov %rax,%rdi; mov $4096,%esi; mov $1,%edx; mov $10,%eax; syscall",
            "prot_none": "mov %rax,%rdi; mov $4096,%esi; xor %edx,%edx; mov $10,%eax; syscall",
            "munmap": "mov %rax,%rdi; mov $4096,%esi; mov $11,%eax; syscall",
            "mremap": "mov %rax,%rdi; mov $4096,%esi; mov $8192,%edx; mov $1,%r10d; mov $25,%eax; syscall",
        }
        if kind in transitions:
            operation = operations["mapping"] + "; " + transitions[kind]
        elif kind == "large_mapping":
            operation = operations["mapping"].replace("$4096", "$67108864")
        elif kind == "failed_mapping":
            operation = operations["mapping"].replace("$4096", "$0")
        else:
            operation = operations[kind.removesuffix("_overlap").removesuffix("_error").removesuffix("_ready")]
        if kind.endswith("_error"):
            # A real failed read, not a tracer-side synthetic syscall event.
            operation = operation.replace("xor %edi,%edi", "mov $-1,%edi")
        vectors = ".quad first,4,second,4"
        if kind.endswith("_overlap"):
            vectors = ".quad vectors,16,second,4"
        consume = "add $9,%eax; add %eax,%ecx" if kind == "return_used" else ""
        poll_fd = 0 if kind.endswith("_ready") else -1
        source = work / f"{kind}.S"
        source.write_text("""
.global _start, patch_site, fault_site, first, second, vectors, polls, timeout, statbuf, value
.text
_start:
    xor %eax,%eax
    xor %edi,%edi
    lea value(%rip),%rsi
    mov $1,%edx
    syscall
    xor %eax,%eax
    xor %ebx,%ebx
    xor %ecx,%ecx
    xor %edx,%edx
    xor %esi,%esi
    xor %edi,%edi
    xor %ebp,%ebp
    xor %r8d,%r8d
    xor %r9d,%r9d
    xor %r10d,%r10d
    xor %r11d,%r11d
    xor %r12d,%r12d
    xor %r13d,%r13d
    xor %r14d,%r14d
    xor %r15d,%r15d
    lea stack_end(%rip),%rsp
patch_site:
    nop
""" + operation + """
    movzbl value(%rip),%ecx
""" + consume + """
    mov $42,%eax
    xor %edx,%edx
fault_site:
    div %ecx
    xor %edi,%edi
    mov $60,%eax
    syscall
.data
value: .byte 0
.balign 8
first: .fill 4,1,85
second: .fill 4,1,170
vectors:
""" + vectors + """
polls:
""" + f"    .long {poll_fd}; .short 1,-1\n" + """
    .long -1; .short 1,-1
    .long -1; .short 1,-1
timeout: .quad 0,0
statbuf: .fill 144,1,85
.global unamebuf
unamebuf: .fill 390,1,85
dot: .asciz "."
.balign 8
flock: .short 0,0; .long 0; .quad 0,0; .long 0,0
.bss
.balign 16
stack: .skip 4096
stack_end:
.section .note.GNU-stack,"",@progbits
""", encoding="ascii")
        guest = work / kind
        subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest), str(source)],
                       check=True, capture_output=True, timeout=10)
        output = subprocess.check_output(["nm", "-n", str(guest)], text=True, timeout=5)
        symbols = {parts[2]: int(parts[0], 16) for row in output.splitlines()
                   if len(parts := row.split()) == 3}
        guests[kind] = guest, table, symbols
        return guests[kind]

    return build


def _capture(tmp_path, fixture, payload=b"", *, normal=False, perturb=85, enabled=True):
    guest, table, symbols = fixture
    target = tmp_path / "observation.jsonl"
    input_file = tmp_path / "input"
    input_file.write_bytes(bytes([normal]) + payload)
    env = {"PATH": os.environ["PATH"], "BINRADAR_FORKSERVER_ENABLE": "0",
           "BINRADAR_OSPREY_ENABLE": "0", "BINRADAR_TRACE_FILE": "none",
           "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
           "PLT_INFO_FILE": str(table), "MALLOC_PERTURB_": str(perturb),
           "BINRADAR_OBS_PATCH_LOC": hex(symbols["patch_site"]),
           "BINRADAR_OBS_TRACE_FILE": str(target)}
    if enabled:
        env["BINRADAR_OBS_ANALYSIS"] = "1"
    with input_file.open("rb") as stdin:
        result = subprocess.run([paths.TRACER_BIN, "-d", "page", str(guest)],
                                env=env, stdin=stdin, capture_output=True,
                                timeout=10, check=False)
    records = _read_trace(target, 256 * 1024 * 1024)[0] if target.exists() else []
    return result, records


def _complete(records):
    assert records[0]["kind"] == "header" and records[0]["schema_version"] == 2
    assert records[-1] == {"kind": "end", "status": "ok"}
    assert any(row["kind"] == "fault" for row in records)


def _outputs(records):
    return [(row["addr"], row["size"]) for row in records if row["kind"] == "sys_read"]


@pytest.mark.parametrize("kind", ["readv", "preadv"])
@pytest.mark.parametrize("count", [0, 3, 5])
def test_real_vector_read_publishes_only_consumed_prefix(tmp_path, syscall_guest, kind, count):
    fixture = syscall_guest(kind)
    _, records = _capture(tmp_path, fixture, b"abcde"[:count])
    _complete(records)
    symbols = fixture[2]
    expected = [] if count == 0 else [(symbols["first"], min(count, 4))]
    if count > 4:
        expected.append((symbols["second"], count - 4))
    assert _outputs(records) == expected
    assert not any(row["kind"] == "unknown" and row["all_mem"] for row in records)


@pytest.mark.parametrize("kind", ["readv_overlap", "preadv_overlap"])
def test_real_vector_output_can_replace_its_own_descriptors(tmp_path, syscall_guest, kind):
    fixture = syscall_guest(kind)
    _, records = _capture(tmp_path, fixture, b"abcdefghijklmnopq")
    _complete(records)
    assert _outputs(records) == [(fixture[2]["vectors"], 16), (fixture[2]["second"], 1)]


@pytest.mark.parametrize("kind", ["poll", "ppoll", "poll_ready", "ppoll_ready"])
def test_real_poll_writes_every_sparse_revents_even_when_zero(tmp_path, syscall_guest, kind):
    fixture = syscall_guest(kind)
    _, records = _capture(tmp_path, fixture)
    _complete(records)
    symbols = fixture[2]
    expected = [(symbols["polls"] + 8 * i + 6, 2) for i in range(3)]
    if kind.startswith("ppoll"):
        expected.insert(0, (symbols["timeout"], 16))
    assert _outputs(records) == expected
    assert not any(row["kind"] == "unknown" and row["all_mem"] for row in records)


@pytest.mark.parametrize(("kind", "destination", "size"), [("stat", "statbuf", 144), ("clock", "timeout", 16)])
def test_real_metadata_and_clock_outputs_are_external_intervals(tmp_path, syscall_guest, kind, destination, size):
    fixture = syscall_guest(kind)
    _, records = _capture(tmp_path, fixture)
    _complete(records)
    assert _outputs(records) == [(fixture[2][destination], size)]
    assert not any(row["kind"] == "unknown" and row["all_mem"] for row in records)


@pytest.mark.parametrize("kind", ["readv_error", "preadv_error"])
def test_real_failed_output_does_not_fabricate_successful_bytes(tmp_path, syscall_guest, kind):
    _, records = _capture(tmp_path, syscall_guest(kind))
    _complete(records)
    assert _outputs(records) == []
    assert not any(row["kind"] == "unknown" and (row["all_mem"] or row["lifetime"])
                   for row in records)


@pytest.mark.parametrize("kind", ["unaudited", "helper"])
def test_real_unknown_effect_does_not_destroy_memory_or_lifetime(tmp_path, syscall_guest, kind):
    _, records = _capture(tmp_path, syscall_guest(kind))
    _complete(records)
    unknown = [row for row in records if row["kind"] == "unknown"]
    assert unknown
    assert not any(row["all_mem"] or row["lifetime"] for row in unknown)
    assert any(row["kind"] == "load" for row in records)
    if kind == "unaudited":
        assert any(row["reason"] == "unmodeled-syscall-effects" for row in unknown)


@pytest.mark.parametrize("consumed", [False, True])
def test_real_syscall_return_unknown_is_relevant_only_when_consumed(tmp_path, syscall_guest, consumed):
    fixture = syscall_guest("return_used" if consumed else "return_dead")
    runs = []
    return_reasons = set()
    for normal in (False, True):
        for perturb in (85, 170):
            directory = tmp_path / f"{normal}-{perturb}"
            directory.mkdir()
            result, records = _capture(directory, fixture, normal=normal, perturb=perturb)
            assert (result.returncode == 0) == normal, result.stderr
            assert records[-1] == {"kind": "end", "status": "ok"}
            returns = [row for row in records if row["kind"] == "unknown"
                       and set(row["regs"]) == {0, 1, 11}
                       and not row["all_regs"] and not row["all_mem"]]
            assert returns
            return_reasons.update(row["reason"] for row in returns)
            runs.append({"case_id": "normal" if normal else "crash",
                         "outcome": "normal" if normal else "target_crash",
                         "perturb": perturb, "records": records})
    plan = plan_observations(runs, artifact_orig_sha256="12" * 32,
                             patch_location=fixture[2]["patch_site"],
                             fault_reference=fixture[2]["fault_site"])
    unresolved = plan["unresolved_origins"]
    assert any(row["reason"] in return_reasons for row in unresolved) == consumed
    if not consumed:
        assert plan["analysis_status"] == "ok", plan
        assert plan["slots"] and all(slot["evidence_complete"] for slot in plan["slots"])


@pytest.mark.parametrize("kind", ["access", "faccessat", "fcntl", "umask", "failed_mapping"])
def test_real_audited_no_write_preserves_memory(tmp_path, syscall_guest, kind):
    _, records = _capture(tmp_path, syscall_guest(kind))
    _complete(records)
    assert _outputs(records) == []
    assert not any(row["kind"] == "unknown" and
                   (row["all_mem"] or row["lifetime"] or row["mem"]) for row in records)


@pytest.mark.parametrize("kind,label,size", [
    ("ioctl", "first", 4), ("sigaction", "statbuf", 32),
    ("sigprocmask", "statbuf", 8), ("getrlimit", "statbuf", 16),
    ("prlimit", "statbuf", 16), ("archget", "statbuf", 8),
    ("getcwd", "unamebuf", None),
])
def test_real_system_queries_publish_exact_copyout(tmp_path, syscall_guest, kind, label, size):
    fixture = syscall_guest(kind)
    _, records = _capture(tmp_path, fixture)
    _complete(records)
    assert _outputs(records) == [(fixture[2][label], size or len(os.fsencode(os.getcwd())) + 1)]
    assert not any(row["kind"] == "unknown" and
                   (row["all_mem"] or row["lifetime"]) for row in records)


def test_real_fcntl_lock_query_preserves_padding(tmp_path, syscall_guest):
    fixture = syscall_guest("flock")
    _, records = _capture(tmp_path, fixture)
    _complete(records)
    base = fixture[2]["flock"]
    assert _outputs(records) == [(base + offset, size) for offset, size in
                                 [(0, 2), (2, 2), (8, 8), (16, 8), (24, 4)]]


@pytest.mark.parametrize("kind", ["ioctl_error", "flock_error"])
def test_real_failed_control_query_has_no_copyout(tmp_path, syscall_guest, kind):
    _, records = _capture(tmp_path, syscall_guest(kind))
    _complete(records)
    assert _outputs(records) == []
    assert not any(row["kind"] == "unknown" and
                   (row["all_mem"] or row["lifetime"] or row["mem"]) for row in records)


@pytest.mark.parametrize("kind", ["mapping", "large_mapping", "mprotect", "prot_none",
                                 "munmap", "mremap", "brk"])
def test_real_mapping_transitions_preserve_independent_origin(tmp_path, syscall_guest, kind):
    fixture = syscall_guest(kind)
    runs = []
    for normal in (False, True):
        for perturb in (85, 170):
            directory = tmp_path / f"{normal}-{perturb}"
            directory.mkdir()
            result, records = _capture(directory, fixture, normal=normal, perturb=perturb)
            assert (result.returncode == 0) == normal, result.stderr
            assert records[-1] == {"kind": "end", "status": "ok"}
            unknown = [row for row in records if row["kind"] == "unknown"]
            assert not any(row["all_regs"] or row["all_mem"] for row in unknown)
            mappings = [row for row in unknown if row["lifetime"]]
            assert mappings and all(row["mem"] for row in mappings)
            spans = [span for row in mappings for span in row["mem"]]
            assert all(not (span["addr"] <= fixture[2]["value"] < span["addr"] + span["size"])
                       for span in spans)
            if kind in ("mapping", "large_mapping", "mprotect", "brk"):
                assert len(spans) == 1
                assert spans[0]["size"] == (64 * 1024 * 1024 if kind == "large_mapping" else 4096)
            elif kind in ("prot_none", "munmap"):
                assert len(spans) == 2 and spans[0] == spans[1]
            runs.append({"case_id": "normal" if normal else "crash",
                         "outcome": "normal" if normal else "target_crash",
                         "perturb": perturb, "records": records})
    plan = plan_observations(runs, artifact_orig_sha256="12" * 32,
                             patch_location=fixture[2]["patch_site"],
                             fault_reference=fixture[2]["fault_site"])
    assert plan["analysis_status"] == "ok", plan
    assert plan["slots"] and not plan["unresolved_origins"]


def test_real_process_transition_remains_hard_incomplete(tmp_path, syscall_guest):
    result, records = _capture(tmp_path, syscall_guest("process"))
    assert result.returncode != 0
    assert records[-1] == {"kind": "end", "status": "unsupported-process-or-thread-transition"}
    assert not any(row["kind"] == "fault" for row in records)


def test_real_disabled_analysis_creates_no_syscall_trace(tmp_path, syscall_guest):
    result, records = _capture(tmp_path, syscall_guest("poll"), normal=True, enabled=False)
    assert result.returncode == 0, result.stderr
    assert records == []
    assert not (tmp_path / "observation.jsonl").exists()
