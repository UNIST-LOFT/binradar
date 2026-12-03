"""Real raw-syscall guests: successful byte effects and conservative gaps."""

import json
import os
from pathlib import Path
import subprocess

import pytest

from binradar import paths
from binradar.observation_analysis import plan_observations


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
        }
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
unamebuf: .fill 390,1,85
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
    records = [json.loads(row) for row in target.read_text().splitlines()] if target.exists() else []
    return result, records


def _complete(records):
    assert records[0] == {"kind": "header", "schema_version": 2}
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
    assert any(row["kind"] == "unknown" and row["all_mem"] and not row["lifetime"]
               for row in records)


@pytest.mark.parametrize("kind", ["unaudited", "mapping", "helper"])
def test_real_unbounded_effects_continue_with_explicit_barrier(tmp_path, syscall_guest, kind):
    _, records = _capture(tmp_path, syscall_guest(kind))
    _complete(records)
    barriers = [row for row in records if row["kind"] == "unknown"
                and row["all_regs"] and row["all_mem"] and row["lifetime"]]
    assert barriers
    reason = "unsupported-semantic-producer" if kind == "helper" else "unbounded-syscall-effects"
    assert any(row["reason"] == reason for row in barriers)
    # The divide's load remains captured after the unsupported effect.
    barrier_index = next(i for i, row in enumerate(records) if row in barriers)
    assert any(row["kind"] == "load" for row in records[barrier_index + 1:])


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
