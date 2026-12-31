import os
import re
import select
import stat
import struct
import subprocess
import threading
import time
from pathlib import Path

import pytest


from binradar import binradar_runtime
from binradar import paths
from binradar import binradar_taosc_predicates as predicates


@pytest.mark.parametrize("result,stop", [(4, 0), (0, 5), (4, 1)])
def test_capacity_result_and_stop_must_be_paired(
        tmp_path, monkeypatch, fake_script, result, stop):
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, statuses=[(1, 1, 2, result, stop)])
    try:
        executor.start()
        with pytest.raises(RuntimeError, match="capacity result/stop pair"):
            executor.run()
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("remaining,stop", [(1, 0), (0, 1)])
def test_binradar_completed_capacity_is_a_real_observation(
        tmp_path, monkeypatch, fake_script, remaining, stop):
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, mode="completed_capacity",
        statuses=[(1, 1, remaining, 0, stop)])
    executor.mode = "binradar"
    try:
        executor.start()
        summary = executor.run()
        assert summary.success
        assert summary.attempt_result == binradar_runtime.AttemptResult.COMPLETED
        assert summary.terminal == (stop == 1)
        assert summary.collection.capacity
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("mode,error", [
    ("completed_capacity", RuntimeError),
    ("completed_capacity_malformed", ValueError),
])
def test_completed_capacity_requires_binradar_and_valid_status(
        tmp_path, monkeypatch, fake_script, mode, error):
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, mode=mode,
        statuses=[(1, 1, 0, 0, 1)])
    if mode.endswith("malformed"):
        executor.mode = "binradar"
    try:
        executor.start()
        with pytest.raises(error):
            executor.run()
    finally:
        stop_executor(executor)


def test_capacity_reply_is_successful_but_incomplete(
        tmp_path, monkeypatch, fake_script):
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, statuses=[(1, 1, 2, 4, 5)])
    try:
        executor.start()
        summary = executor.run()
        assert summary.success and summary.terminal
        assert summary.collection.complete is False
        assert summary.attempt_result == binradar_runtime.AttemptResult.CAPACITY
        assert summary.remaining_plans == 2
    finally:
        stop_executor(executor)


def test_pre_entry_capacity_exit_is_not_a_guest_normal_outcome(
        tmp_path, monkeypatch, fake_script):
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, mode="capacity_before_banner")
    try:
        # A prior complete file must be removed before starting this process.
        Path(executor.collection_status_path).write_text('{"complete":true}')
        executor.start()
        summary = executor.run()
        assert summary.success and summary.terminal
        assert summary.attempt_result == binradar_runtime.AttemptResult.CAPACITY
        assert summary.stop_reason == binradar_runtime.StopReason.CAPACITY
        assert summary.collection.complete is False
        assert summary.collection.reason == "query-capacity"
        assert summary.collection.queries == 2
        assert summary.attempt == 0 and summary.representative_runs == 0
        assert executor.run_result is None
    finally:
        stop_executor(executor)


def test_pre_entry_capacity_sidecar_cannot_hide_real_exit_error(
        tmp_path, monkeypatch, fake_script):
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, mode="capacity_before_banner_error")
    try:
        with pytest.raises(EOFError, match="exit status 1"):
            executor.start()
    finally:
        stop_executor(executor)


def test_partial_banner_cannot_be_reclassified_as_capacity(
        tmp_path, monkeypatch, fake_script):
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, mode="capacity_before_banner_partial")
    try:
        with pytest.raises(EOFError, match="forkserver handshake"):
            executor.start()
    finally:
        stop_executor(executor)


def test_transport_keeps_cached_binary_records_off_patch_log():
    env = {"BINRADAR_PATCH_CACHE_ENABLE": "1"}
    pipes = binradar_runtime.ForkserverTransport(env, "binradar")
    pipes.setup()
    try:
        assert env["PATCH_FD"] != env["PATCH_CACHED_FD"]
        os.write(int(env["PATCH_FD"]), b"[patch] [id 7] [br 1] [v 11]\n")
        os.write(int(env["PATCH_CACHED_FD"]), b"BRCH")
        assert os.read(int(env["BINRADAR_PATCH_FD_R"]), 64) == \
            b"[patch] [id 7] [br 1] [v 11]\n"
        assert os.read(int(env["BINRADAR_PATCH_CACHED_FD_R"]), 4) == b"BRCH"
    finally:
        pipes.cleanup()


FAKE_FORKSERVER = r'''#!/usr/bin/env python3
import os
import select
import struct
import time

ctrl = int(os.environ["BINRADAR_FORKSERVER_CTRL_R"])
stat = int(os.environ["BINRADAR_FORKSERVER_STAT_W"])
mode = os.environ.get("FAKE_MODE", "normal")
log_path = os.environ.get("FAKE_LOG")
version = int(os.environ.get("FAKE_VERSION", "0x41464c05"), 0)
wrong_ack = int(os.environ.get("FAKE_WRONG_ACK", "0x12345678"), 0)


def log(row):
    if log_path:
        with open(log_path, "a", encoding="ascii") as stream:
            stream.write(row + "\n")


def read_exact(fd, size):
    data = b""
    while len(data) < size:
        chunk = os.read(fd, size - len(data))
        if not chunk:
            return data
        data += chunk
    return data


def send(value):
    os.write(stat, struct.pack("<I", value))


def run_summaries(summaries):
    for row in summaries:
        attempt, representative_runs, remaining = row[:3]
        attempt_result = row[3] if len(row) > 3 else 0
        stop_reason = row[4] if len(row) > 4 else (0 if remaining else 1)
        command = read_exact(ctrl, 4)
        if len(command) != 4:
            log("parent-eof")
            return
        log("command:" + command.hex())
        if mode == "stall_after_command":
            time.sleep(3)
            return
        if mode == "delayed_summary":
            time.sleep(0.4)
        summary = struct.pack("<IIIII", attempt, representative_runs,
                              remaining, attempt_result, stop_reason)
        if mode in ("partial_summary", "close_during_summary"):
            os.write(stat, summary[:2])
            if mode == "partial_summary":
                time.sleep(3)
            else:
                os.close(stat)
            return
        if mode in ("completed_capacity", "completed_capacity_malformed"):
            import json
            with open(os.environ["SYMBOLIC_COLLECTION_STATUS_FILE"], "w") as stream:
                json.dump({} if mode.endswith("malformed") else {
                    "version": 1, "complete": False, "reason": "query-capacity",
                    "queries": 2, "expr_bytes": 64, "query_capacity": 4,
                    "expr_capacity_bytes": 128}, stream)
        os.write(stat, summary)
        log("summary:%d:%d:%d" %
            (attempt, representative_runs, remaining))
        if mode == "stall_after_summary":
            time.sleep(3)
            return


if mode.startswith("capacity_before_banner"):
    import json
    status_path = os.environ["SYMBOLIC_COLLECTION_STATUS_FILE"]
    with open(status_path, "w", encoding="utf-8") as stream:
        json.dump({"version": 1, "complete": False, "reason": "query-capacity",
                   "queries": 2, "expr_bytes": 64, "query_capacity": 4,
                   "expr_capacity_bytes": 128}, stream)
    if mode.endswith("partial"):
        os.write(stat, bytes([4, 76]))
    os.close(stat)
    raise SystemExit(1 if mode.endswith("error") else 0)
if mode == "close_before_banner":
    os.close(stat)
    raise SystemExit(0)
if mode == "stall_before_banner":
    time.sleep(3)
    raise SystemExit(0)

send(version)
if mode == "close_during_handshake":
    os.close(stat)
    raise SystemExit(0)

reply = read_exact(ctrl, 4)
if len(reply) != 4:
    log("handshake-eof")
    raise SystemExit(0)
reply_value = struct.unpack("<I", reply)[0]
expected_reply = version ^ 0xFFFFFFFF
if mode == "new_server_reject_old_ack":
    if reply_value != expected_reply:
        log("ack-mismatch")
    else:
        log("ack-accepted")
    raise SystemExit(0)
if reply_value != expected_reply:
    log("bad-ack:%08x" % reply_value)
    raise SystemExit(0)

if mode == "wrong_ack":
    send(wrong_ack)
    raise SystemExit(0)

send(version)
if version == 0x41464c0f:
    cancel = int(os.environ["BINRADAR_REPLAY_CANCEL_FD"])
    generation_attempt = 0
    retained_ids = []
    while True:
        header = read_exact(ctrl, 8)
        if len(header) != 8:
            raise SystemExit(0)
        command, request_id = struct.unpack("<II", header)
        log("resident:%d:%d" % (command, request_id))
        if command == 0:
            generation_attempt += 1
            if mode == "resident_inventory":
                if generation_attempt > 1 and generation_attempt != 3:
                    retained_ids.append(generation_attempt)
                summary = struct.pack("<8I", 1, request_id, generation_attempt, 1,
                    8 - generation_attempt, int(generation_attempt == 3), 0,
                    len(retained_ids))
            else:
                summary = struct.pack("<8I", 1, request_id, 1, 1, 0, 0, 1, 0)
            if mode == "resident_partial_summary":
                os.write(stat, summary[:11])
                token = struct.unpack("<I", read_exact(cancel, 4))[0]
                log("cancel:%d" % token)
                os.write(stat, summary[11:])
            else:
                os.write(stat, summary)
        elif command == 1:
            import json
            ids = json.loads(os.environ["FAKE_FINISH_IDS"]) if "FAKE_FINISH_IDS" in os.environ else retained_ids
            os.write(stat, struct.pack("<%dI" % (6 + len(ids)), 2, request_id, 0, 4, request_id, len(ids), *ids))
        elif command in (2, 5):
            mutation, length = struct.unpack("<II", read_exact(ctrl, 8))
            descriptor = read_exact(ctrl, length)
            log("descriptor:" + descriptor.decode("ascii"))
            if command == 5:
                os.write(stat, struct.pack("<3I", 2, request_id,
                                           0 if descriptor == b"p0" else 1))
            elif mode == "resident_capture_identity":
                text = os.environ["FAKE_CASE_TEXT"].encode()
                source = int(os.environ.get("FAKE_CASE_SOURCE", "1"))
                outcome = int(os.environ.get("FAKE_CASE_OUTCOME", "0"))
                reason = int(os.environ.get("FAKE_CASE_REASON", "0"))
                os.write(stat, struct.pack("<6I", 3, request_id, source, outcome, reason, len(text)) + text)
            elif mode == "resident_case_timeout":
                time.sleep(3)
            else:
                if mode == "resident_case_cancel":
                    token = struct.unpack("<I", read_exact(cancel, 4))[0]
                    log("cancel:%d" % token)
                reply_id = request_id + 1 if mode == "resident_wrong_id" else request_id
                text = ('{"mutation":%d,"capture":null}' % mutation).encode()
                source = int(os.environ.get("FAKE_CASE_SOURCE", "0"))
                outcome = int(os.environ.get("FAKE_CASE_OUTCOME", "3"))
                reason = int(os.environ.get("FAKE_CASE_REASON", "4"))
                os.write(stat, struct.pack("<6I", 3, reply_id, source, outcome, reason, len(text)) + text)
        elif command == 6:
            import json
            after, = struct.unpack("<I", read_exact(ctrl, 4))
            words = json.loads(os.environ["FAKE_INVENTORY_WORDS"]) if "FAKE_INVENTORY_WORDS" in os.environ else [
                5, request_id, len(retained_ids), len(retained_ids) - after,
                *retained_ids[after:]]
            os.write(stat, struct.pack("<%dI" % len(words), *words))
        elif command == 3:
            if mode == "resident_stall_shutdown":
                time.sleep(3)
            else:
                os.write(stat, struct.pack("<3I", 2, request_id, 0))
                raise SystemExit(0)
        else:
            raise SystemExit(1)
summaries_text = os.environ.get("FAKE_STATUSES", "1,1,5")
summaries = []
for item in summaries_text.split(";"):
    summaries.append(tuple(int(part, 0) for part in item.split(",")))
run_summaries(summaries)
if mode == "check_unread":
    ready, _, _ = select.select([ctrl], [], [], 0.2)
    if ready:
        extra = os.read(ctrl, 4096)
        log("extra:" + (extra.hex() if extra else "none"))
    else:
        log("extra:none")

while True:
    command = read_exact(ctrl, 4)
    if not command:
        log("parent-eof")
        raise SystemExit(0)
    if len(command) != 4:
        log("short-command")
        raise SystemExit(0)
    log("command:" + command.hex())
'''


@pytest.fixture
def reentered_guest(tmp_path):
    """A guest whose entrypoint executes three times in one process."""
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required for entrypoint integration")
    source = tmp_path / "reentered.c"
    source.write_text(r'''
#include <fcntl.h>
#include <unistd.h>

static unsigned char visits;

int main(int argc, char **argv)
{
    unsigned char visit = ++visits;
    int fd = open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0 || write(fd, &visit, 1) != 1) return 1;
    close(fd);
    return visit < 3 ? main(argc, argv) : 0;
}
''', encoding="ascii")
    guest = tmp_path / "reentered"
    subprocess.run(
        ["cc", "-O0", "-fno-pie", "-no-pie", "-o", str(guest), str(source)],
        check=True, capture_output=True)
    symbols = subprocess.run(
        ["nm", str(guest)], check=True, capture_output=True, text=True)
    entrypoint = next(line.split()[0] for line in symbols.stdout.splitlines()
                      if line.split()[-1] == "main")
    return guest, entrypoint


@pytest.mark.parametrize("enabled", [False, True])
def test_real_forkserver_starts_before_first_entrypoint_body(
        tmp_path, reentered_guest, enabled):
    """Enable controls snapshotting; re-entry never starts another server."""
    guest, entrypoint = reentered_guest
    marker = tmp_path / "visits"
    env = {
        "PATH": os.environ["PATH"],
        "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "1" if enabled else "0",
        "BINRADAR_ENTRYPOINT": entrypoint,
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "5",
        "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_TRACE_FILE": "none",
        "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "SYMBOLIC_TESTCASE_NAME": "/dev/null",
    }
    executor = binradar_runtime.TracerExecutor(
        "directed", env, str(tmp_path), str(tmp_path), str(guest),
        str(marker), "/dev/null", binradar_runtime.Deadline.from_timeout(10))
    try:
        executor.start()
        if enabled:
            # The banner must arrive before *any* entrypoint body runs.
            assert not marker.exists()
        summary = executor.run()
        assert marker.read_bytes() == b"\x01\x02\x03"
        if enabled:
            assert summary.representative_runs == 1
            assert summary.attempt_result == binradar_runtime.AttemptResult.COMPLETED
            assert summary.stop_reason == binradar_runtime.StopReason.EXHAUSTED
        else:
            assert executor.run_result.exit_code == 0
    finally:
        executor.stop()


@pytest.fixture(scope="module")
def native_manifest(tmp_path_factory):
    """Link only the real cache reader; no guest, forkserver or solver."""
    tracer = Path(__file__).resolve().parents[1] / "tracer"
    if not (tracer / "build/x86_64-linux-user/config-target.h").is_file():
        pytest.skip("configured x86_64 tracer headers required")
    work = tmp_path_factory.mktemp("native-manifest")
    subprocess.run(["make", "-C", tracer / "tests/osprey", f"WORK={work}",
                    "cache-manifest"], check=True, timeout=30)

    def load(path, active=None, *, env=None):
        command = [work / "cache_manifest", path]
        if active is not None:
            command.append(str(active))
        return subprocess.run(command, env=env or {}, capture_output=True,
                              text=True, timeout=5)
    return load


@pytest.mark.parametrize("family,first,second,extent", [
    ("generic-erm", "=p0p0", "v15", 0),
    ("CWE805-erm", "c3Oc1p0c1s64i5", "c2p0q4", 48),
])
def test_native_manifest_owns_all_rows(tmp_path, native_manifest, family, first, second, extent):
    path = tmp_path / "brpatches.sbsv"
    records = [predicates.PredicateRecord(i, line, text, predicates.parse_predicate_descriptor(text))
               for i, line, text in [(1, 4, first), (2, 0xffffffff, second)]]
    predicates.write_runtime_predicates(path, predicates.PredicateFamily(family), records)
    for active, descriptor, stack in [(1, first, extent), (2, second, 0)]:
        result = native_manifest(path, active)
        assert result.returncode == 0, result.stderr
        assert f"[descriptor {descriptor}] [stack-bytes {stack}]" in result.stdout
    for active in (0, 3):
        result = native_manifest(path, active)
        assert result.returncode == 1 and "[error missing-active-id]" in result.stderr


@pytest.mark.parametrize("before,after", [
    (b"[version 3]", b"[version 2]"),
    (b"generic-erm", b"CWE805-erm"),  # same rows, wrong grammar
    (b"generic-erm", b"generic"),
    (b"[count 2]", b"[count 1]"),
    (b"[count 2]", b"[count 3]"),
    (b"[count 2]", b"[count 02]"),
    (b"[count 2]", b"[count 1048577]"),
    (b"[count 2]", b"[count 2] [extra x]"),
    (b"[schema_version 1]", b"[schema_version 2]"),
    (b"[count 0] [plan_crc32 0]", b"[plan_crc32 0] [count 0]"),
    (b"[plan_crc32 0]", b"[plan_crc32 1]"),
    (b"[plan_crc32 0]", b"[plan_crc32 00]"),
    (b"0" * 64, b"a" * 64),
    (b"0" * 64, b"0" * 63),
    (b"[id 2]", b"[id 1]"),
    (b"[id 2]", b"[id 02]"),
    (b"[id 2]", b"[id +2]"),
    (b"[source_line 9]", b"[source_line 0]"),
    (b"[source_line 9]", b"[source_line 09]"),
    (b"[source_line 9]", b"[source_line 4294967296]"),
    (b"[source_line 9]", b"[source_line 9] [source_line 9]"),
    (b"[source_line 9]", b" [source_line 9]"),
    (b"[source_line 9]", b"\t[source_line 9]"),
    (b"descriptor v1", b"descriptor "),
    (b"v1", b"v16"),
    (b"v1", b"Op1o0"),  # skipped observation, no plan
    (b"v1", b"v1\x00x"),
    (b"v1", b"v1\xff"),
    (b"v1", b'"v1"'),
    (b"v1", b"v1] [extra ignored"),
    (b"v1", b"p" + b"0" * 4095),
    (b"v1", b"p" + b"0" * 4224),
    (b"v1]\n", b"v1]"),
    (b"v1]\n", b"v1]\r\n"),
    (b"v1]\n", b"v1]\n\n"),
    (b"v1]\n", b"v1]\n\x00"),
], ids=lambda value: None if len(value) < 128 else f"{len(value)}-bytes")
def test_native_manifest_rejects_malformed_inactive_rows(tmp_path, native_manifest, before, after):
    path = tmp_path / "brpatches.sbsv"
    predicates.write_runtime_predicates(path, predicates.PredicateFamily.GENERIC_ERM, [
        predicates.PredicateRecord(1, 4, "=p0p0", "=p0p0"),
        predicates.PredicateRecord(2, 9, "v1", "v1"),
    ])
    path.write_bytes(path.read_bytes().replace(before, after, 1))
    result = native_manifest(path, 1)
    assert result.returncode == 1 and "[cache-manifest] [error " in result.stderr
    with pytest.raises(ValueError):
        predicates.load_runtime_predicates(path)


def test_native_manifest_limits_and_empty(tmp_path, native_manifest):
    path = tmp_path / "brpatches.sbsv"
    predicates.write_runtime_predicates(path, predicates.PredicateFamily.GENERIC_ERM, [])
    result = native_manifest(path)
    assert result.returncode == 0, result.stderr
    assert "[selector-size 19]" in result.stderr  # 16-byte prefix plus p0 and NUL
    assert native_manifest(path, 1).returncode == 1
    # A balanced generic tree reaches the exact byte limit without exhausting depth.
    descriptor = "p12345678901234"
    for _ in range(8):
        descriptor = "+" + descriptor + descriptor
    predicates.write_runtime_predicates(path, predicates.PredicateFamily.GENERIC_ERM, [
        predicates.PredicateRecord(1, 1, descriptor, descriptor)])
    assert native_manifest(path, 1).returncode == 0
    with path.open("r+b") as stream:
        stream.truncate(64 * 1024 * 1024 + 1)
    result = native_manifest(path)
    assert result.returncode == 1 and "[error file-size]" in result.stderr


@pytest.mark.parametrize("digest,accepted", [("a" * 64, True), ("0" * 64, False), ("A" * 64, False)])
def test_native_manifest_validates_bound_digest_itself(tmp_path, native_manifest, digest, accepted):
    path = tmp_path / "brpatches.sbsv"
    binding = dict(schema_version=1, count=64, plan_crc32=0xffffffff, plan_sha256="a" * 64)
    predicates.write_runtime_predicates(path, predicates.PredicateFamily.GENERIC_ERM, [
        predicates.PredicateRecord(1, 1, "AV63o63", "AV63o63")], binding)
    if not accepted:
        path.write_bytes(path.read_bytes().replace(b"a" * 64, digest.encode("ascii")))
    env = {
        "BINRADAR_BROBS_PC": "1234", "BINRADAR_BROBS_COUNT": "64",
        "BINRADAR_BROBS_CRC32": str(0xffffffff), "BINRADAR_BROBS_SHA256": digest,
    }
    result = native_manifest(path, 1, env=env)
    assert result.returncode == (0 if accepted else 1), result.stderr
    if not accepted:
        assert "[error observation-binding]" in result.stderr
        return
    for field, bad in [("COUNT", "63"), ("CRC32", "0"), ("SHA256", "b" * 64)]:
        result = native_manifest(path, 1, env={**env, f"BINRADAR_BROBS_{field}": bad})
        assert result.returncode == 1 and "[error observation-binding]" in result.stderr


def _empty_manifest(tmp_path, family="generic-erm"):
    path = tmp_path / predicates.RUNTIME_MANIFEST_NAME
    predicates.write_runtime_predicates(path, predicates.PredicateFamily(family), [])
    return path


@pytest.mark.parametrize("family", ["generic-erm", "CWE805-erm"])
def test_real_empty_manifest_executes_patch_zero(tmp_path, reentered_guest, family):
    """An empty candidate list still needs selector space for neutral p0."""
    guest, entrypoint = reentered_guest
    manifest = _empty_manifest(tmp_path, family)
    marker = tmp_path / "visits"
    env = {
        "PATH": os.environ["PATH"],
        "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "1",
        "BINRADAR_ENTRYPOINT": entrypoint,
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "5",
        "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_TRACE_FILE": "none",
        "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "SYMBOLIC_TESTCASE_NAME": "/dev/null",
        "BINRADAR_PATCH_CNT": "0",
        "BINRADAR_PATCH_CACHE_ENABLE": "1",
        "BINRADAR_PATCH_MANIFEST": str(manifest),
        "BINRADAR_EVIDENCE_FILE": str(tmp_path / "binradar.br"),
        "BRCACHE_STACK_SIZE": "0",
    }
    with binradar_runtime.PhaseSession("binradar", 10) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(
            mode="binradar", env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd=str(marker), testcase="/dev/null")
        summary = executor.run()
        assert marker.read_bytes() == b"\x01\x02\x03"
        assert summary.attempt == 1 and summary.representative_runs == 1
        assert summary.attempt_result == binradar_runtime.AttemptResult.COMPLETED


@pytest.mark.parametrize("logging", [False, True])
@pytest.mark.parametrize("suffix", ["", ".brcached", ".brgpatched"])
def test_real_sparse_copy_observes_only_tagged_bytes(tmp_path, logging, suffix):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    source = tmp_path / "sparse-copy.c"
    source.write_text(r'''
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
static unsigned char pages[3 * 65536] __attribute__((aligned(65536)));
__attribute__((noinline)) static int trace_entry(void) {
    volatile unsigned char *p = pages;
    return p[0x18000] != 'A' || p[0x18001] != 0 || p[0x20000] != 0;
}
int main(int argc, char **argv) {
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0 || read(fd, pages + 0x8000, 1) != 1) return 2;
    /* The first half creates a leaf whose untagged head is the next source. */
    memmove(pages + 0x18000, pages + 0x8000, 65536);
    return trace_entry();
}
''', encoding="ascii")
    guest = tmp_path / ("sparse-copy.orig" if suffix else "sparse-copy")
    subprocess.run(["cc", "-O0", "-fno-builtin", "-fno-pie", "-no-pie", source, "-o", guest],
                   check=True, capture_output=True, timeout=15)
    symbols = {row[2]: int(row[0], 16) for line in subprocess.check_output(
        ["nm", guest], text=True).splitlines() if len(row := line.split()) == 3}
    table = tmp_path / "models.plt"
    subprocess.run(paths.find_models_command(str(guest), str(table)),
                   check=True, capture_output=True, timeout=15)
    if suffix:
        # Only the main image may alias the original's PLT layout. Do not
        # let a libc entry hide a missing main-image model in this fixture.
        rows = [row for row in table.read_text().splitlines() if row.startswith(guest.name + ',')]
        assert any(',memmove,' in row for row in rows)
        table.write_text('\n'.join(rows) + '\n')
        artifact = guest.with_suffix(suffix)
        artifact.write_bytes(guest.read_bytes())
        artifact.chmod(0o700)
        guest = artifact
    testcase = tmp_path / "input"
    testcase.write_bytes(b"A")
    log = tmp_path / "tracer.log"
    env = {
        "PATH": os.environ["PATH"], "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "1", "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_ENTRYPOINT": f"{symbols['trace_entry']:x}",
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "5", "PLT_INFO_FILE": str(table),
        "BINRADAR_TRACE_FILE": str(tmp_path / "memory.log") if logging else "none",
        "BINRADAR_TRACER_LOG_FILE": str(log), "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "SYMBOLIC_TESTCASE_NAME": str(testcase), "BINRADAR_PATCH_CNT": "0",
        "BINRADAR_PATCH_CACHE_ENABLE": "1", "BINRADAR_PATCH_MANIFEST": str(_empty_manifest(tmp_path)),
        "BINRADAR_EVIDENCE_FILE": str(tmp_path / "binradar.br"), "BRCACHE_STACK_SIZE": "0",
    }
    with binradar_runtime.PhaseSession("binradar", 10) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(mode="binradar", env=env, workdir=str(tmp_path),
            rundir=str(tmp_path), binary=str(guest), test_cmd="@@", testcase=str(testcase))
        summary = executor.run()
        assert summary.attempt_result == binradar_runtime.AttemptResult.COMPLETED
    offsets = [int(addr, 16) - symbols["pages"] for addr in re.findall(
        r"\[analyze\] \[primitive\] \[index \d+\] \[addr ([0-9a-f]+)\]", log.read_text())]
    assert [off for off in offsets if 0 <= off < 3 * 65536] == [0x18000]


@pytest.mark.parametrize("mode", ["binradar", "directed"])
def test_real_externally_killed_child_remains_resource_failure(tmp_path, monkeypatch, mode):
    """A successful QEMU parent exit cannot hide its SIGKILLed child."""
    import signal

    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required for child termination integration")
    source = tmp_path / "blocked-child.c"
    source.write_text(r'''
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    int fd = open(argv[1], O_WRONLY);
    uint32_t pid = (uint32_t)getpid();
    const char diagnostic[] = "forkserver child reached blocking body\n";
    if (fd < 0 || write(2, diagnostic, sizeof(diagnostic) - 1) < 0 ||
        write(fd, &pid, sizeof(pid)) != sizeof(pid)) return 1;
    for (;;) pause();
}
''', encoding="ascii")
    guest = tmp_path / "blocked-child"
    subprocess.run(
        ["cc", "-O0", "-fno-pie", "-no-pie", "-o", str(guest), str(source)],
        check=True, capture_output=True, timeout=20)
    symbols = subprocess.run(
        ["nm", str(guest)], check=True, capture_output=True, text=True, timeout=10)
    entrypoint = next(row.split()[0] for row in symbols.stdout.splitlines()
                      if row.split()[-1] == "main")
    ready = tmp_path / "child-ready"
    os.mkfifo(ready)
    ready_fd = os.open(ready, os.O_RDWR | os.O_NONBLOCK)
    manifest = _empty_manifest(tmp_path)
    log = tmp_path / "tracer.log"
    env = {
        "PATH": os.environ["PATH"],
        "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "1",
        "BINRADAR_ENTRYPOINT": entrypoint,
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "10",
        "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_TRACE_FILE": "none",
        "BINRADAR_TRACER_LOG_FILE": str(log),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "SYMBOLIC_TESTCASE_NAME": "/dev/null",
        "BINRADAR_PATCH_CNT": "0",
        "BINRADAR_PATCH_CACHE_ENABLE": "1",
        "BINRADAR_PATCH_MANIFEST": str(manifest),
        "BINRADAR_EVIDENCE_FILE": str(tmp_path / "binradar.br"),
        "BRCACHE_STACK_SIZE": "0",
    }
    errors = []
    reported = []
    monkeypatch.setattr(binradar_runtime.logger, "error", reported.append)

    def kill_ready_child():
        try:
            readable, _, _ = select.select([ready_fd], [], [], 5)
            if not readable:
                raise TimeoutError("forkserver child did not announce its PID")
            pid, = struct.unpack("<I", os.read(ready_fd, 4))
            assert pid not in (0, 1, os.getpid(), executor.process.pid)
            os.kill(pid, signal.SIGKILL)
        except BaseException as exc:
            errors.append(exc)

    killer = threading.Thread(target=kill_ready_child)
    try:
        with binradar_runtime.PhaseSession(mode, 20) as session:
            if mode == "directed":
                env = {key: value for key, value in env.items()
                       if not key.startswith(("BINRADAR_PATCH", "BRCACHE_", "BINRADAR_EVIDENCE"))}
            session.shared_memory(env, include_patch_key=mode == "binradar")
            executor = session.start_tracer(
                mode=mode, env=env, workdir=str(tmp_path), rundir=str(tmp_path),
                binary=str(guest), test_cmd=str(ready), testcase="/dev/null")
            killer.start()
            summary = executor.run()
            killer.join(timeout=6)
            assert not killer.is_alive()
            assert not errors, errors
            assert not summary.success
            assert summary.attempt_result == binradar_runtime.AttemptResult.UNUSABLE_EXIT
            assert summary.stop_reason == binradar_runtime.StopReason.RESOURCE_FAILURE
            assert executor.process.wait(timeout=5) == 0
            discarded = _audit_log_events(log.read_text(), "binradar", "attempt-discarded")
            assert len(discarded) == 1
            assert int(discarded[0]["signal"]) == signal.SIGKILL
            assert int(discarded[0]["exit-code"]) == -1
            assert "forkserver child reached blocking body\n" not in Path(
                executor.stderr_path).read_text()
            assert any(executor.stderr_path in row and str(log) in row for row in reported)
            evidence = tmp_path / "binradar.br"
            if evidence.exists() and evidence.stat().st_size:
                from binradar import binradar_evidence
                assert list(binradar_evidence.read_binradar(evidence)) == []
    finally:
        if killer.ident is not None:
            killer.join(timeout=6)
        os.close(ready_fd)


@pytest.mark.parametrize("mode", ["binradar", "directed"])
def test_real_child_timeout_records_killed_child_cpu(tmp_path, mode):
    """A killed child must report its own CPU time, not a shared total.

    Without this row a CPU-saturated child and a blocked child produce the
    identical `timeout` record, which is what made the TIFF-8128 incident
    ambiguous.  The guest spins forever inside the baseline child, so the
    timeout branch runs and `wait4()` must yield nonzero used CPU.
    """
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required for timeout integration")
    source = tmp_path / "spinner.c"
    source.write_text(r'''
static volatile unsigned long spins;

int main(void)
{
    for (;;) {
        spins += 1;
    }
    return 0;
}
''', encoding="ascii")
    guest = tmp_path / "spinner"
    subprocess.run(
        ["cc", "-O0", "-fno-pie", "-no-pie", "-o", str(guest), str(source)],
        check=True, capture_output=True)
    symbols = subprocess.run(
        ["nm", str(guest)], check=True, capture_output=True, text=True)
    entrypoint = next(row.split()[0] for row in symbols.stdout.splitlines()
                      if row.split()[-1] == "main")
    manifest = _empty_manifest(tmp_path)
    log = tmp_path / "tracer.log"
    env = {
        "PATH": os.environ["PATH"],
        "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "1",
        "BINRADAR_ENTRYPOINT": entrypoint,
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "1",
        "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_TRACE_FILE": "none",
        "BINRADAR_TRACER_LOG_FILE": str(log),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "SYMBOLIC_TESTCASE_NAME": "/dev/null",
        "BINRADAR_PATCH_CNT": "0",
        "BINRADAR_PATCH_CACHE_ENABLE": "1",
        "BINRADAR_PATCH_MANIFEST": str(manifest),
        "BINRADAR_EVIDENCE_FILE": str(tmp_path / "binradar.br"),
        "BRCACHE_STACK_SIZE": "0",
    }
    if mode == "directed":
        env = {key: value for key, value in env.items()
               if not key.startswith(("BINRADAR_PATCH", "BRCACHE_", "BINRADAR_EVIDENCE"))}
    with binradar_runtime.PhaseSession(mode, 10) as session:
        session.shared_memory(env, include_patch_key=mode == "binradar")
        executor = session.start_tracer(
            mode=mode, env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd="", testcase="/dev/null")
        summary = executor.run()
        assert summary.success is (mode == "binradar")
        assert summary.collection.complete is None
        assert summary.attempt == 1
        assert summary.attempt_result == binradar_runtime.AttemptResult.TIMEOUT
        assert summary.stop_reason == \
            binradar_runtime.StopReason.BASELINE_UNAVAILABLE
    text = log.read_text(encoding="utf-8", errors="replace")
    assert "[forkserver] [child-timeout]" in text
    cpu_rows = [line for line in text.splitlines()
                if "[forkserver] [child-cpu]" in line]
    assert len(cpu_rows) == 1, text
    fields = {}
    for match in re.finditer(r"\[(\S+) ([^\]]*)\]", cpu_rows[0]):
        fields[match.group(1)] = match.group(2).strip()
    assert int(fields["pid"]) > 0
    assert int(fields["user-ms"]) + int(fields["sys-ms"]) > 0


@pytest.mark.parametrize("suffix", [0, 1, 2])
@pytest.mark.parametrize("termination", ["normal", "nonzero", "signal", "publication-error"])
def test_real_directed_publishes_exact_query_suffix(tmp_path, suffix, termination):
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required")
    source = tmp_path / "window.S"
    branches = "cmp $66, %r12d; jne fail\n" * suffix
    finish = "ud2" if termination == "signal" else (
        "mov $7, %edi; jmp done" if termination == "nonzero" else "xor %edi, %edi; jmp done")
    source.write_text(r'''
.globl _start, trace_entry
_start:
    mov 16(%rsp), %rdi; xor %esi, %esi; mov $2, %eax; syscall
    mov %eax, %edi; lea data(%rip), %rsi; mov $2, %edx; xor %eax, %eax; syscall
    movzbl data+1(%rip), %r12d
    cmpb $65, data(%rip); jne fail
trace_entry:
''' + branches + finish + r'''
fail:
    mov $1, %edi
done:
    mov $60, %eax; syscall
.bss
data: .skip 2
.section .note.GNU-stack,"",@progbits
''', encoding="ascii")
    guest = tmp_path / "window"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", source, "-o", guest],
                   check=True, capture_output=True, timeout=15)
    symbols = subprocess.check_output(["nm", guest], text=True)
    entrypoint = next(row.split()[0] for row in symbols.splitlines()
                      if row.split()[-1] == "trace_entry")
    testcase = tmp_path / "input"
    testcase.write_bytes(b"AB")
    window = tmp_path / "window.sbsv"
    if termination == "publication-error":
        window.mkdir()
    else:
        window.write_text("[query-window] [start 999] [end 999]\n")
    env = {
        "PATH": os.environ["PATH"], "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "1", "BINRADAR_ENTRYPOINT": entrypoint,
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "3", "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_TRACE_FILE": "none", "BINRADAR_QUERY_WINDOW_FILE": str(window),
        "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE", "SYMBOLIC_TESTCASE_NAME": str(testcase),
    }
    with binradar_runtime.PhaseSession("directed", 10) as session:
        executor = session.start_tracer(
            mode="directed", env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd="@@", testcase=str(testcase))
        if termination == "publication-error":
            with pytest.raises(EOFError):
                executor.run()
            assert executor.process.wait(timeout=3) == 1
            return
        summary = executor.run()
        assert summary.success and summary.terminal
        assert summary.attempt_result == binradar_runtime.AttemptResult.COMPLETED
        assert summary.stop_reason == binradar_runtime.StopReason.EXHAUSTED
        assert window.read_text() == f"[query-window] [start 1] [end {suffix}]\n"
        if termination != "signal":
            assert summary.collection.complete is True
            assert summary.collection.queries == 1 + suffix


@pytest.mark.parametrize("result,stop", [(1, 1), (2, 2), (3, 2)])
def test_directed_discard_is_not_a_successful_trace(tmp_path, monkeypatch, fake_script, result, stop):
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, statuses=[(1, 1, 0, result, stop)])
    executor.mode = "directed"
    try:
        executor.start()
        summary = executor.run()
        assert not summary.success and summary.terminal
        assert summary.collection.complete is None
    finally:
        stop_executor(executor)


@pytest.fixture
def fake_script(tmp_path):
    path = tmp_path / "fake_forkserver.py"
    path.write_text(FAKE_FORKSERVER, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def make_executor(tmp_path, monkeypatch, fake_script, mode="check_unread", statuses=None):
    log_path = tmp_path / "fake.log"
    env = os.environ.copy()
    env.update(
        {
            "BINRADAR_FORKSERVER_ENABLE": "1",
            "FAKE_MODE": mode,
            "FAKE_LOG": str(log_path),
        }
    )
    if statuses is not None:
        env["FAKE_STATUSES"] = ";".join(",".join(str(x) for x in row) for row in statuses)
    monkeypatch.setattr(paths, "TRACER_BIN", str(fake_script))
    executor = binradar_runtime.TracerExecutor(
        "protocol",
        env,
        str(tmp_path),
        str(tmp_path),
        "ignored",
        "",
        "ignored",
        binradar_runtime.Deadline.from_timeout(1),
    )
    executor.forkserver_init_timeout = 0.5
    monkeypatch.setattr(binradar_runtime.TracerExecutor, "forkserver_timeout", 0.25)
    monkeypatch.setattr(
        binradar_runtime.TracerExecutor, "forkserver_analyze_margin", 0.5)
    return executor, log_path


def stop_executor(executor):
    try:
        executor.stop()
    except (OSError, ProcessLookupError, subprocess.TimeoutExpired):
        if executor.process is not None and executor.process.poll() is None:
            executor.process.kill()
            executor.process.wait(timeout=2)


def read_pipe(fd, size, timeout=1.0):
    deadline = time.monotonic() + timeout
    data = b""
    while len(data) < size:
        wait = deadline - time.monotonic()
        if wait <= 0:
            raise TimeoutError("pipe read timed out")
        ready, _, _ = select.select([fd], [], [], wait)
        if not ready:
            raise TimeoutError("pipe read timed out")
        chunk = os.read(fd, size - len(data))
        if not chunk:
            raise EOFError("pipe EOF")
        data += chunk
    return data


def test_new_protocol_one_run_has_no_payload(monkeypatch, tmp_path, fake_script):
    executor, log_path = make_executor(tmp_path, monkeypatch, fake_script)
    try:
        executor.start()
        summary = executor.run()
        assert summary.elapsed_ms >= 0
        assert summary.success is True
        assert summary.remaining_plans == 5
        assert summary.attempt == 1
        assert summary.representative_runs == 1
        assert summary.attempt_result == binradar_runtime.AttemptResult.COMPLETED
        assert summary.stop_reason == binradar_runtime.StopReason.CONTINUE
        assert executor.iter == 1
        assert executor.representative_runs == 1
    finally:
        stop_executor(executor)
    rows = log_path.read_text(encoding="ascii").splitlines()
    assert rows.count("command:00000000") == 1
    assert "summary:1:1:5" in rows
    assert "extra:none" in rows


def test_back_to_back_runs_keep_status_boundaries(monkeypatch, tmp_path, fake_script):
    executor, log_path = make_executor(
        tmp_path,
        monkeypatch,
        fake_script,
        statuses=[(1, 3, 4), (2, 2, 3)],
    )
    try:
        executor.start()
        assert executor.run().remaining_plans == 4
        assert executor.representative_runs == 3
        assert executor.run().remaining_plans == 3
        assert executor.representative_runs == 2
        assert executor.iter == 2
    finally:
        stop_executor(executor)
    rows = log_path.read_text(encoding="ascii").splitlines()
    assert rows.count("command:00000000") == 2
    assert "summary:1:3:4" in rows
    assert "summary:2:2:3" in rows


@pytest.mark.parametrize(
    "mode, phase",
    [
        ("close_before_banner", "start"),
        ("close_during_handshake", "start"),
        ("close_during_summary", "run"),
    ],
)
def test_protocol_eof_is_fatal(monkeypatch, tmp_path, fake_script, mode, phase):
    executor, _ = make_executor(tmp_path, monkeypatch, fake_script, mode=mode)
    started = time.monotonic()
    try:
        with pytest.raises(EOFError):
            executor.start()
            if phase == "run":
                executor.run()
    finally:
        stop_executor(executor)
    assert time.monotonic() - started < 1.5


def test_missing_banner_reports_tracer_state_at_configured_timeout(
        monkeypatch, tmp_path, fake_script):
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, mode="stall_before_banner")
    tracer_log = tmp_path / "binradar-tracer-msg.log"
    tracer_log.write_text(
        "[snapshot] [crash] [pc 403160] [signal 11]\n"
        "[snapshot] [exit] [entrypoint-hit 0] [reason guest-signal]\n",
        encoding="ascii")
    executor.env["BINRADAR_TRACER_LOG_FILE"] = str(tracer_log)
    executor.forkserver_init_timeout = 0.1
    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError) as failure:
            executor.start()
    finally:
        stop_executor(executor)
    message = str(failure.value)
    assert "within 0.1s" in message
    assert "BINRADAR_ENTRYPOINT/forkserver handshake" in message
    assert "[entrypoint-hit 0]" in message
    assert "[pc 403160]" in message
    assert time.monotonic() - started < 1.5


def test_idle_parent_close_terminates_tracer(monkeypatch, tmp_path, fake_script):
    executor, log_path = make_executor(tmp_path, monkeypatch, fake_script, mode="normal")
    started = time.monotonic()
    executor.start()
    stop_executor(executor)
    assert time.monotonic() - started < 1.5
    assert "parent-eof" in log_path.read_text(encoding="ascii").splitlines()


def test_summary_arriving_during_response_grace_is_accepted(
        monkeypatch, tmp_path, fake_script):
    executor, log_path = make_executor(
        tmp_path, monkeypatch, fake_script, mode="delayed_summary",
        statuses=[(1, 1, 0, 0, 1)])
    try:
        executor.start()
        started = time.monotonic()
        summary = executor.run()
        elapsed = time.monotonic() - started
        assert elapsed > executor.forkserver_timeout
        assert summary.success and summary.terminal
        assert summary.attempt == 1
        assert summary.representative_runs == 1
    finally:
        stop_executor(executor)
    assert "summary:1:1:0" in log_path.read_text(encoding="ascii").splitlines()


def test_phase_deadline_wins_over_response_grace(
        monkeypatch, tmp_path, fake_script):
    executor, log_path = make_executor(
        tmp_path, monkeypatch, fake_script, mode="delayed_summary",
        statuses=[(1, 1, 0, 0, 1)])
    try:
        executor.start()
        executor.deadline = binradar_runtime.Deadline.from_timeout(0.1)
        with pytest.raises(TimeoutError, match="forkserver response"):
            executor.run()
        assert executor.deadline.expired()
        assert "summary:1:1:0" not in log_path.read_text(
            encoding="ascii").splitlines()
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("mode", ["stall_after_command", "partial_summary"])
def test_stalled_peer_hits_bounded_timeout(monkeypatch, tmp_path, fake_script, mode):
    executor, _ = make_executor(tmp_path, monkeypatch, fake_script, mode=mode)
    started = time.monotonic()
    try:
        executor.start()
        with pytest.raises(TimeoutError):
            executor.run()
    finally:
        stop_executor(executor)
    assert time.monotonic() - started < 2.0


@pytest.mark.parametrize("mode", ["wrong_ack"])
def test_wrong_acknowledgement_fails_handshake(monkeypatch, tmp_path, fake_script, mode):
    executor, _ = make_executor(tmp_path, monkeypatch, fake_script, mode=mode)
    started = time.monotonic()
    try:
        with pytest.raises(RuntimeError, match="Unexpected forkserver ack"):
            executor.start()
    finally:
        stop_executor(executor)
    assert time.monotonic() - started < 1.5


@pytest.mark.parametrize("version", ["0x41464c03", "0x41464c04"])
def test_old_word_tracer_fails_new_runner(monkeypatch, tmp_path, fake_script, version):
    executor, _ = make_executor(tmp_path, monkeypatch, fake_script, mode="normal")
    executor.env["FAKE_VERSION"] = version
    started = time.monotonic()
    try:
        with pytest.raises(RuntimeError, match="Unexpected forkserver handshake"):
            executor.start()
    finally:
        stop_executor(executor)
    assert time.monotonic() - started < 1.5


@pytest.mark.parametrize("old_word", [0x41464C03, 0x41464C04])
def test_old_runner_fails_new_tracer(monkeypatch, tmp_path, fake_script, old_word):
    del monkeypatch
    log_path = tmp_path / "old-runner.log"
    ctrl_r, ctrl_w = os.pipe()
    stat_r, stat_w = os.pipe()
    env = os.environ.copy()
    env.update(
        {
            "BINRADAR_FORKSERVER_CTRL_R": str(ctrl_r),
            "BINRADAR_FORKSERVER_STAT_W": str(stat_w),
            "FAKE_MODE": "new_server_reject_old_ack",
            "FAKE_LOG": str(log_path),
        }
    )
    proc = subprocess.Popen(
        [str(fake_script)],
        env=env,
        pass_fds=(ctrl_r, stat_w),
        start_new_session=True,
    )
    os.close(ctrl_r)
    os.close(stat_w)
    try:
        banner = struct.unpack("<I", read_pipe(stat_r, 4))[0]
        assert banner == binradar_runtime.HANDSHAKE_EXPECTED
        os.write(ctrl_w, struct.pack("<I", old_word ^ 0xFFFFFFFF))
        proc.wait(timeout=1)
    finally:
        os.close(ctrl_w)
        os.close(stat_r)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
    assert log_path.read_text(encoding="ascii").splitlines() == ["ack-mismatch"]


def test_unknown_attempt_result_is_a_protocol_error(monkeypatch, tmp_path,
                                                    fake_script):
    """An out-of-table reply is never converted into an ordinary miss."""
    executor, _ = make_executor(tmp_path, monkeypatch, fake_script,
                                statuses=[(1, 1, 2, 99, 0)])
    try:
        executor.start()
        with pytest.raises(RuntimeError, match="unknown attempt result"):
            executor.run()
    finally:
        stop_executor(executor)


def test_resource_failure_summary_marks_phase_failed(monkeypatch, tmp_path,
                                                     fake_script):
    """resource-failure must not look like an exhausted mutation sweep."""
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script,
        statuses=[(1, 1, 9,
                   int(binradar_runtime.AttemptResult.UNUSABLE_EXIT),
                   int(binradar_runtime.StopReason.RESOURCE_FAILURE))])
    try:
        executor.start()
        summary = executor.run()
        assert summary.success is False
        assert summary.attempt_result == \
            binradar_runtime.AttemptResult.UNUSABLE_EXIT
        assert summary.stop_reason == \
            binradar_runtime.StopReason.RESOURCE_FAILURE
        assert summary.remaining_plans == 9
    finally:
        stop_executor(executor)


@pytest.mark.parametrize(
    "status, message",
    [
        ((2, 1, 1, 0, 0), "expected 1"),
        ((1, 1, 0, 0, 0), "continue without a queued plan"),
        ((1, 1, 2, 0, 1), "exhaustion with 2 queued plan"),
        ((1, 1, 0, 0, 2), "invalid baseline-unavailable"),
        ((1, 1, 2, 3, 4), "resource-failure with timeout"),
        ((1, 1, 2, 0, 6), "Invalid resident partial stop"),
        ((1, 1, 2, 0, 7), "Invalid resident partial stop"),
        ((1, 1, 2, 1, 8), "Invalid resident partial stop"),
    ],
)
def test_inconsistent_summary_is_a_protocol_error(
        monkeypatch, tmp_path, fake_script, status, message):
    """Known enum values still fail when their packet invariants disagree."""
    executor, _ = make_executor(
        tmp_path, monkeypatch, fake_script, statuses=[status])
    try:
        executor.start()
        with pytest.raises(RuntimeError, match=message):
            executor.run()
    finally:
        stop_executor(executor)


def test_child_timeout_status_has_no_analysis_word(monkeypatch, tmp_path, fake_script):
    executor, log_path = make_executor(
        tmp_path,
        monkeypatch,
        fake_script,
        statuses=[(1, 1, 0)],
    )
    try:
        executor.start()
        summary = executor.run()
        assert summary.success is True
        assert summary.remaining_plans == 0
        assert summary.stop_reason == binradar_runtime.StopReason.EXHAUSTED
        assert executor.iter == 1
    finally:
        stop_executor(executor)
    rows = log_path.read_text(encoding="ascii").splitlines()
    assert "summary:1:1:0" in rows
    assert "extra:none" in rows


def _audit_guest_syscall(number, *args, result=None):
    """Issue a real x86-64 syscall and trap if its observed return differs."""
    registers = ("rdi", "rsi", "rdx", "r10", "r8", "r9")
    instructions = [f"mov {value}, %{register}"
                    for register, value in zip(registers, args)]
    instructions.extend((f"mov ${number}, %eax", "syscall"))
    if result is not None:
        instructions.extend((f"cmp ${result}, %rax", "jne audit_fail"))
    return "\n".join(instructions) + "\n"


def _audit_log_events(text, *event):
    """Decode scalar bracket records rather than matching diagnostic prose."""
    records = []
    for line in text.splitlines():
        fields = [part.split("]", 1)[0] for part in line.split("[")[1:]]
        if fields[:len(event)] == list(event):
            records.append(dict(field.split(" ", 1)
                                for field in fields[len(event):]
                                if " " in field))
    return records


def _assert_resident_audit_supported(text):
    audits = _audit_log_events(text, "replay", "audit")
    assert len(audits) == 1, text
    assert audits[0]["unsupported"] == "false", text
    assert not _audit_log_events(text, "replay", "unsupported-syscall"), text


@pytest.fixture
def resident_audit_guest(tmp_path):
    """Run freestanding native generation without E9, providers or a solver.

    Guest assertions trap on incorrect syscall results.  No payload/output
    channel is added: the normal-exit observation proves those assertions ran.
    The intentionally unpatched guest has no useful retained mutations; patched
    CASE/cache coverage belongs to the independent artifact integration gate.
    """
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required for resident syscall integration")

    def run(prefix, body, *, resident=True, testcase="/dev/null",
            expected_signal=None, strict_audit=True):
        source = tmp_path / "audit-guest.S"
        source.write_text(
            ".text\n.globl _start, audit_entry\n_start:\n" + prefix +
            "\njmp audit_entry\naudit_entry:\n" + body +
            _audit_guest_syscall(60, "$0") +
            "audit_fail:\nud2\n"
            ".data\n.balign 8\n"
            "null_path: .asciz \"/dev/null\"\n"
            "input_path: .asciz \"input\"\n"
            f'dir_path: .asciz "{tmp_path}"\n'
            f'named_path: .asciz "{tmp_path}/input"\n'
            f'alias_path: .asciz "{tmp_path}/alias"\n'
            f'dotted_path: .asciz "{tmp_path}/./input"\n'
            "output_path: .asciz \"output\"\n"
            "iov: .quad buffer, 1\n"
            "\n.bss\n.balign 8\nbuffer: .skip 256\n"
            "before_stat: .skip 144\nafter_stat: .skip 144\n"
            "pipe_fds: .skip 8\n", encoding="ascii")
        guest = tmp_path / "audit-guest"
        subprocess.run(
            ["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest),
             str(source)], check=True, capture_output=True, timeout=20)
        symbols = subprocess.run(
            ["nm", str(guest)], check=True, capture_output=True, text=True,
            timeout=10)
        entrypoint = next(row.split()[0] for row in symbols.stdout.splitlines()
                          if row.split()[-1] == "audit_entry")
        manifest = _empty_manifest(tmp_path)
        log = tmp_path / "audit-tracer.log"
        env = {
            "PATH": os.environ["PATH"],
            "NO_EXTERNAL_SOLVER": "1",
            "BINRADAR_FORKSERVER_ENABLE": "1",
            "BINRADAR_ENTRYPOINT": entrypoint,
            "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "5",
            "BINRADAR_OSPREY_ENABLE": "0",
            "BINRADAR_TRACE_FILE": "none",
            "BINRADAR_TRACER_LOG_FILE": str(log),
            "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
            "SYMBOLIC_TESTCASE_NAME": testcase,
            "BINRADAR_PATCH_CNT": "0",
            "BINRADAR_PATCH_CACHE_ENABLE": "1",
            "BINRADAR_PATCH_MANIFEST": str(manifest),
            "BINRADAR_EVIDENCE_FILE": str(tmp_path / "binradar.br"),
            "BINRADAR_REPLAY_SERVER": "1" if resident else "0",
            "BINRADAR_REPLAY_STRICT_AUDIT": "1" if strict_audit else "0",
            "BINRADAR_REPLAY_DIR": str(tmp_path / "replay"),
            "BRCACHE_STACK_SIZE": "0",
        }
        with binradar_runtime.PhaseSession("binradar", 30) as session:
            session.shared_memory(env, include_patch_key=True)
            executor = session.start_tracer(
                mode="binradar", env=env, workdir=str(tmp_path),
                rundir=str(tmp_path), binary=str(guest), test_cmd="",
                testcase=testcase, replay_mode=resident)
            summary = executor.run()
            assert summary.attempt == 1
            assert summary.attempt_result == binradar_runtime.AttemptResult.COMPLETED
            assert summary.representative_runs == 1
            if resident:
                info = executor.finish_generation()
                assert info["retained_mutations"] == 0
                assert info["mutation_ids"] == []
                assert executor.process.poll() is None
                executor.shutdown_replay()
            executor.process.wait(timeout=10)
            assert executor.process.returncode == 0
        text = log.read_text(encoding="utf-8")
        # Nonzero guest exits are normal too, so check the recorded exit value;
        # a trap must not accidentally pass as a completed baseline crash.
        if expected_signal is None:
            assert [int(row["exit"]) for row in
                    _audit_log_events(text, "analyze", "normal")] == [0], text
            assert not _audit_log_events(text, "analyze", "crash"), text
        else:
            assert [int(row["target"]) for row in
                    _audit_log_events(text, "analyze", "crash")] == [expected_signal], text
        return text

    return run


@pytest.mark.parametrize("resident", [False, True])
def test_real_generation_entrypoint_flood_preserves_exact_exit_count(
        resident_audit_guest, resident):
    text = resident_audit_guest("mov $4096, %r15\n",
                                "dec %r15\njnz audit_entry\n", resident=resident)
    hits = _audit_log_events(text, "snapshot", "entrypoint-hit")
    assert [row["count"] for row in hits] == ["1"]
    exits = _audit_log_events(text, "snapshot", "exit", "normal")
    assert [row["entrypoint-hit"] for row in exits] == ["4096"]


@pytest.mark.parametrize("number,args,reason", [
    (218, ("$0",), "process-or-thread-identity"),
    (234, ("$-1", "$-1", "$0"), "thread-directed-signal"),
    (257, ("$-100", "$output_path", "$0"), "open-failed"),
])
def test_real_resident_audit_identifies_external_observations(
        resident_audit_guest, number, args, reason):
    text = resident_audit_guest("", _audit_guest_syscall(number, *args))
    violations = _audit_log_events(text, "replay", "unsupported-syscall")
    assert [(int(row["nr"]), row["reason"]) for row in violations] == [(number, reason)]


def test_real_resident_unsupported_syscall_flood_logs_only_first(resident_audit_guest):
    text = resident_audit_guest(
        "", "mov $4096, %r15\naudit_flood:\n" +
        _audit_guest_syscall(110) +
        "dec %r15\njnz audit_flood\n")
    violations = _audit_log_events(text, "replay", "unsupported-syscall")
    assert len(violations) == 1, text
    assert int(violations[0]["nr"]) == 110
    assert violations[0]["diagnostics"] == "first-only"
    assert _audit_log_events(text, "replay", "coverage") == [
        {"retained": "0", "status": "unavailable", "reason": "no-retained-mutations"}]


def _audit_open(path, flags=0, *, dirfd=None):
    args = (f"${path}", f"${flags}", "$384")
    call = (_audit_guest_syscall(2, *args) if dirfd is None else
            _audit_guest_syscall(257, f"${dirfd}", *args))
    return call + "test %rax, %rax\njs audit_fail\nmov %rax, %r12\n"


@pytest.mark.parametrize("dirfd", [None, -100], ids=["open", "openat"])
def test_real_resident_audit_reopens_named_input_and_null(
        tmp_path, resident_audit_guest, dirfd):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    os.utime(testcase, ns=(1_000_000_000, 2_000_000_000))
    # The lowest free FD is reused for three distinct open descriptions.
    # The second input open must start at zero but still project snapshot atime.
    body = (_audit_open("named_path", os.O_CLOEXEC, dirfd=dirfd) +
            "mov %r12, %r14\n" +
            _audit_guest_syscall(5, "%r12", "$before_stat", result=0) +
            _audit_guest_syscall(0, "%r12", "$buffer", "$1", result=1) +
            _audit_guest_syscall(3, "%r12", result=0) +
            _audit_open("null_path", os.O_RDWR | os.O_CREAT | os.O_TRUNC, dirfd=dirfd) +
            "cmp %r12, %r14\njne audit_fail\n" +
            _audit_guest_syscall(1, "%r12", "$buffer", "$1", result=1) +
            _audit_guest_syscall(0, "%r12", "$buffer", "$1", result=0) +
            _audit_guest_syscall(16, "%r12", "$0x5401", "$buffer", result=-25) +
            _audit_guest_syscall(3, "%r12", result=0) +
            _audit_open("named_path", dirfd=dirfd) +
            "cmp %r12, %r14\njne audit_fail\n" +
            _audit_guest_syscall(8, "%r12", "$0", "$1", result=0) +
            _audit_guest_syscall(0, "%r12", "$buffer", "$1", result=1) +
            "cmpb $105, buffer(%rip)\njne audit_fail\n" +
            _audit_guest_syscall(5, "%r12", "$after_stat", result=0) +
            "mov $before_stat, %rsi\nmov $after_stat, %rdi\n"
            "mov $18, %ecx\ncld\nrepe cmpsq\njne audit_fail\n" +
            _audit_guest_syscall(1, "%r12", "$buffer", "$1", result=-9) +
            _audit_guest_syscall(3, "%r12", result=0))
    text = resident_audit_guest("", body, testcase=str(testcase))
    _assert_resident_audit_supported(text)
    assert not _audit_log_events(text, "replay", "restore-failed")


@pytest.mark.parametrize("kind", [
    "hardlink", "symlink", "configured-symlink", "relative", "dotted", "unrelated",
    "writable", "unknown-flag", "dirfd", "null-alias",
])
def test_real_resident_audit_rejects_open_aliases_and_flags(
        tmp_path, resident_audit_guest, kind):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    alias = tmp_path / "alias"
    path = "alias_path"
    flags = 0
    if kind == "hardlink":
        alias.hardlink_to(testcase)
    elif kind in ("symlink", "configured-symlink", "null-alias"):
        alias.symlink_to("/dev/null" if kind == "null-alias" else testcase)
        if kind == "configured-symlink":
            testcase = alias
    elif kind == "unrelated":
        alias.write_bytes(b"unrelated mutable output")
    else:
        path = {"relative": "input_path", "dotted": "dotted_path"}.get(kind, "named_path")
        # The unknown bit is discarded by QEMU's target-to-host translation;
        # accepting the host F_GETFL value alone would incorrectly admit it.
        flags = {"writable": os.O_RDWR, "unknown-flag": 0x40000000}.get(kind, 0)
    body = _audit_open(path, flags, dirfd=17 if kind == "dirfd" else -100)
    text = resident_audit_guest("", body, testcase=str(testcase))
    violations = _audit_log_events(text, "replay", "unsupported-syscall")
    assert [int(row["nr"]) for row in violations] == [257], text
    assert int(violations[0]["ret"]) >= 0


def test_real_resident_audit_rechecks_closed_path_after_child(
        tmp_path, resident_audit_guest):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    body = (_audit_open("named_path") +
            _audit_guest_syscall(3, "%r12", result=0) +
            _audit_guest_syscall(82, "$named_path", "$alias_path", result=0))
    text = resident_audit_guest("", body, testcase=str(testcase))
    # The child's unsupported rename is independent of the parent's check
    # after wait. No subsequent syscall or CASE is needed to notice the loss.
    assert _audit_log_events(text, "replay", "unsupported-syscall")[0]["nr"] == "82"
    assert _audit_log_events(text, "replay", "restore-failed")[0]["reason"] == "named-testcase-changed"


@pytest.mark.parametrize("kind,number,result", [
    ("stale", 0, -9), ("read", 0, -14), ("stat", 5, -14), ("seek", 8, -22),
    ("setfd", 72, 0), ("setfl", 72, 0),
])
def test_real_resident_audit_rejects_invalid_reopened_fd_operations(
        tmp_path, resident_audit_guest, kind, number, result):
    testcase = tmp_path / "input"
    testcase.write_bytes(b"immutable input")
    body = _audit_open("named_path")
    if kind == "stale":
        body += _audit_guest_syscall(3, "%r12", result=0)
    args = {"stale": ("$buffer", "$1"), "read": ("$0", "$1"), "stat": ("$0",),
            "seek": ("$-1", "$0"), "setfd": ("$2", "$1"), "setfl": ("$4", "$0x800")}
    body += _audit_guest_syscall(number, "%r12", *args[kind], result=result)
    # A later genuine allowed open must not erase the earlier violation.
    body += _audit_open("null_path")
    text = resident_audit_guest("", body, testcase=str(testcase))
    violations = _audit_log_events(text, "replay", "unsupported-syscall")
    assert [int(row["nr"]) for row in violations] == [number], text


@pytest.mark.parametrize("number,args", [
    (0, ("$buffer", "$1")),             # read
    (1, ("$buffer", "$1")),             # write
    (5, ("$after_stat",)),               # fstat
    (8, ("$0", "$0")),                 # lseek
    (16, ("$0x5401", "$buffer")),        # ioctl(TCGETS)
    (17, ("$buffer", "$1", "$0")),      # pread64
    (19, ("$iov", "$1")),               # readv
    (20, ("$iov", "$1")),               # writev
])
def test_real_resident_audit_accepts_invalid_negative_fd_ebadf(
        resident_audit_guest, number, args):
    text = resident_audit_guest(
        "", _audit_guest_syscall(number, "$-1", *args, result=-9))
    _assert_resident_audit_supported(text)


@pytest.mark.parametrize("number", [0, 1])
def test_real_resident_audit_rejects_negative_fd_efault(
        resident_audit_guest, number):
    # QEMU validates these guest buffers before issuing host IO.  A negative
    # fd must not turn the actual EFAULT into an admitted/fabricated EBADF.
    text = resident_audit_guest(
        "", _audit_guest_syscall(number, "$-1", "$0", "$1", result=-14))
    violations = _audit_log_events(text, "replay", "unsupported-syscall")
    assert len(violations) == 1, text
    assert int(violations[0]["nr"]) == number
    assert int(violations[0]["ret"]) == -14
    assert int(violations[0]["errno"]) == 14


@pytest.mark.parametrize("flags,number", [(1, 0), (0, 1)])
def test_real_resident_audit_accepts_wrong_access_only_on_stable_null(
        resident_audit_guest, flags, number):
    text = resident_audit_guest(
        _audit_open("null_path", flags),
        _audit_guest_syscall(number, "%r12", "$buffer", "$1", result=-9))
    _assert_resident_audit_supported(text)


def test_real_resident_failed_read_preserves_symbolic_input(
        tmp_path, resident_audit_guest):
    (tmp_path / "input").write_bytes(b"immutable input")
    prefix = (_audit_open("input_path") +
              _audit_guest_syscall(0, "%r12", "$buffer", "$1", result=1) +
              _audit_open("null_path", 1))
    body = (_audit_guest_syscall(0, "%r12", "$buffer", "$1", result=-9) +
            "cmpb $105, buffer(%rip)\njne audit_fail\n")
    text = resident_audit_guest(prefix, body, testcase="input")
    _assert_resident_audit_supported(text)


def test_real_resident_audit_accepts_null_io_metadata_and_tcgets(
        resident_audit_guest):
    body = (
        _audit_guest_syscall(0, "%r12", "$buffer", "$1", result=0) +
        _audit_guest_syscall(5, "%r12", "$after_stat", result=0) +
        "mov after_stat+24(%rip), %eax\nand $0xf000, %eax\n"
        "cmp $0x2000, %eax\njne audit_fail\n" +
        _audit_guest_syscall(16, "%r12", "$0x5401", "$buffer", result=-25) +
        _audit_guest_syscall(8, "%r12", "$0", "$0", result=0) +
        # Guest stdout/stderr are /dev/null; host diagnostics use an internal FD.
        _audit_guest_syscall(5, "$1", "$after_stat", result=0) +
        _audit_guest_syscall(16, "$1", "$0x5401", "$buffer", result=-25))
    text = resident_audit_guest(_audit_open("null_path"), body)
    _assert_resident_audit_supported(text)


@pytest.mark.parametrize("duplicate", [False, True])
@pytest.mark.parametrize("resident", [False, True])
def test_real_resident_audit_regular_stat_snapshot_includes_atime(
        tmp_path, resident_audit_guest, duplicate, resident):
    input_path = tmp_path / "input"
    input_path.write_bytes(b"immutable input")
    # Force relatime filesystems to update atime on the actual guest read.
    os.utime(input_path, ns=(1_000_000_000, 2_000_000_000))
    before_atime = input_path.stat().st_atime_ns
    with input_path.open("rb") as stream:
        stream.read(1)
    if input_path.stat().st_atime_ns == before_atime:
        pytest.skip("filesystem does not advance input atime on reads")
    os.utime(input_path, ns=(1_000_000_000, 2_000_000_000))
    prefix = _audit_open("input_path")
    if duplicate:
        # An inherited guest fd acquired through fcntl must not evade tracking.
        prefix += (_audit_guest_syscall(72, "%r12", "$1030", "$64") +
                   "test %rax, %rax\njs audit_fail\nmov %rax, %r14\n" +
                   _audit_guest_syscall(3, "%r12", result=0) +
                   "mov %r14, %r12\n")
    prefix += _audit_guest_syscall(5, "%r12", "$before_stat", result=0)
    body = (
        _audit_guest_syscall(0, "%r12", "$buffer", "$1", result=1) +
        "cmpb $105, buffer(%rip)\njne audit_fail\n" +
        _audit_guest_syscall(5, "%r12", "$after_stat", result=0))
    if resident:
        body += ("mov $before_stat, %rsi\nmov $after_stat, %rdi\n"
                 "mov $18, %ecx\ncld\nrepe cmpsq\njne audit_fail\n")
    else:
        # Ordinary mode must keep the real host atime instead of projecting
        # the resident-only metadata snapshot.
        body += ("mov before_stat+72(%rip), %rax\n"
                 "cmp after_stat+72(%rip), %rax\nje audit_fail\n")
    body += _audit_guest_syscall(8, "%r12", "$0", "$0", result=0)
    text = resident_audit_guest(prefix, body, resident=resident)
    assert input_path.stat().st_atime_ns != before_atime
    if resident:
        _assert_resident_audit_supported(text)


@pytest.mark.parametrize("kind,reason", [
    ("immutable", None),
    ("unrelated", "shared-map-not-immutable-testcase"),
    ("writable-fd", "shared-map-fd-or-extent"),
    ("writable-map", "shared-map-not-read-only-file"),
    ("past-eof", None),
    ("renamed", "mapped-testcase-changed"),
])
def test_real_resident_shared_mapping_requires_immutable_testcase(
        tmp_path, resident_audit_guest, kind, reason):
    (tmp_path / "input").write_bytes(b"immutable input")
    prefix = _audit_open("input_path", 2 if kind.startswith("writable") else 0)
    prefix += _audit_guest_syscall(
        9, "$0", "$4096" if kind == "past-eof" else "$15",
        "$3" if kind == "writable-map" else "$1", "$1", "%r12", "$0")
    prefix += "test %rax, %rax\njs audit_fail\nmov %rax, %r14\n"
    prefix += _audit_guest_syscall(3, "%r12", result=0)
    if kind == "renamed":
        prefix += _audit_guest_syscall(82, "$input_path", "$output_path", result=0)
    text = resident_audit_guest(prefix, "cmpb $105, (%r14)\njne audit_fail\n",
                                testcase="/dev/null" if kind == "unrelated" else "input")
    if reason is None:
        _assert_resident_audit_supported(text)
        assert _audit_log_events(text, "replay", "shared-map")[0]["source"] == "immutable-testcase"
    else:
        event = "restore-failed" if kind == "renamed" else "unsupported-boundary"
        assert _audit_log_events(text, "replay", event)[0]["reason"] == reason
        if kind != "renamed":
            assert _audit_log_events(text, "replay", "audit")[0]["unsupported"] == "true"


def test_real_resident_audit_failed_prefix_shared_mmap_is_not_shared_state(
        resident_audit_guest):
    # A failed zero-length MAP_SHARED mapping creates no inherited state.
    prefix = _audit_guest_syscall(
        9, "$0", "$0", "$3", "$0x21", "$-1", "$0", result=-22)
    text = resident_audit_guest(prefix, "")
    _assert_resident_audit_supported(text)


@pytest.mark.parametrize("change", ["flags", "binding"])
def test_real_resident_audit_rejects_changed_input_capability(
        tmp_path, resident_audit_guest, change):
    (tmp_path / "input").write_bytes(b"immutable input")
    prefix = _audit_open("null_path") + "mov %r12, %r14\n"
    prefix += _audit_open("input_path")
    if change == "flags":
        body = _audit_guest_syscall(72, "%r12", "$4", "$0x800", result=0)
        expected_read = 1
    else:
        body = (_audit_guest_syscall(33, "%r14", "%r12") +
                "cmp %r12, %rax\njne audit_fail\n")
        expected_read = 0
    body += _audit_guest_syscall(
        0, "%r12", "$buffer", "$1", result=expected_read)
    text = resident_audit_guest(prefix, body)
    audits = _audit_log_events(text, "replay", "audit")
    assert len(audits) == 1 and audits[0]["unsupported"] == "false", text
    violations = _audit_log_events(text, "replay", "unsupported-syscall")
    if change == "binding":
        # dup2 from audited /dev/null earns a new capability, not the old input.
        _assert_resident_audit_supported(text)
    else:
        assert len(violations) == 1, text
        assert int(violations[0]["nr"]) == 72
        assert violations[0]["diagnostics"] == "first-only"


@pytest.mark.parametrize("kind,number,expected", [
    ("output-stat", 5, 0),
    ("output-read", 0, -9),
    ("output-seek", 8, 0),
    ("null-bad-stat-pointer", 5, -14),
    ("null-other-ioctl", 16, -25),
    ("pipe-read", 0, 0),
    ("pipe-seek", 8, -29),
    ("socket-stat", 5, 0),
    ("entropy", 318, 1),
])
def test_real_resident_audit_rejects_external_fd_state_and_entropy(
        tmp_path, resident_audit_guest, kind, number, expected):
    (tmp_path / "output").write_bytes(b"mutable output")
    if kind.startswith("output"):
        prefix = _audit_open("output_path", 1)
    elif kind.startswith("null"):
        prefix = _audit_open("null_path")
    elif kind.startswith("pipe"):
        prefix = (_audit_guest_syscall(22, "$pipe_fds", result=0) +
                  "mov pipe_fds(%rip), %r12d\n")
    elif kind.startswith("socket"):
        prefix = (_audit_guest_syscall(41, "$1", "$1", "$0") +
                  "test %rax, %rax\njs audit_fail\nmov %rax, %r12\n")
    else:
        prefix = ""
    if number == 5:
        address = "$0" if kind == "null-bad-stat-pointer" else "$after_stat"
        body = _audit_guest_syscall(5, "%r12", address, result=expected)
    elif number == 8:
        body = _audit_guest_syscall(8, "%r12", "$0", "$0", result=expected)
    elif number == 16:
        body = _audit_guest_syscall(
            16, "%r12", "$0x5413", "$buffer", result=expected)
    elif number == 0:
        # Zero-length pipe IO proves rejection without depending on a peer or
        # blocking. Wrong-access output IO must remain an unaudited EBADF.
        count = "$0" if kind == "pipe-read" else "$1"
        body = _audit_guest_syscall(
            0, "%r12", "$buffer", count, result=expected)
    else:
        body = _audit_guest_syscall(318, "$buffer", "$1", "$0", result=1)
    text = resident_audit_guest(prefix, body)
    violations = _audit_log_events(text, "replay", "unsupported-syscall")
    matched = [row for row in violations if int(row["nr"]) == number]
    assert len(matched) == 1, text
    assert int(matched[0]["ret"]) == expected
    assert int(matched[0]["errno"]) == max(0, -expected)
    assert matched[0].get("reason"), text


@pytest.fixture
def zero_plan_guest(tmp_path):
    """No symbolic planning, external state, or writes after the snapshot."""
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required for resident integration")
    # A libc main() return reads exit bookkeeping and creates plans.  Enter a
    # freestanding exit syscall so the first baseline genuinely exhausts.
    source = tmp_path / "zero-plan.S"
    source.write_text(".globl _start\n_start:\n"
                      "xor %edi,%edi\nmov $60,%eax\nsyscall\n", encoding="ascii")
    guest = tmp_path / "zero-plan"
    subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-o", str(guest),
                    str(source)], check=True, capture_output=True)
    symbols = subprocess.run(["nm", str(guest)], check=True,
                             capture_output=True, text=True)
    entrypoint = next(row.split()[0] for row in symbols.stdout.splitlines()
                      if row.split()[-1] == "_start")
    return guest, entrypoint


@pytest.mark.parametrize("stale_cancel", [False, True])
def test_real_resident_protocol_reports_ready_after_finish(
        tmp_path, zero_plan_guest, stale_cancel):
    """Exhausted zero-plan parent stays resident; a stale cancel cannot kill it."""
    guest, entrypoint = zero_plan_guest
    manifest = _empty_manifest(tmp_path)
    marker = tmp_path / "visits"
    env = {
        "PATH": os.environ["PATH"],
        "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "1",
        "BINRADAR_ENTRYPOINT": entrypoint,
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "5",
        "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_TRACE_FILE": "none",
        "BINRADAR_TRACER_LOG_FILE": str(tmp_path / "tracer.log"),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE",
        "SYMBOLIC_TESTCASE_NAME": "/dev/null",
        "BINRADAR_PATCH_CNT": "0",
        "BINRADAR_PATCH_CACHE_ENABLE": "1",
        "BINRADAR_PATCH_MANIFEST": str(manifest),
        "BINRADAR_EVIDENCE_FILE": str(tmp_path / "binradar.br"),
        "BINRADAR_REPLAY_SERVER": "1",
        "BINRADAR_REPLAY_DIR": str(tmp_path / "replay"),
        "BRCACHE_STACK_SIZE": "0",
    }
    with binradar_runtime.PhaseSession("binradar", 30) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(
            mode="binradar", env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd=str(marker), testcase="/dev/null",
            replay_mode=True)
        if stale_cancel:
            # ID 1 belongs to a prior (noncancellable) validation transaction.
            assert executor.validate_replay_descriptor("invalid", 5) is False
            os.write(executor.transport.cancel_w, struct.pack("<I", 1))
        summary = executor.run()
        assert summary.attempt == 1
        assert summary.attempt_result == binradar_runtime.AttemptResult.COMPLETED
        assert summary.stop_reason == binradar_runtime.StopReason.EXHAUSTED
        assert summary.remaining_plans == 0
        # The generation reply is not a service terminal: the parent is alive.
        info = executor.finish_generation()
        assert info["retained_mutations"] == len(info["mutation_ids"])
        assert executor.process is not None and executor.process.poll() is None
        executor.shutdown_replay()
        executor.process.wait(timeout=10)
        assert executor.process.returncode == 0



def _resident_capture_guest(tmp_path, failure, many_hits=False, slow_baseline=False):
    """A harmless instrumented guest with real global mutations.

    Normal baseline tests missing-oracle no-fork; other cases use intentional
    benign UD2 as the independent artifact-baseline oracle. Trap variants emit
    the constant-division descriptor's br=2 in both channels before any late
    failure. No provider, solver or vulnerability is involved.
    """
    if not Path(paths.TRACER_BIN).is_file():
        pytest.skip("built tracer required for resident ignored integration")
    source = tmp_path / "ignored-replay.c"
    source.write_text(r'''
typedef unsigned long word;
/* Concrete nonzero scalars are not primitive mutation sources without taint.
 * A zero word is admitted by the existing null-pointer observation lane. */
volatile word observed_value = 0;
#ifdef REPLAY_FINDING_STOP
extern void *malloc(word);
void *finding_region;
#endif
#ifdef REPLAY_TESTCASE
const char testcase_path[] = REPLAY_TESTCASE;
#endif
#if defined(REPLAY_SITE_MISS) || defined(REPLAY_ABORT) || defined(REPLAY_MARKER)
volatile word extra_sources[4];
#endif
static long host_call(long number, long a, long b, long c) {
    long result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "a"(number), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return result;
}
static word env_number(char **environment, const char *name) {
    for (; *environment; ++environment) {
        const char *p = *environment, *n = name;
        while (*n && *p == *n) { ++p; ++n; }
        if (*n || *p++ != '=') continue;
        unsigned base = 10;
        if (p[0] == '0' && p[1] == 'x') { base = 16; p += 2; }
        word value = 0;
        for (; *p; ++p) {
            unsigned digit = *p >= 'a' ? *p - 'a' + 10 : *p - '0';
            if (digit >= base) return 0;
            value = value * base + digit;
        }
        return value;
    }
    return 0;
}
extern void replay_entry(long, long, void *);
void prepare(char **environment) {
    long patch_fd = env_number(environment, "PATCH_FD");
    long capture_fd = env_number(environment, "PATCH_CACHED_FD");
    long key = env_number(environment, "BINRADAR_PATCH_SHM_KEY");
    long id = host_call(29, key, 1, 0); /* shmget: the host-owned selector */
    long selector = id < 0 ? -1 : host_call(30, id, 0, 4096); /* read-only shmat */
    if (patch_fd < 3 || capture_fd < 3 || selector < 0)
        host_call(60, 91, 0, 0);
#ifdef REPLAY_FINDING_STOP
    finding_region = malloc(12);
    if (!finding_region) host_call(60, 93, 0, 0);
#endif
    replay_entry(patch_fd, capture_fd, (void *)selector);
}
#ifdef REPLAY_INTERLEAVE
#define REPLAY_ROW_BYTES "37"
#else
#define REPLAY_ROW_BYTES "28"
#endif
__asm__(
    ".text\n.globl _start, replay_entry\n"
    "_start:\n"
#ifdef REPLAY_SHARED_BOUNDARY
    "xor %edi,%edi\nmov $4096,%esi\nmov $3,%edx\nmov $0x21,%r10d\n"
    "mov $-1,%r8\nxor %r9d,%r9d\nmov $9,%eax\nsyscall\n"
#endif
    "mov (%rsp),%rdi\nlea 16(%rsp,%rdi,8),%rdi\ncall prepare\nud2\n"
    "replay_entry:\nmov %rdi,%r12\nmov %rsi,%r13\nmov %rdx,%r14\n"
#ifdef REPLAY_SLOW_BASELINE
    "sub $16,%rsp\nmovq $1,(%rsp)\nmovq $200000000,8(%rsp)\n"
    "mov %rsp,%rdi\nxor %esi,%esi\nmov $35,%eax\nsyscall\nadd $16,%rsp\n"
#endif
    "mov observed_value(%rip),%r15\n"
#if defined(REPLAY_SITE_MISS) || defined(REPLAY_ABORT) || defined(REPLAY_MARKER)
    "mov extra_sources(%rip),%rax\nmov extra_sources+8(%rip),%rax\n"
    "mov extra_sources+16(%rip),%rax\nmov extra_sources+24(%rip),%rax\n"
#endif
#ifdef REPLAY_SITE_MISS
    "ud2\n"
#endif
    "mov %rax,branch_record+40(%rip)\nmov %rbx,branch_record+48(%rip)\n"
    "mov %rcx,branch_record+56(%rip)\nmov %rdx,branch_record+64(%rip)\n"
    "mov %rsi,branch_record+72(%rip)\nmov %rdi,branch_record+80(%rip)\n"
    "mov %rsp,branch_record+88(%rip)\nmov %rbp,branch_record+96(%rip)\n"
    "mov %r8,branch_record+104(%rip)\nmov %r9,branch_record+112(%rip)\n"
    "mov %r10,branch_record+120(%rip)\nmov %r11,branch_record+128(%rip)\n"
    "mov %r12,branch_record+136(%rip)\nmov %r13,branch_record+144(%rip)\n"
    "mov %r14,branch_record+152(%rip)\nmov %r15,branch_record+160(%rip)\n"
#ifdef REPLAY_TESTCASE
    /* Both generation and CASE must read the first byte from a fresh FD.
     * Nothing remains open in the child when it emits its capture. */
    "mov $257,%eax\nmov $-100,%edi\nlea testcase_path(%rip),%rsi\nxor %edx,%edx\nsyscall\n"
    "test %rax,%rax\njs replay_fail\nmov %rax,%rdi\n"
    "xor %eax,%eax\nsub $8,%rsp\nmov %rsp,%rsi\nmov $1,%edx\nsyscall\n"
    "cmp $1,%rax\njne replay_fail\ncmpb $105,(%rsp)\njne replay_fail\nadd $8,%rsp\n"
    "mov $3,%eax\nsyscall\ntest %rax,%rax\njnz replay_fail\n"
#endif
#ifdef REPLAY_TRAP
    "mov (%r14),%eax\nmov %eax,branch_record+8(%rip)\n"
    "add $48,%al\nmov %al,patch_row+12(%rip)\n"
    "cmpl $0,(%r14)\nje replay_emit\n"
#if defined(REPLAY_MANY_HITS) || defined(REPLAY_TESTCASE) || defined(REPLAY_MARKER) || defined(REPLAY_FINDING_STOP)
    "movl $1,branch_record+12(%rip)\nmovb $49,patch_row+19(%rip)\n"
#endif
    "cmpb $47,16(%r14)\njne replay_emit\n" /* /p1p0, not guard-first AND */
    "movl $2,branch_record+12(%rip)\nmovb $50,patch_row+19(%rip)\n"
    "replay_emit:\n"
#elif defined(REPLAY_TIMEOUT)
    "cmpl $0,(%r14)\njne replay_spin\n"
#elif !defined(REPLAY_NO_ORACLE) && !defined(REPLAY_SHARED_BOUNDARY) && !defined(REPLAY_ABORT)
    "mov $110,%eax\nsyscall\n" /* real unsupported external-state observation */
#endif
#ifdef REPLAY_INTERLEAVE
    /* Keep the independent branch channel exact past attempt 9. */
    "mov 4(%r14),%eax\nlea patch_row+34(%rip),%rdi\nmov $10,%ecx\nmov $10,%esi\n"
    "1:\nxor %edx,%edx\ndiv %ecx\nadd $48,%dl\nmov %dl,(%rdi)\n"
    "dec %rdi\ndec %esi\njnz 1b\n"
#else
    "mov 4(%r14),%eax\nadd $48,%al\nmov %al,patch_row+25(%rip)\n"
#endif
#ifdef REPLAY_MANY_HITS
    "mov $1024,%ebp\nreplay_emit_hit:\n"
#endif
    "mov $1,%eax\nmov %r12,%rdi\nlea patch_row(%rip),%rsi\nmov $" REPLAY_ROW_BYTES ",%edx\nsyscall\n"
    "cmp $" REPLAY_ROW_BYTES ",%rax\njne replay_fail\n"
    "mov $1,%eax\nmov %r13,%rdi\nlea branch_record(%rip),%rsi\nmov $176,%edx\nsyscall\n"
    "cmp $176,%rax\njne replay_fail\n"
#ifdef REPLAY_MANY_HITS
    "dec %ebp\njnz replay_emit_hit\n"
#endif
#ifdef REPLAY_MARKER
    /* Like the runtime, emit a header instead of the next full record,
     * then continue the independent text stream. */
    "cmpl $" REPLAY_MARKER_ITER ",4(%r14)\njne marker_done\n"
    "cmpl $" REPLAY_MARKER_PATCH ",(%r14)\njne marker_done\n"
    "movq $0,branch_record+16(%rip)\nmovq $" REPLAY_MARKER ",branch_record+24(%rip)\n"
    "mov $1,%eax\nmov %r12,%rdi\nlea patch_row(%rip),%rsi\nmov $" REPLAY_ROW_BYTES ",%edx\nsyscall\n"
    "mov $1,%eax\nmov %r13,%rdi\nlea branch_record(%rip),%rsi\nmov $40,%edx\nsyscall\n"
    "mov $1,%eax\nmov %r12,%rdi\nlea patch_row(%rip),%rsi\nmov $" REPLAY_ROW_BYTES ",%edx\nsyscall\n"
    "marker_done:\n"
#endif
#ifdef REPLAY_INTERLEAVE
    /* p2 diverges from neutral but never completes, so an admitted scoped
     * cancel deterministically owns a real child, with no timer races. */
    "cmpl $0,(%r14)\nje interleave_done\n"
    "cmpb $50,17(%r14)\nje replay_spin\ninterleave_done:\n"
#endif
#ifdef REPLAY_TRAP
    "cmpl $0,(%r14)\nje replay_exit\n"
#if defined(REPLAY_MANY_NORMAL) || defined(REPLAY_TESTCASE)
    "xor %edi,%edi\nmov $60,%eax\nsyscall\n"
#elif defined(REPLAY_CORRUPT)
    "mov $1,%eax\nmov %r13,%rdi\nlea branch_record(%rip),%rsi\nmov $1,%edx\nsyscall\n"
#elif defined(REPLAY_CORRUPT_TEXT)
    "movb $48,patch_row+12(%rip)\n"
    "mov $1,%eax\nmov %r12,%rdi\nlea patch_row(%rip),%rsi\nmov $" REPLAY_ROW_BYTES ",%edx\nsyscall\n"
#elif defined(REPLAY_LATE_TIMEOUT)
    "jmp replay_spin\n"
#elif defined(REPLAY_LATE_UNSUPPORTED)
    "mov $110,%eax\nsyscall\n"
#endif
    "replay_exit:\n"
#endif
#ifdef REPLAY_FINDING_STOP
    /* Metadata-only invalid request: EBADF prevents any payload access.
     * Without a finding stop the baseline loops until its deadline. */
    "mov finding_region(%rip),%rsi\nadd $8,%rsi\nmov $8,%edx\n"
    "mov $-1,%rdi\nmov $1,%eax\nsyscall\njmp replay_spin\n"
#elif !defined(REPLAY_NO_ORACLE)
    /* Intentional benign UD2 supplies the independent artifact-baseline
     * oracle; no original-PROBE fault or vulnerable subject is involved. */
    "ud2\n"
#else
    "xor %edi,%edi\nmov $60,%eax\nsyscall\n"
#endif
    "replay_spin:\njmp replay_spin\n"
    "replay_fail:\nmov $92,%edi\nmov $60,%eax\nsyscall\n"
#ifdef REPLAY_INTERLEAVE
    ".data\npatch_row: .ascii \"[patch] [id 0] [br 0] [v 0000000000]\\n\"\n"
#else
    ".data\npatch_row: .ascii \"[patch] [id 0] [br 0] [v 0]\\n\"\n"
#endif
    ".balign 8\nbranch_record: .long 0x48435242,3,0,0\n.quad 8,0\n.long 0,0\n.zero 128\n"
    ".byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17\n"
    ".section .note.GNU-stack,\"\",@progbits\n");
''', encoding="ascii")
    guest = tmp_path / "ignored-replay"
    command = ["cc", "-nostdlib", "-static", "-no-pie", "-fno-stack-protector",
               "-fno-builtin", "-O0", "-o", str(guest), str(source)]
    if failure == "finding-stop":
        command.remove("-nostdlib")
        command.remove("-static")
        command[1:1] = ["-nostartfiles", "-DREPLAY_FINDING_STOP",
                        "-DREPLAY_TRAP", "-DREPLAY_MANY_NORMAL"]
    reopen = failure.startswith("reopen-")
    testcase = Path("/dev/null")
    if reopen:
        testcase = tmp_path / "data" / "input"
        testcase.parent.mkdir()
        testcase.write_bytes(b"immutable input")
        command[1:1] = ["-DREPLAY_TRAP", f'-DREPLAY_TESTCASE="{testcase}"']
    site_miss = failure.startswith("site-miss-")
    if site_miss:
        command.insert(1, "-DREPLAY_SITE_MISS")
    if failure == "mutation-abort":
        command.insert(1, "-DREPLAY_ABORT")
    if failure == "interleave":
        command.insert(1, "-DREPLAY_INTERLEAVE")
    if failure.startswith("marker-") or failure == "interleave":
        iteration = 1 if failure == "marker-baseline" else 3
        patch = int(failure == "marker-candidate")
        flags = 4 if failure == "marker-invalid" else 1
        command[1:1] = ["-DREPLAY_TRAP", "-DREPLAY_MANY_NORMAL",
                        f'-DREPLAY_MARKER_ITER="{iteration}"',
                        f'-DREPLAY_MARKER_PATCH="{patch}"', f'-DREPLAY_MARKER="{flags}"']
    if failure == "missing-oracle":
        command.insert(1, "-DREPLAY_NO_ORACLE")
    if failure == "unsupported-boundary":
        command.insert(1, "-DREPLAY_SHARED_BOUNDARY")
    if failure == "timeout" and not many_hits:
        command.insert(1, "-DREPLAY_TIMEOUT")
    if "predicate-trap" in failure or many_hits:
        command.insert(1, "-DREPLAY_TRAP")
        extra = {"predicate-trap-timeout": "REPLAY_LATE_TIMEOUT",
                 "predicate-trap-unsupported": "REPLAY_LATE_UNSUPPORTED",
                 "corrupt-predicate-trap": "REPLAY_CORRUPT",
                 "corrupt-text-predicate-trap": "REPLAY_CORRUPT_TEXT"}.get(failure)
        if extra:
            command.insert(1, f"-D{extra}")
    if many_hits:
        command.insert(1, "-DREPLAY_MANY_HITS")
        if failure == "normal":
            command.insert(1, "-DREPLAY_MANY_NORMAL")
        elif failure == "timeout":
            command.insert(1, "-DREPLAY_LATE_TIMEOUT")
    if slow_baseline:
        command.insert(1, "-DREPLAY_SLOW_BASELINE")
    subprocess.run(command, check=True, capture_output=True, timeout=20)
    symbols = subprocess.run(["nm", str(guest)], check=True,
                             capture_output=True, text=True, timeout=10)
    entrypoint = next(row.split()[0] for row in symbols.stdout.splitlines()
                      if row.split()[-1] == "replay_entry")
    manifest = _empty_manifest(tmp_path)
    log = tmp_path / "tracer.log"
    replay_dir = tmp_path / "replay"
    env = {
        "PATH": os.environ["PATH"], "NO_EXTERNAL_SOLVER": "1",
        "BINRADAR_FORKSERVER_ENABLE": "1", "BINRADAR_ENTRYPOINT": entrypoint,
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT": "3", "BINRADAR_OSPREY_ENABLE": "0",
        "BINRADAR_REPLAY_CHILD_TIMEOUT": "1",
        "BINRADAR_MEMCHECK_ENABLE": "1",
        "BINRADAR_TRACE_FILE": "none", "BINRADAR_TRACER_LOG_FILE": str(log),
        "SYMBOLIC_INJECT_INPUT_MODE": "FROM_FILE", "SYMBOLIC_TESTCASE_NAME": str(testcase),
        "BINRADAR_PATCH_CNT": "0", "BINRADAR_PATCH_CACHE_ENABLE": "1",
        "BINRADAR_PATCH_MANIFEST": str(manifest),
        "BINRADAR_EVIDENCE_FILE": str(tmp_path / "binradar.br"),
        "BINRADAR_FEEDBACK_DIR": str(tmp_path / "feedback"),
        "BINRADAR_REPLAY_SERVER": "1", "BINRADAR_REPLAY_DIR": str(replay_dir),
        "BINRADAR_REPLAY_STRICT_AUDIT": "1",
        "BRCACHE_STACK_SIZE": "8",
    }
    if failure == "finding-stop":
        from binradar.binradar_verifier import MEMCHECK_POLICY
        table = tmp_path / "models.plt"
        subprocess.run(paths.find_models_command(str(guest), str(table)),
                       check=True, capture_output=True, timeout=15)
        env.update(PLT_INFO_FILE=str(table), BINRADAR_MEMCHECK_POLICY=MEMCHECK_POLICY)
    if site_miss:
        env["BINRADAR_REPLAY_NO_OBSERVATION_LIMIT"] = "1" if failure == "site-miss-limit" else "0"
        if failure == "site-miss-limit":
            # Standalone defaults, without waiting out either native deadline.
            del env["BINRADAR_FORKSERVER_CHILD_TIMEOUT"]
    elif failure == "timeout":
        env["BINRADAR_FORKSERVER_BASELINE_TIMEOUT"] = "8"
    (tmp_path / "feedback").mkdir()
    return guest, testcase, env


def test_real_resident_rejects_future_inventory_revision(tmp_path):
    guest, testcase, env = _resident_capture_guest(tmp_path, "marker-mutation")
    with binradar_runtime.PhaseSession("binradar", 10) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(
            mode="binradar", env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd="", testcase=str(testcase), replay_mode=True)
        # Bypass admission intentionally: a malformed peer may not claim an
        # inventory revision the append-only native queue has never published.
        executor.transport.send_command(binradar_runtime.REPLAY_COMMAND_INVENTORY)
        executor.transport.write_u32(1)
        with pytest.raises(EOFError):
            executor.transport.read(16, 3)
        assert executor.process.wait(timeout=3) == 2


def test_real_resident_interleaving_preserves_generation_queue(tmp_path, monkeypatch):
    """Benign native replay cannot consume or replace a pending generation plan."""
    from binradar import binradar_evidence

    fixture = tmp_path / "fixture"
    fixture.mkdir()
    guest, testcase, source_env = _resident_capture_guest(fixture, "interleave")

    def collect(name, interleave):
        work = tmp_path / name
        work.mkdir()
        feedback = work / "feedback"
        feedback.mkdir()
        evidence = work / "binradar.br"
        env = dict(source_env,
                   BINRADAR_EVIDENCE_FILE=str(evidence),
                   BINRADAR_FEEDBACK_DIR=str(feedback),
                   BINRADAR_REPLAY_DIR=str(work / "replay"),
                   BINRADAR_TRACER_LOG_FILE=str(work / "tracer.log"))
        with binradar_runtime.PhaseSession("binradar", 20) as session:
            session.shared_memory(env, include_patch_key=True)
            executor = session.start_tracer(
                mode="binradar", env=env, workdir=str(work), rundir=str(work),
                binary=str(guest), test_cmd="", testcase=str(testcase), replay_mode=True)
            if interleave:
                assert executor.retained_inventory() == (0, [])
                assert executor.validate_replay_descriptor("p1", 3)
                unknown = executor.request_replay_case(999, "p0", 3)
                assert unknown.reason == binradar_runtime.ReplayReason.UNKNOWN_MUTATION
            baseline = executor.run()
            assert baseline.success and not baseline.terminal
            # A tiny fixed guest, not a subject corpus or slow generation run.
            assert 3 <= baseline.remaining_plans <= 64
            neutral_baseline = evidence.read_bytes()
            summaries = []
            revision, published = 0, []
            cancelled = False
            for index in range(baseline.remaining_plans):
                summary = executor.run()
                assert summary.attempt == index + 2
                assert summary.remaining_plans == baseline.remaining_plans - index - 1
                assert summary.terminal == (summary.remaining_plans == 0)
                summaries.append((summary.attempt, summary.representative_runs,
                                  summary.remaining_plans, summary.attempt_result,
                                  summary.stop_reason, summary.retained_mutations))
                if not interleave:
                    continue
                next_revision, delta = executor.retained_inventory(revision)
                assert next_revision == summary.retained_mutations
                assert delta == ([summary.attempt] if next_revision > revision else [])
                published.extend(delta)
                revision = next_revision
                assert executor.retained_inventory(revision) == (revision, [])
                assert evidence.read_bytes().startswith(neutral_baseline)
                if not published:
                    continue
                mutation = published[0]
                before_replay = evidence.read_bytes()
                assert executor.validate_replay_descriptor("p1", 3)
                assert not executor.validate_replay_descriptor("invalid", 3)
                invalid = executor.request_replay_case(mutation, "invalid", 3)
                assert invalid.reason == binradar_runtime.ReplayReason.INVALID_DESCRIPTOR
                neutral = executor.request_replay_case(mutation, "p0", 3)
                assert neutral.source == "cache"
                assert neutral.outcome == binradar_runtime.ReplayOutcome.TARGET_CRASH
                if not cancelled:
                    cancel = threading.Event()
                    send_case = executor.transport.send_replay_case

                    def admit_then_cancel(*args):
                        send_case(*args)
                        cancel.set()

                    with monkeypatch.context() as patch:
                        patch.setattr(executor.transport, "send_replay_case", admit_then_cancel)
                        interrupted = executor.request_replay_case(
                            mutation, "p2", 3, cancel_event=cancel)
                    assert interrupted.reason == binradar_runtime.ReplayReason.CANCELLED
                    assert interrupted.outcome == binradar_runtime.ReplayOutcome.UNAVAILABLE
                    assert interrupted.capture is None
                    cancelled_id = executor.transport.request_id
                    # An old cancellation cannot target the next generation request.
                    os.write(executor.transport.cancel_w, struct.pack("<I", cancelled_id))
                    divergent = executor.request_replay_case(mutation, "p1", 3)
                    assert divergent.source == "executed"
                    assert divergent.outcome == binradar_runtime.ReplayOutcome.NORMAL
                    cancelled = True
                cached = executor.request_replay_case(mutation, "p1", 3)
                assert cached.source == "cache"
                assert cached.outcome == binradar_runtime.ReplayOutcome.NORMAL
                neutral = executor.request_replay_case(mutation, "p0", 3)
                assert neutral.outcome == binradar_runtime.ReplayOutcome.TARGET_CRASH
                assert evidence.read_bytes() == before_replay
                assert executor.retained_inventory() == (revision, published)
                if summary.remaining_plans:
                    os.write(executor.transport.cancel_w, struct.pack("<I", cancelled_id))
            ready = executor.finish_generation()
            if interleave:
                assert cancelled
                assert ready["mutation_ids"] == published
                assert executor.retained_inventory(1) == (revision, published[1:])
            executor.shutdown_replay()
            assert executor.process.wait(timeout=3) == 0
        retained = re.findall(r'\[replay\] \[retain\] \[mutation (\d+)\] \[retained (\d+)\]',
                              (work / 'tracer.log').read_text())
        assert [(int(m), int(n)) for m, n in retained] == [
            (mutation, n) for n, mutation in enumerate(ready['mutation_ids'], 1)]
        frames = list(binradar_evidence.read_binradar(evidence))
        assert [frame.iteration for frame in frames] == [1, 2, *range(4, baseline.remaining_plans + 2)]
        assert all(frame.groups[0].branches == [0] for frame in frames)
        assert all(frame.groups[0].outcome == "crash" for frame in frames)
        mutations = {
            path.name: [line for line in path.read_text().splitlines()
                        if line.startswith("[binradar-mutation]")]
            for path in feedback.glob("*.sbsv")}
        return summaries, ready["mutation_ids"], mutations, frames

    assert collect("generation-only", False) == collect("interleaved", True)


def test_real_resident_finding_stop_baseline_and_candidate_completion(tmp_path):
    from binradar import binradar_evidence

    guest, testcase, env = _resident_capture_guest(tmp_path, "finding-stop")
    with binradar_runtime.PhaseSession("binradar", 15) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(
            mode="binradar", env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd="", testcase=str(testcase), replay_mode=True)
        baseline = executor.run()
        assert baseline.success and not baseline.terminal
        frames = list(binradar_evidence.read_binradar(tmp_path / "binradar.br"))
        assert len(frames) == 1
        original = frames[0].groups[0]
        assert original.outcome == "crash" and original.source == "syscall-request"
        assert original.finding_stopped is True and original.branches == [0]
        for _ in range(8):
            summary = executor.run()
            if summary.retained_mutations:
                break
            assert not summary.terminal
        ready = executor.finish_generation()
        assert ready["mutation_ids"]
        mutation = ready["mutation_ids"][0]
        for candidate, source, outcome, stopped in (
                ("p0", "cache", binradar_runtime.ReplayOutcome.TARGET_CRASH, True),
                ("p1", "executed", binradar_runtime.ReplayOutcome.NORMAL, False),
                ("p1", "cache", binradar_runtime.ReplayOutcome.NORMAL, False),
                ("Ap0/p1p0", "cache", binradar_runtime.ReplayOutcome.TARGET_CRASH, True)):
            result = executor.request_replay_case(mutation, candidate, 3)
            assert result.source == source and result.outcome == outcome
            assert result.capture is not None
            assert result.capture["finding_stopped"] is stopped
        executor.shutdown_replay()
        assert executor.process.wait(timeout=5) == 0
    frames = list(binradar_evidence.read_binradar(tmp_path / "binradar.br"))
    assert len(frames) > 1
    assert all(frame.timeout_excluded and frame.groups[0].finding_stopped for frame in frames)
    log = Path(env["BINRADAR_TRACER_LOG_FILE"]).read_text()
    assert "[finding-stop] [version 1] [process-outcome unknown]" in log
    assert "[forkserver] [child-timeout]" not in log


@pytest.mark.parametrize("failure", [
    "missing-oracle", "unsupported-boundary", "unsupported-external-state", "timeout", "predicate-trap",
    "predicate-trap-timeout", "predicate-trap-unsupported", "corrupt-predicate-trap",
    "corrupt-text-predicate-trap", "many-hits-normal", "many-hits-timeout",
    "many-hits-predicate-trap", "site-miss-limit", "site-miss-disabled",
    "reopen-replaced", "reopen-content", "reopen-symlink",
])
def test_real_resident_ignored_observations_never_admit_capture_or_cache(tmp_path, failure):
    from binradar.binradar_capture import read_capture_bytes

    many_hits = failure.startswith("many-hits-")
    failure = failure.removeprefix("many-hits-")
    guest, testcase, env = _resident_capture_guest(tmp_path, failure, many_hits)
    log = Path(env["BINRADAR_TRACER_LOG_FILE"])
    replay_dir = Path(env["BINRADAR_REPLAY_DIR"])
    reopen = failure.startswith("reopen-")
    with binradar_runtime.PhaseSession("binradar", 30) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(
            mode="binradar", env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd="", testcase=str(testcase), replay_mode=True)
        if failure.startswith("site-miss-"):
            baseline = executor.run()
            assert not baseline.terminal and baseline.remaining_plans > 1, log.read_text()
            miss = executor.run()
            assert miss.attempt_result == binradar_runtime.AttemptResult.NO_OBSERVATION
            assert miss.remaining_plans == baseline.remaining_plans - 1
            expected = (binradar_runtime.StopReason.NO_OBSERVATION_LIMIT
                        if failure == "site-miss-limit" else binradar_runtime.StopReason.CONTINUE)
            assert miss.stop_reason == expected
            assert executor.finish_generation() == {
                "mutation_ids": [], "retained_mutations": 0, "remaining_plans": miss.remaining_plans}
            executor.shutdown_replay()
            assert executor.process.wait(timeout=10) == 0
            assert not list((tmp_path / "feedback").glob("*.brch*"))
            waits = _audit_log_events(log.read_text(), "forkserver", "wait-child")
            expected = [900000, 60000] if failure == "site-miss-limit" else [3000, 3000]
            assert [int(row["timeout-ms"]) for row in waits] == expected
            return
        generation_runs = 0
        for _ in range(8):
            summary = executor.run()
            generation_runs += summary.representative_runs
            if failure in ("missing-oracle", "unsupported-boundary"):
                from binradar import binradar_baseline, binradar_evidence
                expected = (binradar_runtime.StopReason.MISSING_ARTIFACT_ORACLE
                            if failure == "missing-oracle" else
                            binradar_runtime.StopReason.UNSUPPORTED_BOUNDARY)
                assert summary.attempt == 1 and summary.terminal and summary.success
                assert summary.stop_reason == expected and summary.remaining_plans > 0
                assert summary.attempt_result == binradar_runtime.AttemptResult.COMPLETED
                assert summary.retained_mutations == 0
                assert executor.finish_generation() == {
                    "mutation_ids": [], "retained_mutations": 0,
                    "remaining_plans": summary.remaining_plans}
                assert executor.validate_replay_descriptor("p0", 5)
                executor.shutdown_replay()
                assert executor.process.wait(timeout=10) == 0
                assert len(_audit_log_events(log.read_text(), "forkserver", "wait-child")) == 1
                frames = list(binradar_evidence.read_binradar(tmp_path / "binradar.br"))
                assert len(frames) == 1 and frames[0].timeout_excluded
                reference = binradar_baseline.reference_from_baseline(frames[0])
                assert (reference is None) == (failure == "missing-oracle")
                assert not list((tmp_path / "feedback").glob("*.brch*"))
                return
            if failure == "unsupported-external-state" and summary.attempt > 1:
                from binradar import binradar_evidence
                assert summary.retained_mutations == 0
                info = executor.finish_generation()
                assert info["mutation_ids"] == [] and info["retained_mutations"] == 0
                executor.shutdown_replay()
                assert executor.process.wait(timeout=10) == 0
                frames = list(binradar_evidence.read_binradar(tmp_path / "binradar.br"))
                assert [frame.external_unsupported for frame in frames] == [False, True]
                assert frames[1].timeout_excluded and frames[1].groups[0].branches == [0]
                assert len(list((tmp_path / "feedback").glob("*.brch*"))) == 1
                assert not replay_dir.exists() or not list(replay_dir.iterdir())
                text = log.read_text()
                assert _audit_log_events(text, "replay", "unsupported-syscall")
                assert len(_audit_log_events(text, "forkserver", "wait-child")) == generation_runs
                return
            if summary.retained_mutations:
                break
            assert not summary.terminal, log.read_text()
        info = executor.finish_generation()
        assert info["mutation_ids"], log.read_text()
        assert info["retained_mutations"] == len(info["mutation_ids"]) == summary.retained_mutations
        before = set(replay_dir.iterdir()) if replay_dir.exists() else set()
        suffix = ".brch.zlib" if many_hits else ".brch"
        neutral = tmp_path / "feedback" / f"iteration-{info['mutation_ids'][0]:08d}-patch-00000000{suffix}"
        assert neutral.is_file() and any(path.samefile(neutral) for path in before)
        if reopen:
            mutation = info["mutation_ids"][0]
            for candidate, source, outcome in (
                    ("p0", "cache", binradar_runtime.ReplayOutcome.TARGET_CRASH),
                    ("p1", "executed", binradar_runtime.ReplayOutcome.NORMAL),
                    ("p1", "cache", binradar_runtime.ReplayOutcome.NORMAL)):
                result = executor.request_replay_case(mutation, candidate, 5)
                assert result.source == source and result.outcome == outcome, log.read_text()
                assert result.capture is not None
            admitted = set(replay_dir.iterdir())
            if failure == "reopen-symlink":
                # Same inode and metadata through a different parent binding.
                # Restoring the name after detection must not restore trust.
                saved = testcase.parent.rename(tmp_path / "original")
                testcase.parent.symlink_to(saved, target_is_directory=True)
            elif failure == "reopen-replaced":
                replacement = tmp_path / "replacement"
                replacement.write_bytes(testcase.read_bytes())
                replacement.replace(testcase)
            else:
                testcase.write_bytes(b"different bytes")
            for candidate in ("p1", "p0", "Op1p0"):
                result = executor.request_replay_case(mutation, candidate, 5)
                assert result.outcome == binradar_runtime.ReplayOutcome.IGNORED
                assert result.reason == binradar_runtime.ReplayReason.UNSUPPORTED_EXTERNAL_STATE
                assert result.source == "executed" and result.capture is None
                if failure == "reopen-symlink" and candidate == "p1":
                    testcase.parent.unlink()
                    saved.rename(testcase.parent)
            assert set(replay_dir.iterdir()) == admitted
            executor.shutdown_replay()
            assert executor.process.wait(timeout=10) == 0
            text = log.read_text()
            assert len(_audit_log_events(text, "forkserver", "wait-child")) == generation_runs + 1
            assert _audit_log_events(text, "replay", "restore-failed")[0]["reason"] == "named-testcase-changed"
            return
        trapping = failure.startswith("predicate-trap")
        corrupt = failure.startswith("corrupt-")
        descriptor = "/p1p0" if trapping or corrupt else "p1"
        # Exact diagnostic negatives never advertise admitted cache results.
        # Previously authenticated traps survive a later external-state audit.
        requests = [(info["mutation_ids"][0], descriptor)] * 2
        if failure == "timeout":
            # Boolean-equivalent is not full-vector evidence when the first
            # capture was incomplete. Only the exact descriptor may skip fork.
            requests += [(info["mutation_ids"][0], "Op1p0")] * 2
        for index, (mutation, candidate) in enumerate(requests):
            result = executor.request_replay_case(mutation, candidate, 5)
            if failure == "normal":
                from binradar.binradar_taosc_predicates import parse_cached_snapshots
                assert result.outcome == binradar_runtime.ReplayOutcome.NORMAL
                assert result.reason == binradar_runtime.ReplayReason.NONE
                assert result.source == ("executed" if index == 0 else "cache")
                assert result.capture is not None
                capture = Path(result.capture["path"])
                assert capture.name.endswith(".brch.zlib")
                snapshots, error = parse_cached_snapshots(read_capture_bytes(capture))
                assert error is None
                assert [snapshot.branch for snapshot in snapshots] == [1] * 1024
                assert {snapshot.patch_id for snapshot in snapshots} == {1}
                assert result.capture["reuse"] == ("fresh" if index == 0 else "exact-descriptor")
                assert result.capture["finding_stopped"] is False
                continue
            assert result.outcome == (binradar_runtime.ReplayOutcome.UNAVAILABLE
                                      if trapping or corrupt
                                      else binradar_runtime.ReplayOutcome.IGNORED)
            expected_reason = ("predicate-trap" if trapping else
                               "incomplete-observation" if corrupt
                               else failure)
            assert binradar_runtime.protocol_enum_name(result.reason) == expected_reason
            assert result.source == "executed" and result.capture is None
        if failure in ("predicate-trap", "predicate-trap-timeout"):
            guarded = executor.request_replay_case(info["mutation_ids"][0], "Ap0/p1p0", 5)
            # This independently guarded zero vector reuses the complete
            # generation representative, never the failed candidate prefix.
            assert guarded.outcome == binradar_runtime.ReplayOutcome.TARGET_CRASH
            assert guarded.source == "cache" and guarded.capture is not None
            assert guarded.capture["finding_stopped"] is False
        after = set(replay_dir.iterdir()) if replay_dir.exists() else set()
        if failure == "normal":
            assert after - before == {Path(result.capture["path"])}
        else:
            assert after == before
        executor.shutdown_replay()
        executor.process.wait(timeout=10)
        assert executor.process.returncode == 0
    text = log.read_text()
    if many_hits:
        from binradar.binradar_taosc_predicates import parse_cached_snapshots
        # Successful admission requires complete binary/text vector equality,
        # not sampled generation hits, including on timeout/final drains.
        assert "[binradar] [patch-res]" not in text
        captures = list((tmp_path / "feedback").glob("*.brch*"))
        assert captures
        for capture in captures:
            assert capture.name.endswith(".brch.zlib")
            snapshots, error = parse_cached_snapshots(read_capture_bytes(capture))
            assert error is None
            assert [snapshot.branch for snapshot in snapshots] == [0] * 1024
        replay_text = "[forkserver] [wait-child]".join(
            text.split("[forkserver] [wait-child]")[generation_runs + 1:])
        assert len(replay_text.encode()) < 16384
        assert replay_text.count("[replay] [case]") >= len(requests)
    if failure == "predicate-trap-unsupported":
        assert _audit_log_events(text, "replay", "unsupported-syscall")
    elif failure in ("timeout", "predicate-trap-timeout"):
        replay_runs = 2 if failure == "timeout" else 1
        assert len(_audit_log_events(text, "forkserver", "child-timeout")) == replay_runs
        waits = _audit_log_events(text, "forkserver", "wait-child")
        assert len(waits) == generation_runs + replay_runs
        if failure == "timeout":
            assert [int(row["timeout-ms"]) for row in waits] == (
                [8000] + [3000] * (generation_runs - 1) + [1000] * replay_runs)
    if failure == "normal":
        # Patch-zero generation also suppresses diagnostic copies without a server.
        ordinary_log = tmp_path / "ordinary.log"
        ordinary_env = dict(env, BINRADAR_REPLAY_SERVER="0",
                            BINRADAR_TRACER_LOG_FILE=str(ordinary_log),
                            BINRADAR_EVIDENCE_FILE=str(tmp_path / "ordinary.br"),
                            BINRADAR_FEEDBACK_DIR=str(tmp_path / "ordinary-feedback"))
        del ordinary_env["BINRADAR_FORKSERVER_CHILD_TIMEOUT"]
        (tmp_path / "ordinary-feedback").mkdir()
        with binradar_runtime.PhaseSession("binradar", 30) as session:
            session.shared_memory(ordinary_env, include_patch_key=True)
            executor = session.start_tracer(
                mode="binradar", env=ordinary_env, workdir=str(tmp_path), rundir=str(tmp_path),
                binary=str(guest), test_cmd="", testcase="/dev/null")
            summary = executor.run()
            assert summary.success and not summary.terminal
            assert executor.run().attempt == 2
        from binradar import binradar_evidence
        waits = _audit_log_events(ordinary_log.read_text(), "forkserver", "wait-child")
        assert [int(row["timeout-ms"]) for row in waits] == [900000, 60000]
        assert "[binradar] [patch-res]" not in ordinary_log.read_text()
        frames = list(binradar_evidence.read_binradar(tmp_path / "ordinary.br"))
        assert frames[0].groups[0].branches == [0] * 1024


@pytest.mark.parametrize("resident", [True, False], ids=["patch-zero", "later-representative"])
def test_real_capture_limit_discards_only_one_sweep(tmp_path, resident):
    from binradar import binradar_evidence

    guest, testcase, env = _resident_capture_guest(
        tmp_path, "marker-mutation" if resident else "marker-candidate")
    if not resident:
        # A distinct branch forces a second representative after patch 0 has
        # already staged feedback. Neither pair can survive the failed sweep.
        env.update(BINRADAR_REPLAY_SERVER="0", BINRADAR_PATCH_CNT="1")
        predicates.write_runtime_predicates(
            Path(env["BINRADAR_PATCH_MANIFEST"]), predicates.PredicateFamily.GENERIC_ERM,
            [predicates.PredicateRecord(1, 1, "p1", "p1")])
    log = Path(env["BINRADAR_TRACER_LOG_FILE"])
    with binradar_runtime.PhaseSession("binradar", 15) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(
            mode="binradar", env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd="", testcase=str(testcase), replay_mode=resident)
        baseline = executor.run()
        assert baseline.remaining_plans >= 3, log.read_text()
        first = executor.run()
        assert first.attempt_result == binradar_runtime.AttemptResult.COMPLETED
        failed = executor.run()
        assert failed.attempt_result == binradar_runtime.AttemptResult.UNUSABLE_EXIT
        assert failed.stop_reason == binradar_runtime.StopReason.CONTINUE
        assert failed.remaining_plans == first.remaining_plans - 1
        assert failed.representative_runs == (1 if resident else 2)
        assert not list((tmp_path / "feedback").glob("*00000003*"))
        last = executor.run()
        assert last.attempt_result == binradar_runtime.AttemptResult.COMPLETED
        assert last.remaining_plans == failed.remaining_plans - 1
        if resident:
            assert first.retained_mutations == failed.retained_mutations == 1
            assert executor.finish_generation()["mutation_ids"] == [2, 4]
            for mutation in (2, 4):
                result = executor.request_replay_case(mutation, "p0", 5)
                assert result.source == "cache" and result.capture is not None
                assert result.outcome == binradar_runtime.ReplayOutcome.TARGET_CRASH
            executor.shutdown_replay()
            assert executor.process.wait(timeout=3) == 0
    frames = list(binradar_evidence.read_binradar(tmp_path / "binradar.br"))
    assert [frame.iteration for frame in frames] == [1, 2, 4]
    assert all(frame.groups[0].branches == [0] for frame in frames)
    assert {p.name for p in (tmp_path / "feedback").iterdir()} == {
        f"iteration-{iteration:08d}-patch-{patch:08d}.{suffix}"
        for iteration in (2, 4) for patch in range(1 if resident else 2)
        for suffix in ("brch", "sbsv")}
    discarded, = _audit_log_events(log.read_text(), "binradar", "attempt-discarded")
    assert (discarded["iter"], discarded["reason"], discarded["patch"], discarded["hits"]) == (
        "3", "capture-truncated", "0" if resident else "1", "3")


@pytest.mark.parametrize("failure,iteration", [("marker-baseline", 1), ("marker-invalid", 3)])
def test_real_required_capture_errors_stay_fatal(tmp_path, failure, iteration):
    from binradar import binradar_evidence

    guest, testcase, env = _resident_capture_guest(tmp_path, failure)
    with binradar_runtime.PhaseSession("binradar", 15) as session:
        session.shared_memory(env, include_patch_key=True)
        executor = session.start_tracer(
            mode="binradar", env=env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd="", testcase=str(testcase), replay_mode=True)
        for _ in range(1, iteration):
            assert executor.run().attempt_result == binradar_runtime.AttemptResult.COMPLETED
        with pytest.raises(EOFError):
            executor.run()
        assert executor.process.wait(timeout=3) == 1
    log = Path(env["BINRADAR_TRACER_LOG_FILE"]).read_text()
    assert f"[feedback] [error snapshot] [iter {iteration}] [patch 0]" in log
    frames = binradar_evidence.read_binradar(tmp_path / "binradar.br")
    assert [frame.iteration for frame in frames] == list(range(1, iteration))


def test_real_generation_mutation_timeout_scales_with_baseline(tmp_path):
    """Slow patch-zero baselines scale mutation child timeouts up to the baseline cap."""
    guest, _, env = _resident_capture_guest(tmp_path, "normal", slow_baseline=True)
    log = tmp_path / "scaled.log"
    scaled_env = dict(
        env,
        BINRADAR_REPLAY_SERVER="0",
        BINRADAR_TRACER_LOG_FILE=str(log),
        BINRADAR_EVIDENCE_FILE=str(tmp_path / "scaled.br"),
        BINRADAR_FEEDBACK_DIR=str(tmp_path / "scaled-feedback"),
        BINRADAR_FORKSERVER_BASELINE_TIMEOUT="10",
        BINRADAR_FORKSERVER_CHILD_TIMEOUT="1",
    )
    (tmp_path / "scaled-feedback").mkdir()
    with binradar_runtime.PhaseSession("binradar", 30) as session:
        session.shared_memory(scaled_env, include_patch_key=True)
        executor = session.start_tracer(
            mode="binradar", env=scaled_env, workdir=str(tmp_path), rundir=str(tmp_path),
            binary=str(guest), test_cmd="", testcase="/dev/null")
        first = executor.run()
        assert first.success and first.attempt == 1 and not first.terminal
        second = executor.run()
        assert second.attempt == 2
        assert second.attempt_result != binradar_runtime.AttemptResult.TIMEOUT
    waits = _audit_log_events(log.read_text(), "forkserver", "wait-child")
    timeouts = [int(row["timeout-ms"]) for row in waits]
    assert timeouts[0] == 10000
    assert 3000 <= timeouts[1] <= 10000


def make_resident_executor(tmp_path, monkeypatch, fake_script, mode="resident"):
    executor, log_path = make_executor(tmp_path, monkeypatch, fake_script, mode=mode)
    executor.replay_mode = True
    executor.env["FAKE_VERSION"] = "0x41464c0f"
    return executor, log_path


@pytest.mark.parametrize('available', [0, 16, 19, 24])
def test_resident_inventory_zero_budget_reads_only_ready_bytes(
        tmp_path, monkeypatch, fake_script, available):
    executor, _ = make_resident_executor(tmp_path, monkeypatch, fake_script)
    transport = binradar_runtime.ForkserverTransport({}, 'binradar', replay_mode=True)
    transport.setup()
    try:
        executor.transport = transport
        executor.iter = 4
        executor.retained_mutations = 2
        reply = struct.pack('<6I', binradar_runtime.REPLAY_REPLY_INVENTORY, 1, 2, 2, 2, 4)
        os.write(transport.stat_w, reply[:available])
        if available == len(reply):
            assert executor.retained_inventory(timeout=0) == (2, [2, 4])
            assert not transport.poisoned
        else:
            with pytest.raises(TimeoutError, match='forkserver response'):
                executor.retained_inventory(timeout=0)
            assert transport.poisoned
    finally:
        transport.cleanup()


@pytest.mark.parametrize('ids', ['[1, 4]', '[2, 2]', '[4, 2]', '[2, 5]'])
def test_resident_inventory_rejects_invalid_finish_ids(tmp_path, monkeypatch, fake_script, ids):
    executor, _ = make_resident_executor(tmp_path, monkeypatch, fake_script, 'resident_inventory')
    executor.env['FAKE_FINISH_IDS'] = ids
    try:
        executor.start()
        for _ in range(4):
            executor.run()
        with pytest.raises(RuntimeError, match='FINISH IDs'):
            executor.finish_generation()
        assert executor.transport.poisoned
    finally:
        stop_executor(executor)


def test_resident_inventory_delta_keeps_generation_cursor(
        tmp_path, monkeypatch, fake_script):
    executor, _ = make_resident_executor(
        tmp_path, monkeypatch, fake_script, "resident_inventory")
    try:
        executor.start()
        assert executor.run().attempt == 1
        assert executor.retained_inventory() == (0, [])
        assert executor.run().attempt == 2
        assert executor.retained_inventory() == (1, [2])
        assert executor.retained_inventory(1) == (1, [])
        assert executor.validate_replay_descriptor("p0", 0.5)
        assert executor.request_replay_case(2, "p0", 0.5).capture is None
        discarded = executor.run()
        assert discarded.attempt == 3
        assert discarded.attempt_result == binradar_runtime.AttemptResult.NO_OBSERVATION
        assert executor.retained_inventory(1) == (1, [])
        assert executor.run().attempt == 4
        assert executor.retained_inventory(1) == (2, [4])
        assert executor.retained_inventory() == (2, [2, 4])
        assert executor.iter == 4 and executor.retained_mutations == 2
        for invalid in (-1, 3, True, 1.0):
            request_id = executor.transport.request_id
            with pytest.raises(ValueError, match="revision"):
                executor.retained_inventory(invalid)
            assert executor.transport.request_id == request_id
            assert not executor.transport.poisoned
        executor.shutdown_replay(0.5)
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("words,error", [
    ([4, 5, 2, 2, 2, 4], RuntimeError),  # wrong reply kind
    ([5, 6, 2, 2, 2, 4], RuntimeError),  # wrong request identity
    ([5, 5, 1, 1, 2], RuntimeError),     # regressed revision
    ([5, 5, 3, 3, 2, 4, 5], RuntimeError),  # uncommitted revision
    ([5, 5, 2, 0xffffffff], RuntimeError),   # count before allocation/read
    ([5, 5, 2, 2, 4, 2], RuntimeError),  # unordered IDs
    ([5, 5, 2, 2, 2, 2], RuntimeError),  # duplicate IDs
    ([5, 5, 2, 2, 1, 4], RuntimeError),  # baseline is never retained
    ([5, 5, 2, 2, 2, 5], RuntimeError),  # future generation attempt
    ([5, 5, 2, 2, 2], TimeoutError),     # truncated delta must poison
])
def test_resident_inventory_malformed_reply_poisons_channel(
        tmp_path, monkeypatch, fake_script, words, error):
    import json
    executor, _ = make_resident_executor(
        tmp_path, monkeypatch, fake_script, "resident_inventory")
    executor.env["FAKE_INVENTORY_WORDS"] = json.dumps(words)
    try:
        executor.start()
        for _ in range(4):
            executor.run()
        with pytest.raises(error):
            executor.retained_inventory(timeout=0.05)
        assert executor.transport.poisoned
        request_id = executor.transport.request_id
        with pytest.raises(RuntimeError, match="poisoned"):
            executor.retained_inventory()
        assert executor.transport.request_id == request_id
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("invalid", [None, "mutation", "selector", "path", "digest", "reuse", "malformed", "observation", "missing-observation", "missing-finding-stop", "finding-stop-type", "normal-finding-stop"])
def test_resident_capture_identity_is_bounded_and_owned(
        tmp_path, monkeypatch, fake_script, invalid):
    import json
    executor, _ = make_resident_executor(
        tmp_path, monkeypatch, fake_script, "resident_capture_identity")
    root = tmp_path / "replay"
    root.mkdir()
    executor.env["BINRADAR_REPLAY_DIR"] = str(root)
    observation = {"schema_version": 1, "count": 0,
                   "plan_sha256": "0" * 64, "plan_crc32": 0}
    identity = {"mutation": 7, "path": str(root / "capture.brch"),
                "sha256": "a" * 64, "descriptor": "p0", "patch_id": 0,
                "reuse": "full-vector-equivalent", "observation": observation,
                "finding_stopped": False}
    if invalid == "mutation":
        identity["mutation"] = 8
    elif invalid == "selector":
        identity["patch_id"] = 2
    elif invalid == "path":
        identity["path"] = str(tmp_path / "outside.brch")
    elif invalid == "digest":
        identity["sha256"] = "bad"
    elif invalid == "reuse":
        identity["reuse"] = "fresh"
    elif invalid == "observation":
        identity["observation"] = dict(observation, plan_sha256="b" * 64)
    elif invalid == "missing-observation":
        del identity["observation"]
    elif invalid == "missing-finding-stop":
        del identity["finding_stopped"]
    elif invalid == "finding-stop-type":
        identity["finding_stopped"] = 1
    elif invalid == "normal-finding-stop":
        identity["finding_stopped"] = True
    executor.env["FAKE_CASE_TEXT"] = "{" if invalid == "malformed" else json.dumps(
        {"mutation": 7, "capture": identity})
    try:
        executor.start()
        if invalid is not None:
            with pytest.raises(RuntimeError):
                executor.request_replay_case(7, "p0", 0.5)
            assert executor.transport.poisoned
        else:
            result = executor.request_replay_case(7, "p0", 0.5)
            assert result.capture == identity
            assert result.capture["patch_id"] == 0
            assert result.capture["observation"] == observation
            executor.shutdown_replay(0.5)
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("outcome", [1, 2])
@pytest.mark.parametrize("source,reuse,selector", [(0, "fresh", 1), (1, "exact-descriptor", 0),
                                                   (1, "full-vector-equivalent", 0)])
def test_resident_completed_finding_stop_preserves_unknown_guest_outcome(
        tmp_path, monkeypatch, fake_script, outcome, source, reuse, selector):
    import json
    executor, _ = make_resident_executor(tmp_path, monkeypatch, fake_script, "resident_capture_identity")
    root = tmp_path / "replay"
    root.mkdir()
    executor.env["BINRADAR_REPLAY_DIR"] = str(root)
    identity = {"mutation": 7, "path": str(root / "capture.brch"), "sha256": "a" * 64,
                "descriptor": "p0", "patch_id": selector, "reuse": reuse,
                "observation": {"schema_version": 1, "count": 0, "plan_crc32": 0, "plan_sha256": "0" * 64},
                "finding_stopped": True}
    executor.env.update(FAKE_CASE_TEXT=json.dumps({"mutation": 7, "capture": identity}),
                        FAKE_CASE_OUTCOME=str(outcome), FAKE_CASE_SOURCE=str(source))
    try:
        executor.start()
        # Legacy exact hits memoize the requested key, not necessarily the
        # descriptor of its vector-equivalent physical representative.
        requested = "Ap0p1" if reuse == "exact-descriptor" else "p0"
        result = executor.request_replay_case(7, requested, 0.5)
        assert result.outcome in (binradar_runtime.ReplayOutcome.TARGET_CRASH,
                                  binradar_runtime.ReplayOutcome.OTHER_CRASH)
        assert result.capture["finding_stopped"] is True
        assert result.capture == identity
        executor.shutdown_replay(0.5)
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("reason", [3, 5])
def test_resident_ignored_has_reason_without_capture_or_cache(
        tmp_path, monkeypatch, fake_script, reason):
    executor, _ = make_resident_executor(tmp_path, monkeypatch, fake_script)
    executor.env.update(FAKE_CASE_OUTCOME="4", FAKE_CASE_REASON=str(reason))
    try:
        executor.start()
        for _ in range(2):
            result = executor.request_replay_case(7, "p0", 0.5)
            assert result.outcome == binradar_runtime.ReplayOutcome.IGNORED
            assert result.reason == binradar_runtime.ReplayReason(reason)
            assert result.source == "executed" and result.capture is None
        executor.shutdown_replay(0.5)
    finally:
        stop_executor(executor)


def test_resident_predicate_trap_is_unavailable_without_capture_or_cache(
        tmp_path, monkeypatch, fake_script):
    executor, _ = make_resident_executor(tmp_path, monkeypatch, fake_script)
    executor.env.update(FAKE_CASE_OUTCOME="3", FAKE_CASE_REASON="7")
    try:
        executor.start()
        for _ in range(2):
            result = executor.request_replay_case(7, "/p1p0", 0.5)
            assert result.outcome == binradar_runtime.ReplayOutcome.UNAVAILABLE
            assert result.reason == binradar_runtime.ReplayReason.PREDICATE_TRAP
            assert result.source == "executed" and result.capture is None
        executor.shutdown_replay(0.5)
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("outcome,reason,source,capture", [
    (4, 0, 0, None),  # ignored needs an explicit supported reason
    (4, 4, 0, None),  # cancellation is unavailable, never ignored
    (4, 6, 0, None),  # incomplete observation is unavailable too
    (4, 7, 0, None),  # a known predicate trap is unavailable, never ignored
    (0, 7, 0, None),  # a trap cannot accompany a normal outcome
    (3, 7, 1, None),  # trap reasons never come from the reusable cache
    (3, 7, 0, {"unexpected": True}),
    (3, 3, 0, None),  # old unsupported/timeout rows are not the new protocol
    (3, 5, 0, None),
    (4, 5, 1, None),  # ignored results cannot be cached
    (4, 5, 0, {"unexpected": True}),
    (9, 5, 0, None),
    (4, 99, 0, None),
])
def test_resident_rejects_invalid_ignored_contract(
        tmp_path, monkeypatch, fake_script, outcome, reason, source, capture):
    import json
    executor, _ = make_resident_executor(
        tmp_path, monkeypatch, fake_script, "resident_capture_identity")
    executor.env.update(FAKE_CASE_OUTCOME=str(outcome), FAKE_CASE_REASON=str(reason),
                        FAKE_CASE_SOURCE=str(source), FAKE_CASE_TEXT=json.dumps(
                            {"mutation": 7, "capture": capture}))
    try:
        executor.start()
        with pytest.raises(RuntimeError):
            executor.request_replay_case(7, "p0", 0.5)
        assert executor.transport.poisoned
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("version", ["0x41464c04", "0x41464c05", "0x41464c06", "0x41464c07", "0x41464c08", "0x41464c09", "0x41464c0a", "0x41464c0b", "0x41464c0c", "0x41464c0e", "0x41464c10"])
def test_old_resident_peer_is_rejected(tmp_path, monkeypatch, fake_script, version):
    executor, _ = make_resident_executor(tmp_path, monkeypatch, fake_script)
    executor.env["FAKE_VERSION"] = version
    try:
        with pytest.raises(RuntimeError, match="Unexpected forkserver handshake"):
            executor.start()
    finally:
        stop_executor(executor)


def test_resident_partial_summary_recovers_then_finishes(
        tmp_path, monkeypatch, fake_script):
    executor, log_path = make_resident_executor(
        tmp_path, monkeypatch, fake_script, "resident_partial_summary")
    try:
        executor.start()
        executor.deadline = binradar_runtime.Deadline.from_timeout(0.05)
        summary = executor.run()
        assert summary.attempt == 1 and summary.remaining_plans == 0
        assert not executor._generation_inflight
        executor.cancel_replay_child()  # successful boundary has no active ID
        assert executor.finish_generation()["mutation_ids"] == []
        executor.shutdown_replay(0.5)
        rows = log_path.read_text().splitlines()
        assert rows.count("cancel:1") == 1
        assert "resident:1:2" in rows and "resident:3:3" in rows
    finally:
        stop_executor(executor)


def test_generation_cancel_event_before_admission_keeps_channel_healthy(
        tmp_path, monkeypatch, fake_script):
    executor, _ = make_resident_executor(tmp_path, monkeypatch, fake_script)
    event = threading.Event()
    event.set()
    executor.replay_cancel_event = event
    try:
        executor.start()
        with pytest.raises(InterruptedError):
            executor.run()
        assert executor.transport.request_id == 0
        assert not executor.transport.poisoned
        executor.shutdown_replay(0.5)  # shutdown ignores generation cancel event
    finally:
        stop_executor(executor)


def test_generation_cancel_event_registration_race_is_scoped(
        tmp_path, monkeypatch, fake_script):
    executor, log_path = make_resident_executor(
        tmp_path, monkeypatch, fake_script, "resident_partial_summary")
    event = threading.Event()
    executor.replay_cancel_event = event
    try:
        executor.start()
        original = executor.transport.send_command

        def publish_then_cancel(command):
            original(command)
            if command == binradar_runtime.REPLAY_COMMAND_GENERATE:
                event.set()

        monkeypatch.setattr(executor.transport, "send_command", publish_then_cancel)
        summary = executor.run()
        assert summary.attempt == 1 and not executor._generation_inflight
        executor.cancel_replay_child()
        assert executor.finish_generation()["mutation_ids"] == []
        executor.shutdown_replay(0.5)
        assert log_path.read_text().splitlines().count("cancel:1") == 1
    finally:
        stop_executor(executor)


def test_native_validation_rejects_without_case_or_channel_poison(
        tmp_path, monkeypatch, fake_script):
    executor, log_path = make_resident_executor(tmp_path, monkeypatch, fake_script)
    try:
        executor.start()
        assert executor.validate_replay_descriptor("x" * 4096, 0.5) is False
        assert executor.transport.request_id == 0  # rejected before any bytes
        assert executor.validate_replay_descriptor("invalid", 0.5) is False
        assert executor.validate_replay_descriptor("p0", 0.5) is True
        assert not executor.transport.poisoned
        executor.cancel_replay_child()  # validation is never cancellable
        executor.shutdown_replay(0.5)
        assert not any(row.startswith("resident:2:")
                       for row in log_path.read_text().splitlines())
    finally:
        stop_executor(executor)


@pytest.mark.parametrize("mode,error", [
    ("resident_wrong_id", RuntimeError),
    ("resident_case_timeout", TimeoutError),
])
def test_uncertain_case_poisons_channel_and_forbids_more_commands(
        tmp_path, monkeypatch, fake_script, mode, error):
    executor, _ = make_resident_executor(tmp_path, monkeypatch, fake_script, mode)
    try:
        executor.start()
        with pytest.raises(error):
            executor.request_replay_case(7, "p0", 0.05)
        assert executor.transport.poisoned
        request_id = executor.transport.request_id
        with pytest.raises(RuntimeError, match="poisoned"):
            executor.request_replay_case(8, "p0", 0.05)
        with pytest.raises(RuntimeError, match="poisoned"):
            executor.shutdown_replay(0.05)
        assert executor.transport.request_id == request_id
    finally:
        stop_executor(executor)


def test_cancel_tokens_are_scoped_idempotent_and_inactive_at_boundary():
    transport = binradar_runtime.ForkserverTransport({}, "protocol", True)
    transport.setup()
    try:
        transport.cancel_child()
        assert not select.select([transport.cancel_r], [], [], 0)[0]
        transport.send_command(binradar_runtime.REPLAY_COMMAND_CASE)
        callers = [threading.Thread(target=transport.cancel_child) for _ in range(8)]
        for caller in callers:
            caller.start()
        for caller in callers:
            caller.join(1)
        assert read_pipe(transport.cancel_r, 4) == struct.pack("<I", 1)
        assert not select.select([transport.cancel_r], [], [], 0)[0]
        transport.complete_request()
        transport.cancel_child()
        assert not select.select([transport.cancel_r], [], [], 0)[0]
        transport.send_command(binradar_runtime.REPLAY_COMMAND_GENERATE)
        transport.cancel_child()
        assert read_pipe(transport.cancel_r, 4) == struct.pack("<I", 2)
    finally:
        transport.cleanup()


def test_cancel_event_admission_and_registration_race(
        tmp_path, monkeypatch, fake_script):
    executor, log_path = make_resident_executor(
        tmp_path, monkeypatch, fake_script, "resident_case_cancel")
    event = threading.Event()
    try:
        executor.start()
        event.set()
        with pytest.raises(InterruptedError):
            executor.request_replay_case(7, "p0", 0.5, cancel_event=event)
        assert executor.transport.request_id == 0 and not executor.transport.poisoned
        event.clear()
        original = executor.transport.send_replay_case

        def publish_and_disconnect(mutation, descriptor):
            original(mutation, descriptor)
            event.set()

        monkeypatch.setattr(executor.transport, "send_replay_case", publish_and_disconnect)
        result = executor.request_replay_case(7, "p0", 0.5, cancel_event=event)
        assert result.outcome == binradar_runtime.ReplayOutcome.UNAVAILABLE
        assert result.reason == binradar_runtime.ReplayReason.CANCELLED
        assert not executor.transport.poisoned
        executor.cancel_replay_child()
        executor.shutdown_replay(0.5)
        assert log_path.read_text().splitlines().count("cancel:1") == 1
    finally:
        stop_executor(executor)


def test_resident_shutdown_ack_timeout_is_bounded_and_not_swallowed(
        tmp_path, monkeypatch, fake_script):
    executor, _ = make_resident_executor(
        tmp_path, monkeypatch, fake_script, "resident_stall_shutdown")
    try:
        executor.start()
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            executor.shutdown_replay(0.05)
        assert time.monotonic() - started < 0.5
        assert executor.transport.poisoned
    finally:
        stop_executor(executor)


def test_resident_transactions_are_serialized(tmp_path, monkeypatch, fake_script):
    executor, log_path = make_resident_executor(tmp_path, monkeypatch, fake_script)
    first_read, release = threading.Event(), threading.Event()
    errors = []
    results = []
    threads = []
    try:
        executor.start()
        original = executor.transport.read_ack

        def paused_ack(timeout):
            if executor.transport.request_id == 1:
                first_read.set()
                assert release.wait(2)
            return original(timeout)

        monkeypatch.setattr(executor.transport, "read_ack", paused_ack)

        def validate():
            try:
                results.append(executor.validate_replay_descriptor("p0", 0.5))
            except BaseException as error:
                errors.append(error)

        threads = [threading.Thread(target=validate) for _ in range(2)]
        threads[0].start()
        assert first_read.wait(1)
        threads[1].start()
        # The first command owns the transaction until its reply is consumed.
        assert executor.transport.request_id == 1
        release.set()
        for thread in threads:
            thread.join(2)
            assert not thread.is_alive()
        assert not errors and results == [True, True]
        assert executor.transport.request_id == 2
        executor.shutdown_replay(0.5)
        rows = log_path.read_text().splitlines()
        assert rows[:4] == ["resident:5:1", "descriptor:p0",
                            "resident:5:2", "descriptor:p0"]
    finally:
        release.set()
        for thread in threads:
            if thread.ident is not None:
                thread.join(2)
        stop_executor(executor)


def test_resident_shutdown_lock_wait_is_bounded(
        tmp_path, monkeypatch, fake_script):
    executor, _ = make_resident_executor(tmp_path, monkeypatch, fake_script)
    entered, release = threading.Event(), threading.Event()

    def own_channel():
        with executor._resident_lock:
            entered.set()
            release.wait(2)

    owner = threading.Thread(target=own_channel)
    try:
        executor.start()
        owner.start()
        assert entered.wait(1)
        with pytest.raises(TimeoutError, match="execution owner"):
            executor.shutdown_replay(0.01)
        assert executor.transport.request_id == 0
    finally:
        release.set()
        owner.join(2)
        stop_executor(executor)

