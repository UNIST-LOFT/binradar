"""Replay server request framing, admission and lifecycle boundaries.

Native protocol behavior is pinned by tests/test_binradar_forkserver_protocol.py
against the real tracer.  These tests cover the trusted host side: strict
request parsing, serialized admission, streaming rows, disconnect recovery and
the guarantee that an idle or broken parent never looks like a successful
batch.
"""

import json
import os
import socket
import stat
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from binradar import binradar_replay
from binradar import binradar_runtime


def request_bytes(payload) -> bytes:
    return json.dumps(payload).encode("utf-8") + b"\n"


def send(sock_path: Path, payload, timeout: float = 10.0):
    """Return every newline-delimited reply object for one request."""
    actual_path = sock_path.resolve(strict=True)
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    rows = []
    buffer = b""
    try:
        connection.settimeout(timeout)
        connection.connect(str(actual_path))
        connection.sendall(request_bytes(payload))
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                row = json.loads(line)
                rows.append(row)
                if "done" in row or "error" in row or "accepted" in row:
                    return rows
    finally:
        connection.close()
    return rows


@pytest.mark.parametrize(
    "payload, message",
    [
        ({"op": "status", "extra": 1}, "unexpected request field"),
        ({"op": "status", "after_revision": True}, "after_revision"),
        ({"op": "status", "after_revision": -1}, "after_revision"),
        ({"op": "status", "ready_only": 1}, "ready_only"),
        ({"op": "unknown"}, "unknown op"),
        ({"op": "evaluate"}, "'patches' must be a non-empty array"),
        ({"op": "evaluate", "patches": []}, "non-empty array"),
        ({"op": "evaluate", "patches": [{"id": 0, "predicate": "rax"}]},
         "positive integer"),
        ({"op": "evaluate", "patches": [{"id": 1, "predicate": "rax"},
                                        {"id": 1, "predicate": "rbx"}]},
         "duplicate patch id"),
        ({"op": "evaluate", "patches": [{"id": 1, "predicate": "rax",
                                         "version": 1}]},
         "unexpected field"),
        ({"op": "evaluate", "patches": [{"id": 1, "predicate": ""}]},
         "non-empty string"),
    ],
)
def test_request_validation_rejects_before_any_native_work(payload, message):
    with pytest.raises(binradar_replay.ReplayProtocolError, match=message):
        binradar_replay.parse_request(request_bytes(payload).rstrip(b"\n"))


def test_request_accepts_sparse_ids_and_requires_no_metadata():
    parsed = binradar_replay.parse_request(json.dumps({
        "op": "evaluate",
        "patches": [{"id": 4, "predicate": "rax <= 0"},
                    {"id": 91, "predicate": "rax == 0"}],
    }).encode())
    patches = parsed["patches"]
    assert isinstance(patches, list)
    assert [patch.id for patch in patches] == [4, 91]


@pytest.mark.parametrize("family, predicate", [
    ("generic-erm", "rax >>>"),
    ("generic-erm", ""),
    ("CWE805-erm", "rax <= 0"),
])
def test_lower_predicate_rejects_malformed_source(family, predicate):
    with pytest.raises(ValueError):
        binradar_replay.lower_predicate(family, predicate)


class FakeTracer:
    """Minimal resident peer: records cases and returns scripted outcomes."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.requests = []
        self.cancelled = 0
        self.shut_down = False
        self.env = {"BINRADAR_FORKSERVER_CHILD_TIMEOUT": "5"}
        self.process = type("Process", (), {"poll": staticmethod(lambda: None)})()

    def validate_replay_descriptor(self, descriptor, timeout):
        return True

    def request_replay_case(self, mutation, descriptor, timeout, *, cancel_event=None):
        self.requests.append((mutation, descriptor))
        outcome, reason, source = self.outcomes.pop(0)
        capture = None if outcome in (binradar_runtime.ReplayOutcome.UNAVAILABLE,
                                      binradar_runtime.ReplayOutcome.IGNORED) else {
            "mutation": mutation, "path": f"/private/replay/capture-{mutation}.brch",
            "sha256": "0" * 64, "descriptor": descriptor, "patch_id": 1,
            "reuse": "fresh" if source == "executed" else "exact-descriptor",
            "observation": {"schema_version": 1, "count": 0, "plan_sha256": "0" * 64, "plan_crc32": 0}}
        return binradar_runtime.ReplayCaseResult(
            mutation, source, outcome, reason, capture)

    def cancel_replay_child(self):
        self.cancelled += 1

    def shutdown_replay(self, timeout=None):
        self.shut_down = True


def test_ready_status_reports_generation_stop_and_retention(tmp_path):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    server.attach_tracer(FakeTracer([]))
    server.start()
    try:
        with server._lock:
            server._mutation_ids = list(range(2, 9))
            server.update_generation(state="ready", generation_stop="exhausted",
                                     remaining_plans=0, retained_mutations=7)
            assert server._status() == {
                "state": "ready", "generation_stop": "exhausted",
                "remaining_plans": 0, "retained_mutations": 7,
                "inventory_revision": 7, "replay_available": True,
                "generation_attempt": 0, "generation_retained_mutations": 0,
                "mutation_ids": list(range(2, 9))}
    finally:
        server.close()


def test_finish_zero_retained_publishes_ready_before_serve(tmp_path):
    server = binradar_replay.ReplayServer(str(tmp_path), 'generic-erm', 0)
    tracer = FakeTracer([])
    tracer.finish_generation = lambda: {'mutation_ids': [], 'retained_mutations': 0,
                                       'remaining_plans': 0}
    server.attach_tracer(tracer)
    server.update_generation(state='generating')
    server.start()
    try:
        inventory = server.finish_generation(tracer)
        assert inventory['mutation_ids'] == []
        status = send(Path(server.path), {'op': 'status'})[0]
        assert status['state'] == 'ready' and status['retained_mutations'] == 0
        assert status['mutation_ids'] == [] and status['replay_available'] is False
    finally:
        server.close()


def test_evaluate_streams_case_rows_and_a_terminal_coverage_row(tmp_path):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    tracer = FakeTracer([
        (binradar_runtime.ReplayOutcome.NORMAL, binradar_runtime.ReplayReason.NONE, "executed"),
        (binradar_runtime.ReplayOutcome.TARGET_CRASH, binradar_runtime.ReplayReason.NONE, "executed"),
    ])
    server._tracer = tracer
    server._mutation_ids = [2, 3]
    with server._lock:
        server.update_generation(state="ready", generation_stop="exhausted",
                                 remaining_plans=0)
    server.start()
    try:
        rows = send(Path(server.path), {
            "op": "evaluate", "patches": [{"id": 5, "predicate": "rax <= 0"}]})
    finally:
        server.close()
    assert [row.get("patch") for row in rows if "patch" in row] == [5, 5]
    assert rows[-1] == {
        "done": True, "cases": 2, "unavailable": 0, "ignored": 0, "patches": 1,
        "mutations": 2, "coverage": "complete"}
    assert [row["mutation"] for row in rows if "mutation" in row] == [2, 3]


def test_predicate_trap_reason_survives_public_translation(tmp_path):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    tracer = FakeTracer([
        (binradar_runtime.ReplayOutcome.UNAVAILABLE,
         binradar_runtime.ReplayReason.PREDICATE_TRAP, "executed"),
    ])
    server._tracer = tracer
    server._mutation_ids = [2]
    with server._lock:
        server.update_generation(state="ready", generation_stop="exhausted",
                                 remaining_plans=0)
    server.start()
    try:
        result = send(Path(server.path), {
            "op": "evaluate", "patches": [{"id": 1, "predicate": "1 / rax"}]})
    finally:
        server.close()
    assert result[0] == {
        "mutation": 2, "patch": 1, "source": "executed",
        "outcome": "unavailable", "reason": "predicate-trap", "capture": None}
    assert result[1] == {
        "done": True, "cases": 1, "unavailable": 1, "ignored": 0,
        "patches": 1, "mutations": 1, "coverage": "partial"}


@pytest.mark.parametrize("all_ignored", [False, True])
def test_ignored_cases_are_separate_partial_coverage_without_captures(tmp_path, all_ignored):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    outcomes = [
        (binradar_runtime.ReplayOutcome.IGNORED,
         binradar_runtime.ReplayReason.UNSUPPORTED_EXTERNAL_STATE, "executed"),
        (binradar_runtime.ReplayOutcome.IGNORED,
         binradar_runtime.ReplayReason.TIMEOUT, "executed"),
    ]
    if not all_ignored:
        outcomes.append((binradar_runtime.ReplayOutcome.UNAVAILABLE,
                         binradar_runtime.ReplayReason.INCOMPLETE_OBSERVATION,
                         "executed"))
        outcomes.append((binradar_runtime.ReplayOutcome.NORMAL,
                         binradar_runtime.ReplayReason.NONE, "executed"))
    tracer = FakeTracer(outcomes)
    server._tracer = tracer
    server._mutation_ids = list(range(2, 2 + len(outcomes)))
    with server._lock:
        server.update_generation(state="ready", generation_stop="exhausted",
                                 remaining_plans=0)
    server.start()
    try:
        result = send(Path(server.path), {
            "op": "evaluate", "patches": [{"id": 1, "predicate": "1"}]})
        assert send(Path(server.path), {"op": "status"})[0]["state"] == "ready"
    finally:
        server.close()
    terminal = result[-1]
    assert terminal == {
        "done": True, "cases": len(outcomes), "ignored": 2,
        "unavailable": 0 if all_ignored else 1, "patches": 1,
        "mutations": len(outcomes), "coverage": "partial"}
    assert [row["reason"] for row in result[:2]] == [
        "unsupported-external-state", "timeout"]
    assert all(row["outcome"] == "ignored" and row["capture"] is None
               and row["source"] == "executed" for row in result[:2])
    assert len(tracer.requests) == len(outcomes)


def test_non_ready_state_refuses_evaluation_without_running_a_case(tmp_path):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    tracer = FakeTracer([])
    server._tracer = tracer
    server.start()
    try:
        with server._lock:
            server.update_generation(state="generating")
        rows = send(Path(server.path), {
            "op": "evaluate", "patches": [{"id": 1, "predicate": "rax"}]})
    finally:
        server.close()
    assert "state generating cannot evaluate" in rows[0]["error"]
    assert tracer.requests == []


def test_zero_retained_mutations_is_explicit_zero_coverage(tmp_path):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    server._tracer = FakeTracer([])
    server._mutation_ids = []
    with server._lock:
        server.update_generation(state="ready", generation_stop="failure-limit",
                                 remaining_plans=3)
    server.start()
    try:
        rows = send(Path(server.path), {
            "op": "evaluate", "patches": [{"id": 1, "predicate": "rax"}]})
    finally:
        server.close()
    assert "no retained mutations" in rows[0]["error"]
    assert not any("done" in row for row in rows)


def test_malformed_batch_does_not_contaminate_the_next_request(tmp_path):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    tracer = FakeTracer([
        (binradar_runtime.ReplayOutcome.NORMAL, binradar_runtime.ReplayReason.NONE, "executed")])
    server._tracer = tracer
    server._mutation_ids = [2]
    with server._lock:
        server.update_generation(state="ready", generation_stop="exhausted",
                                 remaining_plans=0)
    server.start()
    try:
        bad = send(Path(server.path), {
            "op": "evaluate",
            "patches": [{"id": 1, "predicate": "rax >>>"}]})
        good = send(Path(server.path), {
            "op": "evaluate", "patches": [{"id": 1, "predicate": "1 == 1"}]})
    finally:
        server.close()
    assert "error" in bad[0]
    assert good[-1]["coverage"] == "complete"


def test_busy_evaluation_is_refused_instead_of_queued(tmp_path):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    tracer = FakeTracer([])
    server._tracer = tracer
    server._mutation_ids = [2]
    with server._lock:
        server.update_generation(state="evaluating")
    server.start()
    try:
        rows = send(Path(server.path), {
            "op": "evaluate", "patches": [{"id": 1, "predicate": "rax"}]})
    finally:
        server.close()
    assert rows[0]["error"] == "busy"


def test_shutdown_is_acknowledged_and_sets_the_service_flag(tmp_path):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    server.start()
    try:
        rows = send(Path(server.path), {"op": "shutdown"})
        assert server.shutdown_requested.is_set()
    finally:
        server.close()
    assert rows == [{"accepted": True}]


def test_existing_socket_endpoint_is_never_replaced(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    socket_path = run_dir / binradar_replay.SOCKET_NAME
    placeholder = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    placeholder.bind(str(socket_path))
    try:
        server = binradar_replay.ReplayServer(str(run_dir), "generic-erm", 0)
        with pytest.raises(RuntimeError, match="already exists"):
            server.start()
    finally:
        placeholder.close()


@pytest.mark.parametrize("directory", ["short", "x" * 120, "é" * 80])
def test_public_endpoint_uses_private_short_socket_and_cleans_up(
        tmp_path, monkeypatch, directory):
    # A long TMPDIR must not affect the actual socket address.
    monkeypatch.setenv("TMPDIR", str(tmp_path / ("t" * 120)))
    run_dir = tmp_path / directory
    server = binradar_replay.ReplayServer(str(run_dir), "generic-erm", 0)
    public = Path(server.path)
    server.start()
    actual = public.resolve(strict=True)
    private_dir = actual.parent
    try:
        assert public.is_symlink()
        assert actual.name == "replay.sock"
        assert private_dir.parent == Path("/tmp")
        assert private_dir.name.startswith("binradar-replay-")
        assert len(os.fsencode(actual)) <= 107
        assert stat.S_IMODE(private_dir.stat().st_mode) == 0o700
        assert stat.S_ISSOCK(actual.stat().st_mode)
        assert stat.S_IMODE(actual.stat().st_mode) == 0o600
        assert send(public, {"op": "status"})[0]["state"] == "starting"
    finally:
        server.close()
        server.close()
    assert not os.path.lexists(public)
    assert not actual.exists()
    assert not private_dir.exists()
    assert run_dir.is_dir()


@pytest.mark.parametrize("kind", ["file", "directory", "dangling", "live"])
def test_preexisting_public_entries_are_preserved(tmp_path, kind):
    public = tmp_path / "replay.sock"
    target = tmp_path / "target"
    if kind == "file":
        public.write_text("not a socket")
    elif kind == "directory":
        public.mkdir()
    else:
        if kind == "live":
            target.write_text("existing target")
        public.symlink_to(target)
    identity = public.lstat()
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    with pytest.raises(RuntimeError, match="already exists"):
        server.start()
    server.close()
    assert public.lstat().st_ino == identity.st_ino
    assert public.lstat().st_dev == identity.st_dev


@pytest.mark.parametrize("failure", [
    "socket", "bind", "chmod", "listen", "symlink", "publish", "thread",
    "thread-started",
])
def test_startup_failure_rolls_back_all_owned_resources(
        tmp_path, monkeypatch, failure):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    sockets = []
    original_socket = socket.socket

    def fail(*args, **kwargs):
        raise OSError("injected startup failure")

    class FailingSocket(original_socket):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            sockets.append(self)

        def bind(self, address):
            assert not os.path.lexists(server.path)
            if failure == "bind":
                fail()
            return super().bind(address)

        def listen(self, backlog):
            assert not os.path.lexists(server.path)
            if failure == "listen":
                fail()
            return super().listen(backlog)

    monkeypatch.setattr(socket, "socket", fail if failure == "socket" else FailingSocket)
    if failure == "chmod":
        monkeypatch.setattr(os, "chmod", fail)
    elif failure == "symlink":
        monkeypatch.setattr(os, "symlink", fail)
    elif failure == "publish":
        monkeypatch.setattr(os, "link", fail)
    elif failure in ("thread", "thread-started"):
        original_start = threading.Thread.start

        def fail_start(thread):
            if thread.name != "replay-listener":
                return original_start(thread)
            if failure == "thread-started":
                original_start(thread)
            public = Path(server.path)
            assert public.is_symlink()
            # Publication is not visible until the kernel listener is ready.
            client = original_socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                client.settimeout(1)
                client.connect(str(public.resolve(strict=True)))
            finally:
                client.close()
            fail()
        monkeypatch.setattr(threading.Thread, "start", fail_start)
    with pytest.raises(OSError, match="injected startup failure"):
        server.start()
    server.close()
    assert not os.path.lexists(server.path)
    assert not Path(server._private_dir).exists()
    assert all(listener.fileno() == -1 for listener in sockets)
    assert list(tmp_path.glob(".replay-*")) == []


def test_failed_owner_drain_releases_endpoint_for_restart(tmp_path, monkeypatch):
    server = binradar_replay.ReplayServer(str(tmp_path), 'generic-erm')
    server.start()
    endpoint = Path(server.path).resolve(strict=True)

    def fail_drain():
        raise RuntimeError('Resident execution owner failed to drain')

    monkeypatch.setattr(server, '_join_owner', fail_drain)
    with pytest.raises(RuntimeError, match='failed to drain'):
        server.close()
    assert not os.path.lexists(server.path)
    assert not endpoint.exists() and not endpoint.parent.exists()
    replacement = binradar_replay.ReplayServer(str(tmp_path), 'generic-erm')
    replacement.start()
    try:
        assert send(Path(replacement.path), {'op': 'status'})[0]['state'] == 'starting'
    finally:
        replacement.close()


def test_competing_publication_is_not_overwritten_and_private_socket_is_removed(
        tmp_path, monkeypatch):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    public = Path(server.path)
    original_link = os.link

    def race_publication(source, destination, **kwargs):
        public.symlink_to(tmp_path / "competitor")
        return original_link(source, destination, **kwargs)

    monkeypatch.setattr(os, "link", race_publication)
    with pytest.raises(RuntimeError, match="already exists"):
        server.start()
    server.close()
    assert public.is_symlink()
    assert public.readlink() == tmp_path / "competitor"
    assert not Path(server._private_dir).exists()


def test_old_server_close_preserves_replacement_server_endpoint(tmp_path):
    old = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    new = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    old.start()
    old_actual = Path(old.path).resolve(strict=True)
    Path(old.path).unlink()
    try:
        new.start()
        new_actual = Path(new.path).resolve(strict=True)
        old.close()
        old.close()
        assert not old_actual.parent.exists()
        assert Path(new.path).resolve(strict=True) == new_actual
        assert send(Path(new.path), {"op": "status"})[0]["state"] == "starting"
    finally:
        old.close()
        new.close()
    assert not new_actual.parent.exists()


@pytest.mark.parametrize("replacement", ["symlink", "file"])
def test_public_inode_reuse_does_not_transfer_endpoint_ownership(tmp_path, replacement):
    old = binradar_replay.ReplayServer(str(tmp_path / "old"), "generic-erm", 0)
    peer = binradar_replay.ReplayServer(str(tmp_path / "peer"), "generic-erm", 0)
    old.start()
    peer.start()
    public = Path(old.path)
    target = Path(peer.path).resolve(strict=True)
    try:
        # Unlink/recreate can reuse the inode; unlike rename, this must not
        # make the old server own a link to a different private socket.
        public.unlink()
        if replacement == "symlink":
            public.symlink_to(target)
        else:
            public.write_text("new owner")
        old.close()
        if replacement == "symlink":
            assert public.resolve(strict=True) == target
            assert send(public, {"op": "status"})[0]["state"] == "starting"
        else:
            assert public.read_text() == "new owner"
    finally:
        old.close()
        peer.close()


@pytest.mark.parametrize("kind", ["file", "directory", "symlink"])
def test_private_socket_replacement_is_not_deleted(tmp_path, kind):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    server.start()
    actual = Path(server.path).resolve(strict=True)
    # Rename instead of unlinking, retaining the old inode to avoid reuse.
    retired = actual.with_name("retired.sock")
    actual.rename(retired)
    if kind == "file":
        actual.write_text("replacement")
    elif kind == "directory":
        actual.mkdir()
    else:
        actual.symlink_to(tmp_path / "unrelated")
    try:
        server.close()
        server.close()
        assert os.path.lexists(actual)
        assert retired.exists()
        assert not os.path.lexists(server.path)
    finally:
        if actual.is_dir():
            actual.rmdir()
        else:
            actual.unlink()
        retired.unlink()
        actual.parent.rmdir()


def _cli_replay_executor(tmp_path):
    from types import SimpleNamespace

    from binradar import cli

    artifact = tmp_path / "cached.elf"
    header = bytearray(20)
    header[:6] = b"\x7fELF\x02\x01"
    header[16:18] = (2).to_bytes(2, "little")
    artifact.write_bytes(header)
    executor = cli.BinRadarExecutor.__new__(cli.BinRadarExecutor)
    executor.replay_server = True
    executor.run_dir = str(tmp_path / "run")
    executor.config = {"BINRADAR_PATCH_KIND": "generic-erm"}
    executor.artifacts = SimpleNamespace(
        select_tracer=lambda *args, **kwargs: SimpleNamespace(path=artifact))
    executor.timeout = 5
    return executor


@pytest.mark.parametrize('failure', ['baseline-unavailable', 'resource-failure', 'startup'])
def test_cli_cleanup_does_not_acknowledge_failed_generation(tmp_path, failure):
    executor = _cli_replay_executor(tmp_path)

    def generate(session):
        if failure == 'baseline-unavailable':
            return FakeTracer([]), failure
        raise RuntimeError(failure)

    executor._run_binradar_generation = generate
    with pytest.raises(RuntimeError, match='usable baseline' if failure == 'baseline-unavailable' else failure):
        with executor._replay_listener():
            executor.run_binradar()
    assert not os.path.lexists(Path(executor.run_dir) / 'replay.sock')


def test_cli_explicit_shutdown_can_interrupt_startup(tmp_path):
    executor = _cli_replay_executor(tmp_path)
    with executor._replay_listener() as service:
        assert send(Path(service.path), {'op': 'shutdown'}) == [{'accepted': True}]
        assert service.shutdown_requested.wait(2)
        executor._check_replay_shutdown()
        pytest.fail('requested shutdown must interrupt startup')
    assert not os.path.lexists(service.path)


def test_cli_watchdog_start_failure_releases_published_listener(tmp_path, monkeypatch):
    executor = _cli_replay_executor(tmp_path)
    started = []
    original_start = threading.Thread.start

    def start(thread):
        if thread.name != "replay-shutdown":
            return original_start(thread)
        service = executor._replay_service
        actual = Path(service.path).resolve(strict=True)
        assert send(Path(service.path), {"op": "status"})[0]["state"] == "starting"
        started.append((service, actual, service._socket))
        raise RuntimeError("watchdog failed to start")

    monkeypatch.setattr(threading.Thread, "start", start)
    with pytest.raises(RuntimeError, match="watchdog failed to start"):
        with executor._replay_listener():
            pytest.fail("failed watchdog startup must not enter the session")
    assert executor._replay_service is None
    assert len(started) == 1
    service, actual, listener = started[0]
    assert listener.fileno() == -1
    assert not os.path.lexists(service.path)
    assert not actual.parent.exists()


def test_unsupported_generation_family_is_rejected():
    with pytest.raises(ValueError, match="does not support generation family"):
        binradar_replay.parse_family("CWE805-direct")


def _ready_server(tmp_path, tracer, mutations=(2,)):
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm", 0)
    server.attach_tracer(tracer)
    server._mutation_ids = list(mutations)
    server.update_generation(state="ready", generation_stop="exhausted",
                             remaining_plans=0)
    server.start()
    return server


def _normal_cases(count):
    return [(binradar_runtime.ReplayOutcome.NORMAL,
             binradar_runtime.ReplayReason.NONE, "executed")] * count


@pytest.mark.parametrize('worker', ['replay-execution', 'replay-disconnect'])
@pytest.mark.parametrize('started', [False, True])
def test_evaluation_worker_start_failure_does_not_leak_admission(tmp_path, monkeypatch, worker, started):
    tracer = FakeTracer(_normal_cases(1))
    server = _ready_server(tmp_path, tracer)
    original = threading.Thread.start

    def fail(thread):
        if thread.name != worker:
            return original(thread)
        if started:
            original(thread)
        raise RuntimeError('injected worker start failure')

    try:
        with monkeypatch.context() as patch:
            patch.setattr(threading.Thread, 'start', fail)
            assert send(Path(server.path), _evaluation_request()) == []
        assert server._evaluation_idle.is_set() and not tracer.requests
        assert send(Path(server.path), _evaluation_request())[-1]['cases'] == 1
        assert len(tracer.requests) == 1 and not tracer.cancelled
    finally:
        server.close()


@pytest.mark.parametrize('failure', [BrokenPipeError, RuntimeError])
def test_failed_send_and_closed_cancel_pipe_still_drain_current_case(tmp_path, monkeypatch, failure):
    server, tracer = _generating_server(tmp_path)
    entered, cancelled = threading.Event(), threading.Event()

    def second_case():
        if len(tracer.requests) == 1:
            entered.set()
            assert cancelled.wait(5)

    def failed_send(connection, payload):
        assert entered.wait(5)
        raise BrokenPipeError('client gone')

    def failed_cancel():
        cancelled.set()
        raise failure('cancel channel closed')

    tracer.on_case = second_case
    try:
        with monkeypatch.context() as patch:
            patch.setattr(server, '_send', failed_send)
            patch.setattr(tracer, 'cancel_replay_child', failed_cancel)
            conn, peer = socket.socketpair()
            with conn, peer:
                server._evaluate(conn, [binradar_replay.Patch(i, 'rax') for i in (1, 2, 3)])
        assert cancelled.is_set() and server._evaluation_idle.is_set()
        assert len(tracer.requests) == 2
        assert send(Path(server.path), _evaluation_request())[-1]['cases'] == 1
    finally:
        cancelled.set()
        server.close()


def test_mutation_filter_requests_only_retained_intersection(tmp_path):
    tracer = FakeTracer(_normal_cases(1))
    server = _ready_server(tmp_path, tracer, (2, 4))
    try:
        path = Path(server.path)
        assert send(path, {"op": "status"})[0]["mutation_ids"] == [2, 4]
        request = {"op": "evaluate", "patches": [{"id": 1, "predicate": "rax"}]}
        for invalid in ([True], [4, 4], [0], [], None):
            assert "mutation_ids" in send(path, {**request, "mutation_ids": invalid})[0]["error"]
        rows = send(path, {**request, "mutation_ids": [3, 4]})
        assert rows[0]["mutation"] == 4
        assert rows[-1]["mutations"] == rows[-1]["cases"] == 1
        assert "zero coverage" in send(path, {**request, "mutation_ids": [3]})[0]["error"]
        assert [item[0] for item in tracer.requests] == [4]
    finally:
        server.close()


def test_concurrent_admission_is_busy_while_first_batch_is_lowering(tmp_path, monkeypatch):
    tracer = FakeTracer(_normal_cases(2))
    server = _ready_server(tmp_path, tracer)
    entered, release = threading.Event(), threading.Event()
    lower = binradar_replay.lower_predicate

    def blocking_lower(family, predicate):
        if predicate == "rax":
            entered.set()
            assert release.wait(5)
        return lower(family, predicate)

    monkeypatch.setattr(binradar_replay, "lower_predicate", blocking_lower)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(send, Path(server.path), {
                "op": "evaluate", "patches": [{"id": 1, "predicate": "rax"}]})
            try:
                assert entered.wait(5)
                second = send(Path(server.path), {
                    "op": "evaluate", "patches": [{"id": 2, "predicate": "rbx"}]})
                assert second == [{"error": "busy"}]
                assert tracer.requests == []
            finally:
                release.set()
            assert first.result(timeout=5)[-1]["coverage"] == "complete"
    finally:
        release.set()
        server.close()


def test_native_rejection_of_last_patch_executes_none_and_preserves_session(
        tmp_path, monkeypatch):
    rejected = binradar_replay.lower_predicate("generic-erm", "rax")

    class LimitedTracer(FakeTracer):
        def validate_replay_descriptor(self, descriptor, timeout):
            return descriptor != rejected

    tracer = LimitedTracer(_normal_cases(1))
    server = _ready_server(tmp_path, tracer)
    terminal_sent, release = threading.Event(), threading.Event()
    original_send = server._send

    def hold_terminal_connection(connection, payload):
        original_send(connection, payload)
        if "error" in payload:
            terminal_sent.set()
            assert release.wait(5)

    monkeypatch.setattr(server, "_send", hold_terminal_connection)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            rejected_rows = pool.submit(send, Path(server.path), {
                "op": "evaluate", "patches": [
                    {"id": 1, "predicate": "1 == 1"},
                    {"id": 2, "predicate": "rax"}]})
            try:
                assert terminal_sent.wait(5)
                assert tracer.requests == []
                # A terminal row already reached the client.  The first worker
                # need not close its socket before admitting the next request.
                rows = send(Path(server.path), {
                    "op": "evaluate", "patches": [
                        {"id": 1, "predicate": "1 == 1"}]})
                assert rows[-1]["coverage"] == "complete"
            finally:
                release.set()
            assert "error" in rejected_rows.result(timeout=5)[0]
    finally:
        release.set()
        server.close()


def test_uncertain_case_timeout_is_fatal_not_a_later_mutation_result(tmp_path):
    class BrokenTracer(FakeTracer):
        def request_replay_case(self, mutation, descriptor, timeout, *, cancel_event=None):
            self.requests.append((mutation, descriptor))
            raise TimeoutError("incomplete native response")

    tracer = BrokenTracer([])
    server = _ready_server(tmp_path, tracer, (2, 3))
    try:
        rows = send(Path(server.path), {
            "op": "evaluate", "patches": [{"id": 1, "predicate": "rax"}]})
        assert not any(row.get("done") for row in rows)
        assert [mutation for mutation, _ in tracer.requests] == [2]
        with pytest.raises(RuntimeError, match="incomplete native response"):
            server.serve(tracer, (2, 3), "exhausted", 0)
        assert server._status()["state"] == "stopping"
    finally:
        server.close()


def test_idle_parent_loss_raises_instead_of_completing_service(tmp_path):
    tracer = FakeTracer([])
    tracer.process = type("Exited", (), {"poll": staticmethod(lambda: 1)})()
    server = _ready_server(tmp_path, tracer)
    try:
        with pytest.raises(RuntimeError, match="parent exited"):
            server.serve(tracer, (2,), "exhausted", 0)
        assert server.shutdown_requested.is_set()
        assert server._status()["state"] == "stopping"
    finally:
        server.close()


class BlockingTracer(FakeTracer):
    def __init__(self):
        super().__init__(_normal_cases(1))
        self.entered = threading.Event()
        self.cancel_seen = threading.Event()
        self.reply_ready = threading.Event()

    def request_replay_case(self, mutation, descriptor, timeout, *, cancel_event=None):
        if not self.entered.is_set():
            self.requests.append((mutation, descriptor))
            self.entered.set()
            assert self.reply_ready.wait(5)
            return binradar_runtime.ReplayCaseResult(
                mutation, "executed", binradar_runtime.ReplayOutcome.UNAVAILABLE,
                binradar_runtime.ReplayReason.CANCELLED, None)
        return super().request_replay_case(
            mutation, descriptor, timeout, cancel_event=cancel_event)

    def cancel_replay_child(self):
        self.cancel_seen.set()


def test_busy_shutdown_waits_for_case_owner_before_native_shutdown(tmp_path):
    tracer = BlockingTracer()
    server = _ready_server(tmp_path, tracer)

    def serve_owned():
        server.serve(tracer, (2,), "exhausted", 0)
        tracer.shutdown_replay(timeout=1)

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            serving = pool.submit(serve_owned)
            evaluating = pool.submit(send, Path(server.path), {
                "op": "evaluate", "patches": [{"id": 1, "predicate": "rax"}]})
            try:
                assert tracer.entered.wait(5)
                assert send(Path(server.path), {"op": "shutdown"}) == [{"accepted": True}]
                assert tracer.cancel_seen.wait(5)
                assert not serving.done()
                assert not tracer.shut_down
            finally:
                tracer.reply_ready.set()
            serving.result(timeout=5)
            assert tracer.shut_down
            assert not any(row.get("done") for row in evaluating.result(timeout=5))
    finally:
        tracer.reply_ready.set()
        server.close()


def test_disconnect_retires_cancel_owner_before_next_batch(tmp_path):
    tracer = BlockingTracer()
    server = _ready_server(tmp_path, tracer)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.connect(str(Path(server.path).resolve(strict=True)))
        client.sendall(request_bytes({
            "op": "evaluate", "patches": [{"id": 1, "predicate": "rax"}]}))
        assert tracer.entered.wait(5)
        client.close()
        assert tracer.cancel_seen.wait(5)
        tracer.reply_ready.set()
        assert server._evaluation_idle.wait(5)
        rows = send(Path(server.path), {
            "op": "evaluate", "patches": [{"id": 2, "predicate": "rbx"}]})
        assert rows[0]["outcome"] == "normal"
        assert rows[-1]["coverage"] == "complete"
    finally:
        client.close()
        tracer.reply_ready.set()
        server.close()


class GeneratingTracer(FakeTracer):
    """Benign event-driven peer that detects overlapping native operations."""

    def __init__(self):
        super().__init__(_normal_cases(512))
        self.attempt = 0
        self.retained = []
        self.operations = []
        self.native_threads = set()
        self.native_active = False
        self.guard = threading.Lock()
        self.on_generate = None
        self.on_validate = None
        self.on_case = None
        self.cancel_seen = threading.Event()

    def enter(self, operation):
        with self.guard:
            assert not self.native_active, "overlapping native operations"
            self.native_active = True
            self.native_threads.add(threading.get_ident())
            self.operations.append(operation)

    def leave(self):
        with self.guard:
            self.native_active = False

    def run(self):
        self.enter("generate")
        try:
            if self.on_generate is not None:
                self.on_generate(self.attempt + 1)
            self.attempt += 1
            self.retained.append(self.attempt + 1)
            return binradar_runtime.RunSummary(
                elapsed_ms=0, success=True, attempt=self.attempt,
                representative_runs=1, remaining_plans=1000 - self.attempt,
                attempt_result=binradar_runtime.AttemptResult.COMPLETED,
                stop_reason=binradar_runtime.StopReason.CONTINUE,
                retained_mutations=len(self.retained))
        finally:
            self.leave()

    def retained_inventory(self, after_revision=0, timeout=10.0):
        self.enter(("inventory", after_revision))
        try:
            return len(self.retained), self.retained[after_revision:]
        finally:
            self.leave()

    def finish_generation(self):
        self.enter("finish")
        try:
            return {"mutation_ids": self.retained.copy(),
                    "retained_mutations": len(self.retained),
                    "remaining_plans": 1000 - self.attempt}
        finally:
            self.leave()

    def validate_replay_descriptor(self, descriptor, timeout):
        self.enter("validate")
        try:
            if self.on_validate is not None:
                self.on_validate()
            return True
        finally:
            self.leave()

    def request_replay_case(self, mutation, descriptor, timeout, *, cancel_event=None):
        self.enter("case")
        try:
            if self.on_case is not None:
                self.on_case()
            return super().request_replay_case(
                mutation, descriptor, timeout, cancel_event=cancel_event)
        finally:
            self.leave()

    def cancel_replay_child(self):
        super().cancel_replay_child()
        self.cancel_seen.set()


def _generating_server(tmp_path):
    tracer = GeneratingTracer()
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm")
    server.start()
    server.run_generation_attempt(tracer)
    return server, tracer


def _evaluation_request(**fields):
    return {"op": "evaluate", "patches": [{"id": 1, "predicate": "rax"}], **fields}


def _wait_queued_generation(server):
    with server._condition:
        assert server._condition.wait_for(lambda: bool(server._generation_calls), timeout=5)


def test_generation_inventory_publishes_first_then_deltas_and_forced_finish(tmp_path):
    server, tracer = _generating_server(tmp_path)
    try:
        first = server._status()
        assert first["state"] == "generating"
        assert first["replay_available"] is True
        assert first["mutation_ids"] == [2]
        for _ in range(31):
            server.run_generation_attempt(tracer)
        assert server._status()["inventory_revision"] == 1
        assert server._status()["generation_retained_mutations"] == 32
        server.run_generation_attempt(tracer)
        assert server._status()["inventory_revision"] == 33
        server.run_generation_attempt(tracer)
        info = server.finish_generation(tracer)
        assert server._status()["mutation_ids"] == info["mutation_ids"] == list(range(2, 36))
        assert first["mutation_ids"] == [2]
        assert [op for op in tracer.operations if isinstance(op, tuple)] == [
            ("inventory", 0), ("inventory", 1)]
        assert tracer.operations[-1] == "finish"
        assert tracer.attempt == 34
        assert len(tracer.native_threads) == 1
    finally:
        server.close()


def test_finish_cannot_replace_live_prefix(tmp_path):
    server, tracer = _generating_server(tmp_path)
    try:
        server.run_generation_attempt(tracer)
        tracer.retained[0] = 1
        with pytest.raises(RuntimeError, match='FINISH inventory'):
            server.finish_generation(tracer)
        assert server.shutdown_requested.wait(2)
        assert server._status()['mutation_ids'] == [2]
        assert not server._status()['replay_available']
    finally:
        server.close()


def test_pending_inventory_delta_publishes_on_time_without_another_attempt(tmp_path):
    server, tracer = _generating_server(tmp_path)
    try:
        server.run_generation_attempt(tracer)
        assert server._status()["inventory_revision"] == 1
        with server._condition:
            server._inventory_published_at -= 61.0
            server._condition.notify_all()
            assert server._condition.wait_for(
                lambda: server._status()["inventory_revision"] == 2, timeout=5)
        assert server._status()["mutation_ids"] == [2, 3]
        assert tracer.attempt == 2
        assert [op for op in tracer.operations if isinstance(op, tuple)] == [
            ("inventory", 0), ("inventory", 1)]
    finally:
        server.close()


@pytest.mark.parametrize("revision", [True, -1, 2 ** 32, None, "1"])
def test_invalid_inventory_revision_is_rejected_before_native_work(revision):
    with pytest.raises(binradar_replay.ReplayProtocolError, match="inventory_revision"):
        binradar_replay.parse_request(request_bytes(
            _evaluation_request(inventory_revision=revision)).rstrip(b"\n"))


@pytest.mark.parametrize("pinned", [False, True])
def test_admitted_population_never_expands_when_inventory_appends(tmp_path, monkeypatch, pinned):
    server, tracer = _generating_server(tmp_path)
    entered, release = threading.Event(), threading.Event()
    lower = binradar_replay.lower_predicate

    def hold_lower(family, predicate):
        entered.set()
        assert release.wait(5)
        return lower(family, predicate)

    monkeypatch.setattr(binradar_replay, "lower_predicate", hold_lower)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            evaluation = pool.submit(send, Path(server.path), _evaluation_request(
                **({"inventory_revision": 1, "mutation_ids": [2]} if pinned else {})))
            try:
                assert entered.wait(5)
                for _ in range(32):
                    server.run_generation_attempt(tracer)
                assert server._status()["inventory_revision"] == 33
            finally:
                release.set()
            rows = evaluation.result(timeout=5)
        assert [row["mutation"] for row in rows if "mutation" in row] == [2]
        assert rows[-1]["cases"] == 1
        if pinned:
            assert rows[-1]["inventory_revision"] == 1
        before = len(tracer.operations)
        rejected = send(Path(server.path), _evaluation_request(
            inventory_revision=1, mutation_ids=[3]))
        assert "outside inventory_revision" in rejected[0]["error"]
        assert len(tracer.operations) == before
        old = send(Path(server.path), _evaluation_request(inventory_revision=1))
        assert old[-1]["inventory_revision"] == old[-1]["cases"] == 1
        assert tracer.attempt == 33  # Replay never consumes the generation cursor.
    finally:
        release.set()
        server.close()


def test_last_case_terminal_does_not_wait_for_next_generation(tmp_path):
    server, tracer = _generating_server(tmp_path)
    case, release_case = threading.Event(), threading.Event()
    generating, release_generation = threading.Event(), threading.Event()

    def hold_case():
        case.set()
        assert release_case.wait(5)

    def hold_generation(attempt):
        generating.set()
        assert release_generation.wait(5)

    tracer.on_case = hold_case
    tracer.on_generate = hold_generation
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            evaluation = pool.submit(send, Path(server.path), _evaluation_request(inventory_revision=1))
            try:
                assert case.wait(2)
                generation = pool.submit(server.run_generation_attempt, tracer)
                _wait_queued_generation(server)
                release_case.set()
                assert generating.wait(2)
                rows = evaluation.result(timeout=2)
                assert rows[0]['mutation'] == 2 and rows[-1]['done']
                assert rows[-1]['cases'] == rows[-1]['inventory_revision'] == 1
                assert not generation.done()
            finally:
                release_case.set()
                release_generation.set()
            assert generation.result(timeout=2).attempt == 2
    finally:
        server.close()


@pytest.mark.parametrize('terminal', [False, True])
def test_generation_admission_closes_at_finish_or_terminal_summary(tmp_path, terminal):
    from dataclasses import replace
    server, tracer = _generating_server(tmp_path)
    entered, release = threading.Event(), threading.Event()
    run = tracer.run

    def blocked():
        entered.set()
        assert release.wait(5)
        result = run()
        return (replace(result, remaining_plans=0, stop_reason=binradar_runtime.StopReason.EXHAUSTED)
                if terminal else result)

    tracer.run = blocked
    try:
        with ThreadPoolExecutor(max_workers=3) as pool:
            first = pool.submit(server.run_generation_attempt, tracer)
            try:
                assert entered.wait(2)
                if terminal:
                    pending = pool.submit(server.run_generation_attempt, tracer)
                    _wait_queued_generation(server)
                else:
                    finish = pool.submit(server.finish_generation, tracer)
                    _wait_queued_generation(server)
                    with pytest.raises(binradar_replay.GenerationAdmissionClosed):
                        server.run_generation_attempt(tracer)
            finally:
                release.set()
            assert first.result(timeout=2).attempt == 2
            if terminal:
                with pytest.raises(binradar_replay.GenerationAdmissionClosed):
                    pending.result(timeout=2)
                finish = pool.submit(server.finish_generation, tracer)
            assert finish.result(timeout=2)['mutation_ids'] == [2, 3]
        with pytest.raises(binradar_replay.GenerationAdmissionClosed):
            server.run_generation_attempt(tracer)
        with pytest.raises(RuntimeError, match='FINISH'):
            server.finish_generation(tracer)
        assert tracer.operations.count('generate') == 2
        assert tracer.operations.count('finish') == 1
        assert send(Path(server.path), _evaluation_request())[-1]['cases'] == 2
    finally:
        server.close()


@pytest.mark.parametrize('operation', ['generate', 'finish'])
def test_socket_shutdown_bounds_stalled_generation_caller(tmp_path, operation):
    server, tracer = _generating_server(tmp_path)
    server.control_timeout = .2
    entered, killed = threading.Event(), threading.Event()

    def stall():
        entered.set()
        assert killed.wait(5)
        raise EOFError('parent was reaped')

    def reap(*, grace):
        assert grace == 0
        killed.set()

    tracer._cleanup_process_group = reap
    if operation == 'generate':
        tracer.run = stall
        call = server.run_generation_attempt
    else:
        tracer.finish_generation = stall
        call = server.finish_generation
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            waiting = pool.submit(call, tracer)
            try:
                assert entered.wait(2)
                assert send(Path(server.path), {'op': 'shutdown'}) == [{'accepted': True}]
                with pytest.raises(RuntimeError, match='shutdown boundary'):
                    waiting.result(timeout=2)
                assert killed.is_set() and not server._owner.is_alive()
                assert not tracer.shut_down
            finally:
                killed.set()
    finally:
        server.close()


@pytest.mark.parametrize('limit,expected', [('elapsed', 3), ('commands', 4)])
def test_replay_and_queued_generation_each_receive_bounded_turns(tmp_path, monkeypatch, limit, expected):
    from types import SimpleNamespace
    clock = SimpleNamespace(now=0.)
    monkeypatch.setattr(binradar_replay, 'time', SimpleNamespace(monotonic=lambda: clock.now))
    server, tracer = _generating_server(tmp_path)
    if limit == 'commands':
        server.replay_slice_steps = 134  # 130 validations, then four cases.
    case_entered, case_release = threading.Event(), threading.Event()
    generation_entered, generation_release = threading.Event(), threading.Event()
    generation_case_counts = []

    def hold_first_case():
        if not case_entered.is_set():
            case_entered.set()
            assert case_release.wait(5)
        if limit == 'elapsed':
            clock.now += 10

    def hold_second_generation(attempt):
        if attempt == 2:
            generation_case_counts.append(len(tracer.requests))
            generation_entered.set()
            assert generation_release.wait(5)

    tracer.on_case = hold_first_case
    tracer.on_generate = hold_second_generation
    request = {"op": "evaluate", "patches": [
        {"id": i, "predicate": "rax"} for i in range(1, 131)]}
    try:
        with ThreadPoolExecutor(max_workers=3) as pool:
            evaluation = pool.submit(send, Path(server.path), request)
            assert case_entered.wait(5)
            generation = pool.submit(server.run_generation_attempt, tracer)
            try:
                _wait_queued_generation(server)
                case_release.set()
                assert generation_entered.wait(5)
                assert generation_case_counts == [expected]
                assert not evaluation.done()
                following = pool.submit(server.run_generation_attempt, tracer)
                _wait_queued_generation(server)
            finally:
                generation_release.set()
                case_release.set()
            assert generation.result(timeout=5).attempt == 2
            assert following.result(timeout=5).attempt == 3
            assert evaluation.result(timeout=5)[-1]["cases"] == 130
        assert len(tracer.native_threads) == 1
        assert tracer.attempt == 3
    finally:
        case_release.set()
        generation_release.set()
        server.close()


def test_fast_validations_and_cached_cases_do_not_yield_at_64_commands(tmp_path):
    server, tracer = _generating_server(tmp_path)
    server.replay_buffer_rows = 160  # Isolate turn accounting from slow socket writes.
    tracer.outcomes = [(binradar_runtime.ReplayOutcome.NORMAL,
                        binradar_runtime.ReplayReason.NONE, 'cache')] * 130
    validating, release = threading.Event(), threading.Event()
    completed = []

    def first_validation():
        if not validating.is_set():
            validating.set()
            assert release.wait(5)

    tracer.on_validate = first_validation
    tracer.on_generate = lambda attempt: completed.append(len(tracer.requests))
    request = {'op': 'evaluate', 'patches': [{'id': i, 'predicate': 'rax'} for i in range(1, 131)]}
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            evaluation = pool.submit(send, Path(server.path), request)
            try:
                assert validating.wait(5)
                generation = pool.submit(server.run_generation_attempt, tracer)
                _wait_queued_generation(server)
            finally:
                release.set()
            assert generation.result(timeout=5).attempt == 2
            rows = evaluation.result(timeout=5)
        assert completed == [130]
        assert rows[-1]['cases'] == 130 and all(row['source'] == 'cache' for row in rows[:-1])
    finally:
        release.set()
        server.close()


@pytest.mark.parametrize('by_time', [False, True])
def test_each_short_batch_returns_a_fresh_generation_turn(tmp_path, monkeypatch, by_time):
    from types import SimpleNamespace
    clock = SimpleNamespace(now=0.)
    monkeypatch.setattr(binradar_replay, 'time', SimpleNamespace(monotonic=lambda: clock.now))
    server = binradar_replay.ReplayServer(str(tmp_path), 'generic-erm')
    server.generation_slice_attempts = 16 if by_time else 3
    server.start()
    tracer = GeneratingTracer()
    clock.now = 1200.  # Startup before admission must not age the first turn.
    gates = {n: (threading.Event(), threading.Event()) for n in (2, 4, 7)}
    turns = []

    def generate(attempt):
        if attempt in gates:
            entered, release = gates[attempt]
            entered.set()
            assert release.wait(5)
        if by_time:
            clock.now += 4  # Three complete attempts cross ten seconds.

    tracer.on_generate = generate
    tracer.on_case = lambda: turns.append(tracer.attempt)
    try:
        server.run_generation_attempt(tracer)
        with ThreadPoolExecutor(max_workers=10) as pool:
            calls = [pool.submit(server.run_generation_attempt, tracer) for _ in range(9)]
            try:
                with server._condition:
                    assert server._condition.wait_for(lambda: len(server._generation_calls) == 8, timeout=5)
                for entered, release in gates.values():
                    assert entered.wait(5)
                    response = pool.submit(send, Path(server.path), _evaluation_request(inventory_revision=1))
                    with server._condition:
                        assert server._condition.wait_for(lambda: server._evaluation is not None
                            and server._evaluation.lowered is not None, timeout=5)
                    release.set()
                    assert response.result(timeout=5)[-1]['cases'] == 1
            finally:
                for _, release in gates.values():
                    release.set()
            assert sorted(call.result(timeout=5).attempt for call in calls) == list(range(2, 11))
        assert turns == [3, 6, 9]
    finally:
        server.close()


def test_continuous_budgeted_generation_yields_before_replay_starves(tmp_path):
    server, tracer = _generating_server(tmp_path)
    generation_entered, generation_release = threading.Event(), threading.Event()
    case_entered, case_release = threading.Event(), threading.Event()
    attempts_at_replay = []

    def hold_generation(attempt):
        if attempt == 2:
            generation_entered.set()
            assert generation_release.wait(5)

    def hold_case():
        attempts_at_replay.append(tracer.attempt)
        case_entered.set()
        assert case_release.wait(5)

    tracer.on_generate = hold_generation
    tracer.on_case = hold_case
    try:
        with ThreadPoolExecutor(max_workers=21) as pool:
            generations = [pool.submit(server.run_generation_attempt, tracer)]
            assert generation_entered.wait(5)
            generations.extend(pool.submit(server.run_generation_attempt, tracer)
                               for _ in range(18))
            with server._condition:
                assert server._condition.wait_for(
                    lambda: len(server._generation_calls) == 18, timeout=5)
            evaluation = pool.submit(send, Path(server.path), _evaluation_request())
            try:
                with server._condition:
                    assert server._condition.wait_for(
                        lambda: server._evaluation is not None
                        and server._evaluation.lowered is not None, timeout=5)
                generation_release.set()
                assert case_entered.wait(5)
                assert attempts_at_replay[0] <= 17
                assert any(not future.done() for future in generations)
            finally:
                generation_release.set()
                case_release.set()
            assert evaluation.result(timeout=5)[-1]["cases"] == 1
            attempts = [future.result(timeout=5).attempt for future in generations]
        assert sorted(attempts) == list(range(2, 21))
        assert tracer.attempt == 20
        assert len(tracer.native_threads) == 1
    finally:
        generation_release.set()
        case_release.set()
        server.close()


def test_client_send_backpressure_never_holds_generation_owner(tmp_path, monkeypatch):
    server, tracer = _generating_server(tmp_path)
    server.replay_buffer_rows = 3
    entered, release = threading.Event(), threading.Event()
    second, resume = threading.Event(), threading.Event()
    original_send = server._send

    def hold_second_case():
        if len(tracer.requests) == 1:
            assert entered.wait(5)
            second.set()
            assert resume.wait(5)

    tracer.on_case = hold_second_case

    def hold_case_send(connection, payload):
        if "mutation" in payload and not entered.is_set():
            entered.set()
            assert release.wait(5)
        original_send(connection, payload)

    monkeypatch.setattr(server, "_send", hold_case_send)
    request = {"op": "evaluate", "patches": [
        {"id": i, "predicate": "rax"} for i in range(1, 9)]}
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            evaluation = pool.submit(send, Path(server.path), request)
            try:
                assert second.wait(5)
                generation = pool.submit(server.run_generation_attempt, tracer)
                _wait_queued_generation(server)
                resume.set()
                assert generation.result(timeout=5).attempt == 2
                # One blocked write plus a full buffer, not one row per turn.
                assert len(tracer.requests) == 1 + server.replay_buffer_rows
                assert not evaluation.done()
            finally:
                resume.set()
                release.set()
            rows = evaluation.result(timeout=5)
            assert rows[-1]["cases"] == 8
            assert [row['patch'] for row in rows[:-1]] == list(range(1, 9))
    finally:
        release.set()
        server.close()


@pytest.mark.parametrize("phase", ["generation", "validation"])
def test_disconnect_cannot_cancel_generation_or_descriptor_validation(tmp_path, phase):
    server, tracer = _generating_server(tmp_path)
    entered, release = threading.Event(), threading.Event()

    def hold():
        entered.set()
        assert release.wait(5)

    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(str(Path(server.path).resolve(strict=True)))
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            if phase == "generation":
                tracer.on_generate = lambda attempt: hold()
                generation = pool.submit(server.run_generation_attempt, tracer)
                assert entered.wait(5)
                status = send(Path(server.path), {"op": "status"})[0]
                assert status["generation_attempt"] == 1
                assert status["mutation_ids"] == [2]
                assert status["state"] == "generating"
            else:
                tracer.on_validate = hold
            client.sendall(request_bytes(_evaluation_request()))
            with server._condition:
                assert server._condition.wait_for(
                    lambda: server._evaluation is not None
                    and server._evaluation.lowered is not None, timeout=5)
                batch = server._evaluation
            if phase == "validation":
                assert entered.wait(5)
                generation = pool.submit(server.run_generation_attempt, tracer)
                _wait_queued_generation(server)
            client.close()
            assert batch.cancelled.wait(5)
            assert tracer.cancelled == 0
            assert not generation.done()
            release.set()
            assert generation.result(timeout=5).attempt == 2
            assert server._evaluation_idle.wait(5)
        tracer.on_generate = tracer.on_validate = None
        assert send(Path(server.path), _evaluation_request())[-1]["cases"] == 1
        assert tracer.cancelled == 0
    finally:
        client.close()
        release.set()
        server.close()


@pytest.mark.parametrize("closure", ["deadline", "collection-stop"])
def test_closed_queued_generation_never_consumes_an_attempt(tmp_path, closure):
    server, tracer = _generating_server(tmp_path)
    entered, release, expired = threading.Event(), threading.Event(), threading.Event()
    tracer.deadline = type("Deadline", (), {"expired": staticmethod(expired.is_set)})()

    def hold_case():
        entered.set()
        assert release.wait(5)

    tracer.on_case = hold_case
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            evaluation = pool.submit(send, Path(server.path), _evaluation_request())
            try:
                assert entered.wait(5)
                generation = pool.submit(server.run_generation_attempt, tracer)
                _wait_queued_generation(server)
                if closure == "deadline":
                    expired.set()
                else:
                    server.generation_stop_requested.set()
            finally:
                release.set()
            assert evaluation.result(timeout=5)[-1]["cases"] == 1
            with pytest.raises(binradar_replay.GenerationAdmissionClosed):
                generation.result(timeout=5)
        assert tracer.attempt == 1
        assert not server.shutdown_requested.is_set()
        assert send(Path(server.path), _evaluation_request())[-1]["cases"] == 1
    finally:
        release.set()
        server.close()


def test_collection_stop_still_allows_initial_baseline_but_no_later_attempt(tmp_path):
    tracer = GeneratingTracer()
    server = binradar_replay.ReplayServer(str(tmp_path), "generic-erm")
    server.generation_stop_requested.set()
    try:
        assert server.run_generation_attempt(tracer).attempt == 1
        with pytest.raises(binradar_replay.GenerationAdmissionClosed, match="collection stopped"):
            server.run_generation_attempt(tracer)
        assert tracer.attempt == 1
        assert server.finish_generation(tracer)["mutation_ids"] == [2]
        assert not server.shutdown_requested.is_set()
    finally:
        server.close()


def test_shutdown_drains_generation_before_owner_and_native_cleanup(tmp_path):
    server, tracer = _generating_server(tmp_path)
    entered, release = threading.Event(), threading.Event()

    def hold_generation(attempt):
        entered.set()
        assert release.wait(5)

    tracer.on_generate = hold_generation
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            generation = pool.submit(server.run_generation_attempt, tracer)
            assert entered.wait(5)
            closing = pool.submit(server.shutdown_tracer, tracer)
            try:
                assert tracer.cancel_seen.wait(5)
                assert not closing.done()
                assert not tracer.shut_down
            finally:
                release.set()
            generation.result(timeout=5)
            closing.result(timeout=5)
            assert tracer.shut_down
            assert not server._owner.is_alive()
    finally:
        release.set()
        server.close()


def test_shutdown_before_generate_admission_does_not_poison_healthy_boundary(tmp_path):
    server, tracer = _generating_server(tmp_path)
    entered, release = threading.Event(), threading.Event()

    def cancelled_before_command(attempt):
        entered.set()
        assert release.wait(5)
        raise InterruptedError('Resident generation cancelled before admission')

    tracer.on_generate = cancelled_before_command
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            generation = pool.submit(server.run_generation_attempt, tracer)
            try:
                assert entered.wait(5)
                server.request_shutdown()
            finally:
                release.set()
            with pytest.raises(InterruptedError):
                generation.result(timeout=5)
        server.shutdown_tracer(tracer)
        assert server.progress.error is None
        assert tracer.attempt == 1 and tracer.shut_down
    finally:
        release.set()
        server.close()


def test_client_shutdown_interrupts_queued_generation_without_consuming_it(tmp_path):
    server, tracer = _generating_server(tmp_path)
    entered = threading.Event()

    def hold_case():
        entered.set()
        assert tracer.cancel_seen.wait(5)

    tracer.on_case = hold_case
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            evaluation = pool.submit(send, Path(server.path), _evaluation_request())
            assert entered.wait(5)
            generation = pool.submit(server.run_generation_attempt, tracer)
            _wait_queued_generation(server)
            assert send(Path(server.path), {'op': 'shutdown'}) == [{'accepted': True}]
            with pytest.raises(InterruptedError, match='stopping'):
                generation.result(timeout=5)
            assert not any(row.get('done') for row in evaluation.result(timeout=5))
        with pytest.raises(InterruptedError, match='stopping'):
            server.run_generation_attempt(tracer)
        assert server.progress.error is None and tracer.attempt == 1
    finally:
        server.close()


def test_parent_loss_stops_pending_replay_and_generation(tmp_path):
    server, tracer = _generating_server(tmp_path)
    entered, release = threading.Event(), threading.Event()

    def hold_case():
        entered.set()
        assert release.wait(5)

    tracer.on_case = hold_case
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            evaluation = pool.submit(send, Path(server.path), _evaluation_request())
            try:
                assert entered.wait(5)
                generation = pool.submit(server.run_generation_attempt, tracer)
                _wait_queued_generation(server)
                tracer.process = type("Exited", (), {"poll": staticmethod(lambda: 1)})()
            finally:
                release.set()
            with pytest.raises(RuntimeError, match="parent exited"):
                generation.result(timeout=5)
            assert not any(row.get("done") for row in evaluation.result(timeout=5))
        assert server.shutdown_requested.is_set()
        assert tracer.attempt == 1
    finally:
        release.set()
        server.close()
