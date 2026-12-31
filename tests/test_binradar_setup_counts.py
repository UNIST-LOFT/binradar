#!/usr/bin/env python3
"""PATCH_TYPE / TAOSC_TOTAL_PATCHES / FILTER_TOTAL_PATCHES in binradar.env."""

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from binradar import binradar_setup

from binradar import binradar_taosc_predicates


@pytest.fixture(autouse=True)
def _e9_executables(monkeypatch):
    monkeypatch.setenv("E9TOOL", "/bin/true")
    monkeypatch.setenv("E9COMPILE", "/bin/false")
    monkeypatch.setenv("E9PATCH", "/bin/echo")


def _fake_run(calls):
    def fake_run(cmd, cwd=None, **kwargs):
        calls.append(list(cmd))
        if cmd[0] == "/bin/true":
            Path(cmd[cmd.index("-o") + 1]).write_text(json.dumps({
                "jsonrpc": "2.0", "method": "emit", "id": 1,
                "params": {"filename": "a.out", "format": "binary"},
            }) + "\n")
        elif cmd[0] == "/bin/echo":
            message = json.loads(Path(cmd[cmd.index("--input") + 1]).read_text())
            Path(message["params"]["filename"]).write_bytes(b"\x7fELF" + b"\0" * 100)
        return subprocess.CompletedProcess(cmd, 0)
    return fake_run


def _patch_extract(monkeypatch):
    metadata = binradar_setup.E9RuntimeMetadata((), ())
    monkeypatch.setattr(
        binradar_setup, "extract_e9_runtime_metadata",
        lambda *args, **kwargs: metadata)


def _prepare_workdir(tmp_path, predicates_text="", extra=None):
    workdir = tmp_path / "workdir"
    workdir.mkdir(exist_ok=True)
    (workdir / "patch-location").write_text("410735")
    (workdir / "destinations").write_text("4106d8\n")
    (workdir / "stack-size").write_text("0\n")
    if predicates_text is not None:
        (workdir / "predicates").write_text(predicates_text)
    orig = workdir / "imginfo.orig"
    orig.write_bytes(b"\x7fELF" + b"\0" * 100)
    env = {"BINARY": "imginfo", "PATCH_LOC": "0x410735"}
    if extra:
        env.update(extra)
    return workdir, env


def test_setup_predicate_snapshot_preserves_source_lines_and_exact_digest(tmp_path):
    import hashlib

    data = b"\r\nrax\v==+max1\r\n\r\nrbx==+max1\r"
    workdir, _ = _prepare_workdir(tmp_path)
    (workdir / "patch-format").write_text("ERM generic\n")
    (workdir / "predicates").write_bytes(data)

    loaded = binradar_setup.load_setup_predicates(workdir)
    assert loaded.sha256 == hashlib.sha256(data).hexdigest()
    assert [(r.runtime_id, r.source_line, r.parsed) for r in loaded.records] == [
        (1, 2, "==v0p0p0"), (2, 4, "==v1p0p0")]


def test_generic_env_counters_without_filter(tmp_path, monkeypatch):
    workdir, env = _prepare_workdir(
        tmp_path, "max1 - rax == ~max1\nmax1 / rax < +max1\n")
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run([]))
    _patch_extract(monkeypatch)

    binradar_setup.prepare_patch(tmp_path, workdir, env, binradar_setup.load_setup_predicates(workdir))
    assert env["PATCH_TYPE"] == "generic-erm"
    assert env["TAOSC_TOTAL_PATCHES"] == "2"
    assert env["FILTER_TOTAL_PATCHES"] == "2"
    assert env["TOTAL_PATCHES"] == "2"


@pytest.mark.parametrize("stack_size", [None, "bad", "-1", "1048577"])
def test_generic_cached_setup_rejects_invalid_stack_size(tmp_path, stack_size, capsys):
    workdir, env = _prepare_workdir(tmp_path, "rax == +max1\nrbx == +max1\n")
    stack_file = workdir / "stack-size"
    if stack_size is None:
        stack_file.unlink()
    else:
        stack_file.write_text(stack_size)
    loaded = binradar_setup.load_setup_predicates(workdir)
    with pytest.raises(SystemExit) as exc:
        binradar_setup.build_cached_artifact(
            workdir, tmp_path, env, loaded.family, loaded.allocator, loaded.records)
    assert exc.value.code == 1
    assert "stack-size" in capsys.readouterr().out
    assert "BRCACHE_STACK_SIZE" not in env
    assert not (workdir / "brpatches.sbsv").exists()


def test_generic_env_counters_with_survivor_selection(tmp_path, monkeypatch):
    workdir, env = _prepare_workdir(
        tmp_path, "\nrax == +max1\n\nrbx == +max1\nrcx == +max1\n")
    loaded = binradar_setup.load_setup_predicates(workdir)
    # A previous invocation's result must not override current decisions.
    (workdir / "filter.sbsv").write_text("stale filter\n")
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run([]))
    _patch_extract(monkeypatch)

    binradar_setup.prepare_patch(tmp_path, workdir, env, loaded, [2, 3])
    assert env["PATCH_TYPE"] == "generic-erm"
    assert env["TAOSC_TOTAL_PATCHES"] == "3"
    assert env["FILTER_TOTAL_PATCHES"] == "2"
    assert env["TOTAL_PATCHES"] == "2"
    manifest = binradar_taosc_predicates.load_runtime_manifest(workdir / "brpatches.sbsv")
    assert manifest.source_lines == {1: 4, 2: 5}
    assert manifest.predicates == {1: "==v1p0p0", 2: "==v2p0p0"}


def test_setup_filter_probes_original_and_uses_cached_representatives(
        tmp_path, monkeypatch):
    """Setup filters real POC outcomes and reuses equivalent cache vectors."""
    workdir, env = _prepare_workdir(
        tmp_path,
        "max1 - rax == ~max1\nmax1 / rax < +max1\n"
        "max1 - rax == ~max1\n",
        extra={
            "POC_INPUT": "poc/input",
            "TEST_CMD": "-l @@",
            "BINRADAR_PATCH_KIND": "generic-erm",
            "TOTAL_PATCHES": "3",
            "BRCACHE_STACK_SIZE": "0",
        },
    )
    poc = workdir / "poc" / "input"
    poc.parent.mkdir()
    poc.write_bytes(b"poc")

    predicates = {1: "=p1p0", 2: "=p0p0", 3: "=p2p0"}
    monkeypatch.setattr(
        binradar_setup.binradar_verifier,
        "load_cached_predicate_set",
        lambda *args, **kwargs: SimpleNamespace(
            predicates=predicates, reason=""),
    )

    class FakeProbe:
        fault_addr = 0xDEAD

        def patch_hit(self):
            return True

        def is_crash(self):
            return True

        def patch_func_hit(self):
            return True

        def multi_patch_func(self):
            return False

    class FakeRunner:
        def __init__(self):
            self.cached_calls = []

        def test_with_original(self, testcase):
            assert testcase == str(poc)
            return FakeProbe()

        def test_with_cached(self, patch_id, predicate, testcase):
            self.cached_calls.append((patch_id, predicate))
            branch = 1 if predicate == "=p0p0" else 0
            snapshot = binradar_setup.binradar_verifier.CachedSnapshot(
                patch_id=0, branch=branch, registers=(0,) * 16)
            result = SimpleNamespace(
                fault_addr=(0 if branch else 0xDEAD),
                is_crash=lambda: not branch,
            )
            cached = binradar_setup.binradar_verifier.BinRadarCachedRun(
                patch_id, [snapshot])
            return result, cached

        def test_with_patched(self, patch_id, testcase):
            raise AssertionError("valid cached observations must not fall back")

    runner = FakeRunner()
    monkeypatch.setattr(
        binradar_setup.binradar_verifier.BinRadarQemuRunner,
        "from_env", staticmethod(lambda *args, **kwargs: runner))

    survived = binradar_setup.run_setup_filter(tmp_path, workdir, env, binradar_setup.load_setup_predicates(workdir))

    assert survived == [2]
    assert runner.cached_calls == [(1, "=p1p0"), (2, "=p0p0")]
    assert env["FILTER_TOTAL_PATCHES"] == "1"
    assert binradar_taosc_predicates.load_filter_passed_ids(
        workdir / "filter.sbsv",
        expected_kind="generic-erm",
        expected_sha256=binradar_taosc_predicates.predicates_sha256(
            workdir / "predicates"),
    ) == {2: 1}


@pytest.mark.parametrize('bad_mirror', [False, True])
def test_setup_groups_only_equal_vectors_across_prefix_changes(tmp_path, monkeypatch, bad_mirror):
    # The first three runs diverge late. The fourth has a shorter trace and a
    # changed first register, but the same first branch as the preceding run.
    source = [f'rax == {value}' for value in (0, 5, 4, 3, 1, 2)]
    source += ['1 / (rax - 2) == 0', 'rax == 2', 'rax == 5', 'rax == 0']
    work, env = _prepare_workdir(tmp_path, '\n'.join(source), {'POC_INPUT': 'input', 'TEST_CMD': '@@'})
    (work / 'input').write_bytes(b'poc')
    monkeypatch.setattr(binradar_setup.subprocess, 'run', _fake_run([]))
    _patch_extract(monkeypatch)
    loaded = binradar_setup.load_setup_predicates(work)
    binradar_setup.prepare_patch(tmp_path, work, env, loaded)
    verifier = binradar_setup.binradar_verifier
    runs = []
    probe = SimpleNamespace(fault_addr=42, patch_hit=lambda: True, is_crash=lambda: True,
                            patch_func_hit=lambda: True, multi_patch_func=lambda: False)

    def execute(self, patch, predicate, path):
        runs.append(patch)
        values = (1, 2, 3, 4, 5) if patch <= 3 else (2, 2, 4) if patch == 4 else (2,)
        states = []
        for value in values:
            registers = (value,) + (0,) * 15
            state = verifier.CachedSnapshot(0, 0, registers)
            branch = binradar_taosc_predicates.evaluate_cached_branch(predicate, state)
            if bad_mirror and patch == 6:
                branch = 1 - branch
            states.append(verifier.CachedSnapshot(0, branch, registers))
        outcome = SimpleNamespace(fault_addr=42, is_crash=lambda: patch in (1, 3, 6))
        return outcome, verifier.BinRadarCachedRun(patch, states)

    monkeypatch.setattr(verifier.BinRadarQemuRunner, 'test_with_original', lambda *_: probe)
    monkeypatch.setattr(verifier.BinRadarQemuRunner, 'test_with_cached', execute)
    monkeypatch.setattr(verifier.BinRadarQemuRunner, 'test_with_patched', lambda *_: (probe, None))
    survivors = binradar_setup.run_setup_filter(tmp_path, work, env, loaded)
    # 9 agrees with 2 only at the final fork, 5 joins 4 after the layout
    # change, and 7 traps rather than taking either ordinary branch at rax=2.
    assert runs == [1, 2, 3, 4, 6, 7] + ([8] if bad_mirror else [])
    assert survivors == ([2, 4, 5, 8, 9] if bad_mirror else [2, 4, 5, 9])


def test_brpatches_sbsv_exports_all_filter_survivors(tmp_path, monkeypatch):
    """brpatches.sbsv keeps every filter survivor past the top-30 cap."""
    predicates = "\n".join("max1 - rax == ~max1" for _ in range(34)) + "\n"
    workdir, env = _prepare_workdir(tmp_path, predicates)
    loaded = binradar_setup.load_setup_predicates(workdir)
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run([]))
    _patch_extract(monkeypatch)

    binradar_setup.prepare_patch(
        tmp_path, workdir, env, loaded, list(range(2, 34)))
    assert env["TAOSC_TOTAL_PATCHES"] == "34"
    # The binaries and TOTAL_PATCHES stay capped at the top 30...
    assert env["FILTER_TOTAL_PATCHES"] == "32"
    assert env["TOTAL_PATCHES"] == "30"
    # ...but the manifest exports all 32 filter survivors, consecutively from id 1.
    manifest = binradar_taosc_predicates.load_runtime_manifest(workdir / "brpatches.sbsv")
    assert list(manifest.source_lines.items()) == list(enumerate(range(2, 34), start=1))
    assert manifest.family is binradar_setup.PredicateFamily.GENERIC_ERM
    assert set(manifest.predicates) == set(range(1, 33))





def test_cwe805_direct_env_counters(tmp_path, monkeypatch):
    workdir = tmp_path / "workdir"
    trace = workdir / "trace"
    trace.mkdir(parents=True)
    (trace / "malloc.calls").write_text("0 4066e4\n")
    (trace / "malloc.returns").write_text("4066f0\n")
    (trace / "crash.address").write_text("410735")
    workdir, env = _prepare_workdir(tmp_path, None)
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run([]))
    _patch_extract(monkeypatch)

    binradar_setup.prepare_patch(tmp_path, workdir, env, binradar_setup.load_setup_predicates(workdir))
    assert env["PATCH_TYPE"] == "CWE805-direct"
    assert env["TAOSC_TOTAL_PATCHES"] == "1"
    assert env["FILTER_TOTAL_PATCHES"] == "1"
    assert env["TOTAL_PATCHES"] == "1"
    assert not (workdir / "brpatches.sbsv").exists()


def test_specialized_env_counters(tmp_path, monkeypatch):
    workdir, env = _prepare_workdir(tmp_path, None)
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run([]))
    _patch_extract(monkeypatch)

    binradar_setup.prepare_patch(tmp_path, workdir, env, binradar_setup.load_setup_predicates(workdir))
    assert env["PATCH_TYPE"] == "taosc-specialized"
    # No prebuilt .brpatched and no predicates: the zero-candidate build.
    assert env["TAOSC_TOTAL_PATCHES"] == "0"
    assert env["FILTER_TOTAL_PATCHES"] == "0"
    assert env["TOTAL_PATCHES"] == "0"


@pytest.mark.parametrize('count,rejected,changed', [
    (1, set(), None), (2, {1, 2}, None), (3, {1, 3}, None), (4, {2}, None),
    (32, {31}, None), (32, set(), None), (3, set(), 'imginfo.brcached.brobs.json'),
    (3, {1}, 'imginfo.orig'), (3, {2}, 'patch-destination'),
])
def test_setup_final_tables_match_filter_without_replacing_unchanged_artifacts(
        tmp_path, monkeypatch, count, rejected, changed):
    records = [f'rax == {int(i not in rejected)}' for i in range(1, count + 1)]
    work, _ = _prepare_workdir(tmp_path, '\n\n'.join(records))
    (tmp_path / 'config.env').write_text('POC_INPUT=poc/input\nPOC_DIR=poc\nBINARY=imginfo\nTEST_CMD=@@\n')
    (tmp_path / 'poc').mkdir()
    (tmp_path / 'poc/input').write_bytes(b'poc')
    monkeypatch.setattr(binradar_setup.subprocess, 'run', _fake_run([]))
    boot = {}

    def extract(artifact, metadata_path, original, patch_addr, **kwargs):
        # Give each build a distinct identity, as a nonreproducible linker can.
        artifact.write_bytes(artifact.read_bytes() + bytes([1 + len(boot)]))
        binradar_setup._persist_instruction_map(artifact, original, [])
        return binradar_setup.E9RuntimeMetadata((), ())

    def original(self, path):
        for suffix in ('brpatched', 'brcached'):
            artifact = work / f'imginfo.{suffix}'
            if artifact.exists():
                boot[suffix] = artifact.read_bytes()
        return SimpleNamespace(fault_addr=0x1234, patch_hit=lambda: True, is_crash=lambda: True,
                               patch_func_hit=lambda: True, multi_patch_func=lambda: False)

    def cached(self, patch, predicate, path):
        if changed:
            (work / changed).write_bytes(b'changed while probing')
        branch = int(patch not in rejected)
        state = binradar_taosc_predicates.CachedSnapshot(0, branch, (0,) * 16)
        return (SimpleNamespace(fault_addr=0x1234, is_crash=lambda: not branch),
                binradar_setup.binradar_verifier.BinRadarCachedRun(patch, [state]))

    runner = binradar_setup.binradar_verifier.BinRadarQemuRunner
    monkeypatch.setattr(binradar_setup, 'extract_e9_runtime_metadata', extract)
    monkeypatch.setattr(runner, 'test_with_original', original)
    monkeypatch.setattr(runner, 'test_with_cached', cached)
    monkeypatch.setattr(runner, 'test_with_patched', lambda *args: (
        SimpleNamespace(fault_addr=0, is_crash=lambda: False), None))
    if changed:
        with pytest.raises(RuntimeError, match='artifacts changed'):
            binradar_setup.cmd_setup(tmp_path, work)
        assert not (work / 'binradar.env').exists()
        return
    binradar_setup.cmd_setup(tmp_path, work)
    saved = binradar_setup.load_env(work / 'binradar.env')
    survivors = [i for i in range(1, count + 1) if i not in rejected]
    assert int(saved['TOTAL_PATCHES']) == min(len(survivors), 30)
    assert int(saved['FILTER_TOTAL_PATCHES']) == len(survivors)
    assert int(saved['TAOSC_TOTAL_PATCHES']) == count
    assert ((work / 'imginfo.brpatched').read_bytes() == boot['brpatched']) == (
        survivors[:30] == list(range(1, min(count, 30) + 1)))
    manifest = work / 'brpatches.sbsv'
    if len(survivors) > 1:
        assert (work / 'imginfo.brcached').read_bytes() == boot['brcached']
        table = binradar_taosc_predicates.load_runtime_manifest(manifest)
        assert table.source_lines == {i: 2 * old - 1 for i, old in enumerate(survivors, 1)}
        assert saved['BRCACHE_STACK_SIZE'] == '0'
    else:
        assert not manifest.exists() and not list(work.glob('imginfo.brcached*'))
        assert 'BRCACHE_STACK_SIZE' not in saved


def test_setup_persists_new_env_keys(tmp_path, monkeypatch):
    workdir, _ = _prepare_workdir(
        tmp_path, "max1 - rax == ~max1\nmax1 / rax < +max1\n")
    (workdir / "stack-size").write_text("32\n")
    configdir = tmp_path
    (configdir / "config.env").write_text(
        'POC_INPUT="poc/x"\nPOC_DIR="poc"\nBINARY="imginfo"\n'
        'TEST_CMD="-l @@"\n')
    (configdir / "poc").mkdir()
    (configdir / "poc" / "x").write_text("poc")
    obsolete = (
        "PREFILTER_TOTAL_PATCHES", "PREFILTER_E9_EXCLUDE_RANGES",
        "PREFILTER_E9_RELOCATED_CALL_JUMPS")
    (workdir / "binradar.env").write_text(
        "".join(f'{key}="stale"\n' for key in obsolete))

    calls = []
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run(calls))
    _patch_extract(monkeypatch)
    binradar_env = binradar_setup.create_binradar_env(
        configdir, configdir / "config.env", workdir)
    binradar_setup.prepare_patch(configdir, workdir, binradar_env, binradar_setup.load_setup_predicates(workdir))
    binradar_setup.save_env(binradar_env, workdir / "binradar.env")

    saved = binradar_setup.load_env(workdir / "binradar.env")
    assert not set(obsolete).intersection(saved)
    assert saved["BRCACHE_STACK_SIZE"] == "32"
    assert saved["PATCH_TYPE"] == "generic-erm"
    assert saved["TAOSC_TOTAL_PATCHES"] == "2"
    assert saved["FILTER_TOTAL_PATCHES"] == "2"
    assert saved["TOTAL_PATCHES"] == "2"


@pytest.mark.parametrize("name", [
    "BINRADAR_QEMU_EXEC_TIMEOUT", "BINRADAR_PROBE_TRACER_TIMEOUT",
    "BINRADAR_QEMU_MEMORY_MB",
    "BINRADAR_REPLAY_CHILD_TIMEOUT", "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP"])
@pytest.mark.parametrize("value", ["nan", "inf", "0", "-1", "malformed"])
def test_setup_rejects_invalid_duration_before_artifact_work(tmp_path, name, value):
    workdir, _ = _prepare_workdir(tmp_path, "")
    # Missing POC fields deliberately prove timeout validation runs first.
    config = tmp_path / "config.env"
    config.write_text(f'{name}="{value}"\n')
    with pytest.raises(ValueError, match=name):
        binradar_setup.create_binradar_env(tmp_path, config, workdir)
    assert not (workdir / "imginfo.brpatched").exists()


@pytest.mark.parametrize("value", ["2.5", "2147483648", "+2", " 2"])
def test_setup_rejects_non_native_replay_child_timeout(tmp_path, value):
    workdir, _ = _prepare_workdir(tmp_path, "")
    config = tmp_path / "config.env"
    config.write_text(f'BINRADAR_REPLAY_CHILD_TIMEOUT="{value}"\n')
    with pytest.raises(ValueError, match="BINRADAR_REPLAY_CHILD_TIMEOUT"):
        binradar_setup.create_binradar_env(tmp_path, config, workdir)


@pytest.mark.parametrize("value", ["", "-1", "+1", " 1", "1 ", "1.5", "0x10", "2147483648",
                                   "18446744073709551616"])
def test_generation_rejects_invalid_replay_miss_limit_before_build(tmp_path, value):
    configdir, workdir = _concrete_subject(tmp_path)
    (configdir / "patch-format").write_text("ERM generic")
    (configdir / "destinations").write_text("401040\n")
    (configdir / "stack-size").write_text("0")
    with (configdir / "config.env").open("a") as stream:
        stream.write(f'BINRADAR_REPLAY_NO_OBSERVATION_LIMIT="{value}"\n')
    with pytest.raises(ValueError, match="BINRADAR_REPLAY_NO_OBSERVATION_LIMIT"):
        binradar_setup._generate_binradar(configdir, workdir)
    assert not (workdir / "generate-binradar.env").exists()
    assert not (workdir / "benign.brcached").exists()


@pytest.mark.parametrize("value", ["", "0", "-1", "+1", " 1", "1.5", "0x10", "67108865"])
def test_generation_rejects_invalid_capture_budget_before_build(tmp_path, value):
    configdir, workdir = _concrete_subject(tmp_path)
    (configdir / "patch-format").write_text("ERM generic")
    (configdir / "destinations").write_text("401040\n")
    (configdir / "stack-size").write_text("0")
    with (configdir / "config.env").open("a") as stream:
        stream.write(f'BRCACHE_MAX_CAPTURE_BYTES="{value}"\n')
    with pytest.raises(ValueError, match="BRCACHE_MAX_CAPTURE_BYTES"):
        binradar_setup._generate_binradar(configdir, workdir)
    assert not (workdir / "generate-binradar.env").exists()
    assert not (workdir / "benign.brcached").exists()


def test_setup_rejects_fractional_forkserver_child_cap(tmp_path):
    workdir, _ = _prepare_workdir(tmp_path, "")
    config = tmp_path / "config.env"
    config.write_text('BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP="1.5"\n')
    with pytest.raises(ValueError, match="BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP"):
        binradar_setup.create_binradar_env(tmp_path, config, workdir)


def test_setup_original_filter_honors_configured_qemu_cap(tmp_path, monkeypatch):
    import sys

    workdir, env = _prepare_workdir(tmp_path, "rax == +max1\n", extra={
        "POC_INPUT": "input", "TEST_CMD": "@@",
        "BINRADAR_QEMU_EXEC_TIMEOUT": "0.1"})
    (workdir / "input").write_text("benign")
    script = "import pathlib,time; time.sleep(0.4); pathlib.Path('completed').touch()"
    monkeypatch.setattr(
        binradar_setup.binradar_verifier.BinRadarQemuRunner,
        "get_qemu_stacktrace_command_for_binary",
        lambda *args, **kwargs: [sys.executable, "-c", script])

    with pytest.raises(RuntimeError, match="could not probe the original"):
        binradar_setup.run_setup_filter(
            tmp_path, workdir, env, binradar_setup.load_setup_predicates(workdir))
    assert not (workdir / "completed").exists()


def test_patch_format_erm_generic_classifies_generic(tmp_path, monkeypatch):
    """patch-format 'ERM generic' drives the generic-erm family."""
    workdir, env = _prepare_workdir(
        tmp_path, "max1 - rax == ~max1\nmax1 / rax < +max1\n")
    (workdir / "patch-format").write_text("ERM generic\n")
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run([]))
    _patch_extract(monkeypatch)

    binradar_setup.prepare_patch(tmp_path, workdir, env, binradar_setup.load_setup_predicates(workdir))
    assert env["PATCH_TYPE"] == "generic-erm"
    assert env["TAOSC_TOTAL_PATCHES"] == "2"


@pytest.mark.parametrize("direct_jump", [False, True])
def test_patch_format_single_cwe805_classifies_direct(tmp_path, monkeypatch, direct_jump):
    """patch-format 'Single CWE-805' drives the CWE805-direct family."""
    workdir = tmp_path / "workdir"
    trace = workdir / "trace"
    trace.mkdir(parents=True)
    (trace / "malloc.calls").write_text("0 4066e4\n")
    (trace / "malloc.returns").write_text("4066f0\n")
    (trace / "crash.address").write_text("410735")
    workdir, env = _prepare_workdir(tmp_path, None)
    (workdir / "patch-format").write_text("Single CWE-805\n")
    env["BRPATCHED_CWE805_SITE"] = "direct-jump"  # stale settings are not evidence
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run([]))
    metadata = binradar_setup.E9RuntimeMetadata((), (), patch_is_direct_jump=direct_jump)
    monkeypatch.setattr(binradar_setup, "extract_e9_runtime_metadata", lambda *a, **kw: metadata)

    binradar_setup.prepare_patch(tmp_path, workdir, env, binradar_setup.load_setup_predicates(workdir))
    assert env.get("BRPATCHED_CWE805_SITE") == ("direct-jump" if direct_jump else None)
    assert env["PATCH_TYPE"] == "CWE805-direct"
    assert env["TAOSC_TOTAL_PATCHES"] == "1"


def test_patch_format_single_cwe617_classifies_specialized(tmp_path, monkeypatch):
    """patch-format 'Single CWE-617' drives the taosc-specialized family."""
    workdir, env = _prepare_workdir(tmp_path, None)
    (workdir / "patch-format").write_text("Single CWE-617\n")
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run([]))
    _patch_extract(monkeypatch)

    binradar_setup.prepare_patch(tmp_path, workdir, env, binradar_setup.load_setup_predicates(workdir))
    assert env["PATCH_TYPE"] == "taosc-specialized"
    assert env["TAOSC_TOTAL_PATCHES"] == "0"


def test_patch_format_erm_cwe805_classifies_erm(tmp_path, monkeypatch):
    """patch-format 'ERM CWE-805' drives the CWE805-erm family."""
    workdir = tmp_path / "workdir"
    trace = workdir / "trace"
    trace.mkdir(parents=True)
    (trace / "realloc.calls").write_text("0 486b4f\n")
    (trace / "realloc.returns").write_text("486b55\n")
    (trace / "crash.address").write_text("4d56d6")
    workdir, env = _prepare_workdir(
        tmp_path, "s->rax >= i->begin && s->rax < i->end\n")
    (workdir / "patch-format").write_text("ERM CWE-805\n")
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run([]))
    _patch_extract(monkeypatch)

    binradar_setup.prepare_patch(tmp_path, workdir, env, binradar_setup.load_setup_predicates(workdir))
    assert env["PATCH_TYPE"] == "CWE805-erm"
    assert env["TAOSC_TOTAL_PATCHES"] == "1"


def test_patch_format_mismatch_rejected(tmp_path):
    """patch-format 'Single CWE-805' without an allocator trace fails."""
    workdir, _ = _prepare_workdir(tmp_path, None)
    (workdir / "patch-format").write_text("Single CWE-805\n")
    try:
        binradar_setup.load_setup_predicates(workdir)
    except ValueError as e:
        assert "no allocator trace" in str(e)
    else:
        raise AssertionError("mismatched patch-format must be rejected")


def _concrete_subject(tmp_path):
    configdir = tmp_path / "config"
    configdir.mkdir()
    (configdir / "config.env").write_text(
        'BINARY="benign"\nPOC_DIR="poc"\nPOC_INPUT="poc/input"\n'
        'TEST_CMD="@@"\nBINRADAR_QEMU_EXEC_TIMEOUT="2.5"\n'
        'BINRADAR_QEMU_MEMORY_MB="768"\n'
        'BINRADAR_PROBE_TRACER_TIMEOUT="11"\n'
        'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP="9"\n'
        'BINRADAR_REPLAY_CHILD_TIMEOUT="3"\n'
        'BINRADAR_AFL_EXEC_TIMEOUT="1200+"\n'
        'BINRADAR_SYMBOLIC_SCHEDULE="existing"\n')
    (configdir / "patch-location").write_text("401000\n")
    (configdir / "poc").mkdir()
    (configdir / "poc" / "input").write_bytes(b"benign source")
    workdir = tmp_path / "work"
    workdir.mkdir()
    (workdir / "benign.orig").write_bytes(b"original fixture")
    return configdir, workdir


def _forbid_patch_setup(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("original-only setup must not invoke patch tools")

    for name in ("run_fix", "load_setup_predicates", "prepare_patch",
                 "run_setup_filter"):
        monkeypatch.setattr(binradar_setup, name, forbidden)
    monkeypatch.setattr(binradar_setup.paths, "e9tool", forbidden)
    monkeypatch.setattr(binradar_setup.paths, "e9compile", forbidden)
    monkeypatch.setattr(binradar_setup.subprocess, "run", forbidden)


def test_generate_concrete_cli_isolated_environment(tmp_path, monkeypatch):
    import sys

    configdir, workdir = _concrete_subject(tmp_path)
    with (configdir / "config.env").open("a") as stream:
        stream.write('TAOSC_LLM_MOUNT_NAMESPACE="1"\n')
    protected = {
        "binradar.env": b'BINARY="must-not-load"\n',
        "predicates": b"invalid predicate data\n",
        "patch-destination": b"unchanged destination\n",
        "filter.sbsv": b"unchanged filter\n",
        "brpatches.sbsv": b"unchanged metadata\n",
        "benign.brpatched": b"unchanged patched executable",
    }
    for name, data in protected.items():
        (workdir / name).write_bytes(data)
    _forbid_patch_setup(monkeypatch)
    load_env = binradar_setup.load_env

    def guarded_load(path):
        assert path.name != "binradar.env"
        return load_env(path)

    monkeypatch.setattr(binradar_setup, "load_env", guarded_load)
    monkeypatch.setattr(sys, "argv", [
        "binradar-setup", "--generate-concrete", "-c", str(configdir),
        "-w", str(workdir)])
    binradar_setup.main()
    saved = load_env(workdir / "generate-concrete.env")
    expected = {
        "BINARY": "benign", "PATCH_LOC": "0x401000", "TOTAL_PATCHES": "0",
        "BINRADAR_GENERATE_CONCRETE": "1", "BINRADAR_CONCRETE_INPUT_SCHEDULE": "fifo",
        "BINRADAR_SYMBOLIC_SCHEDULE": "existing", "BINRADAR_QEMU_EXEC_TIMEOUT": "2.5",
        "BINRADAR_QEMU_MEMORY_MB": "768",
        "BINRADAR_PROBE_TRACER_TIMEOUT": "11", "BINRADAR_AFL_EXEC_TIMEOUT": "1200+",
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP": "9",
        "BINRADAR_REPLAY_CHILD_TIMEOUT": "3",
    }
    assert expected.items() <= saved.items()
    assert not {"PATCH_TYPE", "BINRADAR_PATCH_KIND", "TAOSC_TOTAL_PATCHES",
                "FILTER_TOTAL_PATCHES", "TAOSC_LLM_MOUNT_NAMESPACE"}.intersection(saved)
    assert (workdir / "poc" / "input").read_bytes() == b"benign source"
    assert (workdir / "benign.orig").read_bytes() == b"original fixture"
    for name, data in protected.items():
        assert (workdir / name).read_bytes() == data


def test_capture_override_does_not_leak_into_original_or_survive_removal(tmp_path):
    configdir, workdir = _concrete_subject(tmp_path)
    key = "BRCACHE_MAX_CAPTURE_BYTES"
    config = configdir / "config.env"
    original = config.read_text()
    config.write_text(original + f'{key}="67108864"\n')
    binradar_setup._generate_concrete(configdir, workdir)
    assert key not in binradar_setup.load_env(workdir / "generate-concrete.env")
    (workdir / "patch-location").write_text("401040")
    env = binradar_setup.create_binradar_env(configdir, config, workdir)
    assert env[key] == "67108864"
    binradar_setup.save_env(env, workdir / "binradar.env")
    config.write_text(original)
    assert key not in binradar_setup.create_binradar_env(configdir, config, workdir)


def test_generate_concrete_requires_no_patch_artifacts(tmp_path, monkeypatch):
    configdir, workdir = _concrete_subject(tmp_path)
    _forbid_patch_setup(monkeypatch)
    binradar_setup._generate_concrete(configdir, workdir)
    assert (workdir / "generate-concrete.env").is_file()
    assert not (workdir / "binradar.env").exists()
    assert not (workdir / "patch-destination").exists()
    assert not (workdir / "predicates").exists()


def test_generate_concrete_preserves_poc_snapshot_and_copies_missing_files(
        tmp_path, monkeypatch):
    configdir, workdir = _concrete_subject(tmp_path)
    (workdir / "poc").mkdir()
    (workdir / "poc" / "input").write_bytes(b"existing snapshot")
    (workdir / "poc" / "local").write_bytes(b"local only")
    (configdir / "poc" / "nested").mkdir()
    (configdir / "poc" / "nested" / "other").write_bytes(b"other source")
    _forbid_patch_setup(monkeypatch)
    binradar_setup._generate_concrete(configdir, workdir)
    assert (workdir / "poc" / "input").read_bytes() == b"existing snapshot"
    assert (workdir / "poc" / "local").read_bytes() == b"local only"
    assert (workdir / "poc" / "nested" / "other").read_bytes() == b"other source"
    (configdir / "poc" / "input").unlink()
    binradar_setup._generate_concrete(configdir, workdir)
    assert (workdir / "poc" / "input").read_bytes() == b"existing snapshot"


@pytest.mark.parametrize("setting", [
    'BINRADAR_QEMU_EXEC_TIMEOUT="nan"\n',
    'BINRADAR_PROBE_TRACER_TIMEOUT="0"\n',
    'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP="1.5"\n',
    'BINRADAR_CONCRETE_INPUT_SCHEDULE="novelty"\n',
    'BINRADAR_FEEDBACK_MODE="1"\n',
])
@pytest.mark.parametrize("existing", [False, True])
def test_generate_concrete_invalid_config_never_publishes(
        tmp_path, monkeypatch, setting, existing):
    configdir, workdir = _concrete_subject(tmp_path)
    with (configdir / "config.env").open("a") as stream:
        stream.write(setting)
    output = workdir / "generate-concrete.env"
    if existing:
        output.write_bytes(b"previous complete environment")
    _forbid_patch_setup(monkeypatch)
    with pytest.raises(ValueError):
        binradar_setup._generate_concrete(configdir, workdir)
    if existing:
        assert output.read_bytes() == b"previous complete environment"
    else:
        assert not output.exists()
    assert not list(workdir.glob(".generate-concrete-*"))


@pytest.mark.parametrize("missing", ["config.env", "patch-location", "poc/input"])
def test_generate_concrete_missing_prerequisites_do_not_run_taosc(
        tmp_path, monkeypatch, missing):
    configdir, workdir = _concrete_subject(tmp_path)
    (configdir / missing).unlink()
    _forbid_patch_setup(monkeypatch)
    with pytest.raises(FileNotFoundError):
        binradar_setup._generate_concrete(configdir, workdir)
    assert not (workdir / "generate-concrete.env").exists()


def test_generate_concrete_publishes_complete_env_atomically(tmp_path, monkeypatch):
    configdir, workdir = _concrete_subject(tmp_path)
    output = workdir / "generate-concrete.env"
    output.write_bytes(b"previous environment")
    replace = binradar_setup.os.replace
    observed = []

    def publish(source, destination):
        assert destination == output
        assert source.parent == workdir
        assert output.read_bytes() == b"previous environment"
        assert binradar_setup.load_env(source)["TOTAL_PATCHES"] == "0"
        observed.append(source)
        replace(source, destination)

    _forbid_patch_setup(monkeypatch)
    monkeypatch.setattr(binradar_setup.os, "replace", publish)
    binradar_setup._generate_concrete(configdir, workdir)
    assert len(observed) == 1
    assert not observed[0].exists()
    assert binradar_setup.load_env(output)["BINRADAR_GENERATE_CONCRETE"] == "1"


@pytest.mark.parametrize("patch_format,family,stack_size", [
    ("ERM generic", "generic-erm", 0),
    ("ERM generic", "generic-erm", 32),
    ("ERM CWE-805", "CWE805-erm", 4096),
    ("ERM CWE-805", "CWE805-erm", 0),
])
@pytest.mark.parametrize("predicates", [None, "not even valid predicate syntax!"])
def test_generate_binradar_builds_patchless_capture(
        tmp_path, monkeypatch, patch_format, family, stack_size, predicates):
    import sys

    configdir, workdir = _concrete_subject(tmp_path)
    (configdir / "patch-format").write_text(patch_format)
    (configdir / "destinations").write_text("401040\n")
    if predicates is not None:
        (workdir / "predicates").write_text(predicates)
    if family == "CWE805-erm":
        trace = configdir / "trace"
        trace.mkdir()
        (trace / "malloc.calls").write_text("0 401010\n")
        (trace / "malloc.returns").write_text("401015\n")
    (configdir / "stack-size").write_text(str(stack_size))
    with (configdir / "config.env").open("a") as stream:
        stream.write('BRPATCHED_E9_EXCLUDE_RANGES="stale"\n'
                     'BRCACHED_E9_RELOCATED_CALL_JUMPS="stale"\n'
                     'TAOSC_TOTAL_PATCHES="99"\n'
                     'BRCACHE_MAX_CAPTURE_BYTES="067108864"\n'
                     'BRCACHE_MAX_BYTES="1"\n'
                     'BRCACHE_STACK_SIZE="stale"\n'
                     'BINRADAR_REPLAY_NO_OBSERVATION_LIMIT="65"\n'
                     'BINRADAR_REPLAY_STRICT_AUDIT="1"\n'
                     'BINRADAR_CONCRETE_INPUT_SCHEDULE="stale"\n')
    protected = {
        "binradar.env": b"existing ordinary environment",
        "generate-concrete.env": b"existing concrete environment",
        "benign.brpatched": b"existing patched binary",
        "benign.orig": b"original fixture",
        "filter.sbsv": b"existing filter",
    }
    for name, data in protected.items():
        (workdir / name).write_bytes(data)
    calls = []
    monkeypatch.setattr(binradar_setup.subprocess, "run", _fake_run(calls))
    _patch_extract(monkeypatch)
    monkeypatch.setattr(sys, "argv", [
        "binradar-setup", "--generate-binradar", "-c", str(configdir),
        "-w", str(workdir)])
    binradar_setup.main()

    saved = binradar_setup.load_env(workdir / "generate-binradar.env")
    assert saved["BINRADAR_PATCH_KIND"] == family
    assert saved["BINRADAR_GENERATE_BINRADAR"] == "1"
    assert saved["BINRADAR_GENERATE_CONCRETE"] == "0"
    assert saved["BINRADAR_FEEDBACK_MODE"] == "1"
    assert saved["BRCACHE_STACK_SIZE"] == str(stack_size)
    assert saved["BRCACHE_MAX_CAPTURE_BYTES"] == "67108864"
    assert "BRCACHE_MAX_BYTES" not in saved
    assert saved["BINRADAR_REPLAY_NO_OBSERVATION_LIMIT"] == "65"
    assert saved["BINRADAR_REPLAY_STRICT_AUDIT"] == "1"
    assert all(saved[key] == "0" for key in (
        "TOTAL_PATCHES", "BRPATCHED_TOTAL_PATCHES", "FILTER_TOTAL_PATCHES"))
    assert not {"BRPATCHED_E9_EXCLUDE_RANGES", "TAOSC_TOTAL_PATCHES",
                "BINRADAR_CONCRETE_INPUT_SCHEDULE"}.intersection(saved)
    loaded_family, loaded = binradar_taosc_predicates.load_runtime_predicates(
        workdir / "brpatches.sbsv")
    assert loaded_family.value == family
    assert loaded == {}
    assert (workdir / "benign.brcached").is_file()
    assert (workdir / "benign.brcached.json").is_file()
    assert not (workdir / "brpatches.inc").exists()
    for name, data in protected.items():
        assert (workdir / name).read_bytes() == data
    assert (workdir / "poc" / "input").read_bytes() == b"benign source"
    if predicates is not None:
        assert (workdir / "predicates").read_text() == predicates


@pytest.mark.parametrize("patch_format", ["Single CWE-805", "Single CWE-617", "unknown future format"])
def test_generate_binradar_unsupported_replaces_stale_env_quietly(
        tmp_path, monkeypatch, capsys, patch_format):
    configdir = tmp_path / "config"
    configdir.mkdir()
    (configdir / "patch-format").write_text("ERM generic")
    workdir = tmp_path / "work"
    workdir.mkdir()
    (workdir / "patch-format").write_text(patch_format)
    output = workdir / "generate-binradar.env"
    output.write_text('BINRADAR_PATCH_KIND="generic-erm"\nBINARY="stale"\n')
    (workdir / "subject.orig").write_bytes(b"original")
    (workdir / "subject.brpatched").write_bytes(b"patched")
    _forbid_patch_setup(monkeypatch)
    binradar_setup._generate_binradar(configdir, workdir)
    assert capsys.readouterr() == ("", "")
    assert binradar_setup.load_env(output) == {
        "BINRADAR_GENERATE_BINRADAR": "1", "BINRADAR_PATCH_KIND": "unsupported",
        "TOTAL_PATCHES": "0", "BINRADAR_GENERATION_PATCH_FORMAT": patch_format,
    }
    assert (workdir / "subject.orig").read_bytes() == b"original"
    assert (workdir / "subject.brpatched").read_bytes() == b"patched"
    assert not (workdir / "brpatches.sbsv").exists()


@pytest.mark.parametrize("missing", ["patch-format", "patch-location", "destinations"])
def test_generate_binradar_missing_metadata_preserves_published_env(
        tmp_path, monkeypatch, missing):
    configdir, workdir = _concrete_subject(tmp_path)
    (configdir / "patch-format").write_text("ERM generic")
    (configdir / "destinations").write_text("401040\n")
    (configdir / missing).unlink()
    output = workdir / "generate-binradar.env"
    output.write_bytes(b"previous complete environment")
    _forbid_patch_setup(monkeypatch)
    with pytest.raises((ValueError, FileNotFoundError), match=missing.replace("destinations", "destination")):
        binradar_setup._generate_binradar(configdir, workdir)
    assert output.read_bytes() == b"previous complete environment"


@pytest.mark.parametrize("stack_size", [None, "", "invalid", "-1", "1048577"])
@pytest.mark.parametrize("patch_format", ["ERM generic", "ERM CWE-805"])
def test_generate_binradar_requires_valid_capture_size(
        tmp_path, monkeypatch, stack_size, patch_format):
    configdir, workdir = _concrete_subject(tmp_path)
    (configdir / "patch-format").write_text(patch_format)
    (configdir / "destinations").write_text("401040\n")
    if patch_format == "ERM CWE-805":
        trace = workdir / "trace"
        trace.mkdir()
        (trace / "malloc.calls").write_text("0 401010\n")
        (trace / "malloc.returns").write_text("401015\n")
    if stack_size is not None:
        (workdir / "stack-size").write_text(stack_size)
    _forbid_patch_setup(monkeypatch)
    with pytest.raises((ValueError, FileNotFoundError), match="stack-size"):
        binradar_setup._generate_binradar(configdir, workdir)
    assert not (workdir / "generate-binradar.env").exists()


def test_generate_binradar_empty_workdir_format_is_not_unsupported(
        tmp_path, monkeypatch):
    configdir, workdir = _concrete_subject(tmp_path)
    (configdir / "patch-format").write_text("ERM generic")
    (workdir / "patch-format").write_text(" \n")
    output = workdir / "generate-binradar.env"
    output.write_bytes(b"previous complete environment")
    _forbid_patch_setup(monkeypatch)
    with pytest.raises(ValueError, match="patch-format is empty"):
        binradar_setup._generate_binradar(configdir, workdir)
    assert output.read_bytes() == b"previous complete environment"


@pytest.mark.parametrize("options", [
    ["--generate-gpe"],
    ["--generate-gpe", "--concrete-run", "absent"],
    ["--generate-gpe", "--output", "absent"],
    ["--generate-gpe", "--generate-concrete"],
    ["--generate-gpe", "--generate-binradar"],
    ["--generate-gpe", "setup"],
])
def test_gpe_setup_requires_bound_inputs_and_separate_mode(tmp_path, monkeypatch, options):
    import sys

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["binradar-setup", *options])
    with pytest.raises(SystemExit) as error:
        binradar_setup.main()
    assert error.value.code == 2
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("mode", ["--generate-concrete", "--generate-binradar", "setup"])
@pytest.mark.parametrize("options", [
    ["--heap", "plt"], ["--destination", "0x401000"], ["--lifetime"],
    ["--permissions"], ["--stack-size", "0"], ["--registers-only"],
    ["--observation-plan", "plan.json"], ["--concrete-run", "run"],
    ["--output", "generation"], ["--overwrite"], ["--projection"],
    ["--quarantine-bytes=0"], ["--stack-size=0"], ["--lifetime-source", "plt"],
])
def test_gpe_options_in_legacy_modes_fail_before_side_effects(
        tmp_path, monkeypatch, capsys, mode, options):
    import sys

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["binradar-setup", *options, mode])
    with pytest.raises(SystemExit) as error:
        binradar_setup.main()
    assert error.value.code == 2
    assert "require --generate-gpe" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("options", [["--destination", "0x401000"], ["--stack-size=0"]])
def test_gpe_options_after_setup_subcommand_are_not_ignored(tmp_path, monkeypatch, options):
    import sys

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["binradar-setup", "setup", *options])
    with pytest.raises(SystemExit) as error:
        binradar_setup.main()
    assert error.value.code == 2
    assert not list(tmp_path.iterdir())


def test_generate_binradar_cwe805_missing_trace_is_error(tmp_path, monkeypatch):
    configdir, workdir = _concrete_subject(tmp_path)
    (configdir / "patch-format").write_text("ERM CWE-805")
    (configdir / "destinations").write_text("401040\n")
    (workdir / "stack-size").write_text("0")
    _forbid_patch_setup(monkeypatch)
    with pytest.raises(ValueError, match="allocator trace"):
        binradar_setup._generate_binradar(configdir, workdir)
    assert not (workdir / "generate-binradar.env").exists()


