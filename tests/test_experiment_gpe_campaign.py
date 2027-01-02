"""Benign campaign recipes, one-clock scheduling and immutable FINAL receipts."""
from __future__ import annotations

import asyncio
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "benchmarks/scripts"


def _clean_environment():
    prefixes = ("BINRADAR_EXPERIMENT_", "BINRADAR_QEMU_", "BINRADAR_FORKSERVER_", "BINRADAR_OBS_", "TAOSC_LLM_", "TAOSC_GUARD", "BRCACHE_MAX_CAPTURE_BYTES")
    return {key: value for key, value in os.environ.items() if not key.startswith(prefixes)}


@pytest.fixture
def helper(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    return import_module("gpe_campaign")


def _policy(source=None, **options):
    from binradar.gpe_policy import resolve_execution_policy
    return resolve_execution_policy(source, options=options, environ={})


def _publication():
    return {"format": "gpe-synthesis-publication-v1", "status": "published", "verified": False,
            "generation_id": "gen-1", "context": "ctx-1", "epoch_id": "ep-1", "scope_digest": "scope-1",
            "corpus_digest": "corpus-1", "artifact": {"sha256": "a" * 64}, "descriptor": "0100",
            "candidate": {"id": "candidate-1", "origin": "fixed"}}


def _result(status="evaluated"):
    return {"format": "gpe-subject-result-v1", "status": status, "reconciled": True,
            "verified": False, "generation_id": "gen-1", "final_epoch": "ep-1",
            "last_completed_epoch": "ep-1", "candidate": _publication() if status == "evaluated" else None}


def _attempt(helper, root, names=("no-llm", "llm"), *, mode="independent", statuses=None):
    path = root / "attempt.json"
    helper._new_attempt(path, attempt_id=root.name, mode=mode, requested_arms=names,
                        policy=_policy(), schedule=helper.SubjectClock(600).snapshot())
    paths = {}
    for name in names:
        result = root / name / "result.json"
        result.parent.mkdir(parents=True)
        result.write_text(json.dumps(_result((statuses or {}).get(name, "evaluated"))))
        paths[name] = result
    helper._record_result(path, paths)
    return path


def _install_verifier(monkeypatch, callback=None):
    calls = []

    def verify(path, output, **options):
        calls.append((path, output, options))
        if callback:
            result = callback(path, output, options)
            if result is not None:
                return result
        output.mkdir(parents=True)
        result = {"format": "gpe-verification-v1", "verdict": "not_rejected", "verified": True,
                  "coverage": "complete", "final_observed": True}
        (output / "gpe-final.json").write_text(json.dumps(result))
        return result

    monkeypatch.setitem(sys.modules, "binradar.gpe_verification", SimpleNamespace(verify_published=verify))
    return calls


@pytest.mark.parametrize("mode", ["independent", "paired"])
@pytest.mark.parametrize("prepared", [None, 'gpe-shared-preparation-v1', 'gpe-shared-preparation-v2'])
def test_named_receipt_never_imports_stale_sibling(helper, tmp_path, monkeypatch, mode, prepared):
    receipt = _attempt(helper, tmp_path / "selected", ("no-llm",), mode=mode)
    source = tmp_path
    if prepared:
        source = tmp_path / 'shared/workdir'
        source.mkdir(parents=True)
        manifest = source.parent / 'preparation.json'
        manifest.write_text(json.dumps({'format': prepared, 'workdir': source.name}))
        data = helper._load_attempt(receipt)
        data['preparation'] = helper._reference(manifest, receipt.parent)
        helper._atomic(receipt, data)
    stale = tmp_path / "selected/llm/result.json"
    stale.parent.mkdir()
    stale.write_text(json.dumps(_result()))
    calls = _install_verifier(monkeypatch)
    summary = helper._verify(tmp_path, receipt, tmp_path / "verification", mode=mode,
                             deadline_monotonic=time.monotonic() + 10)
    assert list(summary["arms"]) == ["no-llm"]
    assert [call[0] for call in calls] == [receipt.parent / "no-llm/result.json"]
    assert calls[0][2]["overwrite"] is False
    assert calls[0][2]["source"] == source
    assert calls[0][2]["expected_publication_sha256"] == hashlib.sha256(calls[0][0].read_bytes()).hexdigest()
    assert summary["arms"]["no-llm"]["verified"] is True
    assert helper._referenced(summary["source"], tmp_path / "verification").name == "source-attempt.json"


def test_unknown_preparation_never_falls_back_to_callers_workdir(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / 'attempt')
    manifest = tmp_path / 'preparation.json'
    helper._atomic(manifest, {'format': 'unknown', 'workdir': 'different'})
    saved = helper._load_attempt(receipt)
    saved['preparation'] = helper._reference(manifest, receipt.parent)
    helper._atomic(receipt, saved)
    calls = _install_verifier(monkeypatch)
    with pytest.raises(ValueError, match='unsupported shared preparation'):
        helper._verify(tmp_path, receipt, tmp_path / 'verification')
    assert not calls and not (tmp_path / 'verification').exists()


def test_verification_preserves_admitted_scope_and_named_controls(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / 'selected')
    result = receipt.parent / 'no-llm/result.json'
    result.write_text(json.dumps({**_result(), 'plan_admission': {'k0_fallback': True, 'reason': 'patch_not_reached'}}))
    data = helper._record_result(receipt, {'no-llm': result})
    control = tmp_path / 'held'
    control.write_bytes(b'normal')
    data['held_out'] = [helper._reference(control, receipt.parent)]
    helper._atomic(receipt, data)
    calls = _install_verifier(monkeypatch)
    helper._verify(tmp_path, receipt, tmp_path / 'out', deadline_monotonic=time.monotonic() + 10)
    assert [options['disable_binradar'] for _, _, options in calls] == [True, False]
    assert all(options['held_out_inputs'] == (control,) for _, _, options in calls)
    control.write_bytes(b'changed')
    later = helper._verify(tmp_path, receipt, tmp_path / 'later', deadline_monotonic=time.monotonic() + 10)
    assert not later['verified'] and len(calls) == 2
    assert all('mismatch' in arm['reason'] for arm in later['arms'].values())


def test_verification_requires_named_attempt_not_directory(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / "selected")
    _install_verifier(monkeypatch)
    with pytest.raises(OSError):
        helper._verify(tmp_path, receipt.parent, tmp_path / "out", deadline_monotonic=time.monotonic() + 10)
    assert not (tmp_path / "out").exists()
    with pytest.raises(ValueError, match="mode"):
        helper._verify(tmp_path, receipt, tmp_path / "out", mode="paired", deadline_monotonic=time.monotonic() + 10)


@pytest.mark.parametrize("field", ["scope_digest", "generation_id", "descriptor", "artifact"])
def test_changed_publication_is_arm_local_and_never_passes(helper, tmp_path, monkeypatch, field):
    receipt = _attempt(helper, tmp_path / "selected")
    changed = receipt.parent / "no-llm/result.json"
    record = json.loads(changed.read_bytes())
    record["candidate"][field] = {"sha256": "b" * 64} if field == "artifact" else "changed-identity"
    changed.write_text(json.dumps(record))
    calls = _install_verifier(monkeypatch)
    summary = helper._verify(tmp_path, receipt, tmp_path / "out", deadline_monotonic=time.monotonic() + 10)
    assert summary["arms"]["no-llm"]["status"] == "error"
    assert "SHA-256 mismatch" in summary["arms"]["no-llm"]["reason"]
    assert summary["arms"]["llm"]["verified"] is True
    assert len(calls) == 1 and calls[0][0].parent.name == "llm"
    assert summary["verdict"] == "unavailable" and summary["verified"] is False
    assert summary["coverage"] == "partial"


def test_fresh_verification_attempts_preserve_pinned_evidence(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / "selected")
    calls = _install_verifier(monkeypatch)
    first = tmp_path / "first"
    helper._verify(tmp_path, receipt, first, deadline_monotonic=time.monotonic() + 10)
    saved = {path: path.read_bytes() for path in first.rglob("*.json")}
    helper._verify(tmp_path, receipt, tmp_path / "second", deadline_monotonic=time.monotonic() + 10)
    with pytest.raises(ValueError, match="fresh"):
        helper._verify(tmp_path, receipt, first, deadline_monotonic=time.monotonic() + 10)
    assert len(calls) == 4
    assert all(path.read_bytes() == data for path, data in saved.items())


def test_interrupt_between_finals_retains_both_requested_arms(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / "selected")

    def interrupt(path, output, options):
        if path.parent.name == "llm":
            raise KeyboardInterrupt

    _install_verifier(monkeypatch, interrupt)
    with pytest.raises(KeyboardInterrupt):
        helper._verify(tmp_path, receipt, tmp_path / "out", deadline_monotonic=time.monotonic() + 10)
    summary = json.loads((tmp_path / "out/summary.json").read_bytes())
    assert summary["arms"]["no-llm"]["status"] == "completed"
    assert summary["arms"]["no-llm"]["verified"] is True
    assert summary["arms"]["llm"]["status"] == "interrupted"
    assert summary["verified"] is False
    assert (tmp_path / "out/no-llm/gpe-final.json").is_file()


def test_final_deadline_splits_pending_arms_and_returns_unused_time(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / "selected")
    now = [0.0]
    monkeypatch.setattr(helper.time, "monotonic", lambda: now[0])

    def elapsed(path, output, options):
        now[0] += 1

    calls = _install_verifier(monkeypatch, elapsed)
    held_out = tmp_path / "held-out"
    held_out.write_text("benign control")
    helper._verify(tmp_path, receipt, tmp_path / "out", deadline_monotonic=100, held_out_inputs=[held_out])
    assert [call[2]["deadline_monotonic"] for call in calls] == pytest.approx([50 - 50 / 120, 100 - 99 / 120])
    assert all(call[2]["held_out_inputs"] == (held_out,) for call in calls)
    assert all(call[2]["execution_policy"] == _policy() for call in calls)


def test_expired_final_has_no_minimum_or_unrun_success(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / "selected")
    calls = _install_verifier(monkeypatch)
    summary = helper._verify(tmp_path, receipt, tmp_path / "out", deadline_monotonic=time.monotonic() - 1)
    assert calls == []
    assert summary["verified"] is False and summary["verdict"] == "unavailable"
    assert all("deadline exhausted" in arm["reason"] for arm in summary["arms"].values())


def test_missing_candidate_remains_explicit_in_final(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / "selected", statuses={"llm": "no_candidate"})
    calls = _install_verifier(monkeypatch)
    summary = helper._verify(tmp_path, receipt, tmp_path / "out", deadline_monotonic=time.monotonic() + 10)
    assert len(calls) == 1
    assert summary["arms"]["llm"]["status"] == "unavailable"
    assert summary["arms"]["llm"]["verified"] is False
    assert summary["verified"] is False


def test_relocated_attempt_uses_relative_pinned_publication(helper, tmp_path, monkeypatch):
    original = tmp_path / "original"
    _attempt(helper, original / "attempts/a")
    relocated = tmp_path / "relocated"
    shutil.copytree(original, relocated)
    shutil.rmtree(original)
    calls = _install_verifier(monkeypatch)
    helper._verify(tmp_path, relocated / "attempts/a/attempt.json", relocated / "final",
                   deadline_monotonic=time.monotonic() + 10)
    assert all(call[0].is_relative_to(relocated) for call in calls)


@pytest.mark.parametrize("seconds,reserve,cleanup", [(600, 90, 5), (7200, 1080, 60), (20000, 1800, 60)])
def test_subject_clock_reserves_final_and_cleanup_inside_allowance(helper, seconds, reserve, cleanup):
    now = [100.0]
    clock = helper.SubjectClock(seconds, clock=lambda: now[0], wall_clock=lambda: 1000, host={"host": "h", "boot": "b"})
    assert clock.bounds["final_reserve"] == reserve
    assert clock.bounds["cleanup_reserve"] == cleanup
    assert clock.remaining("coordinator_end") == seconds - reserve - cleanup
    now[0] += seconds - reserve - cleanup - .1
    assert clock.remaining("coordinator_end") == pytest.approx(.1)
    assert clock.remaining("verification_end") == pytest.approx(reserve + .1)
    now[0] += reserve + cleanup + 1
    assert clock.remaining() == 0
    assert clock.snapshot()["effective_deadlines"]["subject_end"] == 100 + seconds


@pytest.mark.parametrize('frozen,cap,reserved', [(False, 1800, 540), (True, 1800, 1200), (True, 600, 600)])
def test_frozen_final_window_survives_named_resume(helper, frozen, cap, reserved):
    now = [10.0]
    options = dict(clock=lambda: now[0], wall_clock=lambda: 1000, host={'host': 'h', 'boot': 'b'}, final_cap=cap)
    original = helper.SubjectClock(3600, frozen=frozen, **options)
    saved = original.snapshot()
    now[0] += 3600 - reserved - 30
    restored = helper.SubjectClock(3600, saved=saved, **options)
    assert restored.remaining('coordinator_end') == 0
    assert restored.remaining('verification_end') == reserved
    assert restored.remaining() == reserved + 30


def test_resume_charges_downtime_and_does_not_refund_schedule(helper):
    now, wall = [10.0], [1000.0]
    host = {"host": "h", "boot": "b"}
    first = helper.SubjectClock(600, clock=lambda: now[0], wall_clock=lambda: wall[0], host=host)
    now[0] += 20
    saved = first.snapshot()
    now[0] += 30
    wall[0] -= 500  # Same-boot NTP rollback does not reset the subject.
    resumed = helper.SubjectClock(600, saved=saved, clock=lambda: now[0], wall_clock=lambda: wall[0], host=host)
    assert resumed.remaining() == 550
    with pytest.raises(ValueError, match="requested"):
        helper.SubjectClock(601, saved=saved, clock=lambda: now[0], wall_clock=lambda: wall[0], host=host)
    with pytest.raises(ValueError, match="regression"):
        helper.SubjectClock(600, saved=saved, clock=lambda: now[0], wall_clock=lambda: wall[0],
                            host={"host": "other", "boot": "other"})


@pytest.mark.parametrize("cooperative", [True, False])
def test_real_bounded_supervisor_grace_is_not_extra_execution_time(monkeypatch, cooperative):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    campaign = import_module("experiment").Campaign.__new__(import_module("experiment").Campaign)
    campaign.grace_seconds = 10

    async def exercise():
        # Test signal cooperation, not interpreter finalizers within a 10ms reserve.
        handler = "lambda *args: os._exit(0)" if cooperative else "signal.SIG_IGN"
        process = await asyncio.create_subprocess_exec(sys.executable, "-c",
            f"import os,signal,time; signal.signal(signal.SIGTERM, {handler}); print('ready',flush=True); time.sleep(10)",
            stdout=asyncio.subprocess.PIPE, start_new_session=True)
        await process.stdout.readline()
        started = time.monotonic()
        code, budget_stop = await campaign._bounded_wait(process, 1.2)
        assert time.monotonic() - started < 1.8
        assert budget_stop is True and process.returncode is not None
        assert code == 0 if cooperative else code == -signal.SIGKILL

    asyncio.run(exercise())


# The shim emulates only benign producer/consumer publication. The *real*
# campaign scheduler, receipt selection and verifier dispatcher are exercised.
_FAKE_JUST = r'''
import hashlib, json, os, signal, sys, time, types
from pathlib import Path
args = sys.argv[1:]
assert args[0] == '--justfile'
subject = args[1].removesuffix('/Justfile')
stage, rest = args[2], args[3:]
settings = json.loads(Path(BEHAVIOR).read_text()).get(subject, {})
def event(kind, **kw):
    with open(EVENTS, 'a') as stream:
        stream.write(json.dumps(dict(subject=subject, kind=kind, time=time.monotonic(), **kw)) + '\n')
event(stage, args=rest, guard=os.environ.get('TAOSC_GUARD'), retry_partial=os.environ.get('BINRADAR_TAOSC_INIT_RETRY_PARTIAL'),
      remaining=os.environ.get('BINRADAR_EXPERIMENT_REMAINING_TIMEOUT'),
      requested=os.environ.get('BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT'),
      child_cap=os.environ.get('BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP'),
      model_slots=os.environ.get('BINRADAR_EXPERIMENT_LLM_SLOTS'),
      warm_clock=os.environ.get('BINRADAR_EXPERIMENT_WARM_CLOCK'))
if stage == 'taosc-init':
    if settings.get('previous_subject'):
        import fcntl
        run_id = Path('logs/experiment-taosc-llm/latest').resolve().name
        lock = Path(settings['previous_subject']) / (rest[0] + '-gpe') / 'attempts' / run_id / 'campaign.lock'
        with lock.open('a') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        event('previous-attempt-unlocked')
    time.sleep(settings.get('init_sleep', 0))
    (Path(subject) / rest[0]).mkdir(parents=True, exist_ok=True)
    sys.exit(settings.get('init_exit', 0))
if stage == 'br-gen-con':
    from test_frozen_corpus import source
    import shutil, tempfile
    work = Path(subject) / rest[0]
    assert work.is_dir()
    with tempfile.TemporaryDirectory() as directory:
        fixture, _, _ = source(Path(directory), times=(0, 900, 900, 1201),
                               terminal=settings.get('terminal', 'wall-time-reached'))
        shutil.copytree(fixture, work, dirs_exist_ok=True)
    if settings.get('missing_representative'):
        (work / 'out/br-gen-con/minimized/0_input').unlink()
    if settings.get('missing_stream'):
        shutil.rmtree(work / 'out/br-gen-con')
    if settings.get('collect_sleep'):
        def stop(*_):
            event('cooperative-stop')
            sys.exit(0)
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        time.sleep(settings['collect_sleep'])
    sys.exit(settings.get('collect_exit', 0))
if stage == 'gpe-prepare':
    out = Path(rest[1]); out.mkdir(parents=True)
    path = out / 'preparation.json'
    prepared = dict(format='gpe-shared-preparation-v2', status='ready', identity='original-1',
                    workdir=os.path.relpath(Path(subject) / rest[0], out),
                    execution_policy=json.loads(Path(rest[rest.index('--execution-policy') + 1]).read_bytes()))
    path.write_text(json.dumps(prepared))
    event('original-start')
    stopped = [False]
    signal.signal(signal.SIGTERM, lambda *args: stopped.__setitem__(0, True))
    end = time.monotonic() + settings.get('owner_seconds', .3)
    while not stopped[0] and time.monotonic() < end:
        time.sleep(.005)
    prepared['status'] = 'closed'
    path.write_text(json.dumps(prepared))
    event('original-stop')
    print(json.dumps(dict(status='closed')))
    sys.exit(settings.get('owner_exit', 0))
if stage == 'gpe-run':
    mode, work, out = rest[:3]; out = Path(out); out.mkdir(parents=True, exist_ok=True)
    if '--preparation' in rest:
        prep = Path(rest[rest.index('--preparation') + 1])
        assert json.loads(prep.read_text())['status'] in ('ready', 'closed')
        event('consumed-preparation', path=str(prep))
    time.sleep(settings.get(mode + '_sleep', 0))
    status = settings.get(mode, 'evaluated')
    pub = dict(format='gpe-synthesis-publication-v1', status='published', verified=False,
               generation_id='gen-1', context='ctx-1', epoch_id='ep-1', scope_digest='scope-1',
               corpus_digest='corpus-1', artifact=dict(sha256='a'*64), descriptor='0100',
               candidate=dict(id='candidate-1', origin='fixed'))
    if '--frozen-view' in rest:
        from binradar.frozen_corpus import load_view
        view = load_view(Path(rest[rest.index('--frozen-view') + 1]))
        pub.update(frozen_view=view.reference(out), frozen_inputs=view.summary)
    arm = dict(format='gpe-subject-result-v1', status=status, reconciled=True, verified=False,
               generation_id='gen-1', final_epoch='ep-1', last_completed_epoch='ep-1',
               candidate=pub if status == 'evaluated' else None)
    if mode == 'paired':
        arms = {'no-llm': arm, 'llm': arm}
        if 'failed_peer' in settings:
            status = 'infrastructure_error'
            arms[settings['failed_peer']] = dict(arm, status=status, reconciled=False, candidate=None)
        for name, saved in arms.items():
            directory = out / 'arms' / name; directory.mkdir(parents=True)
            (directory / 'result.json').write_text(json.dumps(saved))
        rec = dict(format='gpe-paired-result-v1', status=status, matched='failed_peer' not in settings, verified=False,
                   generation_id='gen-1', final_epoch='ep-1', scope_digest='scope-1', arms=arms)
        (out / 'paired-result.json').write_text(json.dumps(rec))
    else:
        rec = arm
        (out / 'result.json').write_text(json.dumps(rec))
    event('arm-done', mode=mode)
    print(json.dumps(rec)); sys.exit(int(status == 'infrastructure_error'))
if stage == 'gpe-verify':
    time.sleep(settings.get('verify_sleep', 0))
    sys.path.insert(0, SCRIPTS)
    import gpe_campaign
    def verify(path, output, **options):
        output.mkdir(parents=True)
        verdict = settings.get(path.parent.name + '_verdict', 'not_rejected')
        rec = dict(format='gpe-verification-v1', verdict=verdict, verified=True, coverage='complete', final_observed=True)
        if options.get('verify_frozen_tail'):
            event('verify-tail', source=str(options['source']), arm=path.parent.name)
        (output / 'gpe-final.json').write_text(json.dumps(rec))
        return rec
    sys.modules['binradar.gpe_verification'] = types.SimpleNamespace(verify_published=verify)
    mode = 'paired' if '--paired' in rest else 'independent'
    rec = gpe_campaign._verify(Path(subject) / rest[0], Path(rest[1]), Path(rest[2]), mode=mode,
              deadline_monotonic=float(os.environ['BINRADAR_EXPERIMENT_VERIFICATION_DEADLINE']),
              verify_frozen_tail=False if '--no-verify-frozen-tail' in rest else
                  True if '--verify-frozen-tail' in rest else None)
    event('verify-done')
    print(json.dumps(rec)); sys.exit(0)
sys.exit(2)
'''


def _campaign_fixture(tmp_path, subjects=None):
    subjects = subjects or {"proj/bug": {}}
    bench, tools = tmp_path / "bench", tmp_path / "tools"
    bench.mkdir(); tools.mkdir()
    (bench / "exp.list").write_text("\n".join(subjects) + "\n")
    for name in subjects:
        directory = bench / name
        directory.mkdir(parents=True)
        (directory / "config.env").write_text('BINRADAR_QEMU_EXEC_TIMEOUT="180"\n')
    behavior, events = tools / "behavior.json", tools / "events.jsonl"
    behavior.write_text(json.dumps(subjects))
    script = tools / "just"
    script.write_text(f"#!{sys.executable}\nBEHAVIOR={str(behavior)!r}\nEVENTS={str(events)!r}\nSCRIPTS={str(SCRIPTS)!r}\n" + _FAKE_JUST)
    script.chmod(0o755)
    env = {**_clean_environment(), "PATH": f'{tools}:{os.environ["PATH"]}',
           "PYTHONPATH": os.pathsep.join((str(ROOT), str(ROOT / "tests"), str(ROOT / "utils/taosc-llm/src")))}
    return bench, env, events


def _canonical_receipt(bench, root, cell, subject="proj/bug"):
    pinned = root / cell["attempt_receipt"]
    data = json.loads(pinned.read_bytes())
    assert hashlib.sha256(pinned.read_bytes()).hexdigest() == cell["attempt_receipt_sha256"]
    return bench / subject / "init-gpe/attempts" / data["attempt_id"] / "attempt.json"


def _run_campaign(bench, env, *args, workdir="init"):
    result = subprocess.run([sys.executable, str(SCRIPTS / "experiment.py"), "run", workdir, "--workflow", "gpe",
                             "--jobs", "2", "--llm-jobs", "1", *args],
                            cwd=bench, env=env, capture_output=True, text=True, timeout=15)
    root = (bench / "logs/experiment-taosc-llm/latest").resolve()
    return result, root, json.loads((root / "state.json").read_bytes())


def test_scheduler_uses_jobs_for_cpu_startup_and_llm_jobs_only_for_model_stage(tmp_path):
    subjects = {f"proj/bug{index}": {"no-llm_sleep": .2, "llm_sleep": .1} for index in range(3)}
    bench, env, events_path = _campaign_fixture(tmp_path, subjects)
    result, root, state = _run_campaign(bench, env, "--subject-timeout", "2.4", "--no-gpe-verify")
    assert result.returncode == 0, result.stderr
    events = [json.loads(line) for line in events_path.read_text().splitlines()]
    first_completed_arm = next(event['time'] for event in events if event['kind'] == 'arm-done')
    initial_subjects = {event['subject'] for event in events
                        if event['kind'] == 'taosc-init' and event['time'] < first_completed_arm}
    assert initial_subjects == set(list(subjects)[:2])
    llm_running = 0
    for event in events:
        if event['kind'] == 'gpe-run' and event['args'][0] == 'llm':
            llm_running += 1
            assert llm_running <= 1
        elif event['kind'] == 'arm-done' and event['mode'] == 'llm':
            llm_running -= 1
    for cells in state["subjects"].values():
        assert cells["gpe-verify"]["reason"] == "verification disabled"
        receipt = json.loads((root / cells["gpe-no-llm"]["attempt_receipt"]).read_bytes())
        assert receipt["schedule"]["bounds"]["final_reserve"] == 0
        assert receipt["verification"]["status"] == "skipped"
    resources = json.loads((root / "resources.json").read_bytes())
    assert "max_rss_kb" not in resources["child_rusage"]
    assert "not_simultaneous_peak" in next(key for key in resources["child_rusage"] if "rss_kib" in key)


@pytest.mark.parametrize("paired", [False, True])
def test_campaign_receipts_pin_requested_arms_and_distinct_finals(tmp_path, paired):
    bench, env, _ = _campaign_fixture(tmp_path, {"proj/bug": {"llm_verdict": "rejected"}})
    result, root, state = _run_campaign(bench, env, *( ["--paired"] if paired else []))
    assert result.returncode == 0, result.stderr
    cells = state["subjects"]["proj/bug"]
    receipt_path = _canonical_receipt(bench, root, cells["gpe-verify"])
    receipt = json.loads(receipt_path.read_bytes())
    assert set(receipt["arms"]) == {"no-llm", "llm"}
    assert receipt["arms"]["no-llm"]["verification"]["verdict"] == "not_rejected"
    assert receipt["arms"]["llm"]["verification"]["verdict"] == "rejected"
    assert cells["gpe-verify"]["verified"] is True
    assert receipt["status"] == "completed"
    if paired:
        assert receipt["paired_result"]["path"] == "paired/paired-result.json"
    manifest = json.loads((root / "manifest.json").read_bytes())
    assert manifest["execution_policies"]["proj/bug"]["effective"]["case_timeout"] == 180
    assert manifest["resource_cap_enforcement"]["memory_bytes"] == "declared-only"


def test_no_candidate_final_is_explicitly_not_run(tmp_path):
    bench, env, _ = _campaign_fixture(tmp_path, {"proj/bug": {"no-llm": "no_candidate", "llm": "no_candidate"}})
    result, root, state = _run_campaign(bench, env)
    assert result.returncode == 0, result.stderr
    cell = state["subjects"]["proj/bug"]["gpe-verify"]
    assert cell["status"] == "skipped" and "no published" in cell["reason"]
    receipt = json.loads((root / cell["attempt_receipt"]).read_bytes())
    assert all(arm["status"] == "no_candidate" and "publication" not in arm for arm in receipt["arms"].values())
    assert receipt["verification"]["status"] == "skipped"


def test_fresh_single_arm_retry_never_reissues_completed_or_stale_sibling(tmp_path):
    bench, env, events = _campaign_fixture(tmp_path)
    first, root, state = _run_campaign(bench, env)
    assert first.returncode == 0, first.stderr
    original_receipt = _canonical_receipt(bench, root, state["subjects"]["proj/bug"]["gpe-verify"])
    original_files = {path: path.read_bytes() for path in original_receipt.parent.rglob("*.json")}
    second, next_root, next_state = _run_campaign(bench, env, "--from-stage", "gpe-no-llm")
    assert second.returncode == 0, second.stderr
    receipt_path = _canonical_receipt(bench, next_root, next_state["subjects"]["proj/bug"]["gpe-verify"])
    receipt = json.loads(receipt_path.read_bytes())
    assert receipt_path != original_receipt
    assert list(receipt["arms"]) == ["no-llm"]
    assert all(path.read_bytes() == data for path, data in original_files.items())
    before = events.read_bytes()
    resume, _, resumed_state = _run_campaign(bench, env, "--resume-attempt", original_receipt.parent.name)
    assert resume.returncode == 0, resume.stderr
    assert events.read_bytes() == before
    assert all(path.read_bytes() == data for path, data in original_files.items())
    assert all(cell["status"] == "skipped" for cell in resumed_state["subjects"]["proj/bug"].values())


def test_verification_only_requires_named_attempt_and_allocates_fresh_output(tmp_path):
    bench, env, _ = _campaign_fixture(tmp_path)
    first, root, state = _run_campaign(bench, env)
    assert first.returncode == 0, first.stderr
    path = _canonical_receipt(bench, root, state["subjects"]["proj/bug"]["gpe-verify"])
    retry, retry_root, retry_state = _run_campaign(bench, env, "--from-stage", "gpe-verify", "--source-attempt", path.parent.name)
    assert retry.returncode == 0, retry.stderr
    later = json.loads((retry_root / retry_state["subjects"]["proj/bug"]["gpe-verify"]["attempt_receipt"]).read_bytes())
    original = json.loads(path.read_bytes())
    assert later["source_attempt_id"] == original["attempt_id"]
    assert later["verification_summary"]["path"] != original["verification_summary"]["path"]
    refused, _, _ = _run_campaign(bench, env, "--from-stage", "gpe-verify")
    assert refused.returncode != 0 and "requires --source-attempt" in refused.stderr


def test_shared_preparation_admits_both_consumers_before_owner_closure(tmp_path):
    bench, env, events_path = _campaign_fixture(tmp_path, {"proj/bug": {"owner_seconds": 2}})
    result, root, state = _run_campaign(bench, env, "--shared-original")
    assert result.returncode == 0, result.stderr
    events = [json.loads(line) for line in events_path.read_text().splitlines()]
    assert sum(event["kind"] == "original-start" for event in events) == 1
    joined = [event for event in events if event["kind"] == "consumed-preparation"]
    assert len(joined) == 2 and joined[0]["path"] == joined[1]["path"]
    stop = next(event["time"] for event in events if event["kind"] == "original-stop")
    assert all(event["time"] < stop for event in joined)
    receipt = json.loads((root / state["subjects"]["proj/bug"]["gpe-verify"]["attempt_receipt"]).read_bytes())
    assert receipt["preparation_cleanup"]["reaped"] is True
    assert receipt["preparation_cleanup"]["exit"] == 0


@pytest.mark.parametrize('failed', ['no-llm', 'llm'])
def test_failed_paired_peer_preserves_other_final(tmp_path, failed):
    bench, env, _ = _campaign_fixture(tmp_path, {'proj/bug': {'failed_peer': failed}})
    result, root, state = _run_campaign(bench, env, '--paired')
    assert result.returncode == 1
    jobs = state['subjects']['proj/bug']
    assert jobs['gpe-paired']['status'] == 'failed'
    assert jobs['gpe-verify']['status'] == 'ok'
    arms = json.loads((root / jobs['gpe-verify']['attempt_receipt']).read_bytes())['arms']
    peer = 'llm' if failed == 'no-llm' else 'no-llm'
    assert arms[peer]['verification']['verified'] is True and arms[peer]['publication']
    assert arms[failed]['verification']['verified'] is False and 'publication' not in arms[failed]


@pytest.mark.parametrize('exit_code,seconds', [(9, .2), (0, 3)])
def test_ready_is_not_a_successful_owner_exit(tmp_path, exit_code, seconds):
    bench, env, _ = _campaign_fixture(tmp_path, {'proj/bug': {'owner_seconds': seconds, 'owner_exit': exit_code}})
    result, root, state = _run_campaign(bench, env, '--prepare-only', '--subject-timeout', '1.5')
    assert result.returncode == 1
    cell = state['subjects']['proj/bug']['gpe-prepare']
    assert cell['status'] == 'failed' and cell['budget_stop'] is (exit_code == 0)
    receipt = json.loads((root / cell['attempt_receipt']).read_bytes())
    assert receipt['status'] == 'failed' and receipt['preparation_cleanup']['reaped']
    assert len((root / 'gpe-prepare.tsv').read_text().splitlines()) == 2


def test_resume_in_final_reservation_preserves_publications_and_held_out(tmp_path):
    bench, env, events = _campaign_fixture(tmp_path)
    (bench / 'proj/bug/held-out').write_bytes(b'independent normal input')
    first, root, state = _run_campaign(bench, env, '--subject-timeout', '120', '--held-out-input', 'held-out')
    assert first.returncode == 0, first.stderr
    saved = _canonical_receipt(bench, root, state['subjects']['proj/bug']['gpe-verify'])
    receipt = json.loads(saved.read_bytes())
    receipt['status'] = 'interrupted'
    receipt.pop('verification_summary')
    for arm in receipt['arms'].values():
        arm.pop('verification')
    receipt['schedule']['clock']['elapsed'] = receipt['schedule']['bounds']['coordinator_end'] + 1
    saved.write_text(json.dumps(receipt))
    start = len(events.read_text().splitlines())
    retry, _, _ = _run_campaign(bench, env, '--resume-attempt', receipt['attempt_id'])
    assert retry.returncode == 0, retry.stderr
    verification, = [json.loads(line) for line in events.read_text().splitlines()[start:]
                      if json.loads(line)['kind'] == 'gpe-verify']
    assert verification['kind'] == 'gpe-verify'
    assert verification['args'][-2:] == ['--held-out-input', str(bench / 'proj/bug/held-out')]
    restored = json.loads(saved.read_bytes())
    for name, arm in restored['arms'].items():
        assert arm['publication'] == receipt['arms'][name]['publication']
        assert arm['verification']['verified'] is True
    rejected, _, _ = _run_campaign(bench, env, '--resume-attempt', receipt['attempt_id'], '--held-out-input', 'other')
    assert rejected.returncode == 1
    assert json.loads(saved.read_bytes()) == restored


@pytest.mark.parametrize('combined', [False, True])
@pytest.mark.parametrize('shared', [False, True])
def test_no_llm_keeps_fresh_init_full_search_and_final(tmp_path, combined, shared):
    subjects = {'loftix/proj/a': {}, 'arvo/proj/b': {}} if combined else {'proj/bug': {}}
    bench, env, events = _campaign_fixture(tmp_path, subjects)
    options = ['--combined', '--exp-list', 'exp.list'] if combined else []
    if shared:
        options.append('--shared-original')
    result, root, state = _run_campaign(bench, env, '--no-llm', '--jobs', '64', *options)
    assert result.returncode == 0, result.stderr
    rows = [json.loads(line) for line in events.read_text().splitlines()]
    for subject, cells in state['subjects'].items():
        stages = [row for row in rows if row['subject'] == subject]
        assert stages[0]['kind'] == 'taosc-init'
        arm, = [row for row in stages if row['kind'] == 'gpe-run']
        assert arm['args'][0] == 'no-llm' and '--fixed-only' not in arm['args']
        assert any(row['kind'] == 'gpe-verify' for row in stages)
        assert cells['gpe-llm']['status'] == 'skipped'
        assert '--no-llm' in cells['gpe-llm']['reason']
        receipt = json.loads(_canonical_receipt(bench, root, cells['gpe-verify'], subject).read_bytes())
        assert list(receipt['arms']) == ['no-llm']
        assert receipt['dispatch']['no_llm'] is True
        assert receipt['arms']['no-llm']['verification']['status'] == 'completed'
        if combined:
            cohort, name = subject.split('/', 1)
            local = bench / cohort / 'logs/experiment-taosc-llm' / root.name
            local_cells = json.loads((local / 'state.json').read_bytes())['subjects'][name]
            assert local_cells['gpe-llm']['status'] == 'skipped'
            assert local_cells['gpe-verify']['status'] == 'ok'
            assert json.loads((local / 'manifest.json').read_bytes())['no_llm'] is True
    assert json.loads((root / 'manifest.json').read_bytes())['no_llm'] is True


@pytest.mark.parametrize('options', [('--workflow', 'staged'), ('--paired',),
                                    ('--from-stage', 'gpe-llm'), ('--from-stage', 'gpe-paired'),
                                    ('--session-feedback',)])
def test_no_llm_rejects_conflicting_modes_before_dispatch(tmp_path, options):
    bench, env, events = _campaign_fixture(tmp_path)
    result = subprocess.run([sys.executable, str(SCRIPTS / 'experiment.py'), 'run', 'init',
        '--workflow', 'gpe', '--no-llm', *options], cwd=bench, env=env,
        capture_output=True, text=True, timeout=5)
    assert result.returncode != 0 and '--no-llm' in result.stderr
    assert not events.exists() and not (bench / 'logs').exists()


def test_no_llm_refuses_resume_that_would_reenable_model(tmp_path, helper):
    bench, env, events = _campaign_fixture(tmp_path)
    source = _attempt(helper, bench / 'proj/bug/init-gpe/attempts/old')
    before = source.read_bytes()
    result, _, state = _run_campaign(bench, env, '--no-llm', '--resume-attempt', 'old')
    assert result.returncode == 1
    assert '--no-llm cannot resume' in state['subjects']['proj/bug']['taosc-init']['error']
    assert not events.exists() and source.read_bytes() == before


@pytest.mark.parametrize('options', [('--from-stage', 'gpe-no-llm'), ('--fixed-only',), ('--no-llm',)])
def test_provider_free_attempts_use_ordinary_job_capacity(tmp_path, options):
    subjects = {f'proj/bug{i}': {'no-llm_sleep': .5} for i in range(2)}
    bench, env, events = _campaign_fixture(tmp_path, subjects)
    result, _, state = _run_campaign(bench, env, *options, '--no-gpe-verify')
    assert result.returncode == 0, result.stderr
    sequence = [json.loads(line)['kind'] for line in events.read_text().splitlines()]
    assert sequence.index('arm-done') > max(i for i, name in enumerate(sequence) if name == 'gpe-run')
    for jobs in state['subjects'].values():
        assert 'verification_summary' not in jobs['gpe-verify']


@pytest.mark.parametrize('version', ['v1', 'v3'])
def test_incompatible_preparation_rejected_before_new_attempt(tmp_path, helper, version):
    bench, env, events = _campaign_fixture(tmp_path)
    attempts = bench / 'proj/bug/init-gpe/attempts'
    source = _attempt(helper, attempts / 'old')
    saved = helper._load_attempt(source)
    manifest = source.parent / 'preparation.json'
    helper._atomic(manifest, {'format': f'gpe-shared-preparation-{version}',
                              'execution_policy': saved['execution_policy'], 'status': 'closed'})
    saved['preparation'] = helper._reference(manifest, source.parent)
    helper._atomic(source, saved)
    result, _, state = _run_campaign(bench, env, '--from-stage', 'gpe-no-llm', '--reuse-attempt', 'old')
    assert result.returncode != 0
    assert 'gpe-shared-preparation-v2' in state['subjects']['proj/bug']['gpe-no-llm']['error']
    assert list(attempts.iterdir()) == [source.parent]
    assert not events.exists() and helper._load_attempt(source) == saved


def test_preparation_only_and_named_reuse_do_not_start_second_original(tmp_path):
    bench, env, events = _campaign_fixture(tmp_path)
    initial, root, state = _run_campaign(bench, env, "--prepare-only")
    assert initial.returncode == 0, initial.stderr
    source = _canonical_receipt(bench, root, state["subjects"]["proj/bug"]["gpe-prepare"])
    original = source.read_bytes()
    second, _, _ = _run_campaign(bench, env, "--from-stage", "gpe-no-llm", "--reuse-attempt", source.parent.name)
    assert second.returncode == 0, second.stderr
    all_events = [json.loads(line) for line in events.read_text().splitlines()]
    assert sum(event["kind"] == "original-start" for event in all_events) == 1
    assert source.read_bytes() == original
    paired, _, state = _run_campaign(bench, env, '--paired', '--reuse-attempt', source.parent.name)
    assert paired.returncode == 0, paired.stderr
    assert state['subjects']['proj/bug']['gpe-paired']['status'] == 'ok'
    manifest = source.parent / json.loads(original)["preparation"]["path"]
    manifest.unlink()
    failed, _, _ = _run_campaign(bench, env, "--from-stage", "gpe-no-llm", "--reuse-attempt", source.parent.name)
    assert failed.returncode != 0
    assert sum(json.loads(line)["kind"] == "original-start" for line in events.read_text().splitlines()) == 1


# Real Just recipes use a shim coordinator/verifier, but *actual* RSS/timeout
# enforcement executes harmless Python guests through the production worker.
_RECIPE_UV = r'''
import json, os, sys, types
from pathlib import Path
args = sys.argv[1:]
assert args[:2] == ['run', '--project'], args
if args[3] == 'python':
    if args[5] == 'verify':
        sys.path.insert(0, str(Path(args[4]).parent))
        import gpe_campaign
        from binradar.qasan_execution import execute, Limits
        def verify(path, output, **kw):
            output.mkdir(parents=True)
            effective = kw['execution_policy']['effective']
            result = execute([sys.executable, '-c', 'print("benign FINAL")'], limits=Limits(effective['memory_mb']),
                             env={'PATH': os.environ['PATH']}, cwd=output, timeout=effective['case_timeout'])
            assert result.success, result.failure_reason
            rec = dict(format='gpe-verification-v1', verdict='not_rejected', verified=True,
                       coverage='complete', final_observed=True, effective=effective)
            (output / 'gpe-final.json').write_text(json.dumps(rec))
            return rec
        sys.modules['binradar.gpe_verification'] = types.SimpleNamespace(verify_published=verify)
        sys.argv = args[4:]
        sys.exit(gpe_campaign.main())
    os.execv(sys.executable, [sys.executable, *args[4:]])
assert args[3] == 'taosc-llm-gpe', args
assert 'TAOSC_GUARD' not in os.environ
source = Path(args[args.index('--source') + 1])
assert not (source / 'stack-size').exists()
from binradar.gpe_policy import load_execution_policy
from binradar.qasan_execution import execute, Limits
out = Path(args[args.index('--output') + 1]); out.mkdir(parents=True, exist_ok=True)
policy = load_execution_policy(Path(args[args.index('--execution-policy') + 1]))
effective = policy['effective']
if args[4] == 'coordinate-paired' or '--mode' in args and args[args.index('--mode') + 1] == 'llm':
    assert args[args.index('--rea') + 1].endswith('/bin/rea')
    assert ('--session-feedback' in args) == (os.environ['EXPECT_REVIEW'] == 'yes')
else:
    assert '--session-feedback' not in args
# A bounded worker, not just argv inspection: the configured RSS watchdog kills
# a large harmless allocation; its independent execution timeout kills a sleep.
memory = execute([sys.executable, '-c', 'import time; x=bytearray(96*1024*1024); time.sleep(3)'],
                 limits=Limits(32), env={'PATH': os.environ['PATH']}, cwd=out, timeout=1)
assert memory.failure_reason == 'memory_limit', memory.failure_reason
timed = execute([sys.executable, '-c', 'import time; time.sleep(3)'], limits=Limits(effective['memory_mb']),
                env={'PATH': os.environ['PATH']}, cwd=out, timeout=min(.5, effective['case_timeout']))
assert not timed.success
normal = execute([sys.executable, '-c', 'print("bounded benign guest")'], limits=Limits(effective['memory_mb']),
                 env={'PATH': os.environ['PATH']}, cwd=out, timeout=effective['case_timeout'])
assert normal.success, normal.failure_reason
(out / 'effective-guest.json').write_text(json.dumps(dict(effective=effective, memory=memory.failure_reason, timeout=timed.failure_reason)))
pub = dict(format='gpe-synthesis-publication-v1', verified=False, generation_id='gen-1',
           scope_digest='scope-1', epoch_id='ep-1', artifact=dict(sha256='a'*64), descriptor='0100', candidate=dict(id='candidate-1'))
arm = dict(format='gpe-subject-result-v1', status='evaluated', reconciled=True, verified=False, candidate=pub)
if args[4] == 'coordinate-paired':
    for name in ('no-llm', 'llm'):
        child = out / 'arms' / name; child.mkdir(parents=True)
        (child / 'result.json').write_text(json.dumps(arm))
    result = dict(format='gpe-paired-result-v1', verified=False, matched=True, arms={'no-llm': arm, 'llm': arm})
    (out / 'paired-result.json').write_text(json.dumps(result))
else:
    result = arm
    (out / 'result.json').write_text(json.dumps(result))
print(json.dumps(result))
'''


@pytest.mark.parametrize("cohort", ["loftix", "arvo"])
@pytest.mark.parametrize("paired", [False, True])
@pytest.mark.parametrize("override", [False, True])
def test_actual_recipes_freeze_policy_and_enforce_benign_guest_limits(tmp_path, cohort, paired, override):
    if shutil.which("just") is None:
        pytest.skip("just is not installed")
    bench = tmp_path / "bench"
    subject, tools = bench / "proj/bug", tmp_path / "tools"
    work = subject / "init"
    work.mkdir(parents=True); tools.mkdir()
    (bench / "exp.list").write_text("proj/bug\n")
    (subject / "Justfile").write_text(f'import "{ROOT / "benchmarks" / cohort / (cohort + ".justfile")}"\n')
    evidence = {"args": "prog @@\n", "poc": "input/poc/benign", "weakness": "CWE-617\n",
                "patch-location": "0x401000\n", "destinations": "0x401010\n", "patch-format": "ERM generic\n",
                "trace/qasan.log": "saved benign fixture\n", "prog.orig": "fixture", "input/poc/benign": "hello"}
    for name, value in evidence.items():
        path = work / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(value)
    config = ('BINARY="prog"\nTEST_CMD="@@"\nPOC_INPUT="input/poc/benign"\nPOC_DIR="input/poc"\n'
              'BINRADAR_QEMU_EXEC_TIMEOUT="180"\nBINRADAR_QEMU_MEMORY_MB="12288"\n'
              'BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP="900"\nTAOSC_LLM_WARM_TIMEOUT="0"\n'
              'TAOSC_LLM_OBSERVATION_TIMEOUT="1800"\nBRCACHE_MAX_CAPTURE_BYTES="67108864"\n')
    (subject / "config.env").write_text(config)
    (work / "config.env").write_text(config)
    guix = tools / 'guix'
    guix.write_text('#!/bin/sh\necho "unexpected GPE helper resolution" >&2\nexit 97\n')
    guix.chmod(0o755)
    uv = tools / "uv"; uv.write_text(f"#!{sys.executable}\n" + _RECIPE_UV); uv.chmod(0o755)
    setup = tools / "binradar-setup"
    setup.write_text(f'#!{sys.executable}\nfrom pathlib import Path\nimport os,sys\n'
                     'from binradar.binradar_setup import _generate_concrete\n'
                     'with open(os.environ["SETUP_CALLS"], "a") as stream: stream.write("setup\\n")\n'
                     '_generate_concrete(Path(sys.argv[sys.argv.index("-c") + 1]), Path(sys.argv[sys.argv.index("-w") + 1]))\n')
    setup.chmod(0o755)
    env = {**_clean_environment(), "PATH": f'{tools}:{os.environ["PATH"]}',
           "PYTHONPATH": os.pathsep.join((str(ROOT), str(ROOT / "utils/taosc-llm/src"))),
           "BINARY": "prog", "POC_INPUT": "input/poc/benign", "POC_DIR": "input/poc", "GUIX_SPEC": "fixture",
           "TEST_CMD": "@@", "SETUP_CALLS": str(tmp_path / "setup-calls")}
    env['EXPECT_REVIEW'] = 'no' if override else 'yes'
    options = (["--paired"] if paired else []) + (
        ["--case-timeout", ".5", "--memory-mb", "32", "--no-session-feedback"] if override else [])
    result, root, state = _run_campaign(bench, env, "--from-stage", "gpe-synthesis", *options)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "setup-calls").read_text().splitlines() == ["setup"]
    receipt_path = _canonical_receipt(bench, root, state["subjects"]["proj/bug"]["gpe-verify"])
    receipt = json.loads(receipt_path.read_bytes())
    assert receipt["execution_policy"]["effective"]["case_timeout"] == (.5 if override else 180)
    assert receipt["execution_policy"]["effective"]["memory_mb"] == (32 if override else 12288)
    assert receipt["execution_policy"]["origins"]["memory_mb"] == ("option" if override else "subject")
    assert receipt["execution_policy"]["effective"]["warm_timeout"] == 0
    assert receipt["execution_policy"]["effective"]["capture_max_bytes"] == 67108864
    assert all(arm["verification"]["verified"] is True for arm in receipt["arms"].values())
    guests = list(receipt_path.parent.rglob("effective-guest.json"))
    assert len(guests) == (1 if paired else 2)
    assert all(json.loads(path.read_bytes())["memory"] == "memory_limit" for path in guests)
    assert (work / "config.env").read_text() == config
    assert not (work / "execution-policy.json").exists()
    for name, value in evidence.items():
        assert (work / name).read_text() == value


@pytest.mark.parametrize('subcommand', ['coordinate', 'coordinate-paired'])
@pytest.mark.parametrize('explicit_policy', [False, True])
@pytest.mark.parametrize('scheduling_override', [False, True])
def test_prepared_launch_enters_real_consumer_without_original_setup(
        helper, tmp_path, monkeypatch, subcommand, explicit_policy, scheduling_override):
    from binradar.concrete_stream import ConcreteWriter, HEADER
    from binradar.gpe_generation import _run_binding

    prepared = tmp_path / 'shared preparation'
    work, concrete = prepared / 'workdir', prepared / 'concrete'
    work.mkdir(parents=True)
    concrete.mkdir()
    (work / 'destinations').write_text('0x401010\n0x401020\n')
    plan = prepared / 'plan.json'
    plan.write_text(json.dumps({'schema_version': 1, 'analysis_status': 'no_additional_separating_slot',
        'slots': [], 'artifact_orig_sha256': hashlib.sha256(b'original').hexdigest(), 'patch_location': '0x401000'}))
    identity = {'schema_version': 1, 'kind': 'original-only-minimizer', 'binary': 'fixture',
                'original_sha256': hashlib.sha256(b'original').hexdigest(), 'invocation': ['@@'],
                'patch_location': '0x401000', 'poc': {'path': 'poc', 'sha256': hashlib.sha256(b'control').hexdigest()}}
    (concrete / 'original-identity.json').write_text(json.dumps(identity))
    (concrete / 'minimizer.sbsv').write_bytes(HEADER)
    writer = ConcreteWriter(concrete, identity, started_at=1)
    writer.close('cancelled')
    binding, _ = _run_binding(concrete)
    policy = _policy(memory_mb=32)
    manifest = prepared / 'preparation.json'
    manifest.write_text(json.dumps({'format': 'gpe-shared-preparation-v2', 'status': 'closed',
        'owner': {'pid': os.getpid()}, 'workdir': 'workdir', 'concrete_run': 'concrete',
        'plan': plan.name, 'plan_sha256': hashlib.sha256(plan.read_bytes()).hexdigest(),
        'run': binding, 'execution_policy': policy}))
    consumer_policy = _policy(memory_mb=32, warm_timeout=0) if scheduling_override else policy
    policy_file = prepared / 'execution-policy.json'
    policy_file.write_text(json.dumps(consumer_policy))
    original = {path: path.read_bytes() for path in prepared.rglob('*') if path.is_file()}
    monkeypatch.setattr(helper, '_setup', lambda *args: pytest.fail('prepared consumer attempted original setup'))
    monkeypatch.setenv('BINRADAR_QEMU_MEMORY_MB', 'invalid-ambient-policy')
    results = []

    def execute(_executable, command, _environment):
        # Keep the actual CLI/parser/coordinator and durable budget stop. Only
        # replace uv exec; no generation, target or provider may start at expiry.
        env = {**_clean_environment(), 'PYTHONPATH': os.pathsep.join((str(ROOT), str(ROOT / 'utils/taosc-llm/src')))}
        completed = subprocess.run([sys.executable, '-m', 'taosc_llm.incremental', *command[5:]],
            env=env, text=True, capture_output=True, timeout=5)
        assert completed.returncode == 0, completed.stderr
        results.append(json.loads(completed.stdout))

    monkeypatch.setattr(helper.os, 'execvpe', execute)
    options = [f'--preparation={manifest}', '--system-only', '--remaining-timeout', '0.000000001']
    if explicit_policy:
        options += ['--execution-policy', str(policy_file)]
    elif scheduling_override:
        options += ['--warm-timeout', '0']
    output = tmp_path / 'consumer'
    helper._launch(tmp_path / 'absent-original-init', output, ROOT / 'utils/taosc-llm', subcommand, options)
    result, = results
    arm = result['arms']['no-llm'] if subcommand == 'coordinate-paired' else result
    assert arm['status'] == 'partial' and arm['candidate'] is None and arm['verified'] is False
    assert arm['reason'] == {'build': 'stage-deadline'}
    assert arm['execution_policy'] == consumer_policy and arm['concrete_run'] == str(concrete)
    assert arm['preparation'] == str(manifest)
    assert all(path.read_bytes() == data for path, data in original.items())
    assert not list(output.rglob('original-identity.json'))

    if shutil.which('just') and not explicit_policy:
        cohort = 'arvo' if subcommand == 'coordinate-paired' else 'loftix'
        mode = 'paired' if subcommand == 'coordinate-paired' else 'no-llm'
        justfile = tmp_path / 'Justfile'
        justfile.write_text(f'import "{ROOT / "benchmarks" / cohort / (cohort + ".justfile")}"\n')
        uv = tmp_path / 'uv'
        uv.write_text(f'#!{sys.executable}\nimport os, sys\nargs = sys.argv[4:]\n'
                      'if args[0] == "taosc-llm-gpe":\n'
                      '    args = ["-m", "taosc_llm.incremental", *args[1:]]\n'
                      'else:\n    assert args.pop(0) == "python"\n'
                      'os.execv(sys.executable, [sys.executable, *args])\n')
        uv.chmod(0o755)
        env = {**_clean_environment(), 'PATH': f'{tmp_path}:{os.environ["PATH"]}',
               'PYTHONPATH': os.pathsep.join((str(ROOT), str(ROOT / 'utils/taosc-llm/src'))),
               'BINARY': 'fixture', 'POC_INPUT': 'poc', 'TEST_CMD': '@@', 'GUIX_SPEC': 'fixture'}
        # Simulate startup spending the entire relative allowance before the
        # real consumer reaches dispatch. No generation is admissible now.
        env['BINRADAR_EXPERIMENT_COORDINATOR_DEADLINE'] = str(time.monotonic() - 1)
        recipe_options = list(options)
        recipe_options[recipe_options.index('--remaining-timeout') + 1] = '120'
        actual = subprocess.run(['just', '--justfile', str(justfile), 'gpe-run', mode, 'missing-init',
                                 'recipe-output', *recipe_options], env=env, capture_output=True,
                                text=True, timeout=10)
        assert actual.returncode == 0, actual.stderr
        actual_arm = json.loads(actual.stdout)
        if mode == 'paired':
            actual_arm = actual_arm['arms']['no-llm']
        assert actual_arm['preparation'] == str(manifest)
        assert actual_arm['status'] == 'partial' and actual_arm['candidate'] is None
        assert not (prepared / 'generations').exists()
        assert not (tmp_path / 'missing-init').exists()


@pytest.mark.parametrize('stage', [None, 'gpe-synthesis', 'gpe-no-llm', 'gpe-llm', 'gpe-prepare'])
def test_publication_source_attempt_cannot_be_used_for_fresh_synthesis(tmp_path, stage):
    bench, env, events = _campaign_fixture(tmp_path)
    args = [] if stage is None else ['--from-stage', stage]
    result = subprocess.run([sys.executable, str(SCRIPTS / 'experiment.py'), 'run', 'init',
        '--workflow', 'gpe', '--source-attempt', 'old-both-arms', *args],
        cwd=bench, env=env, capture_output=True, text=True, timeout=5)
    assert result.returncode != 0
    assert '--source-attempt requires --from-stage gpe-verify' in result.stderr
    assert not events.exists()
    assert not (bench / 'logs').exists()


def test_receipt_hashing_supports_python_without_file_digest(helper, tmp_path, monkeypatch):
    monkeypatch.delattr(hashlib, 'file_digest', raising=False)
    saved = tmp_path / 'saved.json'
    payload = b'benign saved evidence\n' * 60000
    saved.write_bytes(payload)
    reference = helper._reference(saved, tmp_path)
    assert reference == {'path': 'saved.json', 'sha256': hashlib.sha256(payload).hexdigest()}
    assert helper._referenced(reference, tmp_path) == saved


def test_setup_failure_keeps_diagnostics_off_authoritative_stdout(tmp_path):
    work, tools = tmp_path / "init", tmp_path / "tools"
    work.mkdir(); tools.mkdir()
    setup = tools / "binradar-setup"
    setup.write_text(f'#!{sys.executable}\nimport sys\nprint("setup diagnostic")\nprint("setup failed", file=sys.stderr)\nsys.exit(7)\n')
    setup.chmod(0o755)
    result = subprocess.run([sys.executable, str(SCRIPTS / "gpe_campaign.py"), "setup", str(work)],
                            env={**os.environ, "PATH": f'{tools}:{os.environ["PATH"]}'}, capture_output=True, text=True, timeout=5)
    assert result.returncode != 0 and result.stdout == ""
    assert "setup diagnostic" in result.stderr and "setup failed" in result.stderr
    assert not (work / "generate-concrete.env").exists()


@pytest.mark.parametrize('overrun', [.001, 10.0])
def test_committed_final_survives_host_return_overrun(helper, tmp_path, monkeypatch, overrun):
    receipt = _attempt(helper, tmp_path / "selected")
    now = [0.0]
    monkeypatch.setattr(helper.time, "monotonic", lambda: now[0])

    def slow_response(path, output, options):
        now[0] = 50 + overrun if path.parent.name == 'no-llm' else now[0]

    _install_verifier(monkeypatch, slow_response)
    summary = helper._verify(tmp_path, receipt, tmp_path / "out", deadline_monotonic=100)
    assert summary['verified'] is True
    for name, arm in summary['arms'].items():
        final = json.loads((tmp_path / 'out' / name / 'gpe-final.json').read_bytes())
        assert arm['status'] == 'completed'
        assert all(arm[key] == final[key] for key in ('verified', 'verdict', 'coverage'))
    assert summary['arms']['no-llm']['budget']['return_overrun_seconds'] == pytest.approx(overrun)


def test_unsaved_verifier_claim_cannot_become_final(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / "selected", ("no-llm",))
    _install_verifier(monkeypatch, lambda *args: {"verdict": "not_rejected", "verified": True, "coverage": "complete"})
    summary = helper._verify(tmp_path, receipt, tmp_path / "out", deadline_monotonic=time.monotonic() + 10)
    assert summary["verified"] is False
    assert "did not save" in summary["arms"]["no-llm"]["reason"]


@pytest.mark.parametrize("field,value", [("case_timeout", "-1"), ("warm_timeout", "nan"),
                                         ("memory_mb", "0"), ("capture_max_bytes", "67108865")])
def test_invalid_recipe_policy_fails_before_setup(helper, tmp_path, monkeypatch, field, value):
    source = tmp_path / "source"
    source.mkdir()
    called = []
    monkeypatch.setattr(helper, "_setup", lambda *args: called.append(True))
    with pytest.raises(ValueError, match=field):
        helper._launch(source, tmp_path / "out", tmp_path, "coordinate", ["--" + field.replace("_", "-"), value])
    assert called == [] and not (tmp_path / "out").exists()


def test_init_exhaustion_does_not_launch_arms_or_unbounded_final(tmp_path):
    bench, env, events_path = _campaign_fixture(tmp_path, {"proj/bug": {"init_sleep": 1}})
    result, root, state = _run_campaign(bench, env, "--subject-timeout", ".3")
    assert result.returncode != 0
    cells = state["subjects"]["proj/bug"]
    assert cells["taosc-init"]["status"] == "failed"
    assert cells["gpe-no-llm"]["status"] == "skipped"
    assert cells["gpe-verify"]["status"] == "skipped"
    events = [json.loads(line) for line in events_path.read_text().splitlines()] if events_path.exists() else []
    assert not any(event["kind"] in ("gpe-run", "gpe-verify") for event in events)
    receipt = json.loads((root / cells["taosc-init"]["attempt_receipt"]).read_bytes())
    assert all(arm["status"] == "unavailable" for arm in receipt["arms"].values())


def test_fixed_diagnostic_stays_no_llm_and_exposes_all_actions(tmp_path):
    bench, env, events_path = _campaign_fixture(tmp_path)
    result, root, state = _run_campaign(bench, env, "--fixed-only", "--max-destinations", "all")
    assert result.returncode == 0, result.stderr
    events = [json.loads(line) for line in events_path.read_text().splitlines()]
    modes = [event["args"][0] for event in events if event["kind"] == "gpe-run"]
    assert modes == ["no-llm"]
    receipt = json.loads((root / state["subjects"]["proj/bug"]["gpe-no-llm"]["attempt_receipt"]).read_bytes())
    assert list(receipt["arms"]) == ["no-llm"]
    assert receipt["dispatch"]["max_destinations"] == "all"
    assert receipt["dispatch"]["fixed_only"] is True
    assert receipt['schedule']['bounds']['final_reserve'] == 0
    assert receipt['schedule']['requested']['verification_enabled'] is False
    assert state['subjects']['proj/bug']['gpe-verify']['status'] == 'skipped'


def test_campaign_snapshot_retains_original_data_after_named_attempt_changes(tmp_path):
    bench, env, _ = _campaign_fixture(tmp_path)
    result, root, state = _run_campaign(bench, env)
    assert result.returncode == 0, result.stderr
    cell = state["subjects"]["proj/bug"]["gpe-verify"]
    snapshot = root / cell["attempt_receipt"]
    before = snapshot.read_bytes()
    canonical = _canonical_receipt(bench, root, cell)
    later = json.loads(canonical.read_bytes())
    later["arms"]["llm"]["verification"]["verdict"] = "unavailable"
    canonical.write_text(json.dumps(later))
    assert snapshot.read_bytes() == before
    assert hashlib.sha256(before).hexdigest() == cell["attempt_receipt_sha256"]
    summary = root / cell["verification_summary"]
    assert hashlib.sha256(summary.read_bytes()).hexdigest() == cell["verification_summary_sha256"]
    assert json.loads(before)["arms"]["llm"]["verification"]["verdict"] == "not_rejected"


def test_interrupt_and_named_resume_preserve_old_card_and_completed_arm(tmp_path):
    bench, env, events_path = _campaign_fixture(tmp_path, {"proj/bug": {"llm_sleep": 10}})
    command = [sys.executable, str(SCRIPTS / "experiment.py"), "run", "init", "--workflow", "gpe",
               "--jobs", "2", "--llm-jobs", "1", "--subject-timeout", "8", "--graceful-timeout", ".1"]
    process = subprocess.Popen(command, cwd=bench, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        limit = time.monotonic() + 5
        while time.monotonic() < limit and process.poll() is None:
            events = [json.loads(line) for line in events_path.read_text().splitlines()] if events_path.exists() else []
            if any(event["kind"] == "gpe-run" and event["args"][0] == "llm" for event in events):
                live_root = (bench / 'logs/experiment-taosc-llm/latest').resolve()
                live_state = json.loads((live_root / 'state.json').read_bytes())
                completed = live_state['subjects']['proj/bug']['gpe-no-llm']
                if completed['status'] == 'ok':
                    live_receipt = json.loads((live_root / completed['attempt_receipt']).read_bytes())
                    if live_receipt['arms']['no-llm'].get('publication'):
                        break
            time.sleep(.01)
        else:
            pytest.fail("benign arms did not reach deterministic interrupt point")
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=4)
        assert process.returncode == 130, (stdout, stderr)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=3)
    original_root = (bench / "logs/experiment-taosc-llm/latest").resolve()
    state = json.loads((original_root / "state.json").read_bytes())
    assert state['subjects']['proj/bug']['gpe-verify']['status'] == 'cancelled'
    original_cell = state["subjects"]["proj/bug"]["gpe-no-llm"]
    snapshot = original_root / original_cell["attempt_receipt"]
    pinned = snapshot.read_bytes()
    canonical = _canonical_receipt(bench, original_root, original_cell)
    saved = json.loads(canonical.read_bytes())
    assert saved["status"] == "interrupted"
    assert original_cell['status'] == 'ok'
    assert saved['arms']['no-llm']['publication']
    policy = canonical.parent / "execution-policy.json"
    original_policy = policy.read_bytes()
    behavior = events_path.parent / "behavior.json"
    behavior.write_text(json.dumps({"proj/bug": {"llm_sleep": 0}}))
    before = [json.loads(line) for line in events_path.read_text().splitlines()]
    result, _, _ = _run_campaign(bench, env, "--resume-attempt", saved["attempt_id"])
    assert result.returncode == 0, result.stderr
    after = [json.loads(line) for line in events_path.read_text().splitlines()][len(before):]
    assert [event["args"][0] for event in after if event["kind"] == "gpe-run"] == ["llm"]
    resumed = json.loads(canonical.read_bytes())
    assert resumed["schedule"]["requested"]["subject_timeout"] == 8
    assert resumed["schedule"]["clock"]["elapsed"] >= saved["schedule"]["clock"]["elapsed"]
    assert policy.read_bytes() == original_policy
    assert snapshot.read_bytes() == pinned


def test_named_verification_override_records_source_and_final_policies(tmp_path):
    bench, env, _ = _campaign_fixture(tmp_path)
    first, root, state = _run_campaign(bench, env, "--memory-mb", "64")
    assert first.returncode == 0, first.stderr
    source = _canonical_receipt(bench, root, state["subjects"]["proj/bug"]["gpe-verify"])
    before = source.read_bytes()
    retry, next_root, next_state = _run_campaign(bench, env, "--from-stage", "gpe-verify",
        "--source-attempt", source.parent.name, "--memory-mb", "32")
    assert retry.returncode == 0, retry.stderr
    path = _canonical_receipt(bench, next_root, next_state["subjects"]["proj/bug"]["gpe-verify"])
    saved = json.loads(path.read_bytes())
    assert saved["execution_policy"]["effective"]["memory_mb"] == 32
    assert saved["source_execution_policy"]["effective"]["memory_mb"] == 64
    assert source.read_bytes() == before


@pytest.mark.parametrize('work_config', [False, True])
def test_campaign_prefers_subject_config_to_stripped_init_environment(tmp_path, work_config):
    bench, env, _ = _campaign_fixture(tmp_path)
    subject = bench / 'proj/bug'
    (subject / 'config.env').write_text('BINRADAR_QEMU_MEMORY_MB="12288"\nBRCACHE_MAX_CAPTURE_BYTES="67108864"\n')
    (subject / 'init').mkdir()
    (subject / 'init/generate-concrete.env').write_text('BINRADAR_QEMU_MEMORY_MB="6144"\n')
    if work_config:
        (subject / 'init/config.env').write_text('BINRADAR_QEMU_MEMORY_MB="8192"\nBRCACHE_MAX_CAPTURE_BYTES="1024"\n')
    result, root, state = _run_campaign(bench, env, '--from-stage', 'gpe-no-llm', '--no-gpe-verify')
    assert result.returncode == 0, result.stderr
    saved = json.loads((root / state['subjects']['proj/bug']['gpe-no-llm']['attempt_receipt']).read_bytes())
    assert saved['execution_policy']['effective']['memory_mb'] == (8192 if work_config else 12288)
    assert saved['execution_policy']['effective']['capture_max_bytes'] == (1024 if work_config else 67108864)


def _launch_fixture(tmp_path, monkeypatch, helper):
    work = tmp_path / 'init'
    work.mkdir()
    for name in ('args', 'poc', 'weakness', 'patch-location', 'destinations', 'patch-format', 'trace/qasan.log'):
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('benign frozen input\n')
    (work / 'generate-concrete.env').write_text('BINRADAR_QEMU_MEMORY_MB="6144"\n')
    monkeypatch.chdir(tmp_path)
    for key in tuple(os.environ):
        if key not in _clean_environment():
            monkeypatch.delenv(key)
    monkeypatch.setattr(helper, '_setup', lambda *args: None)
    commands = []
    monkeypatch.setattr(helper.os, 'execvpe', lambda _, command, environment: commands.append(command))
    return work, commands


@pytest.mark.parametrize('work_config', [False, True])
def test_direct_launch_prefers_complete_configuration(helper, tmp_path, monkeypatch, work_config):
    work, commands = _launch_fixture(tmp_path, monkeypatch, helper)
    (tmp_path / 'config.env').write_text('BRCACHE_MAX_CAPTURE_BYTES="67108864"\n')
    if work_config:
        (work / 'config.env').write_text('BRCACHE_MAX_CAPTURE_BYTES="1024"\n')
    helper._launch(work, tmp_path / 'out', tmp_path, 'coordinate', [])
    policy = json.loads(Path(commands[0][commands[0].index('--execution-policy') + 1]).read_bytes())
    assert policy['effective']['capture_max_bytes'] == (1024 if work_config else 67108864)


def test_direct_launch_resume_ignores_environment_and_replacement_keeps_old_policy(helper, tmp_path, monkeypatch):
    work, commands = _launch_fixture(tmp_path, monkeypatch, helper)
    out = tmp_path / 'out'
    helper._launch(work, out, tmp_path, 'coordinate', [])
    saved = out / 'execution-policy.json'
    before = saved.read_bytes()
    monkeypatch.setenv('BINRADAR_QEMU_MEMORY_MB', 'invalid-current-environment')
    helper._launch(work, out, tmp_path, 'coordinate', [])
    assert saved.read_bytes() == before
    with pytest.raises(ValueError, match='contradicts named resume'):
        helper._launch(work, out, tmp_path, 'coordinate', ['--memory-mb', '32'])
    helper._launch(work, out, tmp_path, 'coordinate', ['--overwrite', '--memory-mb', '32'])
    replacement = Path(commands[-1][commands[-1].index('--execution-policy') + 1])
    assert replacement != saved and saved.read_bytes() == before
    assert json.loads(replacement.read_bytes())['effective']['memory_mb'] == 32
    assert '--overwrite' in commands[-1]


def test_direct_journal_resume_and_overwrite_use_frozen_consumer_policy(helper, tmp_path, monkeypatch):
    work, _ = _launch_fixture(tmp_path, monkeypatch, helper)
    (work / 'generate-concrete.env').write_text('BINARY="benign"\nPOC_DIR="input"\nPOC_INPUT="input/normal"\nTEST_CMD="@@"\nBINRADAR_QEMU_MEMORY_MB="6144"\n')
    (work / 'benign.orig').write_bytes(b'inert fixture; no native execution permitted')
    (work / 'input').mkdir()
    (work / 'input/normal').write_bytes(b'benign control')
    completed = []
    def execute(_executable, command, environment):
        env = {**environment, 'PYTHONPATH': os.pathsep.join((str(ROOT), str(ROOT / 'utils/taosc-llm/src')))}
        result = subprocess.run([sys.executable, '-m', 'taosc_llm.incremental', *command[5:]],
                                env=env, capture_output=True, text=True, timeout=5)
        assert result.returncode == 0, result.stderr
        completed.append(json.loads(result.stdout))
    monkeypatch.setattr(helper.os, 'execvpe', execute)
    out = tmp_path / 'out'
    options = ['--mode', 'no-llm', '--system-only', '--remaining-timeout', '0.000000001']
    helper._launch(work, out, ROOT / 'utils/taosc-llm', 'coordinate', options)
    old_policy = (out / 'execution-policy.json').read_bytes()
    monkeypatch.setenv('BINRADAR_QEMU_MEMORY_MB', 'invalid-current-environment')
    helper._launch(work, out, ROOT / 'utils/taosc-llm', 'coordinate', options)
    helper._launch(work, out, ROOT / 'utils/taosc-llm', 'coordinate', [*options, '--overwrite', '--memory-mb', '32'])
    helper._launch(work, out, ROOT / 'utils/taosc-llm', 'coordinate', options)
    assert [record['execution_policy']['effective']['memory_mb'] for record in completed] == [6144, 6144, 32, 32]
    assert all(record['status'] == 'partial' and record['candidate'] is None for record in completed)
    assert (out / 'execution-policy.json').read_bytes() == old_policy


@pytest.mark.parametrize('subcommand', ['prepare', 'coordinate', 'coordinate-paired'])
@pytest.mark.parametrize('guard_state', ['absent', 'missing', 'nonexecutable'])
@pytest.mark.parametrize('stack', [None, '0\n', '8192\n', 'not measured\n'])
def test_direct_launch_needs_neither_guard_nor_stack_metadata(
        helper, tmp_path, monkeypatch, subcommand, guard_state, stack):
    work, commands = _launch_fixture(tmp_path, monkeypatch, helper)
    if stack is not None:
        (work / 'stack-size').write_text(stack)
    if guard_state != 'absent':
        guard = tmp_path / 'taosc-guard'
        if guard_state == 'nonexecutable':
            guard.write_text('not executable\n')
        monkeypatch.setenv('TAOSC_GUARD', str(guard))
    monkeypatch.setattr(helper.subprocess, 'check_output',
                        lambda *args, **kwargs: pytest.fail('GPE resolved an unused Taosc helper'))
    helper._launch(work, tmp_path / 'out', tmp_path, subcommand, [])
    command, = commands
    assert command[5] == subcommand
    assert command[command.index('--source') + 1] == str(work)
    assert '--stack-size' not in command
    if stack is None:
        assert not (work / 'stack-size').exists()
    else:
        assert (work / 'stack-size').read_text() == stack


def test_sigterm_unwinds_final_and_restores_handler(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / 'selected')
    previous = signal.getsignal(signal.SIGTERM)
    cleaned = []
    def interrupt(path, output, options):
        if path.parent.name == 'llm':
            try:
                os.kill(os.getpid(), signal.SIGTERM)
            finally:
                cleaned.append(True)
    _install_verifier(monkeypatch, interrupt)
    with pytest.raises(KeyboardInterrupt):
        helper._verify(tmp_path, receipt, tmp_path / 'out', deadline_monotonic=time.monotonic() + 10)
    assert cleaned == [True] and signal.getsignal(signal.SIGTERM) == previous
    summary = json.loads((tmp_path / 'out/summary.json').read_bytes())
    assert summary['arms']['no-llm']['verified'] is True
    assert summary['arms']['llm']['status'] == 'interrupted'


@pytest.mark.parametrize('options,allowed', [(['--warm-timeout', '0'], True),
                                             (['--planner-timeout', '10'], True),
                                             (['--memory-mb', '32'], False)])
def test_reuse_classifies_policy_changes_before_child_launch(tmp_path, options, allowed):
    bench, env, events = _campaign_fixture(tmp_path)
    first, root, state = _run_campaign(bench, env, '--prepare-only')
    assert first.returncode == 0, first.stderr
    source = _canonical_receipt(bench, root, state['subjects']['proj/bug']['gpe-prepare'])
    before = source.read_bytes()
    start = len(events.read_text().splitlines())
    result, _, _ = _run_campaign(bench, env, '--from-stage', 'gpe-no-llm', '--reuse-attempt', source.parent.name, *options)
    assert (result.returncode == 0) is allowed, result.stderr
    launched = [json.loads(line) for line in events.read_text().splitlines()[start:]]
    assert bool(launched) is allowed
    assert source.read_bytes() == before


@pytest.mark.parametrize('no_llm', [False, True])
def test_resume_retries_uncompleted_init_before_arms(tmp_path, no_llm):
    bench, env, events = _campaign_fixture(tmp_path)
    first, root, state = _run_campaign(bench, env, '--no-gpe-verify', *(['--no-llm'] if no_llm else []))
    assert first.returncode == 0, first.stderr
    source = _canonical_receipt(bench, root, state['subjects']['proj/bug']['gpe-no-llm'])
    saved = json.loads(source.read_bytes())
    saved.update(status='interrupted', init_completed=False)
    saved['arms'] = {name: {'status': 'pending'} for name in saved['arms']}
    source.write_text(json.dumps(saved))
    start = len(events.read_text().splitlines())
    resumed, _, _ = _run_campaign(bench, env, '--resume-attempt', source.parent.name)
    assert resumed.returncode == 0, resumed.stderr
    added = [json.loads(line) for line in events.read_text().splitlines()[start:]]
    assert added[0]['kind'] == 'taosc-init' and added[0]['retry_partial'] == '1'
    assert sorted(row['args'][0] for row in added if row['kind'] == 'gpe-run') == (
        ['no-llm'] if no_llm else ['llm', 'no-llm'])
    assert json.loads(source.read_bytes())['init_completed'] is True


def test_subject_settlement_releases_named_attempt_lock(tmp_path):
    bench, env, events = _campaign_fixture(tmp_path, {'proj/a': {}, 'proj/b': {'previous_subject': 'proj/a'}})
    result, _, _ = _run_campaign(bench, env, '--no-gpe-verify', '--jobs', '1')
    assert result.returncode == 0, result.stderr
    assert any(json.loads(line)['kind'] == 'previous-attempt-unlocked' for line in events.read_text().splitlines())


def test_shared_owner_cpu_admission_is_not_throttled_by_llm_jobs(tmp_path):
    bench, env, events = _campaign_fixture(tmp_path, {'proj/a': {'owner_seconds': 1}, 'proj/b': {'owner_seconds': .1}})
    result, _, _ = _run_campaign(bench, env, '--shared-original')
    assert result.returncode == 0, result.stderr
    rows = [json.loads(line) for line in events.read_text().splitlines()]
    second_init = next(row['time'] for row in rows if row['subject'] == 'proj/b' and row['kind'] == 'taosc-init')
    first_close = next(row['time'] for row in rows if row['subject'] == 'proj/a' and row['kind'] == 'original-stop')
    assert second_init < first_close


def test_shared_owner_stays_in_subject_limit_without_extra_foreground_slot(tmp_path):
    subjects = {'proj/a': {'owner_seconds': .6}, 'proj/b': {'owner_seconds': .6}}
    bench, env, events = _campaign_fixture(tmp_path, subjects)
    result, root, _ = _run_campaign(bench, env, '--shared-original', '--fixed-only', '--gpe-verify', '--jobs', '1')
    assert result.returncode == 0, result.stderr
    rows = [json.loads(line) for line in events.read_text().splitlines()]
    first = [row for row in rows if row['subject'] == 'proj/a']
    first_close = next(row['time'] for row in first if row['kind'] == 'original-stop')
    assert next(row['time'] for row in first if row['kind'] == 'consumed-preparation') < first_close
    assert next(row['time'] for row in first if row['kind'] == 'gpe-verify') >= first_close
    first_settled = next(row['time'] for row in first if row['kind'] == 'verify-done')
    assert next(row['time'] for row in rows if row['subject'] == 'proj/b' and row['kind'] == 'taosc-init') >= first_settled
    owners = set()
    for row in rows:
        if row['kind'] == 'original-start':
            owners.add(row['subject'])
            assert len(owners) <= 1
        elif row['kind'] == 'original-stop':
            owners.remove(row['subject'])
    assert not owners
    accounting = json.loads((root / 'manifest.json').read_bytes())['job_accounting']
    assert accounting['admitted_subject_limit'] == accounting['shared_preparation_owner_limit'] == 1
    assert accounting['ordinary_foreground_stage_slots'] == 1


def test_verification_only_uses_jobs_not_llm_admission(tmp_path):
    subjects = {'proj/a': {'verify_sleep': .3}, 'proj/b': {'verify_sleep': .3}}
    bench, env, events = _campaign_fixture(tmp_path, subjects)
    first, root, state = _run_campaign(bench, env)
    assert first.returncode == 0, first.stderr
    source = _canonical_receipt(bench, root, state['subjects']['proj/a']['gpe-verify'], 'proj/a')
    start = len(events.read_text().splitlines())
    result, _, _ = _run_campaign(bench, env, '--from-stage', 'gpe-verify', '--source-attempt', source.parent.name)
    assert result.returncode == 0, result.stderr
    rows = [json.loads(line) for line in events.read_text().splitlines()[start:]]
    assert [row['kind'] for row in rows[:2]] == ['gpe-verify', 'gpe-verify']


def test_combined_gpe_joblogs_keep_cohort_relative_justfiles(tmp_path):
    import shlex
    bench, env, _ = _campaign_fixture(tmp_path, {'loftix/proj/a': {}, 'arvo/proj/b': {}})
    result, root, state = _run_campaign(bench, env, '--combined', '--exp-list', 'exp.list', '--no-gpe-verify')
    assert result.returncode == 0, result.stderr
    for cohort, name in [('loftix', 'a'), ('arvo', 'b')]:
        local = bench / cohort / 'logs/experiment-taosc-llm' / root.name
        row = (local / 'gpe-no-llm.tsv').read_text().splitlines()[1].split('\t', 8)
        assert shlex.split(row[-1])[:3] == ['just', '--justfile', f'proj/{name}/Justfile']
    combined = (root / 'gpe-no-llm.tsv').read_text()
    assert 'loftix/proj/a/Justfile' in combined and 'arvo/proj/b/Justfile' in combined


@pytest.mark.parametrize('paired,no_llm', [(False, False), (True, False), (False, True)])
def test_ordinary_campaign_starts_arms_without_resolving_stack_helper(tmp_path, paired, no_llm):
    native_just = shutil.which('just')
    if native_just is None:
        pytest.skip('just is not installed')
    bench, env, events = _campaign_fixture(tmp_path)
    justfile = bench / 'Justfile'
    justfile.write_text(f'experiment_scope := ""\nimport "{SCRIPTS / "experiment.justfile"}"\n')
    tools = events.parent
    shim = tools / 'just'
    existing = shim.read_text()
    shim.write_text(existing.split('\n', 1)[0] + '\nimport os,sys\n'
        + f'if sys.argv[1:3] == ["--justfile", {str(justfile)!r}]: os.execv({native_just!r}, [{native_just!r}, *sys.argv[1:]])\n'
        + existing.split('\n', 1)[1])
    uv = tools / 'uv'
    uv.write_text('#!/bin/sh\nshift 3\nexec "$@"\n')
    uv.chmod(0o755)
    guix = tools / 'guix'
    calls = tools / 'guix-calls'
    guix.write_text(f'#!/bin/sh\necho unexpected >> "{calls}"\nexit 97\n')
    guix.chmod(0o755)
    recipe = 'experiment-gpe-paired' if paired else 'experiment-gpe'
    result = subprocess.run([native_just, '--justfile', str(justfile), recipe, 'init',
        '--jobs', '2', '--llm-jobs', '1', '--no-gpe-verify', *(['--no-llm'] if no_llm else [])], cwd=bench, env=env,
        capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    assert not calls.exists()
    arms = [json.loads(line) for line in events.read_text().splitlines() if json.loads(line)['kind'] == 'gpe-run']
    assert sorted(row['args'][0] for row in arms) == (['paired'] if paired else ['no-llm'] if no_llm else ['llm', 'no-llm'])
    assert all(row['guard'] is None for row in arms)


@pytest.mark.parametrize('paired', [False, True])
@pytest.mark.parametrize('source_names', [('no-llm', 'llm'), ('llm',)])
def test_no_llm_verification_filters_only_named_saved_arm(tmp_path, helper, paired, source_names):
    bench, env, events = _campaign_fixture(tmp_path)
    source = _attempt(helper, bench / 'proj/bug/init-gpe/attempts/old', source_names,
                      mode='paired' if paired else 'independent')
    before = source.read_bytes()
    options = ['--paired'] if paired else []
    result, root, state = _run_campaign(bench, env, '--no-llm', '--from-stage', 'gpe-verify',
                                      '--source-attempt', 'old', *options)
    assert result.returncode == 0, result.stderr
    receipt = json.loads((root / state['subjects']['proj/bug']['gpe-verify']['attempt_receipt']).read_bytes())
    assert list(receipt['arms']) == ['no-llm']
    arm = receipt['arms']['no-llm']
    assert arm['verification']['verified'] is ('no-llm' in source_names)
    if 'no-llm' not in source_names:
        assert arm['status'] == 'missing' and 'publication' not in arm
    assert source.read_bytes() == before
    assert [json.loads(line)['kind'] for line in events.read_text().splitlines()] == ['gpe-verify', 'verify-done']


@pytest.mark.parametrize('owner_exit,owner_seconds', [(9, .5), (0, 3)])
def test_partial_shared_owner_does_not_suppress_completed_candidate_final(tmp_path, owner_exit, owner_seconds):
    bench, env, _ = _campaign_fixture(tmp_path, {'proj/bug': {
        'owner_exit': owner_exit, 'owner_seconds': owner_seconds}})
    result, root, state = _run_campaign(bench, env, '--shared-original', '--no-llm', '--subject-timeout', '2')
    assert result.returncode == 1
    cells = state['subjects']['proj/bug']
    assert cells['gpe-prepare']['status'] == 'failed'
    assert cells['gpe-no-llm']['status'] == cells['gpe-verify']['status'] == 'ok'
    summary = json.loads((root / cells['gpe-verify']['verification_summary']).read_bytes())
    assert summary['arms']['no-llm']['verified'] is True
    assert summary['upstream_source']['status'] == 'partial'
    assert summary['upstream_source']['budget_stop'] is (owner_exit == 0)


def test_explicit_named_resume_budget_extension_preserves_spent_clock(tmp_path, helper):
    bench, env, events = _campaign_fixture(tmp_path)
    source = _attempt(helper, bench / 'proj/bug/init-gpe/attempts/old', ('no-llm',))
    saved = helper._load_attempt(source)
    saved['status'] = 'interrupted'
    saved['schedule']['clock']['elapsed'] = 500
    helper._atomic(source, saved)
    result, _, _ = _run_campaign(bench, env, '--resume-attempt', 'old', '--subject-timeout', '900')
    assert result.returncode == 0, result.stderr
    amended = helper._load_attempt(source)['schedule']
    assert amended['requested']['subject_timeout'] == 900
    assert amended['clock']['elapsed'] >= 500
    assert amended['bounds']['subject_end'] == 900
    amendment, = amended['amendments']
    assert amendment['previous_requested']['subject_timeout'] == 600
    assert amendment['elapsed_seconds'] >= 500
    rows = [json.loads(line) for line in events.read_text().splitlines()]
    assert not any(row['kind'] == 'gpe-run' for row in rows)


def test_subject_clock_explicit_extension_remains_durable_without_refund(helper):
    now = [10.0]
    options = dict(clock=lambda: now[0], wall_clock=lambda: 1000, host={'host': 'h', 'boot': 'b'})
    clock = helper.SubjectClock(600, **options)
    now[0] += 50
    saved = clock.snapshot()
    now[0] += 20
    extended = helper.SubjectClock(900, saved=saved, extend_budget=True, **options)
    assert extended.remaining() == 830
    assert extended.bounds['coordinator_end'] == 900 - 135 - 7.5
    now[0] += 10
    resumed = helper.SubjectClock(900, saved=extended.snapshot(), **options)
    assert resumed.remaining() == 820
    assert resumed.amendments == extended.amendments
    with pytest.raises(ValueError, match='requested'):
        helper.SubjectClock(599, saved=saved, extend_budget=True, **options)


def test_final_arm_caps_above_1800_reach_all_timeout_layers(helper, tmp_path, monkeypatch):
    receipt = _attempt(helper, tmp_path / 'selected', ('no-llm',))
    calls = _install_verifier(monkeypatch)
    summary = helper._verify(tmp_path, receipt, tmp_path / 'out', deadline_monotonic=time.monotonic() + 4000)
    assert summary['verified'] is True
    options = calls[0][2]
    assert options['timeout'] == options['mutation_timeout']
    assert 1800 < options['timeout'] < 4000
    assert (tmp_path / 'out/no-llm/.gpe-final.pinned').is_file()


@pytest.mark.parametrize('work_config', [False, True])
def test_setup_passes_preferred_configuration_and_preserves_observation_controls(helper, tmp_path, monkeypatch, work_config):
    work = tmp_path / 'init'
    work.mkdir()
    (tmp_path / 'config.env').write_text('BINARY="benign"\n')
    if work_config:
        (work / 'config.env').write_text('BINARY="frozen-benign"\n')
    monkeypatch.chdir(tmp_path)
    commands = []
    monkeypatch.setenv('TAOSC_LLM_OBSERVATION_TIMEOUT', '123')
    monkeypatch.setenv('BRCACHE_MAX_CAPTURE_BYTES', '1024')
    monkeypatch.setattr(helper.subprocess, 'run', lambda command, **kwargs: commands.append(command))
    helper._setup(work)
    command, = commands
    assert command[command.index('-c') + 1] == str(work if work_config else tmp_path)
    assert os.environ['TAOSC_LLM_OBSERVATION_TIMEOUT'] == '123'
    assert os.environ['BRCACHE_MAX_CAPTURE_BYTES'] == '1024'


@pytest.mark.parametrize('combined', [False, True])
def test_collection_only_exact_stages_receipt_and_no_gpe_budget(tmp_path, combined):
    names = {'loftix/proj/a': {}, 'arvo/proj/b': {}} if combined else {'proj/bug': {}}
    bench, env, events = _campaign_fixture(tmp_path, names)
    env['BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT'] = '.001'
    args = ['--combined', '--exp-list', 'exp.list'] if combined else []
    result, root, state = _run_campaign(bench, env, '--collect-only', '--collect-timeout', '17', *args)
    assert result.returncode == 0, result.stderr
    assert set(state['subjects']) == set(names)
    for name, cells in state['subjects'].items():
        assert set(cells) == {'taosc-init', 'br-gen-con'}
        assert all(cell['status'] == 'ok' for cell in cells.values())
        receipt = json.loads((bench / name / 'init/frozen-corpus.json').read_bytes())
        assert receipt['format'] == 'gpe-frozen-corpus-v1'
        assert receipt['limits'] == {'collect_timeout_requested': 17, 'collect_timeout_effective': 17,
                                     'subject_timeout': None}
        assert receipt['retained_counts']['committed'] == 4
        assert receipt['parent_complete'] and receipt['cleanup']['owned_processes_reaped']
        assert not (bench / name / 'init-gpe').exists()
    rows = [json.loads(line) for line in events.read_text().splitlines()]
    for name in names:
        own = [row for row in rows if row['subject'] == name]
        assert [row['kind'] for row in own] == ['taosc-init', 'br-gen-con']
        assert own[1]['args'] == ['init', '17']
        assert all(row['requested'] is None and row['model_slots'] is None and row['warm_clock'] is None for row in own)
    manifest = json.loads((root / 'manifest.json').read_bytes())
    assert manifest['input_mode'] == 'collection' and 'verification_reservation' not in manifest
    if combined:
        for cohort in ('loftix', 'arvo'):
            local = bench / cohort / 'logs/experiment-taosc-llm' / root.name
            assert json.loads((local / 'manifest.json').read_bytes())['stages'] == ['taosc-init', 'br-gen-con']


@pytest.mark.parametrize('settings,expected', [({'init_exit': 9}, ['taosc-init']),
    ({'collect_exit': 9, 'terminal': 'failed'}, ['taosc-init', 'br-gen-con'])])
def test_collection_failure_never_starts_successors_or_fabricates_evidence(tmp_path, settings, expected):
    bench, env, events = _campaign_fixture(tmp_path, {'proj/bug': settings})
    result, _, state = _run_campaign(bench, env, '--collect-only')
    assert result.returncode == 1
    assert [json.loads(line)['kind'] for line in events.read_text().splitlines()] == expected
    receipt = json.loads((bench / 'proj/bug/init/frozen-corpus.json').read_bytes())
    assert receipt['status'] == 'failed' and not receipt['parent_complete']
    assert state['subjects']['proj/bug'][expected[-1]]['status'] == 'failed'


def test_collection_explicit_wall_budget_keeps_cooperative_cleanup_visible(tmp_path):
    bench, env, events = _campaign_fixture(tmp_path, {'proj/bug': {'collect_sleep': 5}})
    result, _, state = _run_campaign(bench, env, '--collect-only', '--collect-timeout', '20', '--subject-timeout', '2.4')
    assert result.returncode == 1
    receipt = json.loads((bench / 'proj/bug/init/frozen-corpus.json').read_bytes())
    assert 0 < receipt['limits']['collect_timeout_effective'] < 20
    assert state['subjects']['proj/bug']['br-gen-con']['budget_stop']
    assert receipt['cleanup']['owned_processes_reaped']
    assert any(json.loads(line)['kind'] == 'cooperative-stop' for line in events.read_text().splitlines())


@pytest.mark.parametrize('arguments', [
    ['--collect-only', '--paired'], ['--collect-only', '--frozen-from', 'saved'],
    ['--collect-timeout', '9'], ['--freeze-at', '0.900'],
    ['--frozen-from', 'saved', '--paired'], ['--frozen-from', 'saved', '--shared-original'],
    ['--frozen-from', 'saved', '--prepare-only'], ['--frozen-from', 'saved', '--reuse-attempt', 'old'],
    ['--frozen-from', 'saved', '--from-stage', 'gpe-verify', '--source-attempt', 'old'],
    ['--frozen-from', 'saved', '--freeze-at', '.0001'],
    ['--frozen-from', 'saved', '--verify-frozen-tail'],
    ['--frozen-from', 'saved', '--freeze-at', '0', '--verify-frozen-tail', '--no-gpe-verify'],
    ['--frozen-from', 'saved', '--freeze-at', '0', '--verify-frozen-tail', '--fixed-only'],
])
def test_frozen_source_conflicts_fail_before_campaign_outputs(tmp_path, arguments):
    bench, env, events = _campaign_fixture(tmp_path)
    result = subprocess.run([sys.executable, str(SCRIPTS / 'experiment.py'), 'run', 'init',
        '--workflow', 'gpe', *arguments], cwd=bench, env=env, capture_output=True, text=True, timeout=5)
    assert result.returncode == 1, result.stderr
    assert not (bench / 'logs').exists() and not events.exists()


def _collect_frozen_campaign_source(tmp_path, *, subjects=None):
    bench, env, events = _campaign_fixture(tmp_path, subjects)
    collected, _, _ = _run_campaign(bench, env, '--collect-only', '--collect-timeout', '7')
    assert collected.returncode == 0, collected.stderr
    return bench, env, events, len(events.read_text().splitlines())


@pytest.mark.parametrize('cutoff,offered', [('0', 1), ('0.900', 3)])
def test_frozen_campaign_reuses_source_once_without_init_or_concrete(tmp_path, cutoff, offered):
    bench, env, events, offset = _collect_frozen_campaign_source(tmp_path)
    source = bench / 'proj/bug/init'
    original = {path: path.read_bytes() for path in source.rglob('*') if path.is_file()}
    result, root, state = _run_campaign(bench, env, '--frozen-from', 'init', '--freeze-at', cutoff,
        '--no-gpe-verify', '--subject-timeout', '8', workdir='consume')
    assert result.returncode == 0, result.stderr
    rows = [json.loads(line) for line in events.read_text().splitlines()[offset:]]
    assert [row['kind'] for row in rows].count('gpe-run') == 2
    assert not any(row['kind'] in ('taosc-init', 'br-gen-con', 'gpe-prepare') for row in rows)
    commands = [row['args'] for row in rows if row['kind'] == 'gpe-run']
    references = [command[command.index('--frozen-view') + 1] for command in commands]
    assert references[0] == references[1]
    receipt = json.loads((Path(references[0]).parent / 'attempt.json').read_bytes())
    assert receipt['frozen_inputs']['offered_count'] == offered
    assert receipt['schedule']['requested']['subject_timeout'] == 8
    assert receipt['frozen_inputs']['source_cost']['limits']['collect_timeout_requested'] == 7
    assert original == {path: path.read_bytes() for path in source.rglob('*') if path.is_file()}
    assert not (bench / 'proj/bug/consume').exists()
    assert state['subjects']['proj/bug']['taosc-init']['status'] == 'skipped'
    assert json.loads((root / 'manifest.json').read_bytes())['budget_scope'] == 'frozen-consumer'


def test_frozen_verify_only_inherits_view_and_named_arm_without_recollection(tmp_path):
    bench, env, events, _ = _collect_frozen_campaign_source(tmp_path)
    first, root, _ = _run_campaign(bench, env, '--frozen-from', 'init', '--freeze-at', '.900',
                                  '--no-gpe-verify', workdir='consume')
    assert first.returncode == 0, first.stderr
    source = bench / 'proj/bug/consume-gpe/attempts' / root.name / 'attempt.json'
    saved = source.read_bytes()
    offset = len(events.read_text().splitlines())
    result, final_root, state = _run_campaign(bench, env, '--from-stage', 'gpe-verify',
        '--source-attempt', str(source.relative_to(bench / 'proj/bug')), '--no-llm',
        '--verify-frozen-tail', workdir='retry')
    assert result.returncode == 0, result.stderr
    receipt = json.loads((final_root / state['subjects']['proj/bug']['gpe-verify']['attempt_receipt']).read_bytes())
    assert list(receipt['arms']) == ['no-llm'] and receipt['input_mode'] == 'frozen'
    assert receipt['verify_frozen_tail'] and source.read_bytes() == saved
    rows = [json.loads(line) for line in events.read_text().splitlines()[offset:]]
    assert [row['kind'] for row in rows] == ['gpe-verify', 'verify-tail', 'verify-done']
    assert rows[1]['source'] == str(bench / 'proj/bug/init')
    assert receipt['dispatch']['cutoff_ms'] == 900 and receipt['dispatch']['frozen_from'] == 'init'
    before = events.read_bytes()
    resumed, _, _ = _run_campaign(bench, env, '--resume-attempt', final_root.name, workdir='retry')
    assert resumed.returncode == 0, resumed.stderr
    assert events.read_bytes() == before
    # Verify-only publications can in turn supply another named verification.
    again, _, _ = _run_campaign(bench, env, '--from-stage', 'gpe-verify', '--source-attempt',
        f'retry-gpe/attempts/{final_root.name}/attempt.json', workdir='verify-again')
    assert again.returncode == 0, again.stderr
    assert json.loads(events.read_text().splitlines()[-2])['kind'] == 'verify-tail'


@pytest.mark.parametrize('repeat_cut,success', [('.900', True), ('.901', False)])
def test_frozen_named_resume_restores_exact_view_without_sibling_dispatch(tmp_path, repeat_cut, success):
    bench, env, events, _ = _collect_frozen_campaign_source(tmp_path)
    first, root, _ = _run_campaign(bench, env, '--frozen-from', 'init', '--freeze-at', '.900',
        '--no-llm', '--no-gpe-verify', workdir='consume')
    assert first.returncode == 0, first.stderr
    offset = len(events.read_text().splitlines())
    resumed, _, _ = _run_campaign(bench, env, '--resume-attempt', root.name, '--frozen-from', 'init',
        '--freeze-at', repeat_cut, '--no-gpe-verify', workdir='consume')
    assert (resumed.returncode == 0) is success, resumed.stderr
    assert len(events.read_text().splitlines()) == offset


def test_frozen_llm_only_starts_clock_after_its_stage_slot(tmp_path):
    subjects = {'proj/a': {'llm_sleep': .4}, 'proj/b': {'llm_sleep': .4}}
    bench, env, events, offset = _collect_frozen_campaign_source(tmp_path, subjects=subjects)
    result, _, state = _run_campaign(bench, env, '--frozen-from', 'init', '--freeze-at', '.900',
        '--from-stage', 'gpe-llm', '--no-gpe-verify', '--subject-timeout', '6', workdir='consume')
    assert result.returncode == 0, result.stderr
    rows = [json.loads(line) for line in events.read_text().splitlines()[offset:]]
    launches = [row for row in rows if row['kind'] == 'gpe-run']
    assert len(launches) == 2 and all(row['args'][0] == 'llm' for row in launches)
    first_done = next(row['time'] for row in rows if row['kind'] == 'arm-done')
    assert launches[1]['time'] >= first_done
    assert all(float(row['remaining']) > 5 for row in launches)
    for cells in state['subjects'].values():
        assert cells['gpe-llm']['queue_charged_to_subject'] is False
        assert cells['gpe-no-llm']['status'] == 'skipped'


def test_frozen_launch_uses_source_settings_without_setup(helper, tmp_path, monkeypatch):
    from test_frozen_corpus import source
    from binradar.frozen_corpus import create_view
    init, _, _ = source(tmp_path)
    (init / 'config.env').write_text('BINRADAR_QEMU_MEMORY_MB=123\n')
    view = create_view(init, tmp_path / 'view.json', cutoff_ms=900)
    (tmp_path / 'config.env').write_text('BINRADAR_QEMU_MEMORY_MB=invalid\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv('BINRADAR_QEMU_MEMORY_MB', raising=False)
    monkeypatch.setattr(helper, '_setup', lambda *args: pytest.fail('frozen consumer ran original setup'))
    commands = []
    monkeypatch.setattr(helper.os, 'execvpe', lambda executable, command, environment: commands.append(command))
    out = tmp_path / 'consumer'
    helper._launch(tmp_path / 'absent', out, ROOT / 'utils/taosc-llm', 'coordinate',
                   ['--mode', 'no-llm', '--frozen-view', str(view.path)])
    command, = commands
    assert '--source' not in command and '--frozen-view' in command
    assert json.loads((out / 'execution-policy.json').read_bytes())['effective']['memory_mb'] == 123
    assert not (tmp_path / 'absent').exists()


@pytest.mark.parametrize('cohort', ['loftix', 'arvo'])
def test_concrete_recipes_forward_limit_config_retry_unpinned_and_protect_frozen(tmp_path, cohort):
    import fcntl
    native_just = shutil.which('just')
    if native_just is None:
        pytest.skip('just is not installed')
    subject, tools = tmp_path / 'subject', tmp_path / 'tools'
    work = subject / 'init'
    work.mkdir(parents=True); tools.mkdir()
    (subject / 'Justfile').write_text(f'import "{ROOT / "benchmarks" / cohort / (cohort + ".justfile")}"\n')
    for name in ('args', 'poc', 'weakness', 'patch-location', 'destinations', 'patch-format', 'trace/qasan.log'):
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('retained fixture metadata\n')
    (work / 'config.env').write_text('BINARY=fixture\n')
    calls = tmp_path / 'calls.jsonl'
    uv = tools / 'uv'
    uv.write_text(f'#!{sys.executable}\nimport json,sys\nfrom pathlib import Path\n'
        f'with Path({str(calls)!r}).open("a") as stream: stream.write(json.dumps(sys.argv[1:]) + "\\n")\n'
        'if "--output" in sys.argv:\n'
        '    output = Path(sys.argv[sys.argv.index("--output") + 1]); output.mkdir(parents=True, exist_ok=True)\n'
        '    (output / "saved").write_text("original bytes")\n')
    uv.chmod(0o755)
    env = {**_clean_environment(), 'PATH': f'{tools}:{os.environ["PATH"]}',
           'BINARY': 'fixture', 'POC_INPUT': 'poc', 'POC_DIR': 'input/poc', 'GUIX_SPEC': 'fixture', 'TEST_CMD': '@@'}
    command = [native_just, '--justfile', str(subject / 'Justfile'), 'br-gen-con', 'init', '17']
    completed = subprocess.run(command, cwd=subject, env=env, text=True, capture_output=True, timeout=5)
    assert completed.returncode == 0, completed.stderr
    setup_call, producer_call = [json.loads(line) for line in calls.read_text().splitlines()]
    assert setup_call[setup_call.index('-c') + 1] == 'init'
    assert producer_call[producer_call.index('--timeout') + 1] == '17'
    assert '--generate-concrete' in producer_call and '--feedback' in producer_call
    repeated = subprocess.run(command, cwd=subject, env=env, text=True, capture_output=True, timeout=5)
    assert repeated.returncode == 0, repeated.stderr
    assert len(calls.read_text().splitlines()) == 4
    (subject / 'alias').symlink_to(work, target_is_directory=True)
    for protected in (work / 'frozen-corpus.json', work.with_name(work.name + '.frozen-pins.json'),
                      work.with_name(work.name + '.frozen-pins.other.pending')):
        protected.write_text('{}\n')
        for spelling in ('init', 'init/', 'alias'):
            refused = subprocess.run([*command[:-2], spelling, '17'], cwd=subject, env=env,
                                     text=True, capture_output=True, timeout=5)
            assert refused.returncode != 0 and 'pinned' in refused.stderr
        assert len(calls.read_text().splitlines()) == 4
        assert (work / 'out/br-gen-con/saved').read_text() == 'original bytes'
        protected.unlink()
    with (work / 'out/br-gen-con/.concrete-writer.lock').open('a') as writer:
        fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refused = subprocess.run(command, cwd=subject, env=env, text=True, capture_output=True, timeout=5)
    assert refused.returncode != 0 and 'active writer' in refused.stderr
    assert len(calls.read_text().splitlines()) == 4
    assert (work / 'out/br-gen-con/saved').read_text() == 'original bytes'


def test_collection_rejects_active_source_owner_without_launch(tmp_path):
    import fcntl
    bench, env, events = _campaign_fixture(tmp_path)
    with (bench / 'proj/bug/init.source.lock').open('a') as owner:
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result, _, state = _run_campaign(bench, env, '--collect-only')
    assert result.returncode == 1 and not events.exists()
    assert state['subjects']['proj/bug']['taosc-init']['status'] == 'failed'
    assert not (bench / 'proj/bug/init').exists()


def test_collection_from_existing_init_skips_only_explicit_init(tmp_path):
    bench, env, events = _campaign_fixture(tmp_path)
    work = bench / 'proj/bug/init'
    for name in ('args', 'poc', 'weakness', 'patch-location', 'destinations', 'patch-format', 'trace/qasan.log'):
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('existing fixture metadata\n')
    (work / 'config.env').write_text('BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP=321\n')
    result, _, state = _run_campaign(bench, env, '--collect-only', '--from-stage', 'br-gen-con')
    assert result.returncode == 0, result.stderr
    rows = [json.loads(line) for line in events.read_text().splitlines()]
    assert [row['kind'] for row in rows] == ['br-gen-con'] and rows[0]['child_cap'] == '321'
    assert state['subjects']['proj/bug']['taosc-init']['status'] == 'skipped'
    receipt = json.loads((work / 'frozen-corpus.json').read_bytes())
    assert receipt['execution_policy']['effective']['concrete_child_timeout'] == 321

