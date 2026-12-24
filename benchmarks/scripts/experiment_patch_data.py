"""Reduce one pinned stage in the web monitor's worker, never discover a latest run."""
from __future__ import annotations

import importlib
import sys
from functools import cache
from pathlib import Path

from experiment_monitor import _log_paths

MODES = ('no-llm', 'llm')
SELECT = 'binradar-select-patch'
PAIRED = 'post-patch-paired'


@cache
def _collector():
    # The dashboard runs under uv --no-project. Only the worker needs the two
    # standard-library collector modules from the local synthesis checkout.
    source = Path(__file__).resolve().parents[2] / 'utils/taosc-llm/src'
    sys.path.insert(0, str(source))
    try:
        module = importlib.import_module('taosc_llm.collect_results')
        if not hasattr(module, 'collect_report'):
            raise ImportError('Update utils/taosc-llm to a version with collect_report')
        return module
    finally:
        sys.path.pop(0)


def _read(path: Path, files: set[Path]) -> dict:
    files.add(path)
    return _collector()._read_json(path)


def _directory(record: dict, key: str = 'run_directory') -> Path:
    value = record.get(key)
    if not isinstance(value, str) or not Path(value).is_absolute() or Path(value).name == 'latest':
        raise ValueError(f'Missing or unpinned {key}')
    return Path(value)


def _report(subject: str, root: Path, files: set[Path], cases: bool) -> dict:
    collector = _collector()
    row = collector.collect_report(collector.RunSpec(subject, root), cases=cases)
    files.add(root / 'run.json')
    files.update(row.pop('dependencies'))
    return row


def _single(subject: str, saved: dict, files: set[Path], cases: bool) -> dict:
    root = _directory(saved, 'output')
    marker = _read(root / 'patch-selection.json', files)
    # A workdir can be replaced after the campaign. Bind the accepted trial
    # (including its evaluation digest), not just the destination address.
    if (saved.get('selection') != 'single' or not saved.get('trials')
            or any(saved.get(k) != marker.get(k) for k in ('selection', 'patch_format', 'patch_destination', 'trials'))):
        raise ValueError('Single selection no longer matches the campaign log')
    row = _report(subject, root, files, False)
    if row['collection_error']:
        return row
    evaluation = _read(Path(row['evaluation_source']), files)
    # These are native selector observations, not authenticated ERM vectors.
    observations = evaluation.get('observations') or []
    row['native'] = evaluation.get('summary') or {}
    if not isinstance(row['native'], dict):
        raise TypeError('Invalid native selection summary')
    if cases:
        row['case_rows'] = [
            {'case_id': str(o['id']), 'domain': 'system', 'baseline': o.get('scope'),
             'outcome': (o.get('candidate') or {}).get('outcome'), 'branch': 'unavailable',
             'activation': o.get('status'), 'reason': o.get('reason')} for o in observations
        ]
    return row


def _runner(root: Path, mode: str, files: set[Path]) -> dict:
    record = _read(root / 'run.json', files)
    if (record.get('engine') != 'taosc-llm-run' or record.get('mode') != mode
            or _directory(record) != root):
        raise ValueError(f'Mismatched {mode} runner: {root.name}')
    return record


def _finished(record: dict) -> bool:
    return record.get('status') == 'finished' and record.get('exit_code') == 0


def _synthesis(subject: str, stage: str, saved: dict, files: set[Path], detail: str) -> dict:
    mode = stage.removeprefix('post-patch-')
    root = _directory(saved)
    record = _runner(root, mode, files)
    if saved.get('mode') != mode or ('created_at' in saved and saved['created_at'] != record.get('created_at')):
        raise ValueError('Runner identity changed since this campaign')
    if mode != 'paired':
        if record.get('pair_directory'):
            raise ValueError('Independent stage points to a paired arm')
        return {'arms': {mode: _report(subject, root, files, bool(detail))}}

    evidence = record.get('paired_evidence')
    matched = (_finished(record) and _finished(saved) and isinstance(evidence, dict)
               and all(isinstance(evidence.get(k), str) and len(evidence[k]) == 64
                       for k in ('sha256', 'cases_sha256'))
               and saved.get('paired_evidence') == evidence)
    arms = {}
    for name in MODES:
        if detail and name != detail:
            continue
        try:
            slot = record['arms'][name]
            child = _directory(slot)
            if saved.get('arms') is not None and _directory(saved['arms'][name]) != child:
                raise ValueError('Campaign and coordinator disagree on the arm directory')
            arm = _runner(child, name, files)
            if _directory(arm, 'pair_directory') != root:
                raise ValueError('Arm belongs to a different pair')
            matched = matched and _finished(slot) and _finished(arm) and arm.get('paired_evidence') == evidence
            arms[name] = _report(subject, child, files, bool(detail))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            # A failed second arm must not erase the first arm's saved candidate.
            matched = False
            arms[name] = {'collection_error': str(exc)}
    return {'arms': arms, 'matched': matched and not detail}


def read_stage(campaign: Path, subject: str, stage: str, detail_mode: str) -> tuple[dict, tuple[Path, ...]]:
    """Only use paths published by this run. Retain missing paths for invalidation."""
    stdout, _ = _log_paths(campaign, subject, stage)
    files = {stdout}
    try:
        if stage == SELECT:
            row = _single(subject, _read(stdout, files), files, bool(detail_mode))
            result = {'arms': {'single': row}}
        else:
            # A killed runner may never print its final record. The campaign's
            # pinned sidecar identifies the directory but cannot certify success.
            source = stdout if stdout.is_file() and stdout.stat().st_size else (
                campaign / 'progress' / stage / (stdout.name + '.json'))
            result = _synthesis(subject, stage, _read(source, files), files, detail_mode)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, ImportError) as exc:
        result = {'error': str(exc)}
    return result, tuple(files)
