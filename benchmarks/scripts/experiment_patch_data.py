"""Reduce one pinned stage in the web monitor's worker, never discover a latest run."""
from __future__ import annotations

import importlib
import sys
from functools import cache
from pathlib import Path

from experiment_monitor import _log_paths

MODES = ('no-llm', 'llm')
SELECT = 'binradar-select-patch'
SINGLE = 'post-patch-single'
REUSED_SINGLE = 'reused-single'
PAIRED = 'post-patch-paired'
GPE_NO_LLM = 'gpe-no-llm'
GPE_LLM = 'gpe-llm'
GPE_PAIRED = 'gpe-paired'
GPE_VERIFY = 'gpe-verify'
GPE_STAGES = (GPE_NO_LLM, GPE_LLM, GPE_PAIRED, GPE_VERIFY)
_SAVED_GPE_FORMATS = {
    'gpe-final.json': 'gpe-verification-v1',
    'paired-result.json': 'gpe-paired-result-v1',
    'result.json': 'gpe-subject-result-v1',
    'candidate.json': 'gpe-synthesis-publication-v1',
}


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


class _Files(set[Path]):
    """Track the actual inputs consulted, never fall back to the source host."""

    def __init__(self, relocation: tuple[Path, Path] | None):
        super().__init__()
        self.relocation = relocation

    def relocate(self, path: Path) -> Path:
        if self.relocation is None:
            return path
        source, destination = self.relocation
        if '..' in path.parts or not path.is_relative_to(source):
            raise ValueError(f'Path outside the archived experiment: {path}')
        return destination / path.relative_to(source)

    def directory(self, record: dict, key: str = 'run_directory') -> Path:
        value = record.get(key)
        if not isinstance(value, str) or not Path(value).is_absolute() or Path(value).name == 'latest':
            raise ValueError(f'Missing or unpinned {key}')
        return self.relocate(Path(value))


def _read(path: Path, files: _Files) -> dict:
    files.add(path)
    return _collector()._read_json(path)


def _report(subject: str, root: Path, files: _Files, cases: bool) -> dict:
    collector = _collector()
    spec = collector.RunSpec(subject, root)
    if files.relocation:
        row = collector.collect_report(spec, cases=cases, relocate=files.relocate)
    else:
        row = collector.collect_report(spec, cases=cases)
    files.add(root / 'run.json')
    files.update(row.pop('dependencies'))
    return row


def read_saved_gpe(root: Path, filename: str) -> dict:
    """Project an explicitly opened saved result, without runtime or artifact reads."""
    try:
        saved = _collector()._read_json(root / filename)
        expected = _SAVED_GPE_FORMATS.get(filename)
        if expected is None or saved.get('format') != expected:
            raise ValueError(f'Expected {expected}: {root / filename}')
        # Deliberately bypass collect_report's legacy run.json dispatch: an
        # unrelated runner file must never trigger artifact authentication here.
        projector = importlib.import_module('taosc_llm.collection_gpe')
        row = projector.project_gpe(saved)
        return {**row, 'mode': 'gpe', 'collection_error': None, 'saved_file': str(root / filename)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, ImportError) as exc:
        return {'mode': 'gpe', 'collection_error': f'{type(exc).__name__}: {exc}',
                'lifecycle': 'unavailable', 'synthesis_status': 'unavailable',
                'saved_file': str(root / filename), 'verified': False,
                'verification_status': 'not_run', 'binradar_verification': 'not_run',
                'final_observed': False}


def _prior_single(campaign: Path, subject: str, files: _Files) -> tuple[str, dict]:
    """A skipped SELECT has no stdout. Only show a uniquely identified earlier selection."""
    current = _read(campaign / 'manifest.json', files)
    logs = campaign.parent.parent
    if logs.name == 'old':
        logs = logs.parent
    if (logs.name != 'logs' or campaign.parent.name != 'experiment-taosc-llm'
            or not current.get('patchdir') or not current.get('workdir') or not current.get('created')):
        raise ValueError('SELECT skipped; no campaign provenance for the prior selection')
    expected = logs.parent / subject / current['patchdir']
    matches = []
    for directory in (logs, logs / 'old'):
        base = directory / campaign.parent.name
        files.add(base)
        if not base.is_dir():
            continue
        for prior in base.iterdir():
            if prior == campaign or prior.is_symlink() or prior.name == 'latest':
                continue
            stdout, _ = _log_paths(prior, subject, SELECT)
            if not stdout.is_file():
                continue
            try:
                manifest = _collector()._read_json(prior / 'manifest.json')
                if (manifest['created'] >= current['created'] or subject not in manifest['subjects']
                        or manifest['workdir'] != current['workdir'] or manifest['patchdir'] != current['patchdir']):
                    continue
                state = _read(prior / 'state.json', files)
                job = state['subjects'][subject][SELECT]
                if (job['status'] != 'ok' or job.get('selection') != 'single'
                        or job['finished'] > current['created']):
                    continue
                saved = _read(stdout, files)
                if files.directory(saved, 'output') == expected:
                    files.add(prior / 'manifest.json')
                    matches.append((prior.name, saved))
            except (OSError, ValueError, KeyError, TypeError):
                continue  # An incomplete sibling is not an evidence source.
    if len(matches) != 1:
        raise ValueError('SELECT skipped; no unique prior Single log for this subject and patch directory')
    return matches[0]


def _branches(observation: dict) -> list[int] | None:
    vector = observation.get('branches')
    hits = observation.get('patch_hits')
    if (isinstance(vector, list) and type(hits) is int and len(vector) == hits
            and all(type(bit) is int and bit in (0, 1) for bit in vector)):
        return vector
    return None


def _native_observations(observations: list, cases: bool) -> tuple[dict, list]:
    # Keep native system observations separate from the collector's ERM metrics.
    counts = dict.fromkeys(('crashes', 'crash_normal', 'targets', 'target_normal', 'normals', 'normal_normal',
                            'branch_observed', 'branch_zero', 'hits_comparable', 'zero_same_hits',
                            'branch_comparable', 'branch_match', 'gaps'), 0)
    rows = []
    for case in observations:
        original, candidate = case.get('original') or {}, case.get('candidate') or {}
        before, after = original.get('outcome'), candidate.get('outcome')
        scope, status = case.get('scope'), case.get('status')
        branch = repair = 'unavailable'
        observed = (status in ('repaired', 'preserved', 'rejected', 'diagnostic')
                    and before in ('normal', 'crash') and after in ('normal', 'crash'))
        if not observed:
            counts['gaps'] += 1
        elif before == 'crash':
            counts['crashes'] += 1
            counts['crash_normal'] += after == 'normal'
            if scope == 'target':
                counts['targets'] += 1
                counts['target_normal'] += after == 'normal'
        elif scope == 'normal':
            counts['normals'] += 1
            counts['normal_normal'] += after == 'normal'
        normal_pair = observed and scope == 'normal' and before == after == 'normal'
        if normal_pair or (cases and observed):
            vector = _branches(candidate)
            if vector is not None:
                repair = 'zero hits' if not vector else 'fired' if 1 in vector else 'not fired'
            if normal_pair and vector:
                counts['branch_observed'] += 1
                counts['branch_zero'] += repair == 'not fired'
                hits = original.get('patch_hits')
                if type(hits) is int and hits > 0:
                    counts['hits_comparable'] += 1
                    counts['zero_same_hits'] += repair == 'not fired' and hits == len(vector)
                # Originals normally lack a branch channel. No activation is not vector equality.
                baseline = _branches(original)
                if baseline:
                    branch = 'equal' if baseline == vector else 'different'
                    counts['branch_comparable'] += 1
                    counts['branch_match'] += branch == 'equal'
        if cases:
            rows.append({'case_id': str(case['id']), 'domain': 'system', 'baseline': scope, 'original': before,
                         'outcome': after or 'unknown', 'branch': branch, 'repair': repair,
                         'original_hits': original.get('patch_hits'), 'candidate_hits': candidate.get('patch_hits'),
                         'activation': status, 'reason': case.get('reason')})
    return counts, rows


def _single(subject: str, saved: dict, files: _Files, cases: bool) -> dict:
    root = files.directory(saved, 'output')
    marker = _read(root / 'patch-selection.json', files)
    # A workdir can be replaced after the campaign. Bind the accepted trial
    # (including its evaluation digest), not just the destination address.
    if (saved.get('selection') != 'single' or not saved.get('trials')
            or any(saved.get(k) != marker.get(k) for k in ('selection', 'patch_format', 'patch_destination', 'trials'))):
        raise ValueError('Single selection no longer matches the campaign log')
    return _single_report(subject, root, files, cases)


def _single_report(subject: str, root: Path, files: _Files, cases: bool) -> dict:
    row = _report(subject, root, files, False)
    if row['collection_error']:
        return row
    evaluation = _read(Path(row['evaluation_source']), files)
    # These are native selector observations, not authenticated ERM vectors.
    observations = evaluation.get('observations') or []
    row['native'] = evaluation.get('summary') or {}
    if not isinstance(row['native'], dict):
        raise TypeError('Invalid native selection summary')
    row['native_counts'], row['case_rows'] = _native_observations(observations, cases)
    return row


def _runner(root: Path, mode: str, files: _Files) -> dict:
    record = _read(root / 'run.json', files)
    if (record.get('engine') != 'taosc-llm-run' or record.get('mode') != mode
            or files.directory(record) != root):
        raise ValueError(f'Mismatched {mode} runner: {root.name}')
    return record


def _finished(record: dict) -> bool:
    return record.get('status') == 'finished' and record.get('exit_code') == 0


def _synthesis(subject: str, stage: str, saved: dict, files: _Files, detail: str) -> dict:
    mode = stage.removeprefix('post-patch-')
    root = files.directory(saved)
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
            child = files.directory(slot)
            if saved.get('arms') is not None and files.directory(saved['arms'][name]) != child:
                raise ValueError('Campaign and coordinator disagree on the arm directory')
            arm = _runner(child, name, files)
            if files.directory(arm, 'pair_directory') != root:
                raise ValueError('Arm belongs to a different pair')
            matched = matched and _finished(slot) and _finished(arm) and arm.get('paired_evidence') == evidence
            arms[name] = _report(subject, child, files, bool(detail))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            # A failed second arm must not erase the first arm's saved candidate.
            matched = False
            arms[name] = {'collection_error': str(exc)}
    return {'arms': arms, 'matched': matched and not detail}


def read_stage(campaign: Path, subject: str, stage: str, detail_mode: str, *,
               relocation: tuple[Path, Path] | None = None) -> tuple[dict, tuple[Path, ...]]:
    """Read a pinned stage or explicitly attributed prior SELECT, tracking cache inputs."""
    files = _Files(relocation)
    try:
        if stage in (SELECT, REUSED_SINGLE):
            if stage == REUSED_SINGLE:
                source_run, saved = _prior_single(campaign, subject, files)
            else:
                source_run = campaign.name
                saved = _read(_log_paths(campaign, subject, SELECT)[0], files)
            row = _single(subject, saved, files, bool(detail_mode))
            row['selector_run'] = source_run
            result = {'arms': {'single': row}}
        elif stage == SINGLE:
            saved = _read(_log_paths(campaign, subject, stage)[0], files)
            root = files.directory(saved)
            record = _runner(root, 'single', files)
            selection = files.directory(record, 'selection_workdir')
            if (record != saved or record.get('patch_selection') != _read(selection / 'patch-selection.json', files)
                    or record['patch_selection'].get('selection') != 'single'
                    or record.get('verification', {}).get('kind') != 'mutation'):
                raise ValueError('Single mutation attempt or selected patch changed since this campaign')
            selector, _ = _log_paths(campaign, subject, SELECT)
            files.add(selector)
            if selector.is_file():
                logged = _read(selector, files)
                if (files.directory(logged, 'output') != selection or not logged.get('trials')
                        or logged['trials'] != record['patch_selection'].get('trials')):
                    raise ValueError('Single mutation does not match this campaign selection')
            row = _single_report(subject, root, files, bool(detail_mode))
            if selector.is_file():
                row['selector_run'] = campaign.name
            result = {'arms': {'single': row}}
        elif stage in GPE_STAGES:
            stdout, _ = _log_paths(campaign, subject, stage)
            files.add(stdout)
            saved = _read(stdout, files)
            projector = importlib.import_module('taosc_llm.collection_gpe')
            if stage == GPE_VERIFY:
                out = files.directory(saved, 'output')
                arms = {}
                for name, info in (saved.get('arms') or {}).items():
                    arm_dir = files.directory(info, 'output')
                    arms[name] = read_saved_gpe(arm_dir, 'gpe-final.json')
                    files.add(arm_dir / 'gpe-final.json')
                result = {'arms': arms, 'verification_summary': saved}
            elif stage == GPE_PAIRED:
                projected = projector.project_gpe(saved)
                result = {'arms': {'gpe': {**projected, 'mode': 'gpe', 'collection_error': None,
                                           'saved_file': str(stdout)}},
                          'matched': bool(projected.get('matched'))}
            else:
                projected = projector.project_gpe(saved)
                result = {'arms': {stage: {**projected, 'mode': 'gpe', 'collection_error': None,
                                           'saved_file': str(stdout)}}}
        else:
            stdout, _ = _log_paths(campaign, subject, stage)
            files.add(stdout)
            # A killed runner may never print its final record. The campaign's
            # pinned sidecar identifies the directory but cannot certify success.
            source = stdout if stdout.is_file() and stdout.stat().st_size else (
                campaign / 'progress' / stage / (stdout.name + '.json'))
            result = _synthesis(subject, stage, _read(source, files), files, detail_mode)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, ImportError) as exc:
        result = {'error': str(exc)}
    return result, tuple(files)
