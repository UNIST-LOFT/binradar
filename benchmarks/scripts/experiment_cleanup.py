"""Plan and remove whole, settled campaigns. Archive dependencies are not deletion targets."""
from __future__ import annotations

from contextlib import ExitStack
import fcntl
from glob import escape
import hashlib
import os
from pathlib import Path
import shutil
from typing import NamedTuple

from experiment_archive import _relative, launch_root, sibling, subject_directories
from experiment_monitor import _CAMPAIGN_TERMINAL, _LABELS, _read_json


def _stage_logs(campaign: Path, manifest: dict):
    # An independent batch can have the same timestamp. Only the scheduler's
    # pinned links establish ownership, never a timestamp or a latest link.
    for stage in manifest.get('stages', ()):
        if stage not in _LABELS:
            continue
        for suffix in ('', '.tsv'):
            link = campaign / (stage + suffix)
            if not link.is_symlink():
                continue  # Inline streams are already inside the campaign tree.
            target = campaign.parent.parent / stage / (campaign.name + suffix)
            if link.resolve() != target or target.resolve() != target:
                raise ValueError(f'Unexpected stage log link: {link}')
            if target.exists():
                yield target


def _selection(root: Path, campaigns: set[Path]) -> dict[Path, dict]:
    selected = {path: _read_json(path / 'manifest.json') for path in campaigns}
    cohort_copies = set()
    for campaign, manifest in list(selected.items()):
        if not isinstance(manifest.get('subjects'), list) or not all(isinstance(s, str) for s in manifest['subjects']):
            raise ValueError(f'Invalid subject inventory: {campaign}')
        for cohort in manifest.get('cohorts', ()):
            if cohort not in ('arvo', 'loftix') or launch_root(campaign) != root:
                raise ValueError('Invalid combined campaign scope.')
            match = sibling(campaign, manifest, cohort)
            if match:
                _, local = match
                cohort_copies.add(local)
                selected[local] = _read_json(local / 'manifest.json')
    for path, manifest in selected.items():
        if not path.is_relative_to(root) or path.resolve() != path:
            raise ValueError(f'Expected original campaign logs: {path}')
        if manifest.get('cohort') and path not in cohort_copies:
            raise ValueError(f'{path.name} belongs to a combined campaign. Select it from the combined dashboard.')
    return selected


def _subjects(campaign: Path, manifest: dict):
    names = manifest.get('subjects')
    if not isinstance(names, list) or not names:
        raise ValueError(f'Invalid subject inventory: {campaign}')
    base = launch_root(campaign)
    for name in names:
        relative = _relative(name)
        if 'logs' in relative.parts or '.git' in relative.parts:
            raise ValueError(f'Invalid subject: {name}')
        yield name, base / relative


def _retained_paths(bases: set[Path], selected: dict[Path, dict], subjects: set[Path]):
    # Scan manifests only on explicit cleanup, including displaced rows, old
    # campaigns and active retries. No patch reports or corpora are loaded.
    for base in bases:
        if not base.is_dir():
            continue
        for campaign in base.iterdir():
            if (campaign in selected or campaign.name == 'latest' or campaign.is_symlink()
                    or not (campaign / 'manifest.json').is_file()):
                continue
            manifest = _read_json(campaign / 'manifest.json')
            state = {} if manifest.get('workdir') else _read_json(campaign / 'state.json')
            directories = subject_directories(manifest, state)
            for name, subject in _subjects(campaign, manifest):
                if subject not in subjects:
                    continue
                for directory in directories:
                    yield subject / directory
                dispatch = manifest.get('subject_dispatch', {}).get(name, {})
                source = dispatch.get('frozen_from') or manifest.get('frozen_from')
                if source:
                    yield subject / _relative(source)
                frozen = manifest.get('frozen_inputs', {}).get(name, {}).get('source')
                if frozen:
                    yield subject / frozen
                for field in ('reuse_attempt', 'resume_attempt'):
                    receipt = manifest.get(field)
                    if receipt and Path(receipt).suffix == '.json':
                        yield subject / _relative(receipt)


def _pinned(path: Path) -> bool:
    return (path.with_name(path.name + '.frozen-pins.json').exists()
            or any(path.parent.glob(escape(path.name) + '.frozen-pins.*.pending')))


def _repair_latest(removed: Path) -> None:
    directory = removed.parent
    campaigns = directory.name == 'experiment-taosc-llm'
    suffix = '.tsv' if not campaigns and removed.name.endswith('.tsv') else ''
    link = directory / ('latest' + suffix)
    if not link.is_symlink() or link.resolve() != removed:
        return
    # Never make an incomplete standalone batch the new default.
    remaining = (p.name + suffix for p in directory.iterdir() if not p.is_symlink() and p.is_dir()
                 and ((p / 'manifest.json').is_file() if campaigns else (directory / (p.name + '.tsv')).is_file()))
    newest = max(remaining, default=None)
    if link.is_symlink() and link.resolve() == removed:
        link.unlink()
        if newest:
            link.symlink_to(newest)


class Deletion(NamedTuple):
    campaigns: list[Path]
    stages: list[Path]
    data: list[Path]
    kept: list[Path]

    def token(self, key: bytes) -> str:
        # Bind confirmation to this server, this selection and these directory
        # identities. Rebuild the entire plan under the deletion lock on POST.
        digest = hashlib.blake2b(key=key, digest_size=24)
        digest.update(os.fsencode(repr(self)))
        for path in (*self.campaigns, *self.stages, *self.data,
                     *(p / f for p in self.campaigns for f in ('manifest.json', 'state.json'))):
            stat = path.stat()
            digest.update(f'{stat.st_dev}:{stat.st_ino}:{stat.st_mtime_ns};'.encode())
        return digest.hexdigest()

    def remove(self, *, include_data: bool) -> None:
        with ExitStack() as locks:
            if include_data:
                for tree in self.data:
                    for path in (tree.with_name(tree.name + '.source.lock'),
                                 tree / 'out/br-gen-con/.concrete-writer.lock',
                                 *tree.glob('attempts/*/campaign.lock')):
                        if path.is_file():
                            lock = locks.enter_context(path.open('rb'))
                            try:
                                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            except BlockingIOError:
                                raise ValueError(f'Active writer: {tree}') from None
                    if _pinned(tree):
                        raise ValueError(f'Frozen source is pinned: {tree}')
                for tree in self.data:
                    shutil.rmtree(tree)
            # Keep campaign metadata until its payload has been removed.
            for path in (*self.stages, *self.campaigns):
                if path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink()
                _repair_latest(path)


def plan_deletion(root: Path, bases: set[Path], campaigns: set[Path]) -> Deletion:
    if not campaigns:
        raise ValueError('Select at least one campaign.')
    selected = _selection(root, campaigns)
    subjects, stages, trees, protected = set(), set(), set(), set()
    for campaign, manifest in selected.items():
        state = _read_json(campaign / 'state.json')
        if state.get('status') not in _CAMPAIGN_TERMINAL:
            raise ValueError(f'{campaign.name} is not settled. Stop the campaign before deleting it.')
        stages.update(_stage_logs(campaign, manifest))
        directories = subject_directories(manifest, state)
        for name, subject in _subjects(campaign, manifest):
            subjects.add(subject)
            dispatch = manifest.get('subject_dispatch', {}).get(name, {})
            source = dispatch.get('frozen_from') or manifest.get('frozen_from')
            if source:
                protected.add((subject / _relative(source)).resolve())
            if manifest.get('resume_attempt'):
                # A resume writes the named attempt, not a new output tree.
                continue
            frozen = source or manifest.get('input_mode') == 'frozen'
            for directory in directories[1:] if frozen else directories:
                path = subject / directory
                if (directory.parts[0] in ('input', 'logs', '.git') or path.resolve() != path
                        or (path / 'Justfile').is_file() or (path / '.git').exists()):
                    raise ValueError(f'Not a local output directory: {path}')
                if path.is_dir():
                    trees.add(path)
                    if _pinned(path):
                        protected.add(path)
    if trees:
        for path in set(_retained_paths(bases, selected, subjects)):
            protected.add(path.resolve())
    # A retained nested plan protects its parent too. Do not carve individual
    # files out of a shared tree, or follow guest links to their destinations.
    parents = {parent for path in protected for parent in path.parents}
    data, kept = [], []
    for path in sorted(trees):
        if any(parent in trees for parent in path.parents):
            continue
        shared = path in parents or path in protected or any(p in protected for p in path.parents)
        (kept if shared else data).append(path)
    return Deletion(sorted(selected), sorted(stages), data, kept)
