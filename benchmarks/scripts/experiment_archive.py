"""Preserve pinned campaign logs and subject trees without modifying the originals."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import fcntl
import io
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile
import threading
from typing import TYPE_CHECKING

from experiment_monitor import _CAMPAIGN_TERMINAL, _MonitorError, _read_json

if TYPE_CHECKING:
    from experiment_web import _View


@contextmanager
def campaign_access(root: Path, *, delete: bool = False):
    """Serialize deletion with archive reads and new campaign registration across dashboards."""
    scope = root.parent if root.name in ('loftix', 'arvo') else root
    fd = os.open(scope, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if delete else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Campaign storage is busy. Wait for the current operation to finish.') from None
        yield
    finally:
        os.close(fd)


def launch_root(campaign: Path) -> Path:
    logs = campaign.parent.parent
    if logs.name == 'old':
        logs = logs.parent
    if logs.name != 'logs' or campaign.parent.name != 'experiment-taosc-llm':
        raise ValueError('Preserve requires a campaign in the standard logs directory.')
    return logs.parent


def _relative(value: str) -> Path:
    if not isinstance(value, str) or not value.strip() or '\0' in value:
        raise ValueError(f'Invalid relative path: {value!r}')
    path = Path(value)
    if not path.parts or path.is_absolute() or '..' in path.parts:
        raise ValueError(f'Invalid relative path: {value!r}')
    return path


def subject_directories(manifest: dict, state: dict) -> tuple[Path, ...]:
    work = _relative(manifest.get('workdir') or state.get('workdir'))
    if manifest.get('collect_only'):
        return (work,)
    gpe = manifest.get('workflow') == 'gpe'
    patch = _relative(manifest.get('patchdir') or f"{work}-{'gpe' if gpe else 'patch'}")
    if gpe:
        return work, patch
    return work, patch, _relative(manifest.get('plan') or f'{patch}/out/observations')


def sibling(campaign: Path, manifest: dict, cohort: str) -> tuple[str, Path] | None:
    """Match a combined campaign's local logs even if independently moved to old/."""
    base = launch_root(campaign) / cohort / 'logs'
    expected = [s.removeprefix(cohort + '/') for s in manifest['subjects'] if s.startswith(cohort + '/')]
    for prefix in ('', 'old/'):
        path = base / prefix / campaign.parent.name / campaign.name
        if path.is_symlink() or not (path / 'manifest.json').is_file():
            continue
        local = _read_json(path / 'manifest.json')
        if (local.get('subjects') == expected and
                all(local.get(k) == manifest.get(k) for k in ('created', 'workdir', 'patchdir', 'plan'))):
            return f'{cohort}/{prefix}{path.name}', path
    return None


def open_archive(root: Path) -> tuple[dict[str, Path], tuple[Path, Path]]:
    index = _read_json(root / 'archive.json')
    if index.get('format') != 'binradar-experiment-v1' or not index.get('runs'):
        raise ValueError('Not a BinRadar experiment archive.')
    data = root.resolve() / 'data'
    runs = {key: data / _relative(value) for key, value in index['runs'].items()}
    return runs, (Path(index['source_root']), data)


def _frozen_dependencies(dependency: Path):
    """Archive-only traversal of small metadata; immutable bytes stay untouched."""
    from experiment_patch_data import _projection
    projector = _projection()
    try:
        record = projector.decode_metadata(dependency.read_bytes(), dependency)
    except (OSError, ValueError):
        return
    references = []
    def visit(value):
        if isinstance(value, dict):
            reference = value.get('frozen_view')
            if isinstance(reference, dict) and reference.get('path'):
                references.append(reference)
            for key, child in value.items():
                # Case details and inventories cannot contain owning references.
                if key not in ('rows', 'case_details', 'cases', 'report'):
                    visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(record)
    for reference in references:
        receipt = projector.resolve_saved_path(reference['path'], dependency.parent)
        yield receipt, False
        if not receipt.is_file():
            continue
        raw = receipt.read_bytes()
        import hashlib
        if hashlib.sha256(raw).hexdigest() != reference.get('sha256'):
            raise ValueError(f'Frozen view checksum mismatch: {receipt}')
        saved = projector.decode_metadata(raw, receipt)
        if saved.get('format') != 'gpe-frozen-view-v1':
            raise ValueError(f'Invalid frozen view receipt: {receipt}')
        inventory = saved.get('inventory') or {}
        if inventory.get('path'):
            yield projector.resolve_saved_path(inventory['path'], receipt.parent), False
        if saved.get('source'):
            source = projector.resolve_saved_path(saved['source'], receipt.parent)
            yield source, True
            marker = source.with_name(source.name + '.frozen-pins.json')
            if marker.is_file():
                yield marker, False


def _inventory(root: Path, view: _View, cohort: str) -> tuple[dict, set[Path]]:
    runs = {}
    paths = set()
    metadata = set()
    missing = set()
    for key, monitor in view.monitors.items():
        campaign, manifest = monitor.campaign, monitor.manifest
        state = _read_json(campaign / 'state.json')
        if state.get('status') not in _CAMPAIGN_TERMINAL:
            raise ValueError(f'{key} is not settled. Preserve completed, failed or interrupted campaigns only.')
        runs[key] = str(campaign.relative_to(root))
        base = launch_root(campaign)
        directories = subject_directories(manifest, state)
        work = directories[0]
        plan = directories[2] if len(directories) == 3 else None
        for subject in manifest['subjects']:
            subject_root = base / _relative(subject)
            # Reused/named attempts may live outside the current GPE directory.
            # Preserve exactly the JSON dependencies the read-only projection
            # consulted, including gaps; never discover a successful sibling.
            from experiment_patch_data import GPE_STAGES, _projection, read_stage
            for stage, cell in state.get('subjects', {}).get(subject, {}).items():
                collection = manifest.get('collect_only') and stage == 'br-gen-con'
                if not collection and (stage not in GPE_STAGES or not (cell.get('attempt_receipt')
                        or _projection().verification_summary_expected(cell))):
                    continue
                # Preservation is explicit background work: include details even
                # though ordinary dashboard summaries defer their enrichment.
                _, dependencies = read_stage(campaign, subject, stage, 'all')
                def retain(dependency, *, tree=False):
                    dependency = Path(os.path.normpath(dependency))
                    if (not dependency.is_relative_to(root)
                            or not dependency.resolve().is_relative_to(root)):
                        raise ValueError(f'Pinned metadata outside the archive root: {dependency}')
                    if dependency.is_file():
                        metadata.add(str(dependency.relative_to(root)))
                        if not dependency.is_relative_to(campaign):
                            paths.add(dependency)
                    elif tree and dependency.is_dir():
                        paths.add(dependency)
                    elif not dependency.exists():
                        missing.add(str(dependency.relative_to(root)))
                for dependency in dependencies:
                    retain(dependency)
                    for frozen, tree in _frozen_dependencies(dependency):
                        retain(frozen, tree=tree)
            for directory in directories:
                path = subject_root / directory
                if not path.resolve().is_relative_to(root):
                    raise ValueError(f'Expected a local directory: {path}')
                if path.is_dir():
                    paths.add(path)
                elif (directory != plan
                      or state.get('subjects', {}).get(subject, {}).get('post-patch-plan', {}).get('status') == 'ok'):
                    missing.add(str(path.relative_to(root)))
                if directory == work:
                    marker = path.with_name(path.name + '.frozen-pins.json')
                    if marker.is_file():
                        if not marker.resolve().is_relative_to(root):
                            raise ValueError(f'Pinned metadata outside the archive root: {marker}')
                        paths.add(marker)
                        metadata.add(str(marker.relative_to(root)))
    # A restart often reuses the same workdir, with one or more plans inside it.
    trees = {p for p in paths if not any(parent in paths for parent in p.parents)}
    sources = {name: {'run': source.run, 'subject': source.subject} for name, source in view.sources.items()}
    index = dict(format='binradar-experiment-v1', source_root=str(root), cohort=cohort,
                 runs=runs, subjects=sources,
                 directories=sorted(str(p.relative_to(root)) for p in trees if p.is_dir()),
                 metadata_files=sorted(metadata | {str(p.relative_to(root)) for p in trees if p.is_file()}),
                 missing=sorted(missing), omitted=[])
    return index, trees


class ArchiveJob:
    """One background writer. Only a closed, complete tar stream gets a public name."""

    def __init__(self, root: Path, view: _View, cohort: str, compression: str,
                 requested: tuple[str, ...], siblings: set[Path]):
        if compression not in ('xz', 'gz'):
            raise ValueError('Choose xz or gzip.')
        self.root = root
        self.view = view
        self.cohort = cohort
        self.compression = compression
        self.requested = requested
        self.siblings = siblings
        self._logs: dict[Path, str] = {}
        self._metadata: set[str] = set()
        self.count = 0
        self.warnings = 0
        self.path: Path | None = None
        self.error = ''
        self.cancel = threading.Event()
        self.thread = threading.Thread(target=self._run, name='experiment-archive')

    def _run(self) -> None:
        stack = ExitStack()
        try:
            stack.enter_context(campaign_access(self.root))
            index, trees = _inventory(self.root, self.view, self.cohort)
            self._metadata = set(index['metadata_files'])
            index['requested_runs'] = self.requested
            logs = set(index['runs'].values())
            logs.update(str(p.relative_to(self.root)) for p in self.siblings)
            index['logs'] = sorted(logs)
            directory = self.root / 'logs/archives'
            if any(directory.is_relative_to(tree) or tree.is_relative_to(directory) for tree in trees):
                raise ValueError('Output directory overlaps a workdir.')
            directory.mkdir(parents=True, exist_ok=True)
            run = re.sub(r'[^A-Za-z0-9_-]', '_', self.view.ids[0])[:80]
            prefix = f'experiment-{run}-' + ('merged-' if self.view.merged else '')
            with tempfile.NamedTemporaryFile(dir=directory, prefix=prefix, suffix='.part') as output:
                stem = Path(output.name).stem
                writer = (tarfile.open(fileobj=output, mode='w:xz', preset=2) if self.compression == 'xz'
                          else tarfile.open(fileobj=output, mode='w:gz', compresslevel=5))
                with writer as tar:
                    for campaign in index['logs']:
                        self._add(tar, self.root / campaign, f'{stem}/data/{campaign}', index, trees, log=True)
                    for path in sorted(trees):
                        self._add(tar, path, f'{stem}/data/{path.relative_to(self.root)}', index, trees, log=False)
                    raw = json.dumps(index, indent=2).encode() + b'\n'
                    info = tarfile.TarInfo(f'{stem}/archive.json')
                    info.size = len(raw)
                    tar.addfile(info, io.BytesIO(raw))
                output.flush()
                self.warnings = len(index['missing']) + len(index['omitted'])
                result = directory / f'{stem}.tar.{self.compression}'
                os.link(output.name, result)
                self.path = result
        except (OSError, RuntimeError, ValueError, TypeError, tarfile.TarError, _MonitorError) as exc:
            self.error = str(exc)
        finally:
            stack.close()
            self._logs.clear()
            self._metadata.clear()

    def _add(self, tar: tarfile.TarFile, path: Path, name: str, index: dict, trees: set[Path], *, log: bool) -> None:
        if self.cancel.is_set():
            raise InterruptedError('Preservation cancelled.')
        # Explicit saved metadata and selected local tree roots retain their
        # archive names even when stored through aliases. Ordinary guest links
        # and unrelated log rules remain unchanged.
        pinned = path.is_symlink() and (
            str(path.relative_to(self.root)) in self._metadata or path in trees and path.is_dir())
        if pinned and not path.resolve().is_relative_to(self.root):
            raise ValueError(f'Pinned metadata outside the archive root: {path}')
        # Stage directories, TSVs and combined streams point into other log directories.
        # Materialize those pinned targets; never dereference a guest workdir link.
        if log and path.is_symlink() and not pinned:
            target = path.resolve()
            if not any(target.is_relative_to(self.root / scope / 'logs') for scope in ('', 'loftix', 'arvo')):
                raise ValueError(f'Log link points outside the campaign logs: {path}')
            if not target.exists():
                index['omitted'].append(str(path.relative_to(self.root)))
                return
            path = target
        info = tar.gettarinfo(str(path.resolve() if pinned else path), arcname=name)
        if info is None or not (info.isfile() or info.isdir() or info.islnk() or info.issym()):
            index['omitted'].append(str(path.relative_to(self.root)))
            return
        if info.issym():
            target = path.resolve()
            if not any(p in trees for p in (target, *target.parents)):
                index['omitted'].append(str(path.relative_to(self.root)))
                return
            info.linkname = os.path.relpath(target, path.parent)
        if log and info.isfile():
            previous = self._logs.setdefault(path, name)
            if previous != name:
                info.type, info.linkname, info.size = tarfile.LNKTYPE, previous, 0
        if info.isfile():
            with path.open('rb') as stream:
                tar.addfile(info, stream)
        else:
            tar.addfile(info)
        # tarfile retains headers by default, even when writing a million-file corpus.
        tar.getmembers().clear()
        self.count += 1
        if info.isdir():
            for child in path.iterdir():
                self._add(tar, child, f'{name}/{child.name}', index, trees, log=log)
