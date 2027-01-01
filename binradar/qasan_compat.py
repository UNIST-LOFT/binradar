"""Admit actual QASAN CLI capabilities without executing a guest."""
from __future__ import annotations

import argparse
from functools import lru_cache
import os
from pathlib import Path
import subprocess
import tempfile

from . import paths

E9_OPTION = '--e9-original-entrypoint'
STACKTRACE_OPTIONS = ('--input', '--patch-loc', '--asan', '--e9-relocated-call', E9_OPTION)


@lru_cache(maxsize=32)
def _help_options(engine: str, version: tuple[int, ...]) -> frozenset[str]:
    # Neither caller QEMU_* settings nor preload hooks belong in a host-only
    # capability query. Bound diagnostics too; a failed query is not support.
    environment = {key: os.environ[key] for key in ('PATH', 'LANG') if key in os.environ}
    environment['LC_ALL'] = 'C'
    with tempfile.TemporaryFile() as output:
        try:
            result = subprocess.run([engine, '--help'], env=environment,
                                    stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.STDOUT, timeout=5)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError(f'QASAN capability query failed for {engine}: {exc}') from exc
        output.seek(0)
        raw = output.read(65537)
    if result.returncode or len(raw) > 65536:
        raise ValueError(f'QASAN capability query failed for {engine} (exit {result.returncode})')
    return frozenset('--' + fields[0].lstrip('-')
                     for line in raw.decode(errors='replace').splitlines()
                     if (fields := line.split()) and fields[0].startswith('-'))


def require_options(engine: str | os.PathLike[str], options=STACKTRACE_OPTIONS) -> Path:
    """Fail before launch, never remove semantically required E9 arguments."""
    selected = Path(engine).resolve()
    try:
        state = selected.stat()
    except OSError as exc:
        raise ValueError(f'QASAN engine unavailable: {selected}: {exc}') from exc
    version = (state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns, state.st_ctime_ns)
    supported = _help_options(str(selected), version)
    missing = [option for option in options if option not in supported]
    if missing:
        raise ValueError(f'QASAN engine {selected} lacks required option(s): {", ".join(missing)}; '
                         'select a matching rebuilt QEMU/libqasan pair and create fresh init/producer evidence')
    return selected


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine', required=True)
    args = parser.parse_args(argv)
    try:
        engine = require_options(args.engine)
        library = paths.qasan_library(engine)
        if not library.is_file() or not os.access(library, os.R_OK | os.X_OK):
            raise ValueError(f'QASAN runtime unavailable for {engine}: {library}')
    except ValueError as exc:
        parser.exit(2, f'{exc}\n')
    print(engine)
    print(library.resolve())


if __name__ == '__main__':
    main()
