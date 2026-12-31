"""Versioned read-only guest mapping capability admission, independent of shadow."""
from functools import lru_cache
from pathlib import Path
import subprocess

from . import paths
from .native_exec import cached_sha256, native_environment

CAPABILITY = 'guest-mapping-query-v1'


@lru_cache(maxsize=32)
def _capability(engine: str, digest: str) -> bool:
    # The immutable binary digest is the cache key, never Python source state.
    try:
        result = subprocess.run([engine, '-gpe-mapping-version'],
                                env=native_environment(), capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and result.stdout.strip() == CAPABILITY.encode('ascii')


def mapping_binding() -> dict:
    peers = {}
    for role, raw in (('tracer', paths.TRACER_BIN), ('qasan', paths.QASAN_QEMU_BIN)):
        engine = Path(raw).resolve()
        if not engine.is_file():
            peers[role] = {'sha256': None, 'available': False}
            continue
        digest = cached_sha256(engine)
        peers[role] = {'sha256': digest, 'available': _capability(str(engine), digest)}
    return {'capability': CAPABILITY, 'peers': peers}


def admit_mapping_peer(generation, engine: Path, role: str) -> None:
    """Old/native-only or mixed peers remain explicit gaps only for denied plans."""
    if not generation.plan.denied_mask:
        return
    providers = (generation.manifest or {}).get('providers', {})
    binding = providers.get('permissions_binding') or {}
    peer = binding.get('peers', {}).get(role, {})
    if (providers.get('permissions') != CAPABILITY or binding.get('capability') != CAPABILITY
            or peer.get('available') is not True or not engine.is_file()
            or peer.get('sha256') != cached_sha256(engine)):
        raise ValueError(f'guest mapping provider unavailable or changed for {role}; rebuild compatible peers and generation')
