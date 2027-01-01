"""Private Linux mount views for generation and concrete workers, not a sandbox."""

import ctypes
import os
from pathlib import Path


# An existing mountpoint avoids creating or racing on shared host directories.
_TARGET = Path("/mnt")
_CLONE_NEWUSER = 0x10000000
_CLONE_NEWNS = 0x00020000
_MS_BIND = 4096
_MS_REC = 16384
_MS_PRIVATE = 1 << 18


_MS_REMOUNT = 32
_MS_RDONLY = 1
_MS_NOSUID = 2
_MS_NODEV = 4
_MS_NOEXEC = 8


def _mount(source, target, flags, filesystem=None, data=None):
    mount = ctypes.CDLL(None, use_errno=True).mount
    mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                      ctypes.c_ulong, ctypes.c_char_p)
    if mount(os.fsencode(source) if source else None, os.fsencode(target), filesystem, flags, data):
        error = ctypes.get_errno()
        raise OSError(error, f"mount: {os.strerror(error)}", str(target))


def unshare() -> None:
    """Enter once in a single-threaded process, before spawning any children."""
    if not _TARGET.is_dir() or _TARGET.is_symlink():
        raise ValueError(f"requires an existing non-symlink directory {_TARGET}")
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.geteuid(), os.getegid()
    if libc.unshare(_CLONE_NEWUSER | _CLONE_NEWNS) != 0:
        raise OSError(ctypes.get_errno(), "unshare user/mount namespaces")

    # Keep guest-visible numeric IDs. Creating the user namespace grants the
    # capabilities for mount setup here, not in the parent namespace.
    Path("/proc/self/uid_map").write_text(f"{uid} {uid} 1\n")
    Path("/proc/self/setgroups").write_text("deny\n")
    Path("/proc/self/gid_map").write_text(f"{gid} {gid} 1\n")
    _mount(None, "/", _MS_REC | _MS_PRIVATE)


def tmpfs(target: Path) -> None:
    _mount("tmpfs", target, _MS_NOSUID | _MS_NODEV, b"tmpfs", b"mode=0700")


def readonly(target: Path) -> None:
    # MS_BIND changes only this mount, never the backing filesystem. A user
    # namespace cannot relax inherited noexec/nosuid/nodev restrictions.
    flags = _MS_BIND | _MS_REMOUNT | _MS_RDONLY | _MS_NOSUID | _MS_NODEV
    if os.statvfs(target).f_flag & os.ST_NOEXEC:
        flags |= _MS_NOEXEC
    _mount(None, target, flags)


def bind(source: Path, target: Path) -> None:
    _mount(source, target, _MS_BIND)


def _target_for(*paths: Path) -> Path:
    # Preserve the usual stable layout. If a workspace lives below /mnt,
    # overmounting it would hide its Python modules, manifests and host outputs.
    candidates = (_TARGET, Path('/media'), Path('/srv')) if _TARGET == Path('/mnt') else (_TARGET,)
    protected = (*paths, Path(__file__).resolve())
    for target in candidates:
        if (target.is_dir() and not target.is_symlink()
                and not any(path.is_relative_to(target) or target.is_relative_to(path)
                            for path in protected)):
            return target
    raise ValueError('no existing stable mountpoint outside workdir and control paths')


def _private_bind(source: Path, target: Path | None = None) -> None:
    unshare()
    bind(source, _TARGET if target is None else target)


def enter(workdir: str, outdir: str, env: dict[str, str], *,
          control_paths: tuple[Path, ...] = ()) -> str:
    """Bind only the workdir. Outputs and replay paths keep their host names."""
    source = Path(workdir).resolve(strict=True)
    output = Path(outdir)
    destination = output.resolve()
    target = _target_for(source, destination, *(path.resolve() for path in control_paths))
    # The usual exact-output guard cannot recognize the original host name
    # after overmounting. Check it now, before allowing any output replacement.
    if source.is_relative_to(destination):
        raise ValueError("--output cannot be the workdir or an ancestor of it")
    binary = env.get("BINARY", "")
    if not binary or Path(binary).name != binary or binary in (".", ".."):
        raise ValueError("requires BINARY to be a basename")
    poc = (source / env.get("POC_INPUT", "")).resolve(strict=True)
    if not poc.is_file() or not poc.is_relative_to(source):
        raise ValueError("requires POC_INPUT inside the generation workdir")
    relative = poc.relative_to(source)
    if target == _TARGET:
        _private_bind(source)
    else:
        _private_bind(source, target)
    if output.resolve() != destination:
        raise ValueError("bind mount changed the output destination")
    if not target.samefile(source) or not (target / relative).samefile(poc):
        raise ValueError("bind mount changed workdir or testcase identity")
    env["POC_INPUT"] = str(relative)
    os.environ["PWD"] = str(target)
    os.environ.pop("OLDPWD", None)
    return str(target)
