"""Stable paths for one Linux generation process, not a filesystem sandbox."""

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


def _private_bind(source: Path) -> None:
    """Enter once in the single-threaded CLI, before spawning any workers."""
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.geteuid(), os.getegid()
    if libc.unshare(_CLONE_NEWUSER | _CLONE_NEWNS) != 0:
        raise OSError(ctypes.get_errno(), "unshare user/mount namespaces")

    # Keep guest-visible numeric IDs. Creating the user namespace grants the
    # capabilities for mount setup here, not in the parent namespace.
    Path("/proc/self/uid_map").write_text(f"{uid} {uid} 1\n")
    Path("/proc/self/setgroups").write_text("deny\n")
    Path("/proc/self/gid_map").write_text(f"{gid} {gid} 1\n")
    mount = libc.mount
    mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                      ctypes.c_ulong, ctypes.c_void_p)
    if mount(None, b"/", None, _MS_REC | _MS_PRIVATE, None) != 0:
        raise OSError(ctypes.get_errno(), "make mount propagation private")
    if mount(os.fsencode(source), os.fsencode(_TARGET), None, _MS_BIND, None) != 0:
        raise OSError(ctypes.get_errno(), "bind generation workdir", str(source))


def enter(workdir: str, outdir: str, env: dict[str, str]) -> str:
    """Bind only the workdir. Outputs and replay paths keep their host names."""
    source = Path(workdir).resolve(strict=True)
    output = Path(outdir)
    destination = output.resolve()
    if not _TARGET.is_dir() or _TARGET.is_symlink():
        raise ValueError(f"requires an existing non-symlink directory {_TARGET}")
    if (source.is_relative_to(_TARGET) or _TARGET.is_relative_to(source)
            or output.is_relative_to(_TARGET) or destination.is_relative_to(_TARGET)
            or output.parent.resolve().is_relative_to(_TARGET)):
        raise ValueError(f"workdir and output must be outside {_TARGET}")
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
    _private_bind(source)
    if output.resolve() != destination:
        raise ValueError("bind mount changed the output destination")
    if not _TARGET.samefile(source) or not (_TARGET / relative).samefile(poc):
        raise ValueError("bind mount changed workdir or testcase identity")
    env["POC_INPUT"] = str(relative)
    os.environ["PWD"] = str(_TARGET)
    os.environ.pop("OLDPWD", None)
    return str(_TARGET)
