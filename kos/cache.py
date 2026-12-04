"""Each running app gets one private, writable scratch directory - and it is
wiped the instant that app's process ends, whether it exited on its own, you
closed it, or KOS shut it down. Nothing an app writes outlives the app.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from .appdirs import AppDirs
from .paths import Paths


def alloc(paths: Paths, name: str) -> Path:
    base = AppDirs(paths, name).ensure().cache
    d = base / secrets.token_hex(4)
    d.mkdir(mode=0o700)
    return d


def alloc_exec(paths: Paths, name: str) -> Path:
    """A scratch directory a compiled line can be built in and run from (``coderun``), owned by whoever the
    sandbox runs as. Run as root (development), the sandbox runs as 'nobody': the directory is given to it,
    and the directories above it get search permission only, so it can reach its own directory but not
    list any other."""
    d = alloc(paths, name)
    if os.geteuid() == 0:
        os.chown(d, 65534, 65534)
        root = str(paths.root)
        for parent in d.parents:
            if not str(parent).startswith(root):
                break
            mode = parent.stat().st_mode
            if not mode & 0o001:
                os.chmod(parent, mode | 0o001)
    return d


def wipe(cache_dir: Path) -> None:
    """Best-effort secure delete: overwrite every regular file's contents
    before unlinking, then remove the tree. Never raises - a wipe failure
    must not block the app from finishing shutting down."""
    if not cache_dir.exists():
        return
    try:
        for root, dirs, files in os.walk(cache_dir, topdown=False):
            for name in files:
                p = Path(root) / name
                try:
                    size = p.stat().st_size
                    if size:
                        with open(p, "r+b") as f:
                            f.write(os.urandom(min(size, 1 << 20)))
                            f.flush()
                            os.fsync(f.fileno())
                    p.unlink()
                except OSError:
                    pass
            for name in dirs:
                try:
                    (Path(root) / name).rmdir()
                except OSError:
                    pass
        cache_dir.rmdir()
    except OSError:
        pass
