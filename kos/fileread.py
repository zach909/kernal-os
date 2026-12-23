"""Read a file's content: regular files only, links never followed, and a failed read is an error.

OS code that reads what is *in* a user's file (the search index, the AI journal's undo snapshots) takes its
bytes from here, so those checks live in one place instead of beside many ``open()`` calls.

What the drive does is not visible from here. An SSD's own controller senses the charge in each cell, corrects
errors, moves data to level wear, and hands Linux finished bytes; no standard command returns charge levels. So
KOS reads the bytes and checks what it can see: a read the drive reports as failed raises ``ReadFailed`` (never
an empty or part-read file), and data KOS must be able to trust carries its own hash or seal (``kos/crypto.py``).

Whole numbers only. Standard library only.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Optional


class NotAFile(Exception):
    """The path is a symlink, a folder, a device, missing, or may not be opened."""


class ReadFailed(NotAFile):
    """It is a regular file, but the drive or the filesystem failed the read. Callers that treat an
    unreadable path as "no content" catch this with ``NotAFile``; none ever gets partial bytes."""


def _open_regular(path: Path) -> int:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise NotAFile(str(path)) from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise NotAFile(str(path))
    return fd


def read_bytes(path: Path, limit: Optional[int] = None) -> bytes:
    """The first ``limit`` bytes of a regular file (all of it when ``limit`` is None).
    ``NotAFile`` for a symlink/folder/device/missing file, ``ReadFailed`` if the read itself fails."""
    fd = _open_regular(Path(path))
    try:
        with os.fdopen(fd, "rb") as f:
            return f.read() if limit is None else f.read(limit)
    except OSError:
        raise ReadFailed(str(path)) from None
