"""Read a file's content the KOS way: through ``kos/cellread.py``, fill level first, then 0 or 1.

New OS code that reads what is *in* a file (the search index, the AI journal's undo snapshots) takes its bytes
from here, so rule 9 has one door to check instead of many ``open()`` calls.

What it really does, said plainly: Linux hands the OS bytes the drive already turned into 0s and 1s, so the
level source here (``LinuxLevels``) can only report each bit as an empty or a full cell. That is the contract
``cellread`` checks (exact fractions in 0..1, a whole number of bytes, the one error on any break); it is not a
reading of real charge levels, which no KOS driver supplies yet (README gaps table, "Files read by fill level").

Symlinks are never followed and only regular files are read. Whole numbers only. Standard library only.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Iterator, Optional

from . import cellread

FULL, EMPTY = 1, 0


class NotAFile(Exception):
    """The path is a symlink, a folder, a device or missing."""


class LinuxLevels:
    """A level source over bytes Linux already read: every bit becomes an empty (0) or full (1) cell."""

    def __init__(self, data: bytes):
        self._data = data

    def fill_levels(self, name: str) -> Iterator[int]:
        for byte in self._data:
            for shift in (7, 6, 5, 4, 3, 2, 1, 0):
                yield FULL if (byte >> shift) & 1 else EMPTY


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
    """The first ``limit`` bytes of a regular file (all of it when ``limit`` is None), through ``cellread``.
    ``NotAFile`` for a symlink/folder/device/missing file; ``cellread.CellReadError`` if the levels break."""
    fd = _open_regular(Path(path))
    try:
        with os.fdopen(fd, "rb") as f:
            raw = f.read() if limit is None else f.read(limit)
    except OSError:
        raise NotAFile(str(path)) from None
    return cellread.read_file(LinuxLevels(raw), str(path), max_cells=8 * len(raw) + 8)
