"""How full each disk is, and which folders fill it, for the Disk Usage app (``disks.list`` and ``disks.usage``).

Sizes are the space a file really takes on the disk, not the length it says it has: a sparse file counts for what is
written of it, and a file with several names counts once. Links are never followed and the count never leaves the disk
the folder is on, so /proc, a USB stick or a network folder below it is not added in. A folder that may not be opened is
counted in ``closed``, so a total that is too small says so. Only names and sizes are read, never what is in a file.

Whole numbers only (bytes). Nothing here asks for the password: the caller (kos/services.py) does.
"""

from __future__ import annotations

import os
import re
import stat
import time

MAX_DISKS = 100
MAX_FILES = 2_000_000
MAX_FOLDERS = 200_000
MAX_SECONDS = 120
MAX_ROWS = 500
_OCTAL = re.compile(r"\\([0-7]{3})")


class DiskError(Exception):
    """A refusal with a reason the app may show."""


def _plain(s: str) -> str:
    """The kernel writes a space in a path as \\040."""
    return os.fsdecode(_OCTAL.sub(lambda m: chr(int(m[1], 8)), s).encode("latin-1", "replace")) if "\\" in s else s


def disks(root: str = "/") -> list[dict]:
    """Every disk that is in use, once, at the shortest of the places it is mounted. Not the kernel's own made-up filesystems, and not
    network folders: asking one that does not answer how full it is would hang."""
    found: dict[str, tuple] = {}
    with open(os.path.join(root, "proc/self/mountinfo"), encoding="utf-8", errors="surrogateescape") as f:
        lines = f.read(4 << 20).splitlines()
    for line in lines:
        left, _, right = line.partition(" - ")
        a, b = left.split(), right.split()
        if len(a) < 6 or len(b) < 3 or not (b[1].startswith("/dev/") or b[0] == "overlay"):
            continue
        key, at = b[1] if b[1].startswith("/dev/") else a[2], _plain(a[4])
        if key not in found or len(at) < len(found[key][0]):
            found[key] = (at, b, a[5])
    out = []
    for at, b, options in found.values():
        try:
            v = os.statvfs(os.path.join(root, at.lstrip("/")))
        except OSError:
            continue
        if not v.f_blocks:
            continue
        out.append({"at": at, "device": _plain(b[1]), "type": b[0], "size": v.f_blocks * v.f_frsize,
                    "used": (v.f_blocks - v.f_bfree) * v.f_frsize, "free": v.f_bavail * v.f_frsize,
                    "read_only": "ro" in options.split(",")})
    return sorted(out, key=lambda d: d["at"])[:MAX_DISKS]


class Tree:
    """The sizes below one folder, counted once: ``rows`` then answers for any folder in it without the disk."""

    def __init__(self, top: str, seconds: int = MAX_SECONDS):
        st = os.lstat(top)
        if not stat.S_ISDIR(st.st_mode):
            raise DiskError("that is not a folder")
        os.scandir(top).close()                 # may it be opened at all? an error here is the answer
        self.top, self.disk = top, st.st_dev
        self.files = self.closed = 0
        self.cut = False
        self.size = {top: st.st_blocks * 512}   # a folder: everything in it
        self.inside: dict[str, list] = {}       # a folder: its files, [(size, name)]
        self.below: dict[str, list[str]] = {}   # a folder: the folders in it
        self._names: set = set()                # files with several names that were counted already
        self._count(top, time.monotonic_ns() + seconds * 10 ** 9)

    def _count(self, top: str, end: int) -> None:
        order, todo = [], [top]
        while todo:
            if len(order) >= MAX_FOLDERS or self.files >= MAX_FILES or time.monotonic_ns() > end:
                self.cut = True
                break
            here = todo.pop()
            order.append(here)
            self.inside[here], self.below[here] = [], []
            try:
                with os.scandir(here) as entries:
                    for e in entries:
                        self._one(here, e, todo)
            except OSError:
                self.closed += 1
        for here in reversed(order + todo):     # the deepest first, so a folder is complete before it is added
            if here != top:
                self.size[os.path.dirname(here)] += self.size[here]

    def _one(self, here: str, e: os.DirEntry, todo: list) -> None:
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            return
        if st.st_dev != self.disk:
            return
        size = st.st_blocks * 512
        if stat.S_ISDIR(st.st_mode):
            self.below[here].append(e.path)
            self.size[e.path] = size            # the space its own list of names takes
            todo.append(e.path)
            return
        self.files += 1
        if st.st_nlink > 1:
            if st.st_ino in self._names:
                return
            self._names.add(st.st_ino)
        self.size[here] += size
        self.inside[here].append((size, e.name))

    def holds(self, path: str) -> bool:
        return path in self.inside

    def rows(self, path: str) -> dict:
        """What is in one folder, the largest first."""
        rows = [{"name": os.path.basename(p), "size": self.size[p], "folder": True, "counted": p in self.inside}
                for p in self.below[path]]
        rows += [{"name": n, "size": s, "folder": False, "counted": True} for s, n in self.inside[path]]
        rows.sort(key=lambda r: (-r["size"], r["name"]))
        return {"path": path, "top": self.top, "size": self.size[path], "count": len(rows), "rows": rows[:MAX_ROWS],
                "cut": self.cut, "closed": self.closed, "files": self.files}
