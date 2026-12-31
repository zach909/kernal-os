"""A file as bytes: its checksums, a part of it as it is on the disk, and which files in a folder are the same.

For the Checksum, Hex Viewer and Duplicate Finder apps (services ``files.hash``, ``files.bytes`` and ``files.same``).
A file is opened as in kos/textfile.py: the real path, no link followed, an ordinary file only. A file that changed
while its checksum was made is refused: that checksum would be of a file that never was.

MD5 and SHA-1 are here because old download pages still print them. They show a damaged download; they do not show who
made a file, since anyone can make two files with the same one. ``files.same`` uses SHA-256.

Whole numbers only. Nothing here asks for the password: the caller (kos/services.py) does.
"""

from __future__ import annotations

import hashlib
import os
import stat
import time

from .textfile import _looks_like, _open, _read

KINDS = ("md5", "sha1", "sha256", "sha512")
MAX_HASH = 64 << 30             # about five minutes of reading
CHUNK = 1 << 20
PART = 1 << 17                  # the most bytes one answer shows
HEAD = 1 << 16
MAX_FILES = 200_000
MAX_SECONDS = 120
MAX_GROUPS = 200
MAX_COPIES = 50


class BytesError(Exception):
    """A refusal with a reason the app may show."""


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_size, a.st_mtime_ns, a.st_ctime_ns) == (b.st_size, b.st_mtime_ns, b.st_ctime_ns)


def _digests(real: str, kinds: tuple, end: int = 0) -> tuple[dict, os.stat_result]:
    fd, st = _open(real)
    try:
        if st.st_size > MAX_HASH:
            raise BytesError(f"that file is larger than {MAX_HASH >> 30} GB")
        sums = [hashlib.new(k, usedforsecurity=False) for k in kinds]
        at = 0
        while at < st.st_size:
            if end and time.monotonic_ns() > end:
                raise TimeoutError
            data = os.pread(fd, CHUNK, at)
            if not data:
                break
            for h in sums:
                h.update(data)
            at += len(data)
        if at != st.st_size or not _same_file(st, os.fstat(fd)):
            raise BytesError("the file changed while it was being read: try again")
        return {k: h.hexdigest() for k, h in zip(kinds, sums)}, st
    finally:
        os.close(fd)


def digest(real: str) -> dict:
    sums, st = _digests(real, KINDS)
    return {"size": st.st_size, "sums": sums}


def part(real: str, at: int, n: int) -> dict:
    """``n`` bytes from byte ``at``, as hex. Past the end gives none."""
    fd, st = _open(real)
    try:
        data = _read(fd, at, min(n, PART))
        return {"size": max(st.st_size, at + len(data)), "at": at, "hex": data.hex(), "looks": _looks_like(_read(fd, 0, 16))}
    finally:
        os.close(fd)


def _by_size(top: str, end: int) -> tuple[dict, dict]:
    """{size: [path]} for the files below ``top``; one path for a file with several names. Never follows a link and
    never leaves the disk. Empty files are all the same and take no space: left out."""
    disk = os.lstat(top)
    if not stat.S_ISDIR(disk.st_mode):
        raise BytesError("that is not a folder")
    os.scandir(top).close()                     # may it be opened at all? an error here is the answer
    sizes: dict[int, list[str]] = {}
    seen, todo, note = set(), [top], {"files": 0, "closed": 0, "cut": False}
    while todo:
        if note["files"] >= MAX_FILES or time.monotonic_ns() > end:
            note["cut"] = True
            break
        try:
            with os.scandir(todo.pop()) as entries:
                for e in entries:
                    st = e.stat(follow_symlinks=False)
                    if st.st_dev != disk.st_dev:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        todo.append(e.path)
                    elif stat.S_ISREG(st.st_mode) and st.st_size:
                        note["files"] += 1
                        if st.st_ino not in seen:
                            seen.add(st.st_ino)
                            sizes.setdefault(st.st_size, []).append(e.path)
        except OSError:
            note["closed"] += 1
    return sizes, note


def _start(path: str) -> bytes:
    fd, _ = _open(path)
    try:
        return hashlib.sha256(_read(fd, 0, HEAD)).digest()
    finally:
        os.close(fd)


def same(top: str, seconds: int = MAX_SECONDS) -> dict:
    """The groups of files below ``top`` with the same bytes, the most wasted space first. Size first, then the start,
    then the whole file, so a file that is alone in its size is never opened."""
    from .textfile import TextFileError
    end = time.monotonic_ns() + seconds * 10 ** 9
    sizes, note = _by_size(top, end)
    groups, unread = [], 0
    for size, paths in sorted(sizes.items(), key=lambda kv: -kv[0] * (len(kv[1]) - 1)):
        if len(paths) < 2:
            continue
        if time.monotonic_ns() > end:
            note["cut"] = True
            break
        alike: dict[bytes, list[str]] = {}
        for p in paths:
            try:
                alike.setdefault(_start(p), []).append(p)
            except (OSError, TextFileError):
                unread += 1
        whole: dict[str, list[str]] = {}
        for few in alike.values():
            for p in few if len(few) > 1 else ():
                try:
                    whole.setdefault(_digests(p, ("sha256",), end)[0]["sha256"], []).append(p)
                except TimeoutError:
                    note["cut"] = True
                except (OSError, TextFileError, BytesError):
                    unread += 1
        groups += [{"size": size, "count": len(g), "paths": sorted(g)[:MAX_COPIES]} for g in whole.values() if len(g) > 1]
    groups.sort(key=lambda g: (-g["size"] * (g["count"] - 1), g["paths"][0]))
    return {"path": top, "groups": groups[:MAX_GROUPS], "found": len(groups), "unread": unread,
            "wasted": sum(g["size"] * (g["count"] - 1) for g in groups), **note}
