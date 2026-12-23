"""Open a text file the way Unix keeps one: no file type, any name, any size, a part at a time.

The Text Opener app (kos/office/pack_system.py) has no files of its own; it asks ``files.text``, and this module does
the reading. A part is at most ``PART`` bytes, so a log of many gigabytes opens as fast as a short one, from the
start (``back=False``, the part that begins at ``at``) or from the end (``back=True``, the part that ends at ``at``).
Parts begin and end between two lines when they can, and never inside a character.

What is checked before a byte is handed on:

* the path is followed to the real file first, so the password prompt names what will really be read; the file is then
  opened without following links, and refused if it is no longer the file that was named;
* only a regular file is read: never a folder, a device, a pipe or a socket (reading one can hang or change something);
* a file with zero bytes in it is not text: the answer says what it looks like and carries none of it.

Whole numbers only. Nothing here asks for the password: the caller (kos/services.py) does, before ``read_part``.
"""

from __future__ import annotations

import os
import re
import stat
import time

PART = 262_144                  # the most of a file one answer covers
SMALLEST = 4096
SIZELESS = 4 << 20              # /proc and /sys files say they are 0 bytes long: read this much and count
BOMS = ((b"\xef\xbb\xbf", "utf-8", "UTF-8"), (b"\xff\xfe", "utf-16-le", "UTF-16"), (b"\xfe\xff", "utf-16-be", "UTF-16"))
MAGIC = ((b"\x7fELF", "a compiled program (ELF)"), (b"PK\x03\x04", "a zip file"), (b"\x1f\x8b", "a gzip compressed file"),
         (b"BZh91AY", "a bzip2 compressed file"), (b"\xfd7zXZ\x00", "an xz compressed file"),
         (b"\x28\xb5\x2f\xfd", "a zstd compressed file"), (b"%PDF-", "a PDF"), (b"\x89PNG", "a PNG picture"),
         (b"\xff\xd8\xff", "a JPEG picture"), (b"GIF8", "a GIF picture"), (b"SQLite format 3\x00", "an SQLite database"),
         (b"!<arch>\n", "a Unix archive (.a or .deb)"))
_COLOUR = re.compile(r"\x1b\[[0-9;:]*[mK]")            # terminal colours, and "clear to the end of the line"


class TextFileError(Exception):
    """A refusal with a reason the app may show."""


def real_path(path: str) -> str:
    """The file that will really be read: ``~`` filled in and every link followed."""
    if path.startswith("~"):
        path = os.path.expanduser(path)
    if not path.startswith("/"):
        raise TextFileError("type the whole path, starting with / (or ~ for your home folder)")
    return os.path.realpath(path)


def _open(real: str) -> tuple[int, os.stat_result]:
    # O_NONBLOCK: opening a pipe nobody writes to would wait for ever, before it could be refused
    fd = os.open(real, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    st = os.fstat(fd)
    problem = ""
    if stat.S_ISDIR(st.st_mode):
        problem = "that is a folder, not a file"
    elif not stat.S_ISREG(st.st_mode):
        problem = "that is a device, a pipe or a socket, not a file with text in it"
    elif os.readlink(f"/proc/self/fd/{fd}") != real:        # a folder on the way was swapped for a link meanwhile
        problem = "the file changed while it was being opened"
    if problem:
        os.close(fd)
        raise TextFileError(problem)
    return fd, st


def _read(fd: int, start: int, n: int) -> bytes:
    out = b""
    while len(out) < n:
        got = os.pread(fd, n - len(out), start + len(out))
        if not got:
            break
        out += got
    return out


def _after_first(data: bytes, mark: bytes) -> int:
    """Where the second line of ``data`` starts; 0 when there is only one line."""
    i = data.find(mark)
    while i >= 0 and i % len(mark):         # UTF-16: the pair must sit on a character
        i = data.find(mark, i + 1)
    return i + len(mark) if 0 <= i < len(data) - len(mark) else 0


def _after_last(data: bytes, mark: bytes) -> int:
    """Where the last complete line of ``data`` ends; 0 when no line ends in it."""
    i = data.rfind(mark)
    while i >= 0 and i % len(mark):
        i = data.rfind(mark, 0, i + len(mark) - 1)
    return i + len(mark) if i >= 0 else 0


def _inside_character(data: bytes, i: int) -> bool:
    """Is byte ``i`` in the middle of a UTF-8 character?"""
    return i < len(data) and data[i] & 0xC0 == 0x80


def _half(data: bytes, i: int, codec: str) -> str:
    """UTF-16 writes some characters as two pairs of bytes: which of the two is at ``i`` ("" for a whole character)?"""
    top = data[i + 1 if codec.endswith("le") else i] if 0 <= i < len(data) - 1 else 0
    return "first" if 0xD8 <= top < 0xDC else "second" if 0xDC <= top < 0xE0 else ""


def _cut(data: bytes, codec: str, more_before: bool, more_after: bool) -> tuple[int, int]:
    """The piece of ``data`` to show: whole lines when there are any, otherwise whole characters."""
    wide = codec.startswith("utf-16")
    mark = "\n".encode(codec) if wide else (b"\n" if b"\n" in data else b"\r")
    lo, hi = 0, len(data)
    if more_after:
        hi = _after_last(data, mark)
        if not hi:
            hi = len(data) - (len(data) % 2 if wide else 0)
            if wide and _half(data, hi - 2, codec) == "first":
                hi -= 2
            if not wide:
                for back in range(1, min(4, len(data)) + 1):    # leave out a character that is not all here
                    lead = data[-back]
                    if lead & 0xC0 != 0x80:
                        if back < (4 if lead >= 0xF0 else 3 if lead >= 0xE0 else 2 if lead >= 0xC0 else 1):
                            hi -= back
                        break
    if more_before:
        lo = _after_first(data[:hi], mark)
        if not lo and wide and _half(data, 0, codec) == "second":
            lo = 2
        if not lo and not wide:
            while lo < 3 and _inside_character(data, lo):
                lo += 1
    return lo, hi


def _decode(data: bytes, codec: str, name: str) -> tuple[str, str]:
    if name:
        return data.decode(codec, errors="replace"), name
    try:
        return data.decode("utf-8"), "ASCII" if data.isascii() else "UTF-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "Latin-1 (it is not UTF-8)"


def _lines(text: str) -> tuple[list[str], str]:
    """The lines, and which system's line endings they have. Only real line endings split: a form feed does not."""
    crlf, lf = text.count("\r\n"), text.count("\n")
    if not lf and "\r" in text:
        ends, parts = "old Mac (CR)", text.split("\r")
    elif not lf:
        return ([text] if text else []), "none"
    else:
        ends = "Unix (LF)" if not crlf else "Windows (CRLF)" if crlf == lf else "mixed (LF and CRLF)"
        parts = [l[:-1] if l.endswith("\r") else l for l in text.split("\n")]
    if not parts[-1]:
        parts.pop()                         # the last line ended; there is no empty line after it
    return parts, ends


def _untype(text: str) -> tuple[str, int]:
    """Take out what was typed over: man pages write bold as a letter, a backspace and the letter again."""
    if "\b" not in text:
        return text, 0
    out: list[str] = []
    n = 0
    for c in text:
        if c == "\b" and out and out[-1] not in "\n\b":
            out.pop()
            n += 1
        else:
            out.append(c)
    return "".join(out), n


def _name(kind: str, number: int) -> str:
    try:
        if kind == "user":
            import pwd
            return pwd.getpwuid(number).pw_name
        import grp
        return grp.getgrgid(number).gr_name
    except (KeyError, ImportError):
        return str(number)


def _looks_like(data: bytes) -> str:
    return next((what for magic, what in MAGIC if data.startswith(magic)), "")


def read_part(real: str, at: int = 0, back: bool = False, codes: bool = False, part: int = PART) -> dict:
    """One part of the file at ``real`` (from ``real_path``). ``at`` is a byte; -1 with ``back`` is the end of the file.
    ``codes`` leaves terminal colour codes in; otherwise they are taken out and counted."""
    part = max(SMALLEST, min(PART, part))
    fd, st = _open(real)
    try:
        size, whole = st.st_size, None
        if not size:
            whole = _read(fd, 0, SIZELESS)
            size = len(whole)

        def read(start: int, n: int) -> bytes:
            return whole[start:start + n] if whole is not None else _read(fd, start, n)
        head = read(0, 512)
        end = min(at, size) if at >= 0 else size
        start = max(0, end - part) if back else end
        codec, bom_name, bom = next(((c, n, len(b)) for b, c, n in BOMS if head.startswith(b)), ("utf-8", "", 0))
        if codec.startswith("utf-16"):
            start += start % 2
        data = read(start, end - start if back else part)
        before = read(max(0, start - 2), min(2, start))
    finally:
        os.close(fd)
    info = {"size": size, "mode": stat.filemode(st.st_mode), "owner": _name("user", st.st_uid), "group": _name("group", st.st_gid),
            "changed": time.strftime("%Y-%m-%d %H:%M", time.localtime(int(st.st_mtime)))}
    wide = codec.startswith("utf-16")
    looks = _looks_like(head)
    if looks or (not wide and (b"\x00" in head or b"\x00" in data)):
        return {**info, "binary": True, "looks": looks or "not text (it has zero bytes in it)", "lines": [], "start": 0,
                "end": 0, "starts_line": True, "ends_line": True, "encoding": "", "endings": "", "hidden": 0}
    lo, hi = _cut(data, codec, back and start > 0, not back and start + len(data) < size)
    if start + lo < bom:
        lo = min(hi, bom - start)
    body = data[lo:hi]
    first, last = start + lo, start + hi
    ends = ("\n".encode(codec), "\r".encode(codec))
    starts_line = first <= bom or (before + data[:lo]).endswith(ends)
    text, encoding = _decode(body, codec, bom_name)
    hidden = 0
    if not codes:
        text, hidden = _COLOUR.subn("", text)
        text, over = _untype(text)
        hidden += over
    lines, endings = _lines(text)
    return {**info, "binary": False, "looks": "", "lines": [l.expandtabs(8) for l in lines], "start": first if first > bom else 0,
            "end": last, "starts_line": starts_line, "ends_line": last >= size or body.endswith(ends),
            "encoding": encoding, "endings": endings, "hidden": hidden}
