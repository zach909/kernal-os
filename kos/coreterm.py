"""What KOS writes on a terminal, put together by ``kos-core terminal`` (store/core/native/terminal.s).

One helper process per session shown on a terminal. ``Writer`` hands it text and pixels and it writes on the terminal
itself, so the escape sequences on the owner's terminal are made in one small place and no app's character
can be part of one. ``TerminalText`` in kos/termtext.py gives the same bytes; it is what runs where ``kos-core``
is not built, unless ``kos/corebin/required`` forbids it. A helper that dies ends the session (``TermError``).
"""

from __future__ import annotations

import fcntl
import os
import struct
from typing import Optional

from . import corelaunch
from .corehelper import Helper

REQUEST_MAX = 9 << 20
ANSWER_MAX = 1 << 27
BOX_LINES = 2000
PAGE, TRANSCRIPT, BOX, PICTURE, CHARS_DRAW, CHARS_SCREEN, CHARS_GRID, COMMAND = range(1, 9)
ON_TERMINAL = 1 << 31
OP = struct.Struct("<IiiiiI")          # as in kos/coredraw.py


class TermError(RuntimeError):
    pass


def available() -> bool:
    if corelaunch.available():
        return True
    if corelaunch.required():
        raise TermError("this system writes to a terminal only with kos-core, and it is missing")
    return False


def _text(s: str) -> bytes:
    raw = s.encode("utf-32-le", "surrogatepass")
    return struct.pack("<I", len(raw) // 4) + raw


class Writer(Helper):
    Error = TermError
    STOPPED = "the terminal drawing program stopped"

    def __init__(self, cols: int, rows: int, fd: Optional[int] = None):
        """``fd`` is the terminal. Without one, what would be written comes back as bytes (for tests)."""
        super().__init__()
        self.cols, self.rows, self.fd = cols, rows, fd
        if fd is None:
            self._start("terminal", str(cols), str(rows))
            return
        copy = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)            # often 1, and that is the helper's pipe
        try:
            self._start("terminal", str(cols), str(rows), str(copy), pass_fds=(copy,))
        finally:
            os.close(copy)

    def _answer(self) -> bytes:
        out = bytearray()
        while size := struct.unpack("<I", self._read(4))[0]:
            if len(out) + size > ANSWER_MAX:
                raise TermError("the terminal drawing program gave a wrong answer")
            out += self._read(size)
        return bytes(out)

    def _ask(self, command: int, body: bytes) -> bytes:
        if not self._running():
            raise TermError(self.STOPPED)
        if len(body) > REQUEST_MAX:
            raise TermError("too much to write at once")
        return self._exchange(struct.pack("<II", len(body), command) + body, self._answer)

    def _show(self, command: int, body: bytes, show: bool = True) -> bytes:
        return self._ask(command | ON_TERMINAL if show and self.fd is not None else command, body)

    def _strings(self, strings) -> bytes:
        return b"".join(_text(s[:self.cols]) for s in strings)          # no more than a row of any of them shows

    def _lines(self, lines, most: int) -> bytes:
        lines = lines[:max(0, most)]
        return struct.pack("<I", len(lines)) + self._strings(lines)

    def page(self, app: str, title: str, status: str, app_status: str, lines: list[str], box: list[str]) -> bytes:
        return self._show(PAGE, self._strings((app, title, status, app_status)) + self._lines(lines, self.rows - 2)
                         + self._lines(box, BOX_LINES))

    def transcript(self, entries: list[tuple[bool, str]]) -> bytes:
        return self._show(TRANSCRIPT, b"".join(struct.pack("<I", from_app) + _text(s) for from_app, s in entries))

    def box(self, lines: list[str]) -> bytes:
        return self._show(BOX, self._lines(lines, BOX_LINES))

    def command(self, from_app: bool, line: str) -> bytes:
        return self._show(COMMAND, struct.pack("<I", from_app) + line.encode("ascii", "replace"))

    def chars_draw(self, ops: list[list], ascii_only: bool) -> int:
        """Draw ops that ``textdraw.well_formed`` let through; how many were left out for being too much work."""
        out = [struct.pack("<I", ascii_only)]
        for op in ops:
            kind = op[0]
            if kind == "clear":
                out.append(OP.pack(0, 0, 0, 0, 0, op[1]))
            elif kind == "text":
                raw = op[3].encode("utf-32-le", "surrogatepass")
                out.append(OP.pack(3, op[1], op[2], op[5], len(raw) // 4, op[4]) + raw)
            else:
                out.append(OP.pack(1 if kind == "rect" else 2, *op[1:]))
        return struct.unpack("<I", self._ask(CHARS_DRAW, b"".join(out)))[0]

    def chars_screen(self, app: str, status: str, dropped: int, mouse, box: list[str], ascii_only: bool,
                     show: bool = True) -> bytes:
        return self._show(CHARS_SCREEN, struct.pack("<I", ascii_only) + self._strings((app, status))
                         + struct.pack("<Iii", dropped, *(mouse or (-1, -1))) + self._lines(box, BOX_LINES), show)

    def chars_grid(self) -> list[list[tuple]]:
        """Per row, per cell: (character, brightness, is it reversed?)."""
        cells = [(chr(ch), light, bool(rev)) for ch, light, rev in struct.iter_unpack("<IBBxx", self._ask(CHARS_GRID, b""))]
        return [cells[i:i + self.cols] for i in range(0, len(cells), self.cols)]

    def picture(self, pixels, status: str, box: list[str]) -> bytes:
        return self._show(PICTURE, self._strings((status,)) + self._lines(box, BOX_LINES) + bytes(pixels))
