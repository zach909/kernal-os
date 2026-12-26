"""What KOS writes on a terminal, put together by ``kos-core terminal`` (store/core/native/terminal.s).

One helper process per session shown on a terminal. ``Writer`` hands it text and pixels and gets back the bytes
to write, so the escape sequences on the owner's terminal are made in one small place and no app's character
can be part of one. ``TerminalText`` in kos/termtext.py gives the same bytes; it is what runs where ``kos-core``
is not built, unless ``kos/corebin/required`` forbids it. A helper that dies ends the session (``TermError``).
"""

from __future__ import annotations

import struct

from . import corelaunch
from .corehelper import Helper

REQUEST_MAX = 9 << 20
ANSWER_MAX = 1 << 27
BOX_LINES = 2000
PAGE, TRANSCRIPT, BOX, PICTURE, CHARS_DRAW, CHARS_SCREEN, CHARS_GRID = 1, 2, 3, 4, 5, 6, 7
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

    def __init__(self, cols: int, rows: int):
        super().__init__()
        self.cols, self.rows = cols, rows
        self._start("terminal", str(cols), str(rows))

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

    def _strings(self, strings) -> bytes:
        return b"".join(_text(s[:self.cols]) for s in strings)          # no more than a row of any of them shows

    def _lines(self, lines, most: int) -> bytes:
        lines = lines[:max(0, most)]
        return struct.pack("<I", len(lines)) + self._strings(lines)

    def page(self, app: str, title: str, status: str, app_status: str, lines: list[str], box: list[str]) -> bytes:
        return self._ask(PAGE, self._strings((app, title, status, app_status)) + self._lines(lines, self.rows - 2)
                         + self._lines(box, BOX_LINES))

    def transcript(self, entries: list[tuple[bool, str]]) -> bytes:
        return self._ask(TRANSCRIPT, b"".join(struct.pack("<I", from_app) + _text(s) for from_app, s in entries))

    def box(self, lines: list[str]) -> bytes:
        return self._ask(BOX, self._lines(lines, BOX_LINES))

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

    def chars_screen(self, app: str, status: str, dropped: int, mouse, box: list[str], ascii_only: bool) -> bytes:
        return self._ask(CHARS_SCREEN, struct.pack("<I", ascii_only) + self._strings((app, status))
                         + struct.pack("<Iii", dropped, *(mouse or (-1, -1))) + self._lines(box, BOX_LINES))

    def chars_grid(self) -> list[list[tuple]]:
        """Per row, per cell: (character, brightness, is it reversed?)."""
        cells = [(chr(ch), light, bool(rev)) for ch, light, rev in struct.iter_unpack("<IBBxx", self._ask(CHARS_GRID, b""))]
        return [cells[i:i + self.cols] for i in range(0, len(cells), self.cols)]

    def picture(self, pixels, status: str, box: list[str]) -> bytes:
        return self._ask(PICTURE, self._strings((status,)) + self._lines(box, BOX_LINES) + bytes(pixels))
