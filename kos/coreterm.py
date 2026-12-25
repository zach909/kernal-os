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
PAGE, TRANSCRIPT, BOX, PICTURE = 1, 2, 3, 4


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

    def picture(self, pixels, status: str, box: list[str]) -> bytes:
        return self._ask(PICTURE, self._strings((status,)) + self._lines(box, BOX_LINES) + bytes(pixels))
