"""The screen's pixels, drawn by ``kos-core draw`` (store/core/native/draw.s) instead of by Python.

One helper process per graphical session. It keeps the scene (what the app drew) to itself, so an app's
drawing never touches the output picture; the output is made new each time from the scene, the bend around
the mouse pointer, the status line, and the pointer or the password box. Python reads it through a read-only
mapping, except on a real screen (``Screen``): that the helper opens itself, and Python never has the picture.

``Painter`` does what ``Scene`` in kos/display.py does, pixel for pixel, and that is what runs where
``kos-core`` is not built, unless ``kos/corebin/required`` forbids it. A helper that dies ends the
session (``DrawError``): there is no drawing on without it.
"""

from __future__ import annotations

import fcntl
import mmap
import os
import struct

from typing import Optional

from . import corelaunch
from .corehelper import Helper

F_ADD_SEALS = 1033
F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW = 1, 2, 4
SIDE_MAX = 16384
TEXT_MAX = 4096            # characters in one text: more than fit across SIDE_MAX pixels
LINES_MAX = 2000           # lines in the password box: more than fit down SIDE_MAX pixels
REQUEST_MAX = 4 << 20
DRAW, OUTPUT = 1, 2
OP = struct.Struct("<IiiiiI")


class DrawError(RuntimeError):
    pass


def available() -> bool:
    if corelaunch.available():
        return True
    if corelaunch.required():
        raise DrawError("this system draws only with kos-core, and it is missing")
    return False


def _text(s: str) -> tuple[int, bytes]:
    raw = s[:TEXT_MAX].encode("utf-32-le", "surrogatepass")
    return len(raw) // 4, raw


def pack_op(op: list) -> bytes:
    kind = op[0]
    if kind == "clear":
        return OP.pack(0, 0, 0, 0, 0, int(op[1][1:], 16))
    if kind in ("rect", "line"):
        return OP.pack(1 if kind == "rect" else 2, *op[1:5], int(op[5][1:], 16))
    if kind == "text":
        n, raw = _text(op[3])
        return OP.pack(3, op[1], op[2], op[5], n, int(op[4][1:], 16)) + raw
    return b""


class Painter(Helper):
    Error = DrawError
    STOPPED = "the screen drawing program stopped"

    shows = False              # is the output on a real screen when ``output`` returns?

    def __init__(self, width: int, height: int):
        super().__init__()
        self.width, self.height = width, height
        self.out = None
        size = width * height * 4
        fd = os.memfd_create("kos:screen", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            os.ftruncate(fd, size)
            fcntl.fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW)
            self.out = mmap.mmap(fd, size, mmap.MAP_SHARED, mmap.PROT_READ)
            self._start("draw", *map(str, (fd, width, height)), pass_fds=(fd,))
        finally:
            os.close(fd)

    def _ask(self, command: int, body: bytes) -> int:
        if not self._running():
            raise DrawError(self.STOPPED)
        if len(body) > REQUEST_MAX:
            raise DrawError("too much to draw at once")
        return self._exchange(struct.pack("<II", len(body), command) + body,
                              lambda: struct.unpack("<I", self._read(4))[0])

    def clear(self, color: bytes) -> None:
        self._ask(DRAW, bytes(4) + OP.pack(0, 0, 0, 0, 0, int.from_bytes(color, "little")))

    def draw(self, ops: list, smallest: int = 0) -> int:
        """Draw on the scene. Leaves out ops that cover fewer than ``smallest`` pixels; says how many."""
        return self._ask(DRAW, struct.pack("<I", smallest) + b"".join(map(pack_op, ops)))

    def output(self, scale: int, status: str, pointer, box) -> Optional[mmap.mmap]:
        """The finished picture. ``pointer`` is (x, y, heading, bend level) or None, ``box`` the password box's
        lines or None; with a box there is no pointer. Valid until the next call."""
        n, raw = _text(status)
        lines = [_text(l) for l in (box or [])[:LINES_MAX]]
        x, y, heading, level = pointer or (-1, 0, 0, 0)
        self._ask(OUTPUT, struct.pack("<IiiIIII", scale, x, y, heading, level, n, len(lines)) + raw
                  + b"".join(struct.pack("<I", c) + r for c, r in lines))
        return self.out

    def close(self) -> None:
        super().close()
        out, self.out = self.out, None
        if out is not None:
            out.close()


class Screen(Painter):
    """The real display, /dev/fb0, opened by the helper. ``output`` is on it when the call returns; it gives
    nothing back. ``tty``: the console that must stop drawing over it. ``OSError`` if the display is no use."""
    shows = True

    def __init__(self, tty: Optional[int] = None):
        Helper.__init__(self)
        self.out = None
        if tty is None:
            self._start("screen", "-")
        else:
            copy = fcntl.fcntl(tty, fcntl.F_DUPFD_CLOEXEC, 3)      # the console is often 0, and that is the helper's pipe
            try:
                self._start("screen", str(copy), pass_fds=(copy,), console=True)
            finally:
                os.close(copy)
        self.width, self.height = self._exchange(b"", lambda: struct.unpack("<II", self._read(8)))
        if self.width:
            return
        self.close()
        why, more = self.height & 0xFF, self.height >> 8
        if why == 2:
            raise OSError(f"framebuffer is {more}bpp; KOS needs 32bpp")
        if why == 3:
            raise OSError("the framebuffer's size makes no sense")
        raise OSError(more, os.strerror(more), "/dev/fb0" if why == 1 else "the console")
