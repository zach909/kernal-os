"""The bytes KOS writes on a terminal: the text page, the plain transcript, the picture made of half blocks and
the password box.

``TerminalText`` is the fallback for ``kos-core terminal`` (kos/coreterm.py, store/core/native/terminal.s). The two
must give the same bytes: a change to one is a change to both.
"""

from __future__ import annotations

import os
import re
from typing import Optional

from . import coreterm

OS_PREFIX = "KOS| "
APP_PREFIX = "app| "

# Controls, the marks that turn text around, and half a surrogate pair: what a terminal could take for
# something other than a character. ``protocol.clean_text`` has already taken them out of what an app sends.
_NOT_SHOWN = re.compile("[\\x00-\\x1f\\x7f-\\x9f\\u2028-\\u202e\\u2066-\\u2069\\ud800-\\udfff]")

_NOT_JSON = re.compile("[^ -~]")         # what json.dumps never gives


def shown(s: str) -> str:
    return _NOT_SHOWN.sub("?", s)


def plain(s: str) -> str:
    """Printable characters only; every other character becomes '?'. The second line of defence
    behind ``protocol.clean_text``, so the guarantee does not depend on the caller."""
    return "".join(c if c.isprintable() else "?" for c in str(s))


def wrap(text: str, width: int) -> list[str]:
    """Split ``text`` into pieces of at most ``width`` characters (an empty line stays one empty line)."""
    width = max(1, width)
    return [text[i:i + width] for i in range(0, len(text), width)] or [""]


def box_text(lines: list[str], cols: int, rows: int) -> str:
    """The password box: centered, of real terminal text. The first line is its title."""
    w = max(4, min(cols - 2, max(len(l) for l in lines) + 4))
    top = max(0, (rows - len(lines) - 2) // 2)
    left = max(1, (cols - w) // 2 + 1)
    out = [f"\x1b[{top + 1};{left}H\x1b[0;1;33;44m" + "+" + "-" * (w - 2) + "+"]
    for i, l in enumerate(lines):
        style = "1;33" if i == 0 else "0;37"
        out.append(f"\x1b[{top + 2 + i};{left}H\x1b[0;44;1;33m|\x1b[0;44;{style}m "
                   f"{shown(l[:w - 4]).ljust(w - 4)} \x1b[0;44;1;33m|")
    out.append(f"\x1b[{top + 2 + len(lines)};{left}H\x1b[0;1;33;44m+" + "-" * (w - 2) + "+")
    return "".join(out) + "\x1b[0m"


class TerminalText:
    def __init__(self, cols: int, rows: int, fd: Optional[int] = None):
        """``fd`` is the terminal. Without one, what would be written comes back as bytes (for tests)."""
        self.cols, self.rows, self.fd = cols, rows, fd
        self._rows: list = [None] * (rows - 1)      # the picture's rows as the terminal shows them
        self._status = None
        self._covered = False                       # a password box is over the picture

    def _show(self, text: str) -> bytes:
        if self.fd is None:
            return text.encode()
        write_all(self.fd, text.encode())
        return b""

    def _box(self, box: list[str]) -> str:
        return box_text(box, self.cols, self.rows) if box else ""

    def page(self, app: str, title: str, status: str, app_status: str, lines: list[str], box: list[str]) -> bytes:
        """The whole screen: our title bar, the app's lines, our status bar, and the box (its lines, or none)."""
        w = self.cols
        header = f" KOS > {app}" + (f" - {title}" if title else "")
        out = ["\x1b[H\x1b[0;1;37;44m" + shown(header[:w]).ljust(w) + "\x1b[0m"]
        for i in range(self.rows - 2):
            line = lines[i] if i < len(lines) else ""
            out.append(f"\x1b[{i + 2};1H\x1b[0m" + shown(line[:w]) + "\x1b[K")
        footer = status + (f" | {app_status}" if app_status else "")
        out.append(f"\x1b[{self.rows};1H\x1b[0;7m" + shown(footer[:w]).ljust(w) + "\x1b[0m")
        return self._show("".join(out) + self._box(box))

    def transcript(self, entries: list[tuple[bool, str]]) -> bytes:
        """Plain lines. Each entry is (is it from the app?, text), and every piece of it says so."""
        return self._show("".join((APP_PREFIX if from_app else OS_PREFIX) + part + "\r\n" for from_app, text in entries
                                  for part in wrap(plain(text), self.cols - len(OS_PREFIX))))

    def box(self, lines: list[str]) -> bytes:
        return self._show(self._box(lines))

    def picture(self, pixels, status: str, box: list[str]) -> bytes:
        """COLS x 2*(ROWS-1) pixels, two in a cell; only the rows that changed since the last one."""
        out = []
        stride = self.cols * 4
        if self._covered:
            self._rows = [None] * len(self._rows)
        for row in range(self.rows - 1):
            both = bytes(pixels[2 * row * stride:(2 * row + 2) * stride])
            if self._rows[row] == both:
                continue
            self._rows[row] = both
            top, bot = both[:stride], both[stride:]
            out.append(f"\x1b[{row + 1};1H")
            last = None
            for i in range(0, stride, 4):
                pair = (top[i + 2], top[i + 1], top[i], bot[i + 2], bot[i + 1], bot[i])
                if pair != last:
                    out.append("\x1b[38;2;%d;%d;%d;48;2;%d;%d;%dm" % pair)
                    last = pair
                out.append("▀")
        status = status[:self.cols]
        if status != self._status:
            self._status = status
            out.append(f"\x1b[{self.rows};1H\x1b[0;7m{shown(status).ljust(self.cols)}")
        self._covered = bool(box)
        out.append(self._box(box) + "\x1b[0m")
        return self._show("".join(out))

    def command(self, from_app: bool, line: str) -> bytes:
        """A line of the ``cmd`` mode: who sent it, and the command as JSON."""
        return self._show(("< " if from_app else "> ") + _NOT_JSON.sub("?", line) + "\r\n")

    def close(self) -> None:
        pass


def terminal(cols: int, rows: int, fd: int):
    """What writes on the terminal ``fd``, which has this size."""
    return (coreterm.Writer if coreterm.available() else TerminalText)(max(1, cols), max(1, rows), fd)


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
