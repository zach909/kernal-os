"""The terminal of a session: taken, read as input events, and always given back.

Where ``kos-core`` is built, it does all of that (``CoreTerminal``; store/core/native/tty.s and input.s), and
``RawTerminal`` and ``KeyParser`` are the fallback. The two must do the same: a change to one is a change to both.
``take`` picks one.

Events are plain dicts, the same shape the evdev backend produces:
    {"type": "key", "key": "a" | "enter" | "up" | "ctrl-x" | ...}
    {"type": "pointer", "x": col, "y": row}             (0-based cells)
    {"type": "button", "button": "left", "pressed": True, "x": col, "y": row}
    {"type": "scroll", "dy": 1, "x": col, "y": row}
    {"type": "interrupt"}                                (Ctrl-Q: OS-reserved, leaves the app)
"""

from __future__ import annotations

import codecs
import fcntl
import os
import re
import select
import signal
import termios
import tty
from contextlib import contextmanager

from . import coreinput
from .coreinput import InputError

ENTER = "\x1b[?1049h\x1b[?25l\x1b[2J"             # a screen of its own, without a cursor
MOUSE = "\x1b[?1000h\x1b[?1002h\x1b[?1003h\x1b[?1006h"      # clicks, drags, all motion; as SGR coordinates
LEAVE = "\x1b[?1006l\x1b[?1003l\x1b[?1002l\x1b[?1000l\x1b[0m\x1b[?25h\x1b[?1049l"
NO_SIZE = (80, 24)                       # for a terminal that does not know, like a serial line

_CSI_KEYS = {"A": "up", "B": "down", "C": "right", "D": "left", "H": "home", "F": "end"}
_TILDE_KEYS = {"1": "home", "2": "insert", "3": "delete", "4": "end", "5": "pageup", "6": "pagedown"}
_MOUSE_RE = re.compile(rb"\x1b\[<(\d+);(\d+);(\d+)([Mm])")
_CSI_RE = re.compile(rb"\x1b\[([0-9;]*)([A-Za-z~])")
_SS3_RE = re.compile(rb"\x1bO([A-Za-z])")


class KeyParser:
    def __init__(self) -> None:
        self._buf = b""
        self._dec = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def feed(self, data: bytes) -> list[dict]:
        self._buf += data
        events: list[dict] = []
        b = self._buf
        i = 0
        while i < len(b):
            c = b[i]
            if c == 0x1B:
                rest = b[i:]
                m = _MOUSE_RE.match(rest)
                if m:
                    if max(map(len, m.groups())) <= 9:         # no screen is that wide: not from a mouse
                        events.append(_mouse_event(m))
                    i += m.end()
                    continue
                m = _CSI_RE.match(rest)
                if m:
                    params, final = m.group(1).decode(), m.group(2).decode()
                    if final == "~":
                        key = _TILDE_KEYS.get(params.split(";")[0])
                    else:
                        key = _CSI_KEYS.get(final)
                    if key:
                        events.append({"type": "key", "key": key})
                    i += m.end()
                    continue
                m = _SS3_RE.match(rest)
                if m:
                    key = _CSI_KEYS.get(m.group(1).decode())
                    if key:
                        events.append({"type": "key", "key": key})
                    i += m.end()
                    continue
                if len(rest) == 1 or rest[1:2] not in (b"[", b"O"):
                    events.append({"type": "key", "key": "escape"})
                    i += 1
                    continue
                if len(rest) < 32:  # incomplete sequence: wait for more bytes
                    break
                i += 1  # garbage; drop the ESC
                continue
            i += 1
            if c == 0x11:          # Ctrl-Q. Ctrl-C (0x03) is a key like the others: it copies (kos/clip.py)
                events.append({"type": "interrupt"})
            elif c in (0x0D, 0x0A):
                events.append({"type": "key", "key": "enter"})
            elif c in (0x7F, 0x08):
                events.append({"type": "key", "key": "backspace"})
            elif c == 0x09:
                events.append({"type": "key", "key": "tab"})
            elif c < 0x20:
                events.append({"type": "key", "key": "ctrl-" + chr(c + 0x60)})
            else:
                s = self._dec.decode(bytes([c]))
                if s:
                    events.append({"type": "key", "key": s})
        self._buf = b[i:]
        return events

    def close(self) -> None:
        pass


def _mouse_event(m: re.Match) -> dict:
    code, col, row, final = int(m.group(1)), int(m.group(2)) - 1, int(m.group(3)) - 1, m.group(4)
    if code & 64:
        return {"type": "scroll", "dy": 1 if code & 1 else -1, "x": col, "y": row}
    if code & 32:
        return {"type": "pointer", "x": col, "y": row}
    button = {0: "left", 1: "middle", 2: "right"}.get(code & 3, "left")
    return {"type": "button", "button": button, "pressed": final == b"M", "x": col, "y": row}


@contextmanager
def ctrl_c_stops_nothing(fd: int = 0):
    """For the KOS line shell: Ctrl-Q stops the command that is running, the way Ctrl-C does elsewhere, and
    Ctrl-C stops nothing. Put back on the way out. Nothing to do when ``fd`` is not a terminal."""
    try:
        old = termios.tcgetattr(fd)
    except (termios.error, OSError):
        yield
        return
    new = termios.tcgetattr(fd)
    new[0] &= ~termios.IXON                  # Ctrl-Q would only mean "go on printing"
    new[6][termios.VINTR] = b"\x11"
    was = signal.signal(signal.SIGINT, signal.default_int_handler)      # started at boot it is ignored (kos/init.py)
    try:
        termios.tcsetattr(fd, termios.TCSADRAIN, new)
        yield
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        signal.signal(signal.SIGINT, was or signal.SIG_DFL)


def take(in_fd: int = 0, out_fd: int = 1, plain: bool = False) -> "RawTerminal | CoreTerminal":
    """The terminal, for ``with``. ``plain=True`` is for the text layer (``textsurface.py``): raw input only. It does
    not switch to the alternate screen, hide the cursor or clear anything, and it never turns mouse reporting on,
    so the session leaves an ordinary transcript behind and sends the terminal no escape sequence."""
    return (CoreTerminal if coreinput.available() else RawTerminal)(in_fd, out_fd, plain)


class RawTerminal:
    """The fallback: raw mode + alternate screen, always restored on exit."""

    def __init__(self, in_fd: int = 0, out_fd: int = 1, plain: bool = False):
        self.in_fd, self.out_fd = in_fd, out_fd
        self._saved = None
        self._parser = KeyParser()
        self.mouse = False
        self.plain = plain

    def write(self, s: str) -> None:
        os.write(self.out_fd, s.encode())

    def size(self) -> tuple[int, int]:
        try:
            sz = os.get_terminal_size(self.out_fd)
        except OSError:
            return NO_SIZE
        return (sz.columns, sz.lines) if sz.columns and sz.lines else NO_SIZE

    def __enter__(self) -> "RawTerminal":
        self._saved = termios.tcgetattr(self.in_fd)
        tty.setraw(self.in_fd)
        if not self.plain:
            self.write(ENTER)
        return self

    def read_keys(self) -> None:
        """From now on ``events`` is called."""

    def enable_mouse(self) -> None:
        if self.plain:
            return          # the text layer has no pointer: reporting is never switched on
        self.mouse = True
        self.write(MOUSE)

    def fileno(self) -> int:
        """Ready to read when there may be events."""
        return self.in_fd

    def events(self) -> list[dict]:
        try:
            data = os.read(self.in_fd, 4096)
        except BlockingIOError:
            return []
        return self._parser.feed(data) if data else [{"type": "interrupt"}]

    def __exit__(self, *exc) -> None:
        if not self.plain:
            self.write(LEAVE)
        if self._saved is not None:
            termios.tcsetattr(self.in_fd, termios.TCSAFLUSH, self._saved)


class CoreTerminal(coreinput.Input):
    """The same, done by ``kos-core tty``. It gives the terminal back whatever ends it, also when this process is
    killed. Only if that program itself was killed, this one does it."""

    STOPPED = "the terminal program stopped"
    WAIT = 5                                # seconds: a terminal that is stopped takes nothing, not even the end

    def __init__(self, in_fd: int = 0, out_fd: int = 1, plain: bool = False):
        super().__init__()
        self.in_fd, self.out_fd, self.plain = in_fd, out_fd, plain
        self._saved = None
        self._size = NO_SIZE

    def __enter__(self) -> "CoreTerminal":
        termios.tcdrain(self.in_fd)                 # stops us here, if we are in the background of a shell
        self._saved = termios.tcgetattr(self.in_fd)
        fds: list[int] = []
        try:
            for fd in (self.in_fd, self.out_fd):        # often 0 and 1, and those are the helper's pipes
                fds.append(fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3))
            fds.append(self._secret_pipe())
            self._start("tty", *map(str, fds[:2]), "plain" if self.plain else "full", str(fds[2]), pass_fds=fds)
        finally:
            self._secret_started()
            for fd in fds[:2]:
                os.close(fd)
        how, *what = self._exchange(b"", self._answer) or [None]
        if how == "ok":
            self._size = tuple(what)
            return self
        self.close()
        if how == "error":
            raise OSError(what[0], os.strerror(what[0]))
        raise InputError("the terminal program gave a wrong answer")

    def size(self) -> tuple[int, int]:
        return self._size

    def _tell(self, what: bytes) -> None:
        if not self._running():
            raise InputError(self.STOPPED)
        self._exchange(what, lambda: None)

    def read_keys(self) -> None:
        self._tell(b"k")

    def enable_mouse(self) -> None:
        self._tell(b"m")

    def secret(self, on: bool) -> int:
        if not self._running():
            raise InputError(self.STOPPED)
        if on:
            self._secret_forget()
        self._tell(b"s" if on else b"n")
        return self.secret_count

    def fileno(self) -> int:
        if not self._running():
            raise InputError(self.STOPPED)
        return self._proc.stdout.fileno()

    def events(self) -> list[dict]:
        """The next events. Waits for them."""
        if not self._running():
            raise InputError(self.STOPPED)
        return self._exchange(b"", self._answer)

    def close(self) -> None:
        if self._running() and self._finish(b"q", self.WAIT) and self._saved is not None:
            self._give_back()
        super().close()

    def _give_back(self) -> None:
        """Without waiting: the terminal may be why that program did not end."""
        try:
            termios.tcsetattr(self.in_fd, termios.TCSANOW, self._saved)
            termios.tcflush(self.in_fd, termios.TCIFLUSH)
            if not self.plain and select.select([], [self.out_fd], [], 0)[1]:
                os.write(self.out_fd, LEAVE.encode())
        except (OSError, termios.error):        # it is gone
            pass

    def __exit__(self, *exc) -> None:
        self.close()
