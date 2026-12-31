"""The real keyboards and mice, read by ``kos-core devices``, and what keys and mouse mean (store/core/native).

``Devices`` is a helper process that finds the devices, takes them so that nothing else can read them, and says
what their owner does: Python never opens /dev/input and never sees a raw record (devices.s). A
terminal is read by ``kos-core tty`` (kos/term.py). ``Translator`` and ``TerminalKeys`` give the events of raw records
and of a terminal's bytes that they are handed (input.s); only the tests need them. The Python versions, in kos/devices.py and kos/term.py, are what
runs where ``kos-core`` is not built, unless ``kos/corebin/required`` forbids it. A helper that dies ends the
session (``InputError``), and the kernel gives its devices back.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import select
import struct
from typing import Optional

from . import corelaunch, keylayout
from .corehelper import Helper

EVENT_SIZE = 24                        # struct input_event on 64-bit
EVENTS_MAX = 2048                      # records in one request
ANSWER_MAX = 1 << 20
TERMINAL_MAX = 16384                   # bytes in one request; a terminal is read 4096 at a time
EVENTS, KEYBOARD, TERMINAL = 1, 2, 3
NO_LAYOUT, SECRET_ON, SECRET_OFF = 255, 254, 253
CAPS = {"lock": 0, "ctrl": 1, "escape": 2, "off": 3}


class InputError(RuntimeError):
    pass


def available() -> bool:
    if corelaunch.available():
        return True
    if corelaunch.required():
        raise InputError("this system reads the keyboard only with kos-core, and it is missing")
    return False


class Input(Helper):
    Error = InputError
    STOPPED = "the keyboard program stopped"
    secret_fd = None            # the end of the pipe that a password typed in secret comes out of (secret.s)
    secret_count = 0            # passwords asked for so far
    _secret_in = None           # the end the helper gets

    def _secret_pipe(self) -> int:
        """A pipe for passwords. Its two ends are 3 or more: lower ones are the helper's own pipes."""
        ends = []
        for fd in os.pipe():
            ends.append(fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3))
            os.close(fd)
        self.secret_fd, self._secret_in = ends
        return self._secret_in

    def _secret_forget(self) -> None:
        """Before a password is asked for: drop an earlier one that nobody fetched."""
        self.secret_count += 1
        while select.select([self.secret_fd], [], [], 0)[0] and os.read(self.secret_fd, 4096):
            pass

    def _secret_started(self) -> None:
        """The helper has its end now, or there is no helper."""
        if self._secret_in is not None:
            os.close(self._secret_in)
        self._secret_in = None

    def close(self) -> None:
        super().close()
        fd, self.secret_fd = self.secret_fd, None
        if fd is not None:
            os.close(fd)

    def _answer(self) -> list:
        size, = struct.unpack("<I", self._read(4))
        if size > ANSWER_MAX:
            raise InputError("the keyboard program gave a wrong answer")
        try:
            return json.loads(self._read(size))
        except ValueError:
            raise InputError("the keyboard program gave a wrong answer") from None

    def _ask(self, command: int, body: bytes) -> list:
        if not self._running():
            raise InputError(self.STOPPED)
        return self._exchange(struct.pack("<II", len(body), command) + body, self._answer)


def _settings(keyboard: keylayout.Settings) -> bytes:
    return bytes((list(keylayout.LAYOUTS).index(keyboard.layout), keyboard.repeat == "off", CAPS[keyboard.caps], 0))


class Devices(Input):
    """The keyboards (``kind`` "keyboard") or the mice ("mouse"), from now on nobody else's. ``taken`` says which.
    ``OSError`` if there is none, or something else has one."""

    def __init__(self, kind: str, width: int, height: int, keyboard: Optional[keylayout.Settings] = None):
        super().__init__()
        if kind == "keyboard":
            fd = self._secret_pipe()
            try:
                self._start("devices", kind, str(width), str(height), str(fd), pass_fds=(fd,))
            finally:
                self._secret_started()
        else:
            self._start("devices", kind, str(width), str(height))
        try:
            self._send(keyboard)
            how, *what = self._exchange(b"", self._answer)
        except ValueError:                             # an empty list
            self.close()
            raise InputError("the keyboard program gave a wrong answer") from None
        if how != "ok":
            self.close()
        if how == "none":
            raise OSError(errno.ENODEV, f"no {kind} found")
        if how == "busy":
            raise OSError(errno.EBUSY, f"{what[0]} is already grabbed by someone else - refusing")
        if how == "error":
            raise OSError(what[1], os.strerror(what[1]), what[0])
        self.taken = what

    def _send(self, keyboard: Optional[keylayout.Settings]) -> None:
        if not self._running():
            raise InputError(self.STOPPED)
        start = bytes((NO_LAYOUT, 0, 0, 0)) if keyboard is None else _settings(keyboard)
        times = keylayout.REPEAT_MS.get(keyboard.repeat) if keyboard else None      # "off" is done by the helper
        self._exchange(start + struct.pack("<II", *(times or (0, 0))), lambda: None)

    def set_keyboard(self, keyboard: keylayout.Settings) -> None:
        self._send(keyboard)

    def secret(self, on: bool) -> int:
        """While on, what is typed is kept there and goes into ``secret_fd`` with Enter; the events only say how many
        characters there are (``{"type": "secret"}``, secret.s). Which password it is: events before the
        ``start`` with this number are about an earlier one."""
        if not self._running():
            raise InputError(self.STOPPED)
        if on:
            self._secret_forget()
        self._exchange(bytes((SECRET_ON if on else SECRET_OFF,)) + bytes(11), lambda: None)
        return self.secret_count

    def fileno(self) -> int:
        """Ready to read when there are events."""
        if not self._running():
            raise InputError(self.STOPPED)
        return self._proc.stdout.fileno()

    def events(self) -> list[dict]:
        """The next events. Waits for them."""
        if not self._running():
            raise InputError(self.STOPPED)
        return self._exchange(b"", self._answer)


class Translator(Input):
    def __init__(self, width: int, height: int, keyboard: Optional[keylayout.Settings] = None):
        super().__init__()
        self.keyboard = None
        self._start("input", str(width), str(height))
        if keyboard is not None:
            self.set_keyboard(keyboard)

    def set_keyboard(self, keyboard: keylayout.Settings) -> None:
        self._ask(KEYBOARD, _settings(keyboard))
        self.keyboard = keyboard

    def feed(self, raw: bytes) -> list[dict]:
        out: list[dict] = []
        step = EVENT_SIZE * EVENTS_MAX
        raw = raw[:len(raw) // EVENT_SIZE * EVENT_SIZE]
        for at in range(0, len(raw), step):
            out += self._ask(EVENTS, raw[at:at + step])
        return out


class TerminalKeys(Input):
    def __init__(self):
        super().__init__()
        self._start("input", "1", "1")                 # a terminal says itself where the pointer is

    def feed(self, data: bytes) -> list[dict]:
        out: list[dict] = []
        for at in range(0, len(data), TERMINAL_MAX):
            out += self._ask(TERMINAL, data[at:at + TERMINAL_MAX])
        return out
