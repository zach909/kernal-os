"""What the keys and the mouse mean, worked out by ``kos-core input`` (store/core/native/input.s).

One helper process per open keyboard. kos/devices.py still opens the devices and takes them for itself; it
hands the raw records to ``Translator``, which gives back the events ``devices.EvdevTranslator`` would. Bytes
from a terminal go to ``TerminalKeys``, which does what ``term.KeyParser`` does. Those Python versions are what
runs where ``kos-core`` is not built, unless ``kos/corebin/required`` forbids it. A helper that dies ends the
session (``InputError``), and closing the devices gives the keyboard back.
"""

from __future__ import annotations

import json
import struct
from typing import Optional

from . import corelaunch, keylayout
from .corehelper import Helper

EVENT_SIZE = 24                        # struct input_event on 64-bit
EVENTS_MAX = 2048                      # records in one request
ANSWER_MAX = 1 << 20
TERMINAL_MAX = 16384                   # bytes in one request; a terminal is read 4096 at a time
EVENTS, KEYBOARD, TERMINAL = 1, 2, 3
CAPS = {"lock": 0, "ctrl": 1, "escape": 2, "off": 3}


class InputError(RuntimeError):
    pass


def available() -> bool:
    if corelaunch.available():
        return True
    if corelaunch.required():
        raise InputError("this system reads the keyboard only with kos-core, and it is missing")
    return False


class _Input(Helper):
    Error = InputError
    STOPPED = "the keyboard program stopped"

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


class Translator(_Input):
    def __init__(self, width: int, height: int, keyboard: Optional[keylayout.Settings] = None):
        super().__init__()
        self.keyboard = None
        self._start("input", str(width), str(height))
        if keyboard is not None:
            self.set_keyboard(keyboard)

    def set_keyboard(self, keyboard: keylayout.Settings) -> None:
        self._ask(KEYBOARD, bytes((list(keylayout.LAYOUTS).index(keyboard.layout), keyboard.repeat == "off",
                                   CAPS[keyboard.caps], 0)))
        self.keyboard = keyboard

    def feed(self, raw: bytes) -> list[dict]:
        out: list[dict] = []
        step = EVENT_SIZE * EVENTS_MAX
        raw = raw[:len(raw) // EVENT_SIZE * EVENT_SIZE]
        for at in range(0, len(raw), step):
            out += self._ask(EVENTS, raw[at:at + step])
        return out


class TerminalKeys(_Input):
    def __init__(self):
        super().__init__()
        self._start("input", "1", "1")                 # a terminal says itself where the pointer is

    def feed(self, data: bytes) -> list[dict]:
        out: list[dict] = []
        for at in range(0, len(data), TERMINAL_MAX):
            out += self._ask(TERMINAL, data[at:at + TERMINAL_MAX])
        return out
