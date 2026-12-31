"""Input devices, and what "booting" a device means.

KOS never hands a device to an app. The OS reads the device and forwards
*commands* ("key a", "pointer 10,20", "click left") to the app, and only after
the owner has booted that device for that app with the password.

* Mouse: before it is booted the OS does not even open it (evdev) or turn on
  mouse reporting (terminal). After booting, it is opened with ``EVIOCGRAB``,
  which makes KOS its *exclusive* reader: nothing else on the system (e.g. a
  keylogger or another app) can read it at the same time.
* Keyboard: the OS itself has to read the keyboard, because that is how you
  type the password that boots it. So "booting the keyboard" means "start
  forwarding keystrokes to the app". Until then keystrokes only ever reach the
  OS's secure prompt.

Ctrl-Q is reserved by the OS in every mode: it always leaves the app, so an app
can never trap you. Ctrl-C never stops anything: it copies (kos/clip.py).

Where ``kos-core`` is built, it finds, takes and reads the real keyboards and mice and works out what their raw
records mean (kos/coreinput.py, store/core/native/devices.s and input.s). ``find_evdev``, ``EvdevTranslator`` and
``_Evdev`` here are the fallback. The two must do the same: a change to one is a change to both. After a change to a layout or a key name, run
``python3 store/core/native/mklayouts.py``.
"""

from __future__ import annotations

import errno
import fcntl
import os
import select
import struct
from pathlib import Path
from typing import Optional

from . import coreinput, keylayout

EV_SYN, EV_KEY, EV_REL = 0x00, 0x01, 0x02
REL_X, REL_Y, REL_WHEEL = 0x00, 0x01, 0x08
BTN_LEFT, BTN_RIGHT, BTN_MIDDLE = 0x110, 0x111, 0x112
EVIOCGRAB = 0x40044590
EVIOCSREP = 0x40084503       # set a keyboard's autorepeat: two unsigned ints, delay and period in ms
INPUT_EVENT = struct.Struct("llHHi")  # struct input_event on 64-bit

_US = {
    2: "1!", 3: "2@", 4: "3#", 5: "4$", 6: "5%", 7: "6^", 8: "7&", 9: "8*", 10: "9(",
    11: "0)", 12: "-_", 13: "=+", 16: "qQ", 17: "wW", 18: "eE", 19: "rR", 20: "tT",
    21: "yY", 22: "uU", 23: "iI", 24: "oO", 25: "pP", 26: "[{", 27: "]}", 30: "aA",
    31: "sS", 32: "dD", 33: "fF", 34: "gG", 35: "hH", 36: "jJ", 37: "kK", 38: "lL",
    39: ";:", 40: "'\"", 41: "`~", 43: "\\|", 44: "zZ", 45: "xX", 46: "cC", 47: "vV",
    48: "bB", 49: "nN", 50: "mM", 51: ",<", 52: ".>", 53: "/?", 57: "  ",
}
_NAMED = {1: "escape", 14: "backspace", 15: "tab", 28: "enter", 96: "enter",
          102: "home", 103: "up", 104: "pageup", 105: "left", 106: "right",
          107: "end", 108: "down", 109: "pagedown", 111: "delete",
          59: "f1", 60: "f2", 61: "f3", 62: "f4", 63: "f5", 64: "f6", 65: "f7", 66: "f8", 67: "f9",
          68: "f10", 87: "f11", 88: "f12", 99: "print"}
_SHIFT = {42, 54}
_CTRL = {29, 97}
_LEFT_ALT, _RIGHT_ALT = 56, 100
_CAPS = 58
_META = {125, 126}        # KEY_LEFTMETA, KEY_RIGHTMETA: the Windows key (Command on a Mac keyboard, Search on a Chromebook)
# a character key in a chord is named by the key, never by what shift makes of it (see kos/shortcuts.py)
_CHORD_NAME = {" ": "space", ".": "period", ",": "comma", "/": "slash", "-": "minus", "=": "equal",
               ";": "semicolon", "'": "quote", "`": "grave", "[": "lbracket", "]": "rbracket", "\\": "backslash"}


class DeviceError(RuntimeError):
    pass


class TerminalDevices:
    """Keyboard and mouse as seen through a terminal (xterm SGR mouse)."""

    kind = "terminal"

    def __init__(self, term, cell_to_pixels: bool):
        """``term``: from ``term.take``."""
        self.term = term
        term.read_keys()
        # In graphical mode, one cell = 1 pixel wide, 2 pixels tall.
        self.cell_to_pixels = cell_to_pixels

    def fds(self) -> list[int]:
        return [self.term.fileno()]

    def read(self, fd: int) -> list[dict]:
        events = self.term.events()
        if self.cell_to_pixels:
            for e in events:
                if "y" in e:
                    e["y"] *= 2
        return events

    @property
    def secret_fd(self) -> Optional[int]:
        """Where a password typed after ``secret(True)`` comes out, or None if it cannot be kept from us."""
        return getattr(self.term, "secret_fd", None)

    def secret(self, on: bool) -> int:
        return self.term.secret(on)

    def boot_mouse(self) -> str:
        self.term.enable_mouse()
        return "terminal mouse"

    def boot_keyboard(self) -> str:
        return "terminal keyboard"

    def close(self) -> None:
        """The terminal is given back by whoever took it."""


def _read_proc_devices(text: str) -> list[dict]:
    devs, cur = [], {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur:
                devs.append(cur)
            cur = {}
            continue
        tag, _, rest = line.partition(": ")
        if tag == "N":
            cur["name"] = rest.split("=", 1)[1].strip('"')
        elif tag == "H":
            cur["handlers"] = rest.split("=", 1)[1].split()
        elif tag == "B":
            k, _, v = rest.partition("=")
            cur[k] = int(v.split()[-1], 16) if v.split() else 0
            cur[k, "words"] = [int(w, 16) for w in reversed(v.split())]      # 64 bits each, lowest first
    return devs


def _is_mouse(d: dict) -> bool:
    """Moves both ways and has a left button. Not judged by a "mouse0" handler: that needs a kernel option
    (INPUT_MOUSEDEV) the KOS kernel is built without, so no mouse was ever found on it."""
    both = (1 << REL_X) | (1 << REL_Y)
    word, bit = divmod(BTN_LEFT, 64)
    keys = d.get(("KEY", "words"), [])
    return bool(d.get("EV", 0) & (1 << EV_REL)) and d.get("REL", 0) & both == both \
        and len(keys) > word and bool(keys[word] >> bit & 1)


def find_evdev(kind: str, proc_text: Optional[str] = None) -> list[str]:
    if proc_text is None:
        proc_text = Path("/proc/bus/input/devices").read_text()
    out = []
    for d in _read_proc_devices(proc_text):
        events = [h for h in d.get("handlers", []) if h.startswith("event")]
        if not events:
            continue
        ev = d.get("EV", 0)
        is_mouse = _is_mouse(d)
        is_kbd = "kbd" in d["handlers"] and bool(ev & (1 << EV_KEY)) and not is_mouse \
            and d.get("KEY", 0) != 0
        if (kind == "mouse" and is_mouse) or (kind == "keyboard" and is_kbd):
            out.append(f"/dev/input/{events[0]}")
    return out


class EvdevTranslator:
    """Turns raw ``struct input_event`` records into KOS input events.

    ``keyboard`` is the owner's ``keylayout.Settings``. Without it every key is read as US and Caps Lock does
    nothing: that is how passwords are always read. With it, an event whose meaning differs from the US one also
    carries ``plain``, the US one, for the OS's password prompt; ``{"type": "dead"}`` is a key that types nothing
    yet (an accent waiting for its letter) or nothing at all. The input guard lets neither reach an app."""

    def __init__(self, width: int, height: int, keyboard: Optional[keylayout.Settings] = None):
        self.keyboard = keyboard
        self.caps = False          # Caps Lock is on
        self.accent = ""           # a dead key waiting for its letter
        self.left_alt = self.right_alt = False
        self.w, self.h = width, height
        self.x, self.y = width // 2, height // 2
        self.moved = False
        self.shift = self.ctrl = self.alt = False
        self.meta = False          # the Windows key is held
        self.meta_used = False     # ... and another key was pressed with it: no search on its release

    def feed(self, raw: bytes) -> list[dict]:
        out: list[dict] = []
        for off in range(0, len(raw) - INPUT_EVENT.size + 1, INPUT_EVENT.size):
            _, _, etype, code, value = INPUT_EVENT.unpack_from(raw, off)
            if etype == EV_REL:
                if code == REL_X:
                    self.x = max(0, min(self.w - 1, self.x + value))
                    self.moved = True
                elif code == REL_Y:
                    self.y = max(0, min(self.h - 1, self.y + value))
                    self.moved = True
                elif code == REL_WHEEL:
                    out.append({"type": "scroll", "dy": -value, "x": self.x, "y": self.y})
            elif etype == EV_KEY:
                if code in (BTN_LEFT, BTN_RIGHT, BTN_MIDDLE):
                    name = {BTN_LEFT: "left", BTN_RIGHT: "right", BTN_MIDDLE: "middle"}[code]
                    if value in (0, 1):
                        out.append({"type": "button", "button": name, "pressed": value == 1,
                                    "x": self.x, "y": self.y})
                elif code in _SHIFT:
                    self.shift = value != 0
                elif code in _CTRL:
                    self.ctrl = value != 0
                elif code in (_LEFT_ALT, _RIGHT_ALT):
                    if code == _LEFT_ALT:
                        self.left_alt = value != 0
                    else:
                        self.right_alt = value != 0
                    self.alt = self.left_alt or self.right_alt
                elif code == _CAPS:
                    out.extend(self._caps(value))
                elif code in _META:
                    # Alone (pressed and let go with nothing else) it is the search popup; with another key it
                    # is the super part of a chord (super-e). Autorepeat is nothing.
                    if value == 1:
                        self.meta, self.meta_used = True, False
                    elif value == 0 and self.meta:
                        if not self.meta_used:
                            out.append({"type": "search"})
                        self.meta = self.meta_used = False
                elif value in (1, 2):  # press or autorepeat
                    if self.meta:
                        self.meta_used = True
                    if self.keyboard is None:
                        ev = self._key(code)
                        if ev:
                            out.append(ev)
                    elif value == 1 or self.keyboard.repeat != "off":
                        out.extend(self._laid_out(code))
            elif etype == EV_SYN and self.moved:
                self.moved = False
                out.append({"type": "pointer", "x": self.x, "y": self.y})
        return out

    def set_keyboard(self, keyboard: keylayout.Settings) -> None:
        self.keyboard, self.caps, self.accent = keyboard, False, ""

    def close(self) -> None:
        pass

    def _caps(self, value: int) -> list[dict]:
        use = self.keyboard.caps if self.keyboard else "off"
        if use == "ctrl":
            self.ctrl = value != 0
        elif use == "lock" and value == 1:
            self.caps = not self.caps
        elif use == "escape" and value == 1:
            self.accent = ""
            return [{"type": "key", "key": "escape", "plain": ""}]
        return []

    def _laid_out(self, code: int) -> list[dict]:
        """One key press read with the owner's layout: no event, one, or two (an accent that did not fit its
        letter, then the letter)."""
        lay = keylayout.LAYOUTS[self.keyboard.layout]
        us = self._key(code)                                   # what a password prompt would take it for
        plain = us["key"] if us and us["type"] == "key" else ""
        alt = self.left_alt or (self.right_alt and not lay.altgr)
        base = lay.levels(code)[0]
        if code in _NAMED or not base or alt or self.meta or self.ctrl:
            # a named key, the space bar or a chord. A chord is named by what the key types if that has a plain
            # name (Ctrl-Q is the key that types q), else by the US key in the same place
            if not (base.isascii() and base.isalnum()) and base not in _CHORD_NAME:
                base = _US.get(code, " ")[0]
                if base == " " and code != 57 and code not in _NAMED:
                    return []                                  # the extra key beside the left shift: no chord name
            ev = self._key(code, alt, base)
            if ev is None or ev["type"] != "key":
                return [ev] if ev else []
            accent, self.accent = self.accent, ""
            if accent and ev["key"] in ("backspace", "escape"):
                return [{"type": "dead", "plain": plain}]      # it takes back the accent, and nothing else
            if accent and ev["key"] == " ":
                return [self._typed(keylayout.ACCENTS[accent], plain)]
            first = [self._typed(keylayout.ACCENTS[accent], "")] if accent else []
            return first + [self._typed(ev["key"], plain)]
        ch = lay.char(code, self.shift, self.caps, self.right_alt)
        if not ch:
            return [{"type": "dead", "plain": plain}]
        accent, self.accent = self.accent, ""
        if ch in keylayout.ACCENTS:
            if accent == ch:                                   # twice: the accent itself
                return [self._typed(keylayout.ACCENTS[ch], plain)]
            self.accent = ch
            first = [self._typed(keylayout.ACCENTS[accent], "")] if accent else []
            return first + [{"type": "dead", "plain": plain}]
        if accent:
            both = keylayout.compose(accent, ch)
            if both is None:
                return [self._typed(keylayout.ACCENTS[accent], ""), self._typed(ch, plain)]
            ch = both
        return [self._typed(ch, plain)]

    @staticmethod
    def _typed(key: str, plain: str) -> dict:
        return {"type": "key", "key": key} if key == plain else {"type": "key", "key": key, "plain": plain}

    def _key(self, code: int, alt: Optional[bool] = None, base: str = "") -> Optional[dict]:
        """One key press read as US, or (``base``) as the key that types ``base``. ``alt``: is Alt held."""
        alt = self.alt if alt is None else alt
        if alt or self.meta or (self.ctrl and self.shift):
            return self._chord(code, alt, base)
        if code in _NAMED:
            return {"type": "key", "key": _NAMED[code]}
        pair = base * 2 if base and code != 57 else _US.get(code)
        if not pair:
            return None
        ch = pair[1] if self.shift else pair[0]
        if self.ctrl:
            if ch.lower() == "q":
                return {"type": "interrupt"}
            return {"type": "key", "key": "ctrl-" + ch.lower()}
        return {"type": "key", "key": ch}

    def _chord(self, code: int, alt: bool, base: str = "") -> Optional[dict]:
        """A key with alt or super (or ctrl and shift) held: ``ctrl-shift-escape``, ``alt-tab``, ``super-e``.
        Modifiers in the order ctrl, alt, shift, super. Ctrl-C with Alt or Super held as well is still Ctrl-C."""
        if code in _NAMED:
            key = _NAMED[code]
        elif base.strip() or code in _US:
            base = base.strip() or _US[code][0]
            key = _CHORD_NAME.get(base, base)
        else:
            return None
        if key == "c" and self.ctrl and (alt or self.meta):
            return {"type": "key", "key": "ctrl-c"}
        mods = [m for m, on in (("ctrl", self.ctrl), ("alt", alt), ("shift", self.shift),
                                ("super", self.meta)) if on]
        return {"type": "key", "key": "-".join(mods + [key])}


class _Evdev:
    """Some real keyboards or mice, opened and read by Python: what ``coreinput.Devices`` is where ``kos-core``
    is not built, with the same methods."""

    def __init__(self, kind: str, width: int, height: int, keyboard: Optional[keylayout.Settings] = None):
        self.kind, self._fds = kind, []
        self.tr = EvdevTranslator(width, height, keyboard)
        self.taken = find_evdev(kind)
        if not self.taken:
            raise OSError(errno.ENODEV, f"no {kind} found")
        try:
            for path in self.taken:
                self._open(path)
        except BaseException:
            self.close()                           # give back the ones already taken
            raise
        if keyboard is not None:
            self._set_repeat(keyboard)
        self._poller = select.epoll()              # so that all of them are one thing to wait for
        for fd in self._fds:
            self._poller.register(fd, select.EPOLLIN)

    def set_keyboard(self, keyboard: keylayout.Settings) -> None:
        self.tr.set_keyboard(keyboard)
        self._set_repeat(keyboard)

    def _set_repeat(self, keyboard: keylayout.Settings) -> None:
        times = keylayout.REPEAT_MS.get(keyboard.repeat)       # "off" is done by the translator
        for fd in self._fds if times else ():
            try:
                fcntl.ioctl(fd, EVIOCSREP, struct.pack("II", *times))
            except OSError:
                pass                                           # a keyboard with no repeat of its own

    def _open(self, path: str) -> None:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            fcntl.ioctl(fd, EVIOCGRAB, 1)
        except OSError:
            os.close(fd)
            raise OSError(errno.EBUSY, f"{path} is already grabbed by someone else - refusing") from None
        self._fds.append(fd)

    def fileno(self) -> int:
        return self._poller.fileno()

    def events(self) -> list[dict]:
        out: list[dict] = []
        for fd, _ in self._poller.poll():
            try:
                raw = os.read(fd, INPUT_EVENT.size * 64)
            except BlockingIOError:
                continue
            except OSError:
                raw = b""
            if not raw:                                        # pulled out
                self._poller.unregister(fd)
                os.close(fd)
                self._fds.remove(fd)
                if not self._fds and self.kind == "keyboard":
                    raise DeviceError("the last keyboard is gone")
            out += self.tr.feed(raw)
        if self.kind == "keyboard":                            # the owner may not have allowed the mouse
            out = [e for e in out if e["type"] not in ("pointer", "button")]
        return out

    def close(self) -> None:
        for fd in self._fds:
            os.close(fd)                                       # which gives it back
        self._fds.clear()
        if hasattr(self, "_poller"):
            self._poller.close()
        self.tr.close()


class EvdevDevices:
    """Real hardware on a KOS console. Keyboards are grabbed from the start
    (only the OS reads them); mice are opened only when booted."""

    kind = "evdev"

    def __init__(self, width: int, height: int, keyboard: Optional[keylayout.Settings] = None):
        self.size = width, height
        self.keyboard = keyboard
        self.pointer = width // 2, height // 2
        self.mice = None
        self.keyboards = self._take("keyboard")

    def _take(self, kind: str):
        try:
            return (coreinput.Devices if coreinput.available() else _Evdev)(kind, *self.size, self.keyboard)
        except OSError as e:
            raise DeviceError(e.strerror if e.filename is None else str(e)) from None

    def _open(self) -> list:
        return [d for d in (self.keyboards, self.mice) if d is not None]

    @property
    def reads_us_for_passwords(self) -> bool:
        """Is the owner's layout another one than the password prompt's?"""
        return self.keyboard is not None and self.keyboard.layout != "us"

    def set_keyboard(self, keyboard: keylayout.Settings) -> None:
        """The owner changed the layout, repeat or Caps Lock: from the next key on."""
        self.keyboard = keyboard
        for d in self._open():
            d.set_keyboard(keyboard)

    def fds(self) -> list[int]:
        return [d.fileno() for d in self._open()]

    def read(self, fd: int) -> list[dict]:
        out: list[dict] = []
        for d in self._open():
            if d.fileno() == fd:
                out = d.events()
        for ev in out:
            if ev["type"] == "pointer":
                self.pointer = ev["x"], ev["y"]
            elif ev["type"] == "scroll":                       # also a keyboard's wheel: where the mouse is
                ev["x"], ev["y"] = self.pointer
        return out

    @property
    def secret_fd(self) -> Optional[int]:
        return getattr(self.keyboards, "secret_fd", None)

    def secret(self, on: bool) -> int:
        return self.keyboards.secret(on)

    def boot_mouse(self) -> str:
        if self.mice is None:
            self.mice = self._take("mouse")
        return ", ".join(self.mice.taken)

    def boot_keyboard(self) -> str:
        return "keyboard"

    def close(self) -> None:
        for d in self._open():
            d.close()


class ScriptedDevices:
    """Test double: events are written into a pipe by the test."""

    kind = "scripted"

    def __init__(self) -> None:
        import json
        self._json = json
        self.r, self.w = os.pipe()
        os.set_blocking(self.r, False)
        self.booted: list[str] = []
        self._buf = b""

    def push(self, *events: dict) -> None:
        for e in events:
            os.write(self.w, self._json.dumps(e).encode() + b"\n")

    def fds(self) -> list[int]:
        return [self.r]

    def read(self, fd: int) -> list[dict]:
        try:
            self._buf += os.read(fd, 65536)
        except BlockingIOError:
            pass
        *lines, self._buf = self._buf.split(b"\n")
        return [self._json.loads(l) for l in lines if l]

    def boot_mouse(self) -> str:
        self.booted.append("mouse")
        return "scripted mouse"

    def boot_keyboard(self) -> str:
        self.booted.append("keyboard")
        return "scripted keyboard"

    def close(self) -> None:
        os.close(self.r)
        os.close(self.w)
