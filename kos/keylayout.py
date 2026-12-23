"""Keyboard layouts and typing settings: what the keys of a real keyboard mean.

A keyboard sends key numbers, not letters. KOS used to read every keyboard as a US one. Here are the
other layouts, and the owner's choice of layout, key repeat and Caps Lock (the Keyboard app,
``store/apps/keyboard``, asks for them with the ``keyboard.*`` services). ``devices.EvdevTranslator`` does the
translating; an app never sees a key number.

* **Passwords are still read as US, without Caps Lock.** The start-up password is typed before any setting can
  be read, so a layout must never change what the same fingers type into a password prompt: that would lock
  the owner out. Every event whose layout meaning differs carries ``plain``, the US meaning. Only the OS's
  password prompt looks at it, and the input guard drops it before an app gets the event.
* **Dead keys** (the accent that waits for a letter) are combining characters in the tables below.
* **Only a real keyboard.** A terminal sends finished characters, so its own layout is the one in force.
* The choice is ``<state>/keyboard.json``: three names, nothing secret, like ``shortcuts.json``. Changing it
  takes the password; only known names are ever written or believed.

The tables were read out of the X keyboard database (xkb-data), three levels a key: plain, shift, AltGr. Characters
the OS's own font cannot draw are left out. A space means the key has nothing there. Standard library only.
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from typing import Optional

from .paths import Paths, atomic_write

# The character keys of a keyboard, row by row, as the kernel numbers them (linux/input-event-codes.h). 86 is the extra
# key beside the left shift that most keyboards outside the US have.
ROWS = ((41, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13),
        (16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27),
        (30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 43),
        (86, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53))
_WHERE = {code: (r, i) for r, row in enumerate(ROWS) for i, code in enumerate(row)}

# What a dead key types on its own (followed by a space, or by a letter it does not go with).
ACCENTS = {"\u0300": "`", "\u0301": "'", "\u0302": "^", "\u0303": "~", "\u0308": '"', "\u030a": "°", "\u0327": "¸"}
REPEATS = ("off", "slow", "normal", "fast")
REPEAT_MS = {"slow": (600, 100), "normal": (250, 33), "fast": (180, 16)}   # wait before repeating, then one every
CAPS = ("lock", "ctrl", "escape", "off")


class KeyboardError(Exception):
    pass


@dataclass(frozen=True)
class Layout:
    name: str
    title: str
    plain: tuple
    shift: tuple
    altgr: tuple = ()          # empty: the right Alt key is an ordinary Alt

    def levels(self, code: int) -> tuple:
        """(plain, shift, altgr) for one key, "" where it has nothing."""
        at = _WHERE.get(code)
        if at is None:
            return ("", "", "")
        r, i = at
        return tuple(level[r][i].strip() if level else "" for level in (self.plain, self.shift, self.altgr))

    def char(self, code: int, shift: bool, caps: bool, altgr: bool) -> str:
        """What this key types now: a character, a combining character for a dead key, or ""."""
        plain, shifted, third = self.levels(code)
        if altgr and self.altgr:
            return _upper(third) if shift or caps else third
        letter = _upper(plain) != plain
        if caps and letter:
            if _upper(plain) != shifted:                       # an AZERTY é: its shift is a digit
                return shifted if shift else _upper(plain)
            shift = not shift
        return shifted if shift else plain


def _upper(ch: str) -> str:
    up = ch.upper()
    return up if len(up) == 1 else ch                          # ß has no single capital


LAYOUTS = {lay.name: lay for lay in (
    Layout("us", "US (QWERTY)",
           ("`1234567890-=", "qwertyuiop[]", "asdfghjkl;'\\", "<zxcvbnm,./"),
           ("~!@#$%^&*()_+", "QWERTYUIOP{}", 'ASDFGHJKL:"|', ">ZXCVBNM<>?")),
    Layout("us-intl", "US international (dead keys)",
           ("\u03001234567890-=", "qwertyuiop[]", "asdfghjkl;\u0301\\", "\\zxcvbnm,./"),
           ("\u0303!@#$%\u0302&*()_+", "QWERTYUIOP{}", "ASDFGHJKL:\u0308|", "|ZXCVBNM<>?"),
           ("`¡²³¤€¼½¾  ¥×", "äåé®þüúíóö«»", "áßðëghïœø¶'¬", "\\æ·©vbñµç ¿")),
    Layout("uk", "UK",
           ("`1234567890-=", "qwertyuiop[]", "asdfghjkl;'#", "\\zxcvbnm,./"),
           ('¬!"£$%^&*()_+', "QWERTYUIOP{}", "ASDFGHJKL:@~", "|ZXCVBNM<>?"),
           ("|¹²³€½¾{[]}\\\u0327", "@ e¶    øþ\u0308\u0303", "æßð      \u0301\u0302\u0300", "|«»¢   µ · ")),
    Layout("german", "German (QWERTZ)",
           ("\u03021234567890ß\u0301", "qwertzuiopü+", "asdfghjklöä#", "<yxcvbnm,.-"),
           ('°!"§$%&/()=?\u0300', "QWERTZUIOPÜ*", "ASDFGHJKLÖÄ'", ">YXCVBNM;:_"),
           (" ¹²³¼½¬{[]}\\\u0327", "@ €¶    øþ\u0308~", "æ ð       \u0302 ", "|»«¢   µ·  ")),
    Layout("french", "French (AZERTY)",
           ('²&é"\'(-è_çà)=', "azertyuiop\u0302$", "qsdfghjklmù*", "<wxcvbn,;:!"),
           ("~1234567890°+", "AZERTYUIOP\u0308£", "QSDFGHJKLM%µ", ">WXCVBN?./§"),
           ("¬¹~#{[|`\\^@]}", "æ«€¶    øþ\u0308¤", "@ßð      µ\u0302\u0300", "| »¢   \u0301 · ")),
    Layout("spanish", "Spanish (Spain)",
           ("º1234567890'¡", "qwertyuiop\u0300+", "asdfghjklñ\u0301ç", "<zxcvbnm,.-"),
           ('ª!"·$%&/()=?¿', "QWERTYUIOP\u0302*", "ASDFGHJKLÑ\u0308Ç", ">ZXCVBNM;:_"),
           ("\\|@#~½¬{[]}\\\u0327", "@ €¶    øþ[]", "æßð      \u0303{}", "|«»¢   µ · ")),
    Layout("latin-american", "Spanish (Latin America)",
           ("|1234567890'¿", "qwertyuiop\u0301+", "asdfghjklñ{}", "<zxcvbnm,.-"),
           ('°!"#$%&/()=?¡', "QWERTYUIOP\u0308*", "ASDFGHJKLÑ[]", ">ZXCVBNM;:_"),
           ("¬|@·~½¬{[]}\\\u0327", "@ €¶    øþ\u0308~", "æßð      ~\u0302\u0300", "\\«»¢   µ · ")),
    Layout("italian", "Italian",
           ("\\1234567890'ì", "qwertyuiopè+", "asdfghjklòàù", "<zxcvbnm,.-"),
           ('|!"£$%&/()=?^', "QWERTYUIOPé*", "ASDFGHJKLç°§", ">ZXCVBNM;:_"),
           ("¬¹²³¼½¬{[]}`~", "@ €¶    øþ[]", "æßð      @#\u0300", "««»¢  ñµ\u0301· ")),
    Layout("portuguese", "Portuguese (Portugal)",
           ("\\1234567890'«", "qwertyuiop+\u0301", "asdfghjklçº\u0303", "<zxcvbnm,.-"),
           ('|!"#$%&/()=?»', "QWERTYUIOP*\u0300", "ASDFGHJKLÇª\u0302", ">ZXCVBNM;:_"),
           ("¬¹@£§½¬{[]}\\\u0327", "@ €¶    øþ\u0308\u0303", "æßð      \u0301\u0302\u0300", "\\«»¢   µ · ")),
    Layout("swedish", "Swedish and Finnish",
           ("§1234567890+\u0301", "qwertyuiopå\u0308", "asdfghjklöä'", "<zxcvbnm,.-"),
           ('½!"#¤%&/()=?\u0300', "QWERTYUIOPÅ\u0302", "ASDFGHJKLÖÄ*", ">ZXCVBNM;:_"),
           ("¶¡@£$€¥{[]}\\±", "  €®þ   œ \u0308\u0303", "ªßð      øæ´", "|«»©   µ\u0327· ")),
    Layout("dvorak", "Dvorak",
           ("`1234567890[]", "',.pyfgcrl/=", "aoeuidhtns-\\", "<;qjkxbmwvz"),
           ("~!@#$%^&*(){}", '"<>PYFGCRL?+', "AOEUIDHTNS_|", ">:QJKXBMWVZ")),
    Layout("colemak", "Colemak",
           ("`1234567890-=", "qwfpgjluy;[]", "arstdhneio'\\", "-zxcvbkm,./"),
           ("~!@#$%^&*()_+", "QWFPGJLUY:{}", 'ARSTDHNEIO"|', "_ZXCVBKM<>?")),
)}


def compose(accent: str, letter: str) -> Optional[str]:
    """A dead key and the next character as one character, or None if they do not go together."""
    if letter == " ":
        return ACCENTS[accent]
    out = unicodedata.normalize("NFC", letter + accent)
    return out if len(out) == 1 else None


# ---- the owner's choice -------------------------------------------------------------------------------

@dataclass(frozen=True)
class Settings:
    layout: str = "us"
    repeat: str = "normal"
    caps: str = "lock"

    def __post_init__(self):
        for value, known, what in ((self.layout, LAYOUTS, "layout"), (self.repeat, REPEATS, "repeat speed"),
                                   (self.caps, CAPS, "Caps Lock setting")):
            if not isinstance(value, str) or value not in known:
                raise KeyboardError(f"no {what} called {str(value)[:30]!r}")

    def as_dict(self) -> dict:
        return {"layout": self.layout, "repeat": self.repeat, "caps": self.caps}


def _file(paths: Paths):
    return paths.state.joinpath("keyboard.json")


def current(paths: Paths) -> Settings:
    """The settings in force. No file: US. Anything but known names: refused, loudly."""
    try:
        raw = _file(paths).read_bytes()
    except FileNotFoundError:
        return Settings()
    except OSError:
        raise KeyboardError("keyboard.json is unreadable") from None
    try:
        d = json.loads(raw)
    except ValueError:
        raise KeyboardError("keyboard.json is malformed") from None
    if not isinstance(d, dict) or set(d) != {"layout", "repeat", "caps"}:
        raise KeyboardError("keyboard.json is malformed")
    return Settings(**d)


def choose(paths: Paths, authority, settings: Settings) -> Settings:
    """``keyboard.change``: the password first, then the three names."""
    with authority.authorize("keyboard.change", LAYOUTS[settings.layout].title):
        paths.state.mkdir(parents=True, exist_ok=True)
        atomic_write(_file(paths), json.dumps(settings.as_dict()).encode())
    return settings


def describe() -> list:
    """Every layout as the Keyboard app draws it: each row's keys as three strings, one character a key."""
    return [{"name": lay.name, "title": lay.title, "plain": list(lay.plain), "shift": list(lay.shift),
             "altgr": list(lay.altgr)} for lay in LAYOUTS.values()]
