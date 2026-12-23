"""Writes layouts.s, the keyboard tables of kos-core, from kos/keylayout.py, kos/devices.py and kos/term.py.

Run after changing a layout or a key name:  python3 store/core/native/mklayouts.py
tests/test_coreinput.py fails when layouts.s is not what this would write."""

import sys
import unicodedata
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent.parent))

from kos import devices, keylayout, term  # noqa: E402

CODES = 87                 # the character keys are all below this
NAME_CODES = 128


def upper(ch: str) -> str:
    return keylayout._upper(ch)


def chord_base(lay, code: int) -> str:
    """What EvdevTranslator._laid_out names this key by in a chord: "" when it has no name."""
    base = lay.levels(code)[0]
    if not (base.isascii() and base.isalnum()) and base not in devices._CHORD_NAME:
        base = devices._US.get(code, " ")[0]
        if base == " " and code != 57 and code not in devices._NAMED:
            return ""
    return base


def table(kind: str, values, per_line: int, form) -> list:
    values = list(values)
    return ["    ." + kind + "  " + ", ".join(form(v) for v in values[i:i + per_line])
            for i in range(0, len(values), per_line)]


def number(ch: str) -> str:
    return "0x%X" % ord(ch) if ch else "0"


def text() -> str:
    names = [""] + sorted(set(devices._NAMED.values()) | set(devices._CHORD_NAME.values())
                          | set(term._CSI_KEYS.values()) | set(term._TILDE_KEYS.values()))
    layouts = list(keylayout.LAYOUTS.values())
    marks = list(keylayout.ACCENTS)
    out = ["# The keyboard tables for input.s. Written by mklayouts.py from kos/keylayout.py, kos/devices.py and",
           "# kos/term.py: do not edit.", "", f".equ KEY_CODES, {CODES}", f".equ NAME_CODES, {NAME_CODES}",
           f".equ LAYOUT_COUNT, {len(layouts)}", f".equ ACCENT_COUNT, {len(marks)}"]
    out += [f".equ NAME_{n.upper()}, {names.index(n)}" for n in ("backspace", "enter", "escape", "tab")]
    out += [".balign 16", "key_names:                              # 16 bytes each: how long, then the name"]
    for n in names:
        assert len(n) < 16
        out += [f"    .byte   {len(n)}", f'    .ascii  "{n}"', f"    .skip   {15 - len(n)}"]
    out += ["name_of_code:"] + table("byte", (names.index(devices._NAMED.get(c, "")) for c in range(NAME_CODES)), 16, str)
    out += ["name_of_char:                           # in a chord"]
    out += table("byte", (names.index(devices._CHORD_NAME.get(chr(c), "")) for c in range(128)), 16, str)
    out += ["term_letters:                           # after ESC [ or ESC O: A to Z"]
    out += table("byte", (names.index(term._CSI_KEYS.get(chr(c), "")) for c in range(65, 91)), 13, str)
    out += ["term_tildes:                            # after ESC [ and before ~: 0 to 9"]
    out += table("byte", (names.index(term._TILDE_KEYS.get(str(n), "")) for n in range(10)), 10, str)
    out += ["us_keys:                                # plain, shift"]
    out += table("byte", (ch for c in range(CODES) for ch in devices._US.get(c, ("", ""))), 16, number)
    out += ["layout_altgr:                           # is the right Alt a third level?"]
    out += table("byte", (int(bool(lay.altgr)) for lay in layouts), 16, str)
    out += [".balign 2", "layout_keys:                            # plain, shift, AltGr, capital of plain, of AltGr, name in a chord"]
    for lay in layouts:
        out.append(f"    # {lay.name}")
        for c in range(CODES):
            plain, shift, third = lay.levels(c)
            row = (plain, shift, third, upper(plain), upper(third), chord_base(lay, c))
            out.append("    .short  " + ", ".join(map(number, row)))
    out += ["accent_marks:"] + table("short", marks, 8, number)
    out += ["accent_typed:"] + table("short", keylayout.ACCENTS.values(), 8, number)
    out += ["accent_pairs:                           # mark, letter, the two as one character"]
    letters = {x for lay in layouts for c in range(CODES) for ch in lay.levels(c) for x in (ch, upper(ch)) if x}
    for mark in marks:
        for ch in sorted(letters - set(marks)):
            both = keylayout.compose(mark, ch)
            if both:
                assert len(unicodedata.normalize("NFC", both)) == 1
                out.append(f"    .short  {number(mark)}, {number(ch)}, {number(both)}")
    out += ["    .short  0"]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    HERE.joinpath("layouts.s").write_text(text(), encoding="ascii")
