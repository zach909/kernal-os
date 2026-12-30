"""Writes printable.s, which characters kos-core shows as "?", from what Python knows about them.

Run after moving KOS to a Python with a newer Unicode:  python3 store/core/native/mkprintable.py
tests/test_coreterm.py fails when printable.s is not what this would write."""

import sys
import unicodedata
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent.parent))

from kos.textdraw import safe_char  # noqa: E402
from kos.quickai import _width as width  # noqa: E402


def ranges(shown) -> list:
    """[first, last] of every run of characters that are not ``shown``."""
    out = []
    for code in range(0x110000):
        if not shown(chr(code)):
            if out and out[-1][1] == code - 1:
                out[-1][1] = code
            else:
                out.append([code, code])
    return out


def table(name: str, count: str, what: str, runs: list) -> list:
    pairs = ["0x%X, 0x%X" % tuple(r) for r in runs]
    return [f"# {what}: first and last of each run, in order.", f".equ {count}, {len(pairs)}", ".balign 8", name + ":"] \
        + ["    .long   " + ", ".join(pairs[i:i + 5]) for i in range(0, len(pairs), 5)]


def text() -> str:
    spaces = ["0x%X" % c for c in range(0x80, 0x110000) if safe_char(chr(c)) == " "]
    return "\n".join(
        ["# Characters for terminal.s, chars.s and live.s. Written by mkprintable.py from Unicode "
         f"{unicodedata.unidata_version}: do not edit.",
         *table("unprintable", "UNPRINTABLE_COUNT", "Not printable", ranges(str.isprintable)),
         *table("unsafe", "UNSAFE_COUNT", "Not safe in one cell of a terminal", ranges(lambda c: c == "?" or safe_char(c) != "?")),
         *table("zero_wide", "ZERO_WIDE_COUNT", "Printed on top of the character before", ranges(lambda c: width(c) != 0)),
         *table("double_wide", "DOUBLE_WIDE_COUNT", "Two cells wide", ranges(lambda c: width(c) != 2)),
         "# Spaces, other than the usual one", f".equ OTHER_SPACE_COUNT, {len(spaces)}", ".balign 4", "other_spaces:",
         "    .long   " + ", ".join(spaces)]) + "\n"


if __name__ == "__main__":
    HERE.joinpath("printable.s").write_text(text(), encoding="ascii")
