"""Writes printable.s, the characters kos-core shows as "?", from what Python calls printable.

Run after moving KOS to a Python with a newer Unicode:  python3 store/core/native/mkprintable.py
tests/test_coreterm.py fails when printable.s is not what this would write."""

import unicodedata
from pathlib import Path


def ranges() -> list:
    """[first, last] of every run of characters that are not printable."""
    out = []
    for code in range(0x110000):
        if not chr(code).isprintable():
            if out and out[-1][1] == code - 1:
                out[-1][1] = code
            else:
                out.append([code, code])
    return out


def text() -> str:
    pairs = ["0x%X, 0x%X" % tuple(r) for r in ranges()]
    return "\n".join(["# Characters that are not printable, for terminal.s: first and last of each run, in order. Written by",
                      f"# mkprintable.py from Unicode {unicodedata.unidata_version}: do not edit.",
                      f".equ UNPRINTABLE_COUNT, {len(pairs)}", ".balign 8", "unprintable:"]
                     + ["    .long   " + ", ".join(pairs[i:i + 5]) for i in range(0, len(pairs), 5)]) + "\n"


if __name__ == "__main__":
    Path(__file__).resolve().parent.joinpath("printable.s").write_text(text(), encoding="ascii")
