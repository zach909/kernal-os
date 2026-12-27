"""How a KOS window looks: the Mac's dark look, for every app that draws. App side, standard library only.

* **Title bar.** Grey, the name in the middle, three round buttons on the left. The red one closes the app:
  ``Canvas.window`` marks where it is and ``App.events`` ends when it is clicked (kos/sdk.py). The yellow and the
  green one are only drawn: an app cannot put itself aside, and it always fills the screen already.
* **Boxes.** Round corners, with the pixels on the edge mixed into what lies behind (``on``) so they look smooth.

Everything here becomes ``rect`` and ``text`` commands. There is no new command on the wire, so the OS side, in Python
and in assembly, draws it as it draws any app. Whole numbers only.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Optional

BODY, BAR, EDGE = "#1e1e20", "#3a3a3d", "#111113"
INK, DIM = "#f2f2f4", "#a8a8b0"
BUTTON, ACCENT = "#4a4a4e", "#0a60d0"
PAGE_BUTTON, PAGE_ACCENT = "#323236", "#0038a0"      # on text pages: darker, or chars mode fills them with dots
RED, YELLOW, GREEN = "#ff5f57", "#febc2e", "#28c840"
TITLE_H = 18


def mix(a: str, b: str, part: int, whole: int = 100) -> str:
    """``part`` out of ``whole`` of colour ``b`` in colour ``a``."""
    one, two = int(a[1:], 16), int(b[1:], 16)
    out = 0
    for at in (16, 8, 0):
        out = out << 8 | ((one >> at & 255) * (whole - part) + (two >> at & 255) * part) // whole
    return f"#{out:06x}"


@lru_cache(maxsize=64)
def corner(r: int) -> tuple:
    """A quarter circle, row by row from the top: (pixels left out, ((place, sixteenths covered), ...) on the edge)."""
    rows = []
    for j in range(r):
        cover = []
        for i in range(r):              # four by four points in every pixel, in eighths of a pixel
            cover.append(sum((8 * i + a - 8 * r) ** 2 + (8 * j + b - 8 * r) ** 2 <= 64 * r * r
                             for a in (1, 3, 5, 7) for b in (1, 3, 5, 7)))
        full = next((i for i, v in enumerate(cover) if v == 16), r)
        near = next((i for i, v in enumerate(cover) if v >= 8), r)
        rows.append((full, near, tuple((i, v) for i, v in enumerate(cover[:full]) if v)))
    return tuple(rows)


def strips(r: int, smooth: bool) -> list:
    """The corner's rows, those with the same cut together: [(first row, how many, pixels cut), ...]."""
    out: list = []
    for j, row in enumerate(corner(r)):
        cut = row[0 if smooth else 1]
        if out and out[-1][2] == cut:
            out[-1][1] += 1
        else:
            out.append([j, 1, cut])
    return out


def box(c, x: int, y: int, w: int, h: int, r: int, color: str, on: Optional[str] = None) -> None:
    """A filled box with round corners. ``on``: the colour behind it, for smooth edges."""
    r = max(0, min(r, w // 2, h // 2))
    if on:
        for j, (_, _, edge) in enumerate(corner(r)):
            for i, v in edge:
                tone = mix(on, color, v, 16)
                for px in (x + i, x + w - 1 - i):
                    for py in (y + j, y + h - 1 - j):       # a line one pixel long: not a part for the 3D windows
                        c.line(px, py, px, py, tone)
    rows = [s for s in strips(r, bool(on)) if w > 2 * s[2] > 0]
    r = sum(n for _, n, _ in rows)              # the rows that are cut; the middle is everything else
    top = [(x + cut, y + j, w - 2 * cut, n, color) for j, n, cut in rows]
    foot = [(x + cut, y + h - j - n, w - 2 * cut, n, color) for j, n, cut in reversed(rows)]
    middle = [(x, y + r, w, h - 2 * r, color)]
    # from the top down it is one part for the 3D windows; in a row of text the middle comes last, for the chars mode
    for op in top + foot + middle if h <= 14 else top + middle + foot:
        c.rect(*op)


def lights(c, x: int, y: int, size: int, step: int, on: Optional[str] = None) -> None:
    """The three round buttons, the first with its corner at (x, y)."""
    for i, color in enumerate((RED, YELLOW, GREEN)):
        box(c, x + i * step, y, size, size, size // 2, color, on)


def title_bar(c, width: int, title: str, note: str = "", height: int = TITLE_H) -> tuple:
    """The bar along the top of a window. ``note``: said after the name, dimmer. Returns the red button's place,
    (x, y, w, h), a little larger than it looks."""
    size = height // 2
    step, left = size + size * 2 // 3, height // 2 - 1
    c.rect(0, 0, width, height, BAR).rect(0, height - 1, width, 1, EDGE)
    lights(c, left, (height - size) // 2, size, step, BAR)
    begin = left + 3 * step + 4
    room = max(0, (width - begin - 4) // 6)
    title = str(title)[:room]
    if note and room - len(title) > 6:
        room -= len(title) + 2
        note = note if len(note) <= room else "..." + note[3 - room:]
    else:
        note = ""
    long = 6 * (len(title) + (len(note) + 2 if note else 0))
    x, y = max(begin, (width - long) // 2), (height - 7) // 2
    c.text(x, y, title, INK)
    if note:
        c.text(x + 6 * (len(title) + 2), y, note, DIM)
    return 0, 0, left + size + (step - size) // 2, height
