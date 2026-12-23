"""Ctrl-C copies and Ctrl-V pastes: what there is to copy on a page, and the clipboard itself.

Used by the OS (kos/session.py) and, for the page rules only, by the SDK in the app (kos/sdk.py). Standard
library only.

* **Ctrl-C copies what you see.** The OS takes the text from the page the app last drew: the line you are on
  (the text field with the cursor in it, or the picked row of a list), or the whole page when it shows neither.
  Ctrl-Shift-C is always the whole page. An app can say better what is picked (the formula in a cell), but only
  as an answer to your Ctrl-C, and the status bar then shows what was copied.
* **No app can look at the clipboard.** An app gets the text once, when you press Ctrl-V in it.
* **It is only in memory**, in the process that runs the session: the desktop has one for all its apps, and it is
  gone when the desktop ends. Nothing is written to the drive.
* **Pasting is typing.** The SDK types the text into the field the page shows. A page with no text field gets no
  keys, because there every letter could be a command, and typing stops the moment the field is gone.
"""

from __future__ import annotations

import re
from typing import Optional

COPY = frozenset({"ctrl-c", "ctrl-shift-c", "super-c"})
COPY_PAGE = "ctrl-shift-c"
PASTE = frozenset({"ctrl-v", "ctrl-shift-v", "super-v"})
MAX_TEXT = 10_000                    # characters

CURSOR = "▌"                         # the insertion point in the suite apps (kos/office/ui.py)
_END = re.compile(r"_(?=\s*\Z|\s{2,})")           # ... and in the others: a _ after the text
_LABEL = re.compile(r"^\s*(?:[A-Za-z]{1,16})?> ")    # "  > ", "kos> ": a field of one line
_PICKED = re.compile(r"^\s{0,6}> (?=\S)")
_NUMBER = re.compile(r"^\s*(\d{1,6}) {1,2}")
_BUTTON = re.compile(r"^\[ (?:Back|Up|Down|OK) \]\Z")       # the row the SDK draws under a page (sdk.PAGE_BUTTONS)


def page_rows(msg: Optional[dict]) -> list:
    """The text of the last ``screen`` or ``frame`` command, top to bottom."""
    if not msg:
        return []
    if msg.get("cmd") == "screen":
        return [str(x) for x in msg.get("lines", [])]
    rows: dict = {}
    for op in msg.get("ops", []):
        if op[0] == "clear":
            rows = {}
        elif op[0] == "text" and not _BUTTON.match(op[3]):
            rows.setdefault(op[2], []).append((op[1], op[3]))
    return ["  ".join(s for _, s in sorted(rows[y])) for y in sorted(rows)]


def _cursor(rows: list) -> Optional[tuple]:
    """(row number, the row without its cursor) if exactly one row has the cursor in it."""
    at = [i for i, r in enumerate(rows) if CURSOR in r]
    if len(at) == 1:
        return at[0], rows[at[0]].replace(CURSOR, "", 1)
    at = [] if at else [i for i, r in enumerate(rows) if _END.search(r)]
    return (at[0], rows[at[0]][:_END.search(rows[at[0]]).start()]) if len(at) == 1 else None


def field(rows: list) -> str:
    """What the page takes typing into: "line" (one line: Enter would send it off), "area", or "" (nothing)."""
    here = _cursor(rows)
    if here is None:
        return ""
    label = _LABEL.match(here[1])
    return "line" if label and not _NUMBER.match(here[1][label.end():]) else "area"


def _unnumbered(rows: list, i: int, text: str) -> str:
    """``text`` (row ``i``) without its line number, if the row above or below has the number before or after."""
    m = _NUMBER.match(text)
    if m:
        for j, n in ((i - 1, int(m.group(1)) - 1), (i + 1, int(m.group(1)) + 1)):
            other = _NUMBER.match(_PICKED.sub("", rows[j])) if 0 <= j < len(rows) else None
            if other and int(other.group(1)) == n:
                return text[m.end():]
    return text


def pick(rows: list, page: bool = False) -> tuple:
    """(text, is it the whole page) for Ctrl-C on these rows."""
    if not page:
        here = _cursor(rows)
        if here is None:
            at = [i for i, r in enumerate(rows) if _PICKED.match(r)]
            here = (at[0], rows[at[0]]) if len(at) == 1 else None
        if here is not None:
            text = _unnumbered(rows, here[0], _LABEL.sub("", here[1], count=1)).rstrip()
            if text.strip():
                return text[:MAX_TEXT], False
    return "\n".join(r.replace(CURSOR, "").rstrip() for r in rows).strip("\n")[:MAX_TEXT], True


class Clipboard:
    """One text. Kept in memory only."""

    def __init__(self) -> None:
        self.text = ""

    def put(self, text: str) -> None:
        self.text = text[:MAX_TEXT]


SHARED = Clipboard()                 # the one every session in this process uses
