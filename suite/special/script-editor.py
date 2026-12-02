"""Script Editor - edit a Python script and check its syntax. It never runs the script.

Hand-written (suite/special/script-editor.py); suite/split.py copies it to apps/script-editor.
The catalog's shared Script Editor could also run scripts, which needs exec and compile: an app may not use them
(kos-rules), so this one only edits, saves in its own storage and checks syntax with ast.parse."""

import ast

from kos.sdk import App

TITLE = "Script Editor"
KEY = "script"
MAX_LINES = 500
MAX_WIDTH = 200


def check(lines):
    """One line of text: what ast.parse says about the script (it is parsed, never run)."""
    try:
        ast.parse("\n".join(lines) + "\n")
    except SyntaxError as e:
        return f"line {e.lineno or '?'}: {e.msg}"
    except ValueError as e:
        return f"cannot read: {e}"
    return "syntax is fine (the script was not run)"


def render(lines, cur, mode, buf, note, h):
    top = max(0, min(cur - (h - 6) // 2, len(lines) - (h - 5)))
    out = []
    for i in range(top, min(len(lines), top + h - 5)):
        text = buf if (mode == "edit" and i == cur) else lines[i]
        out.append(("> " if i == cur else "  ") + f"{i + 1:>3}  " + text + ("_" if mode == "edit" and i == cur else ""))
    return out + ["", "  " + note]


def main():
    app = App()
    saved = app.vault_get(KEY)
    lines = saved.split("\n") if saved else ["# Python. This editor checks syntax; it never runs the script.", "print('hello')"]
    cur, mode, buf, note = 0, "browse", "", "up/down line  Enter edit  i insert after  d delete  c check  s save  Esc quit"
    for ev in app.events():
        if ev["cmd"] == "key":
            k = ev["key"]
            if mode == "edit":
                if k == "enter":
                    lines[cur], mode = buf, "browse"
                elif k == "escape":
                    mode = "browse"
                elif k == "backspace":
                    buf = buf[:-1]
                elif len(k) == 1 and len(buf) < MAX_WIDTH:
                    buf += k
            elif k == "escape":
                app.exit(0)
                return
            elif k == "down" and cur < len(lines) - 1:
                cur += 1
            elif k == "up" and cur > 0:
                cur -= 1
            elif k == "enter":
                mode, buf = "edit", lines[cur]
            elif k == "i" and len(lines) < MAX_LINES:
                lines.insert(cur + 1, "")
                cur, mode, buf = cur + 1, "edit", ""
            elif k == "d" and len(lines) > 1:
                del lines[cur]
                cur = min(cur, len(lines) - 1)
            elif k == "c":
                note = check(lines)
            elif k == "s":
                note = "saved" if app.vault_put(KEY, "\n".join(lines)) else "could not save"
        if ev["cmd"] != "pointer":
            h = app.height if isinstance(app.height, int) and app.height > 8 else 24
            status = "Enter keep line   Esc cancel" if mode == "edit" else "Esc quit"
            app.screen(TITLE, render(lines, cur, mode, buf, note, h), status=status)
