"""Terminal - type the name of an app and ask the OS to open it.

Hand-written (suite/special/terminal.py); suite/split.py copies it to apps/terminal.
The catalog's shared Terminal parsed the whole command language, which lives in the OS (kos.lang): an app may import
only kos.sdk. This one understands two words, `open NAME` and `help`, and the OS asks for your password to open
the app. It shows none of the opened app's output (it opens in its own screen)."""

from kos.sdk import App

TITLE = "Terminal"
MAX_LINE = 80
MAX_OUT = 200
HELP = [
    "open NAME   ask the OS to open the app called NAME (it asks for your password)",
    "help        this list",
    "Esc         leave",
]


def run_line(line, out, app):
    words = line.split()
    if not words:
        return
    out.append("kos> " + line)
    if words[0] == "help":
        out.extend(HELP)
    elif words[0] in ("open", "run") and len(words) == 2:
        app.request_open(words[1])
        out.append("asked the OS to open " + words[1])
    else:
        out.append("I only know 'open NAME' and 'help'.")
    del out[:-MAX_OUT]


def main():
    app = App(pages=True)          # a system app: its text pages are drawn graphically too
    out = ["Type 'help'. This terminal only opens apps."]
    buf = ""
    for ev in app.events():
        if ev["cmd"] == "key":
            k = ev["key"]
            if k == "escape":
                app.exit(0)
                return
            if k == "enter":
                run_line(buf.strip(), out, app)
                buf = ""
            elif k == "backspace":
                buf = buf[:-1]
            elif len(k) == 1 and len(buf) < MAX_LINE:
                buf += k
        if ev["cmd"] != "pointer":
            h = app.height if isinstance(app.height, int) and app.height > 8 else 24
            app.screen(TITLE, ["  " + o for o in out[-(h - 6):]] + ["", "  kos> " + buf + "_"], status="Enter run   Esc leave")
