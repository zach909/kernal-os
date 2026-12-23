"""Code Translator: a program in one language, the same program in another.

One screen, one job. Your program is on the left, its translation on the right (one above the other on a narrow
screen), and under them what to check. Python, JavaScript, TypeScript, Java, C++, C# and Go, from any to any.

* Type or paste a program (e, Esc when done), or open a file (o). A file is read by the OS (``files.read``) after
  your password in its own prompt; this program cannot open files itself.
* The language you wrote in is guessed; f sets it, t sets the one you want.
* What has no translation is never dropped and never guessed at: it stays in the result as a comment that says NOT
  TRANSLATED and why, and the line above the result counts how many there are.
* Save (s) puts the result in the shared folder ``translated-code``, encrypted by the OS. Another app sees it only
  when you let it in (``kos grant APP space:translated-code``).

Everything happens here: no network, no other app, and the program you translate is never run. Esc leaves."""

from kos.sdk import App

from tr_main import ENDINGS, LANGUAGES, MAX_SOURCE, TITLES, guess, translate

TITLE = "Code Translator"
SPACE = "translated-code"
DRAFT = "draft"                       # the program you are working on, kept in this app's own storage
KEYS = "e edit  enter translate  f from  t to  o open  s save  l saved  x swap  n new  Esc"
EDITING = "typing: arrows move, Esc when done"
ASKING = "waiting for you at the OS prompt"
NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789._-"
CODES = tuple(code for code, _title in LANGUAGES)
WIDE = 90                             # columns needed for side by side
MAX_LINE = 2000


class State:
    def __init__(self):
        self.lines, self.y, self.x = [""], 0, 0
        self.source, self.target = "", "python"           # source "" = guess it
        self.result, self.made_from, self.note = None, "", ""
        self.mode, self.typed = "read", ""                # read, edit, open, save, saved
        self.top, self.side, self.saved, self.pick = 0, 0, [], 0
        self.name = "program"

    def text(self):
        return "\n".join(self.lines)

    def language(self):
        return self.source or guess(self.text())

    def fill(self, text):
        self.lines = [line[:MAX_LINE] for line in text.replace("\r\n", "\n").replace("\r", "\n").expandtabs(4).split("\n")]
        self.y = self.x = self.top = self.side = 0
        self.result = None


# ---- the screen -----------------------------------------------------------------------------------

def window(lines, top, rows, side, cols):
    """The part of a text that fits, with line numbers."""
    wide = len(str(max(len(lines), 1)))
    out = []
    for i in range(top, min(len(lines), top + rows)):
        text = lines[i].expandtabs(4)
        cut = text[side:side + cols - wide - 1]
        out.append(str(i + 1).rjust(wide) + " " + cut)
    return out + [""] * (rows - len(out))


def with_cursor(st, rows, cols, top):
    """The program with the cursor in it, scrolled so that the cursor shows."""
    wide = len(str(max(len(st.lines), 1)))
    room = max(4, cols - wide - 2)
    side = max(0, st.x - room + 1)
    out = window(st.lines, top, rows, side, cols)
    line = st.lines[st.y][side:]
    at = st.x - side
    out[st.y - top] = (str(st.y + 1).rjust(wide) + " " + line[:at] + "_" + line[at:])[:cols]
    return out


def remarks(st, cols, most):
    """What to check in the result, as many as fit."""
    r = st.result
    if r is None or r.error or not r.notes:
        return []
    out = ["Check these:"]
    for line, text in r.notes[:most]:
        out.append(("  line " + str(line) + ": " if line else "  ") + text)
    if len(r.notes) > most:
        out.append("  and " + str(len(r.notes) - most) + " more (a larger window shows them)")
    return [clip(l, cols) for l in out]


def clip(text, cols):
    return text if len(text) <= cols else text[:cols - 3] + "..."


def headline(st):
    code = st.language()
    shown = TITLES[code] if code else "?"
    text = "From " + shown + ("" if st.source or not code else " (guessed)") + "  to  " + TITLES[st.target]
    r = st.result
    if r is not None and not r.error:
        text += "   |   " + ("all of it translated" if not r.kept else str(r.kept) + (
            " piece" if r.kept == 1 else " pieces") + " NOT translated, marked in the result")
    return text


def draw(app, st, status=""):
    cols, height = max(24, app.width - 2), max(12, app.height - 3)
    if st.mode == "saved":
        return draw_saved(app, st, cols, height)
    foot = remarks(st, cols, max(2, height // 5))
    if st.note:
        foot += [clip(st.note, cols)]
    if st.mode in ("open", "save"):
        foot += [("File to open: " if st.mode == "open" else "Save as: ") + st.typed[-(cols - 20):] + "_"]
    rows = height - 3 - len(foot)
    wide = cols >= WIDE
    half = (cols - 3) // 2 if wide else cols
    part = rows if wide else max(2, (rows - 1) // 2)
    if st.mode == "edit":
        st.top = min(max(st.top, st.y - part + 1), st.y)
        left = with_cursor(st, part, half, st.top)
    else:
        left = window(st.lines, st.top, part, st.side, half)
    right = answer(st, part, half)
    if st.lines == [""] and st.mode != "edit":
        left = (["Press e and type or paste a program,", "or o to open a file."] + [""] * part)[:part]
    body = [a.ljust(half) + " | " + b for a, b in zip(left, right)] if wide else left + ["-" * cols] + right
    lines = [clip(headline(st), cols), ""] + body + [""] + foot
    app.screen(TITLE, [l[:cols] for l in lines], status=status or (EDITING if st.mode == "edit" else
                                                                  "enter to go on, Esc to go back"
                                                                  if st.mode in ("open", "save") else KEYS))


def answer(st, rows, cols):
    r = st.result
    if r is None:
        return ["" if st.lines == [""] else "Press enter to translate."] + [""] * (rows - 1)
    if r.error:
        return (["Not translated:"] + [clip(r.error, cols)] + [""] * rows)[:rows]
    return window(r.text.rstrip("\n").split("\n"), st.top, rows, st.side, cols)


def draw_saved(app, st, cols, height):
    out = ["Saved translations:", ""]
    first = max(0, st.pick - height + 6)
    for i, key in enumerate(st.saved[first:first + height - 4]):
        out.append(("> " if first + i == st.pick else "  ") + key)
    app.screen(TITLE, [clip(l, cols) for l in out], status="up/down choose  enter open it  d delete  Esc back")


# ---- doing things ---------------------------------------------------------------------------------

def run(st):
    st.note, st.result = "", None
    code = st.language()
    if not st.text().strip():
        st.note = "There is no program yet: press e to type one or o to open a file."
        return
    if not code:
        st.note = "I cannot tell which language this is: press f to choose it."
        return
    if code == st.target:
        st.note = "It is " + TITLES[code] + " already: press t to choose another language."
        return
    st.result = translate(st.text(), code, st.target)
    st.top = st.side = 0


def next_language(code, skip=""):
    at = (CODES.index(code) + 1) % len(CODES) if code else 0
    return CODES[at] if CODES[at] != skip else CODES[(at + 1) % len(CODES)]


def open_file(app, st, path):
    draw(app, st, status=ASKING)
    reply = app.service("files.read", path=path, limit=MAX_SOURCE)
    data = reply.get("data") or {}
    if not reply.get("ok"):
        st.note = "Not opened: " + str(reply.get("detail", "the OS did not say why"))
        return
    if data.get("binary"):
        st.note = "Not opened: that file is not text."
        return
    st.fill(str(data.get("text", "")))
    ending = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    known = {"py": "python", "js": "javascript", "mjs": "javascript", "ts": "typescript", "java": "java", "cs": "csharp",
             "go": "go", "cpp": "cpp", "cc": "cpp", "cxx": "cpp", "hpp": "cpp", "h": "cpp"}
    st.source = known.get(ending, "")
    if st.source == st.target:
        st.target = "javascript" if st.source == "python" else "python"
    st.name = plain_name(path.rsplit("/", 1)[-1].rsplit(".", 1)[0]) or "program"
    if data.get("size", 0) > data.get("shown", 0):
        st.note = "The file is too long: this is only its start, so it is not translated."
        return
    run(st)


def plain_name(text):
    """A name the OS accepts for a saved thing: small letters, digits, dot, dash and underscore."""
    out = "".join(ch if ch in NAME_CHARS else "-" for ch in text.strip().lower())[:56]
    return out.lstrip("._-")


def save(app, st, typed):
    key = plain_name(typed)
    if not key:
        st.note = "Not saved: it needs a name."
        return
    ending = "." + ENDINGS[st.target]
    key = key if key.endswith(ending) else key + ending
    ok = app.vault_put(key, st.result.text, space=SPACE)
    st.note = ("Saved as " + key + " in the shared folder " + SPACE + ".") if ok else \
        "Not saved: " + (app.vault_error or "the OS refused")


def edit(st, key):
    """One key while typing. Nothing is indented for you, so a pasted program stays as it was."""
    line = st.lines[st.y]
    if key == "enter":
        st.lines[st.y:st.y + 1] = [line[:st.x], line[st.x:]]
        st.y, st.x = st.y + 1, 0
    elif key == "tab":
        st.lines[st.y], st.x = line[:st.x] + "    " + line[st.x:], st.x + 4
    elif key == "backspace" and st.x:
        st.lines[st.y], st.x = line[:st.x - 1] + line[st.x:], st.x - 1
    elif key == "backspace" and st.y:
        st.x = len(st.lines[st.y - 1])
        st.lines[st.y - 1:st.y + 1] = [st.lines[st.y - 1] + line]
        st.y -= 1
    elif key == "delete" and st.x < len(line):
        st.lines[st.y] = line[:st.x] + line[st.x + 1:]
    elif key == "delete" and st.y + 1 < len(st.lines):
        st.lines[st.y:st.y + 2] = [line + st.lines[st.y + 1]]
    elif key == "left" and st.x:
        st.x -= 1
    elif key == "left" and st.y:
        st.y, st.x = st.y - 1, len(st.lines[st.y - 1])
    elif key == "right" and st.x < len(line):
        st.x += 1
    elif key == "right" and st.y + 1 < len(st.lines):
        st.y, st.x = st.y + 1, 0
    elif key in ("up", "down", "pageup", "pagedown"):
        st.y = min(len(st.lines) - 1, max(0, st.y + {"up": -1, "down": 1, "pageup": -15, "pagedown": 15}[key]))
        st.x = min(st.x, len(st.lines[st.y]))
    elif key == "home":
        st.x = 0
    elif key == "end":
        st.x = len(line)
    elif len(key) == 1 and key.isprintable() and len(line) < MAX_LINE:
        st.lines[st.y], st.x = line[:st.x] + key + line[st.x:], st.x + 1
    else:
        return
    if key in ("enter", "tab", "backspace", "delete") or len(key) == 1:
        st.result = None


def typing(app, st, key):
    """The one-line questions: which file, and what name."""
    if key == "escape":
        st.mode = "read"
    elif key == "backspace":
        st.typed = st.typed[:-1]
    elif key == "enter":
        mode, st.mode = st.mode, "read"
        if mode == "open" and st.typed.strip():
            open_file(app, st, st.typed.strip())
        elif mode == "save":
            save(app, st, st.typed)
    elif len(key) == 1 and key.isprintable() and len(st.typed) < 400:
        st.typed += key


def choosing(app, st, key):
    """The list of saved translations."""
    if key == "escape" or not st.saved:
        st.mode = "read"
    elif key in ("up", "down"):
        st.pick = (st.pick + (1 if key == "down" else -1)) % len(st.saved)
    elif key == "enter":
        name, st.mode = st.saved[st.pick], "read"
        text = app.vault_get(name, space=SPACE)
        if text is None:
            st.note = "Not opened: " + (app.vault_error or "it is gone")
            return
        st.fill(text)
        st.source = {end: code for code, end in ENDINGS.items()}.get(name.rsplit(".", 1)[-1], "")
        st.name = name.rsplit(".", 1)[0]
        if st.source == st.target:
            st.target = "javascript" if st.source == "python" else "python"
        st.note = name + " is now the program to translate."
    elif key == "d":
        app.vault_delete(st.saved[st.pick], space=SPACE)
        st.saved = app.vault_keys(space=SPACE)
        st.pick = min(st.pick, max(0, len(st.saved) - 1))
        st.mode = "saved" if st.saved else "read"


def reading(app, st, key):
    """The one-letter keys. Returns False when it is time to leave."""
    st.note = ""
    longest = max(len(st.lines), len(st.result.text.split("\n")) if st.result is not None else 0)
    if key == "escape":
        return False
    if key == "e":
        st.mode = "edit"
    elif key == "enter":
        run(st)
    elif key == "f":
        st.source = next_language(st.language())
        if st.source == st.target:
            st.target = next_language(st.target)
        st.result = None
    elif key == "t":
        st.target, st.result = next_language(st.target, st.language()), None
        if st.text().strip():
            run(st)
    elif key == "o":
        st.mode, st.typed = "open", ""
    elif key == "s":
        if st.result is None or st.result.error:
            st.note = "There is no translation to save yet: press enter first."
        else:
            st.mode, st.typed = "save", st.name
    elif key == "l":
        st.saved, st.pick = app.vault_keys(space=SPACE), 0
        st.mode = "saved" if st.saved else "read"
        st.note = "" if st.saved else "Nothing saved yet."
    elif key == "x" and st.result is not None and not st.result.error:
        text, code = st.result.text, st.language()
        st.fill(text)
        st.source, st.target = st.target, code
        run(st)
    elif key == "n":
        st.fill("")
        st.source, st.name = "", "program"
    elif key in ("up", "down", "pageup", "pagedown"):
        st.top = min(max(0, longest - 1), max(0, st.top + {"up": -1, "down": 1, "pageup": -15, "pagedown": 15}[key]))
    elif key in ("left", "right"):
        st.side = max(0, st.side + (8 if key == "right" else -8))
    return True


def keep_draft(app, st):
    """What you typed is not lost when the app closes."""
    if len(st.text()) <= MAX_SOURCE:
        app.vault_put(DRAFT, st.text())


def handle(app, st, ev):
    """One event. Returns False when the app should leave."""
    cmd = ev.get("cmd")
    if cmd == "hello":
        old = app.vault_get(DRAFT)
        if old and st.lines == [""]:
            st.fill(old)
        return True
    if cmd != "key" or not isinstance(ev.get("key"), str):
        return True
    key = "backspace" if ev["key"] == "ctrl-h" else ev["key"]
    if st.mode == "edit":
        if key == "escape":
            st.mode = "read"
            keep_draft(app, st)
            if st.text().strip():
                run(st)
        else:
            edit(st, key)
    elif st.mode in ("open", "save"):
        typing(app, st, key)
    elif st.mode == "saved":
        choosing(app, st, key)
    else:
        return reading(app, st, key)
    return True


def main():
    app = App(pages=True)
    st = State()
    for ev in app.events():
        if not handle(app, st, ev):
            keep_draft(app, st)
            app.exit(0)
            return
        draw(app, st)
