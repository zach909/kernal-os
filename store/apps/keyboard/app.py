"""Keyboard: your keyboard on the screen, its layout, how fast it repeats and what Caps Lock does.

One screen. The drawing shows every key with what it types (shift above, AltGr to the right). Press a key and it
lights up; click one and it types into the box below. Choose a layout and the drawing changes at once, so you can
look before you save. Saving asks the OS (``service keyboard.change``) and the OS asks for the password; the new
layout then works in every app.

It never opens a device and it cannot type into another app: what you type here stays here and is not kept.
Up/Down pick a setting, Left/Right change it, Enter saves, Esc puts back what is in force. Ctrl-Q is the OS's.
"""

import unicodedata

from kos.sdk import App, Canvas

TOPIC, TITLE = "keyboard", "Keyboard"
MAX_TEXT = 400
CELL_W, CELL_H = 6, 12                 # one character of the OS's font, with its line spacing
MARKS = {"\u0301": "´", "\u0308": "¨"}     # how these two accent keys are printed (alone they type ' and ")
SHORT = {"Enter": "Ent", "Shift": "Shf"}  # for a narrow screen
UNITS = 30                             # the board is 15 keys wide, counted in half keys
# key numbers by row, as the OS names them (kos/keylayout.py): where each character of a layout's row goes
ROWS = ((41, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13), (16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27),
        (30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 43), (86, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53))
LEFT = (0, 3, 3, 3)                    # half keys before the first character key of each row
# (row, first half key, half keys wide, rows tall, label, name)
SPECIAL = ((0, 26, 4, 1, "Back", "backspace"), (1, 0, 3, 1, "Tab", "tab"), (1, 27, 3, 2, "Enter", "enter"),
           (2, 0, 3, 1, "Caps", "caps"), (3, 0, 3, 1, "Shift", "shift"), (3, 25, 5, 1, "Shift", "shift"),
           (4, 0, 5, 1, "Clear", "clear"), (4, 5, 20, 1, "Space", "space"), (4, 25, 5, 1, "AltGr", "altgr"))
SETTINGS = (("layout", "Layout"), ("repeat", "Key repeat"), ("caps", "Caps Lock"))
CHOICES = {"repeat": (("off", "off"), ("slow", "slow"), ("normal", "normal"), ("fast", "fast")),
           "caps": (("lock", "Caps Lock"), ("ctrl", "Ctrl"), ("escape", "Esc"), ("off", "nothing"))}


def upper(ch):
    up = ch.upper()
    return up if len(up) == 1 else ch


class Keyboard:
    """Everything the app knows. No drawing and no OS calls in here."""

    def __init__(self):
        self.layouts, self.accents = [], {}
        self.saved = {"layout": "us", "repeat": "normal", "caps": "lock"}
        self.want = dict(self.saved)
        self.row = 0                    # which setting Left/Right change
        self.text, self.accent = "", ""
        self.shift = self.altgr = self.caps = False     # on the drawing: they stay down until the next key
        self.lit = None                 # the last key pressed: a key number or a name
        self.fields, self.note = {}, ""

    def load(self, data):
        self.layouts, self.accents = data["layouts"], data["accents"]
        self.saved = {k: data[k] for k in self.saved}
        self.want = dict(self.saved)
        self.note = data.get("problem", "")

    def layout(self, name=None):
        name = name or self.want["layout"]
        return next((lay for lay in self.layouts if lay["name"] == name), None)

    def levels(self, code, lay=None):
        """(plain, shift, AltGr) of one key; "" where it has nothing. An accent key is a combining character."""
        lay = lay or self.layout()
        for r, row in enumerate(ROWS):
            if lay and code in row:
                i = row.index(code)
                return tuple(lay[k][r][i].strip() if lay[k] else "" for k in ("plain", "shift", "altgr"))
        return ("", "", "")

    def shown(self, ch):
        return self.accents.get(ch, ch)

    def changed(self):
        return self.want != self.saved

    # --- typing ------------------------------------------------------------------------------------------
    def put(self, ch):
        if self.accent:
            accent, self.accent = self.accent, ""
            both = unicodedata.normalize("NFC", ch + accent)
            if ch == " " or ch == accent:
                ch = self.shown(accent)
            else:
                ch = both if len(both) == 1 else self.shown(accent) + self.shown(ch)
        elif ch in self.accents:
            self.accent = ch
            return
        self.text = (self.text + ch)[-MAX_TEXT:]

    def click_key(self, code):
        """A key of the drawing was clicked: type what the layout on show says it is."""
        plain, shifted, third = self.levels(code)
        letter = upper(plain) != plain
        if self.altgr:
            ch = upper(third) if self.shift or self.caps else third
        elif self.caps and letter and not self.shift:
            ch = upper(plain)
        elif self.shift and not (self.caps and letter and upper(plain) == shifted):
            ch = shifted
        else:
            ch = plain
        self.lit, self.shift, self.altgr = code, False, False
        if ch:
            self.put(ch)

    def click_special(self, name):
        self.lit = name
        if name in ("shift", "altgr", "caps"):
            setattr(self, name, not getattr(self, name))
        elif name == "backspace":
            if self.accent:
                self.accent = ""
            else:
                self.text = self.text[:-1]
        elif name == "clear":
            self.text = self.accent = ""
        elif name == "space":
            self.put(" ")

    def typed(self, ch):
        """A real key arrived: the OS has already turned it into a character. Light the key it is on."""
        self.accent = ""
        self.text = (self.text + ch)[-MAX_TEXT:]
        # the keyboard in front of you has the layout in force, unless a terminal is reading it
        lay = self.layout(self.saved["layout"]) if self.fields.get("backend") == "evdev" else self.layout()
        self.lit = "space" if ch == " " else None
        for level in range(3):
            for code in (c for row in ROWS for c in row):
                if self.lit is None and ch == self.shown(self.levels(code, lay)[level]):
                    self.lit = code

    # --- settings ----------------------------------------------------------------------------------------
    def options(self, key):
        return tuple((lay["name"], lay["title"]) for lay in self.layouts) if key == "layout" else CHOICES[key]

    def step(self, key, by):
        names = [n for n, _ in self.options(key)]
        if names:
            at = names.index(self.want[key]) if self.want[key] in names else 0
            self.want[key] = names[(at + by) % len(names)]
            self.note = ""

    def pick(self, key, name):
        self.want[key], self.note = name, ""


def place(kb, cols, rows):
    """Where everything goes, in character cells: [(x, y, w, h, kind, what)] and the first row under the keys."""
    half = max(2, min(5, cols // UNITS))          # cells in half a key
    tall = 3 if rows >= 28 else 2 if rows >= 20 else 1
    left = max(0, (cols - UNITS * half) // 2)
    boxes = []
    for r, row in enumerate(ROWS):
        for i, code in enumerate(row):
            boxes.append((left + (LEFT[r] + 2 * i) * half, 1 + r * tall, 2 * half, tall, "key", code))
    for r, at, wide, high, label, name in SPECIAL:
        boxes.append((left + at * half, 1 + r * tall, wide * half, high * tall, "special", (label, name)))
    y = 2 + 5 * tall
    for i, (key, label) in enumerate(SETTINGS):
        x = left + 14
        boxes.append((left, y + i, 13, 1, "label", (i, label)))
        if key == "layout":
            title = next((t for n, t in kb.options(key) if n == kb.want[key]), kb.want[key])
            boxes += [(x, y, 3, 1, "step", (key, -1, "<")), (x + 4, y, 30, 1, "value", title),
                      (x + 35, y, 3, 1, "step", (key, 1, ">"))]
        else:
            for name, text in kb.options(key):
                boxes.append((x, y + i, len(text) + 2, 1, "option", (key, name, text)))
                x += len(text) + 3
    if kb.changed():
        boxes.append((left + 14, y + 3, 10, 1, "save", "Save"))
        boxes.append((left + 26, y + 3, 10, 1, "undo", "Undo"))
    return boxes, y + 4, left


def hit(boxes, x, y):
    for bx, by, w, h, kind, what in boxes:
        if bx <= x < bx + w and by <= y < by + h:
            return kind, what
    return None, None


def is_lit(kb, kind, what):
    if kind == "key":
        return kb.lit == what
    name = what[1]
    return bool(getattr(kb, name)) if name in ("shift", "altgr", "caps") else kb.lit == name


def caps_of(kb, code):
    """What is printed on a key: (above, below, right). A letter is printed once, as a capital."""
    plain, shifted, third = kb.levels(code)
    if plain and upper(plain) == shifted:
        return "", shifted, MARKS.get(third) or kb.shown(third)
    return tuple(MARKS.get(ch) or kb.shown(ch) for ch in (shifted, plain, third))


def label_for(name, room):
    return name if len(name) <= room else SHORT.get(name, name)[:room]


def under(kb, width):
    """The lines under the settings: what you typed, and what the OS says."""
    room = max(10, width - 12)
    typed = kb.text + kb.shown(kb.accent)
    lines = ["Try it: " + typed[-room:] + "_"]
    if kb.note:
        lines.append(kb.note)
    if kb.fields.get("backend") not in (None, "evdev"):
        lines.append("This is a terminal: it uses its own layout. Yours works on the KOS screen itself.")
    elif kb.saved["layout"] != "us":
        lines.append("Passwords are still typed as on a US keyboard, as at start-up.")
    keeps = [f"{k}: {v}" for k, v in kb.fields.items() if k in ("Ctrl-C", "Ctrl-Q", "Windows key")]
    if keeps:
        lines.append("   ".join(keeps))
    return lines


STATUS = "Up/Down pick   Left/Right change   Enter save   Esc undo"


def draw_text(kb, cols, rows):
    """The page for a text screen. Returns (lines, boxes)."""
    boxes, y, left = place(kb, cols, rows)
    grid = [[" "] * cols for _ in range(max(rows, y + 5))]

    def put(x, row, s):
        for i, ch in enumerate(s):
            if 0 <= x + i < cols:
                grid[row][x + i] = ch
    for bx, by, w, h, kind, what in boxes:
        if kind in ("key", "special"):
            lit = is_lit(kb, kind, what)
            above, below, right = caps_of(kb, what) if kind == "key" else ("", label_for(what[0], w - 2), "")
            for i in range(h):
                put(bx, by + i, "[" + ("#" if lit else " ") * (w - 2) + "]")
            if above and h > 1:
                put(bx + 1, by, above)
            put(bx + 1, by + h - 1, below[:w - 2])
            if right and w > 3:
                put(bx + w - 2, by + h - 1, right)
        elif kind == "label":
            put(bx, by, (">" if what[0] == kb.row else " ") + " " + what[1])
        elif kind == "value":
            put(bx, by, what[:w])
        elif kind == "step":
            put(bx, by, f"[{what[2]}]")
        elif kind == "option":
            put(bx, by, f"({what[2]})" if kb.want[what[0]] == what[1] else f" {what[2]} ")
        else:
            put(bx, by, f"[ {what} ]")
    for i, line in enumerate(under(kb, cols)):
        put(left, y + i, line)
    return ["".join(row).rstrip() for row in grid[:rows]], boxes


INK, DIM, BACK, KEY, SPECIAL_KEY, ON, BLUE = ("#ffffff", "#8fa6bd", "#101820", "#2b3a4a", "#1d2935", "#3fa36b", "#2a6fb0")


def scale_for(width, height):
    return max(1, min(width // (CELL_W * 62), height // (CELL_H * 22)))


def draw_graphical(kb, width, height):
    """The picture. Returns (canvas, boxes, scale); the boxes are in cells of CELL_W x CELL_H times scale."""
    s = scale_for(width, height)
    cw, ch = CELL_W * s, CELL_H * s
    cols, rows = width // cw, height // ch
    boxes, y, left = place(kb, cols, rows)
    c = Canvas().clear(BACK).rect(0, 0, width, ch, "#1f3a5f").text(cw, 2 * s, TITLE, INK, s)

    def text(x, row, t, color):
        c.text(x * cw, row * ch + 2 * s, t, color, s)

    def box(bx, by, w, h, color):
        c.rect(bx * cw + s // 2, by * ch + s // 2, w * cw - max(1, s), h * ch - max(1, s), color)
    for bx, by, w, h, kind, what in boxes:
        if kind in ("key", "special"):
            lit = is_lit(kb, kind, what)
            box(bx, by, w, h, ON if lit else KEY if kind == "key" else SPECIAL_KEY)
            above, below, right = caps_of(kb, what) if kind == "key" else ("", label_for(what[0], w - 1), "")
            if h == 1:
                text(bx + 1, by, below[:w - 1], INK)
                continue
            if above:
                text(bx + 1, by, above, INK if kb.shift else DIM)
            text(bx + 1, by + (h - 1 if above or kind == "key" else (h - 1) // 2), below[:w - 1], INK)
            if right:
                text(bx + w - 2, by + h - 1, right, INK if kb.altgr else "#e0b050")
        elif kind == "label":
            if what[0] == kb.row:
                box(bx, by, w, h, BLUE)
            text(bx + 1, by, what[1], INK)
        elif kind == "value":
            text(bx, by, what[:w], INK)
        elif kind == "option":
            on = kb.want[what[0]] == what[1]
            box(bx, by, w, h, BLUE if on else SPECIAL_KEY)
            text(bx + 1, by, what[2], INK if on else DIM)
        else:
            label = what[2] if kind == "step" else what
            box(bx, by, w, h, ON if kind == "save" else KEY)
            text(bx + (w - len(label)) // 2, by, label, INK)
    for i, line in enumerate(under(kb, cols)):
        if y + i < rows - 1:
            text(left, y + i, line[:cols - left], INK if i == 0 else DIM)
    if y + 5 < rows - 1:
        text(left, rows - 2, STATUS, DIM)
    return c, boxes, s


def save(app, kb):
    if not kb.changed():
        return
    r = app.service("keyboard.change", **kb.want)
    if r.get("ok"):
        kb.saved = {k: r["data"][k] for k in kb.saved}
        kb.want = dict(kb.saved)
        kb.note = "Saved. It works in every app now."
    else:
        kb.note = "Not saved: " + r.get("detail", "refused")


def on_key(app, kb, key):
    if len(key) == 1:
        kb.typed(key)
    elif key == "backspace":
        kb.click_special(key)
    elif key in ("up", "down"):
        kb.row = (kb.row + (1 if key == "down" else -1)) % len(SETTINGS)
    elif key in ("left", "right"):
        kb.step(SETTINGS[kb.row][0], 1 if key == "right" else -1)
    elif key == "enter":
        kb.lit = key
        save(app, kb)
    elif key == "escape":
        kb.want, kb.note = dict(kb.saved), ""
    elif key == "tab":
        kb.lit = key


def on_click(app, kb, kind, what):
    if kind == "key":
        kb.click_key(what)
    elif kind == "special":
        kb.click_special(what[1])
    elif kind == "label":
        kb.row = what[0]
    elif kind == "step":
        kb.row = 0
        kb.step(what[0], what[1])
    elif kind == "option":
        kb.row = [k for k, _ in SETTINGS].index(what[0])
        kb.pick(what[0], what[1])
    elif kind == "save":
        save(app, kb)
    elif kind == "undo":
        kb.want, kb.note = dict(kb.saved), ""


def main():
    app = App()
    kb, boxes, scale = Keyboard(), [], 1
    for ev in app.events():
        cmd = ev["cmd"]
        if cmd == "pointer" or cmd == "scroll":
            continue
        if cmd == "hello":
            r = app.service("keyboard.show")
            if r.get("ok"):
                kb.load(r["data"])
            else:
                kb.note = "The OS did not give the layouts: " + r.get("detail", "refused")
            app.request_status(TOPIC)
        elif cmd == "status" and ev.get("topic") == TOPIC:
            kb.fields = {str(n): str(v) for n, v in ev.get("fields", [])}
        elif cmd == "key":
            on_key(app, kb, ev["key"])
        elif cmd == "button":
            if ev.get("button") != "left" or not ev.get("pressed"):
                continue
            x, y = ev["x"], ev["y"]
            if app.mode == "graphical":
                x, y = x // (CELL_W * scale), y // (CELL_H * scale)
            on_click(app, kb, *hit(boxes, x, y))
        if app.mode == "graphical":
            canvas, boxes, scale = draw_graphical(kb, app.width, app.height)
            app.present(canvas)
        else:
            lines, boxes = draw_text(kb, app.width, app.height)
            app.screen(TITLE, lines, status=STATUS)
