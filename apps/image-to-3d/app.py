"""Image to 3D: a picture in, a solid thing out that can be turned round and saved.

This file is the screen: which picture, the thing found in it, the solid beside it, and the keys. The work is in
``pictures.py`` (open the file), ``outline.py``, ``perspective.py``, ``light.py``, ``parts.py`` (what it is made of), ``solid.py`` and
``mesh.py``.

It asks the OS for two things. ``picture.open`` gives it one picture file's bytes (the OS asks the password and refuses
anything that is not a picture); saving is the OS's guarded file write, which asks the password and scans the file."""

import base64
import time

import mesh
import outline
import solid
from kos.sdk import App, Canvas, look
from pictures import PictureError, open_picture

BG, INK, DIM, KEY, CHOSEN = look.BODY, look.INK, look.DIM, look.BUTTON, look.ACCENT
NET = "#4c4c54"
SHAPES = (None, *solid.KINDS)
SHAPE_NAMES = {None: "auto", solid.ROUND: "round", solid.MIRROR: "mirror", solid.TWIST: "twist (S)", solid.SIDE: "S from the side",
               solid.PLAIN: "one-sided"}
MOST_TEXT = 200_000             # what one guarded write takes
PART_COLORS = ("#5aff8c", "#ff9a3c", "#5ab4ff", "#ff6eb4", "#f0dc50", "#b48cff", "#5ae6e6", "#ffffff")
TOGETHER, APART, ONE = "together", "apart", "one piece"        # ways to show the parts; a number is that part alone
RAMP = " .:-=+*#%@"


def short(text, room):
    return text if len(text) <= room else "..." + text[-max(1, room - 3):]


class Screen:
    def __init__(self, app):
        self.app = app
        self.note, self.path = "", ""
        self.solid = self.mesh = self.picture = None
        self.turn, self.tilt, self.thick, self.kind, self.seed = 30, 15, 4, None, None      # thick: in quarters
        self.view, self.pieces = TOGETHER, {}   # how the parts are shown, and their meshes for each step
        self.drag = None                # where the mouse was when it began to turn the solid
        self.bends, self.hover = True, None     # does the mouse bend space, and where it is over the solid
        self.still = None               # (what it was drawn from, the drawing commands of the picture's half)
        self.typing = None              # ("open" or "save", the text so far)
        self.folder, self.entries, self.at = "", [], 0
        self.buttons = []

    # ---- the picture ------------------------------------------------------------------------------------
    def browse(self, path):
        r = self.app.service("picture.list", path=path)
        if not r.get("ok"):
            self.note = str(r.get("detail", "refused"))
            return
        d = r["data"]
        self.folder, self.at = d["path"], 0
        self.entries = ([{"name": "..", "dir": True}] if d["path"] != "/" else []) + list(d["entries"])
        self.note = "" if any(not e["dir"] for e in self.entries) else "no pictures here"

    def open(self, path):
        parts, at = [], 0
        while True:
            r = self.app.service("picture.open", path=path, at=at)
            if not r.get("ok"):
                self.note = str(r.get("detail", "refused"))
                return
            d = r["data"]
            parts.append(base64.b64decode(d["data"]))
            at = d["end"]
            if at >= d["size"]:
                break
        self.say("Opening the picture ...")
        try:
            self.picture = open_picture(b"".join(parts), solid.GRID)
        except PictureError as e:
            self.note = str(e)
            return
        self.path, self.seed, self.kind, self.thick, self.turn, self.tilt = d["path"], None, None, 4, 30, 15
        self.make(True)

    def make(self, show=False):
        """Work the solid out; ``show`` draws the steps on the way: the window, then the rubber band."""
        self.say("Working it out ...")
        try:
            if show and self.app.mode == "graphical":
                self.steps(outline.find(self.picture, self.seed))
            self.solid = solid.build(self.picture, self.seed, self.kind)
        except ValueError as e:
            self.solid = self.mesh = None
            self.note = str(e)
            return
        self.view, self.pieces = TOGETHER, {}
        self.mesh = self.shape()
        self.note = self.about()

    def shape(self, step=1):
        """The mesh of what is shown now: the parts together, pulled apart, one of them, or the thing as one piece."""
        s = self.solid
        if not s.parts or self.view == ONE:
            return mesh.make(s, step)
        if step not in self.pieces:
            self.pieces[step] = [mesh.make(p, step) for p in s.parts]
        if self.view in (TOGETHER, APART):
            return mesh.join(self.pieces[step], 0.6 if self.view == APART else 0.0)
        return self.pieces[step][self.view]

    def next_view(self):
        """The next way to show the parts, and what the note says about it."""
        ways = [TOGETHER, APART, *range(len(self.solid.parts)), ONE]
        self.view = v = ways[(ways.index(self.view) + 1) % len(ways)]
        self.mesh = self.shape()
        if v == TOGETHER:
            self.note = self.about()
        elif v == APART:
            self.note = f"The {len(self.solid.parts)} parts pulled apart. Save keeps each as an object of its own."
        elif v == ONE:
            self.note = "Taken as one piece, not as parts."
        else:
            one = self.solid.parts[v]
            kind = "a cylinder" if one.cylinder else {solid.ROUND: "the same all the way round", solid.MIRROR: "mirrored",
                                                      solid.TWIST: "twisted"}.get(one.symmetry.kind, "not symmetrical")
            self.note = f"Part {v + 1} of {len(self.solid.parts)}: {kind}. Save keeps this part alone."

    def about(self):
        s = self.solid
        kind = "a cylinder, the same all the way round" if s.cylinder else \
            "a box, from the corner where three lines meet" if s.corner else \
            {solid.ROUND: "the same all the way round", solid.MIRROR: "mirrored", solid.TWIST: "twisted, like an S",
             solid.SIDE: "an S seen from the side, the hidden half made from the other",
             solid.PLAIN: "not symmetrical"}[s.symmetry.kind]
        x, y, _ = s.light.way
        side = " ".join(w for w in (("top" if y < 0 else "bottom") if abs(y) > 0.3 else "",
                                    ("left" if x < 0 else "right") if abs(x) > 0.3 else "") if w) or "the front"
        kind += ", with the label in front of it taken off" if s.label else ""
        if s.parts:
            kind = f"{len(s.parts)} parts, together {kind}"
        return f"Shape: {kind}. Light from {side}. {len(s.own_directions)} perspective points."

    def save(self, path):
        for step in (1, 2, 3, 4, 6):
            text = mesh.obj(self.thicker(self.shape(step)))
            if len(text) <= MOST_TEXT:
                break
        else:
            self.note = "too big to save"
            return
        self.note = "asking the OS to save ..." + (f" (every {step} cells)" if step > 1 else "")
        self.app.request_write(path, text)

    def thicker(self, m):
        return m if self.thick == 4 else mesh.thicken(m, self.thick / 4)

    # ---- drawing ----------------------------------------------------------------------------------------
    def say(self, text):
        if self.app.mode != "graphical":
            self.app.screen("Image to 3D", ["", "  " + text])
            return
        c = Canvas().clear(BG)
        self.top(c, text)
        self.app.present(c)

    def top(self, c, text=""):
        c.window(self.app.width, "Image to 3D", text)

    def layout(self):
        """(picture's x, y, size), (solid's x, y, size): beside each other, or one above the other on a narrow screen."""
        w, h = self.app.width, self.app.height - 48
        if w >= h:
            small = min(w * 2 // 5, h) - 12
            big = min(w - small - 24, h) - 4
            return (8, 22, small), (small + 16, 20, big)
        small = h * 2 // 5 - 12
        return (8, 22, small), (8, small + 30, min(w - 16, h - small - 16))

    def cells(self, c, grid, x, y, size, room, blank=None):
        """Draw rows of colours (None: nothing there) as boxes, in at most ``room`` drawing commands."""
        high, wide = len(grid), len(grid[0])
        for keep in (16, 24, 32, 48, 64, 96):       # fewer shades until it fits
            open_runs, boxes = {}, []
            for j, row in enumerate(grid):
                runs, i = {}, 0
                while i < wide:
                    v = row[i]
                    if v is None:
                        i += 1
                        continue
                    v = (int(v[0]) // keep, int(v[1]) // keep, int(v[2]) // keep)
                    k = i + 1
                    while k < wide and row[k] is not None and (int(row[k][0]) // keep, int(row[k][1]) // keep, int(row[k][2]) // keep) == v:
                        k += 1
                    runs[(i, k, v)] = open_runs.get((i, k, v), j)
                    i = k
                boxes += [(key, top, j) for key, top in open_runs.items() if key not in runs]
                open_runs = runs
            boxes += [(key, top, high) for key, top in open_runs.items()]
            if len(boxes) <= room:
                break
        for (a, b, v), top, end in boxes[:room]:
            x0, x1, y0, y1 = x + a * size // wide, x + b * size // wide, y + top * size // wide, y + end * size // wide
            r, g, b = (min(255, n * keep + keep // 2) for n in v)
            c.rect(x0, y0, x1 - x0, y1 - y0, f"#{r:02x}{g:02x}{b:02x}")

    def shown(self, side):
        """How big the picture is on the screen when it must fit in ``side``: (width, height)."""
        p = self.picture
        big = max(p.width, p.height)
        return side * p.width // big, side * p.height // big

    def draw_picture(self, c, x, y, side, room, mask=None, band=None, box=None):
        p = self.picture
        w = p.width
        grid = [[p.rgb[j * w + i] if mask is None or mask[j * w + i] else tuple(v * 0.35 for v in p.rgb[j * w + i])
                 for i in range(w)] for j in range(p.height)]
        size = self.shown(side)[0]
        self.cells(c, grid, x, y, size, room)
        if band is not None:
            self.edge(c, band, x, y, size, "#ffc83c")
        if box:
            a, b, d, e = (box[0], box[1], box[2] + 1, box[3] + 1)
            for x0, y0, x1, y1 in ((a, b, d, b), (d, b, d, e), (d, e, a, e), (a, e, a, b)):
                c.line(x + x0 * size // w, y + y0 * size // w, x + x1 * size // w, y + y1 * size // w, "#78b4ff")

    def edge(self, c, mask, x, y, size, color):
        """The line round a mask, one piece for each straight stretch."""
        w, h = self.picture.width, self.picture.height

        def on(i, j):
            return 0 <= i < w and 0 <= j < h and mask[j * w + i]
        for j in range(h + 1):
            i = 0
            while i < w:
                k = i
                while k < w and bool(on(k, j)) != bool(on(k, j - 1)) and bool(on(k, j)) == bool(on(i, j)):
                    k += 1
                if k > i:
                    c.line(x + i * size // w, y + j * size // w, x + k * size // w, y + j * size // w, color)
                i = max(k, i + 1)
        for i in range(w + 1):
            j = 0
            while j < h:
                k = j
                while k < h and bool(on(i, k)) != bool(on(i - 1, k)) and bool(on(i, k)) == bool(on(i, j)):
                    k += 1
                if k > j:
                    c.line(x + i * size // w, y + j * size // w, x + i * size // w, y + k * size // w, color)
                j = max(k, j + 1)

    def steps(self, o):
        """Show how the outline is found: a window grows out of a point, then the rubber band closes, the large
        changes first and then the small ones."""
        (x, y, side), _ = self.layout()

        def frame(text, **more):
            c = Canvas().clear(BG)
            self.top(c, text)
            self.draw_picture(c, x, y, side, 1800, **more)
            self.app.present(c)
            time.sleep(0.12)
        for box in o.windows:
            frame("A window grows from a point", box=box)
        for band in o.bands:
            frame("The rubber band closes", band=band, box=o.box)

    def draw(self):
        app = self.app
        if app.mode != "graphical":
            return self.draw_text()
        c = Canvas().clear(BG)
        self.top(c, self.path)
        self.buttons = []
        if self.typing:
            what, text = self.typing
            c.text(8, 30, "Which picture? Type its path, then Enter." if what == "open" else "Save as (an .obj file):", INK)
            c.text(8, 46, "> " + short(text, app.width // 6 - 5) + "_", INK)
        elif not self.picture:
            self.draw_list(c)
        else:
            (x, y, side), (sx, sy, big) = self.layout()
            s = self.solid
            before, half = (self.picture, s, x, y, side, self.view), len(c.ops)
            if self.still and all(a is b or a == b for a, b in zip(self.still[0], before)):
                c.ops += self.still[1]              # only the solid changes while the mouse moves
            else:
                self.draw_picture(c, x, y, side, 1300, s.mask if s else None)
                if s:
                    size = self.shown(side)[0]
                    if s.parts and self.view != ONE:
                        # the biggest last: its line stays whole where the parts overlap
                        for i, one in reversed(list(enumerate(s.parts))):
                            if self.view in (TOGETHER, APART, i):
                                self.edge(c, one.mask, x, y, size, PART_COLORS[i % len(PART_COLORS)])
                    else:
                        self.edge(c, s.mask, x, y, size, PART_COLORS[0])
                    self.draw_lamp(c, x, y, size)
                self.still = before, c.ops[half:]
            if s:
                n = min(64 if self.drag else 80 if self.hover else 112, big)
                bend = self.bend(n / big, sx, sy, n) if self.hover and self.bends else None
                self.draw_space(c, sx, sy, big, n, bend)
                got = mesh.draw(self.thicker(self.mesh), self.turn, self.tilt, n, n, bend=bend)
                self.cells(c, [got[i:i + n] for i in range(0, n * n, n)], sx, sy, big, 5000 - len(c.ops) - 60)
        self.draw_keys(c)
        app.present(c)

    def bend(self, scale, x, y, n):
        """The bend at the mouse, in the places of a view of ``n`` by ``n``: at the solid's near side."""
        return mesh.Bend((self.hover[0] - x) * scale, (self.hover[1] - y) * scale, 0.2 * n, 0.42 * n)

    def draw_space(self, c, x, y, big, n, bend):
        """Empty space, as a net of lines behind the solid. The mouse bends it like everything else."""
        lines, parts = 12, 36
        for across in (False, True):
            for i in range(lines + 1):
                flat = [(i * (n - 1) / lines, k * (n - 1) / parts) for k in range(parts + 1)]
                flat = [(*(p if across else p[::-1]), -0.3 * n) for p in flat]
                bent = [bend(*p) for p in flat] if bend else flat
                moved = [p != q for p, q in zip(flat, bent)]
                # a straight stretch is one line; a bent one is many short ones
                turns = [q for k, q in enumerate(bent) if k in (0, parts) or any(moved[k - 1:k + 2])]
                spots = [(x + max(0, min(big - 1, int(u * big / n))), y + max(0, min(big - 1, int(v * big / n)))) for u, v, _ in turns]
                for one, two in zip(spots, spots[1:]):
                    if one != two:
                        c.line(*one, *two, NET)

    def draw_lamp(self, c, x, y, size):
        """A line from the thing towards the light, as far as the light is to the side."""
        s, w = self.solid, self.picture.width
        lx, ly, _ = s.light.way
        cells = [p for p in range(w * self.picture.height) if s.mask[p]]
        mx, my = sum(p % w for p in cells) / len(cells), sum(p // w for p in cells) / len(cells)
        k = 0.45 * w
        x0, y0, x1, y1 = (int(v * size / w) for v in (mx, my, mx + lx * k, my + ly * k))
        x1, y1 = max(3, min(size - 4, x1)), max(3, min(self.shown(size)[1] - 4, y1))
        c.line(x + x0, y + y0, x + x1, y + y1, "#ffe066").rect(x + x1 - 2, y + y1 - 2, 5, 5, "#ffe066")

    def keys(self):
        if self.typing:
            return [("enter", "OK"), ("escape", "Back")]
        if not self.picture:
            return [("enter", "Open" if self.entries else "Look for pictures"), ("o", "Type a path")]
        return [("o", "Open"), ("left", "<"), ("right", ">"), ("up", "^"), ("down", "v"), ("-", "Thin"), ("+", "Thick"),
                ("b", "Shape: " + SHAPE_NAMES[self.kind]),
                *([("p", "Parts: " + (self.view if isinstance(self.view, str) else str(self.view + 1)))] if self.solid and self.solid.parts else []),
                *([("m", "Bend: " + ("on" if self.bends else "off"))] if self.app.mode == "graphical" else []), ("s", "Save")]

    def draw_keys(self, c):
        h, x = self.app.height, 6
        c.text(6, h - 30, self.note[:self.app.width // 6 - 2], DIM)
        for key, label in self.keys():
            wide = len(label) * 6 + 8
            look.box(c, x, h - 15, wide, 13, 4, CHOSEN if key in ("s", "enter") else KEY, BG)
            c.text(x + 4, h - 12, label, "#ffffff")
            self.buttons.append((x, h - 15, wide, 13, key))
            x += wide + 4

    def rows(self):
        return max(3, (self.app.height - 72) // 12) if self.app.mode == "graphical" else max(3, self.app.height - 6)

    def draw_list(self, c):
        c.text(8, 22, short(self.folder or "Choose a picture", self.app.width // 6 - 3), DIM)
        first = max(0, self.at - self.rows() + 1)
        for i, e in enumerate(self.entries[first:first + self.rows()]):
            y = 36 + 12 * i
            if first + i == self.at:
                look.box(c, 4, y - 3, self.app.width - 8, 13, 4, CHOSEN, BG)
            c.text(8, y, (e["name"] + ("/" if e["dir"] else ""))[:self.app.width // 6 - 3], INK if not e["dir"] or first + i == self.at else DIM)

    def draw_text(self):
        w, h = self.app.width, self.app.height
        if self.typing:
            what, text = self.typing
            lines = ["", "  Which picture? Type its path, then Enter." if what == "open" else "  Save as (an .obj file):", "",
                     "  > " + short(text, w - 8) + "_"]
        elif not self.picture:
            first = max(0, self.at - self.rows() + 1)
            lines = ["  " + (self.folder or "Choose a picture")]
            lines += [("> " if first + i == self.at else "  ") + e["name"] + ("/" if e["dir"] else "")
                      for i, e in enumerate(self.entries[first:first + self.rows()])]
        elif self.solid:
            high = max(8, h - 5)
            wide = max(16, w - 2)
            n = min(2 * high, wide)
            got = mesh.draw(self.thicker(self.mesh), self.turn, self.tilt, n, n)
            lines = []
            for j in range(0, n - 1, 2):            # a character is twice as high as it is wide
                row = []
                for i in range(n):
                    a = got[j * n + i] or got[(j + 1) * n + i]
                    row.append(RAMP[1 + min(8, sum(a) * 9 // 766)] if a else " ")
                lines.append(" " + "".join(row).rstrip())
        else:
            lines = [""]
        keys = "  ".join(f"{k}: {label}" if label not in "<>^v" else k for k, label in self.keys())
        self.app.screen("Image to 3D" + (f" - {self.path}" if self.path else ""), [*lines, "", " " + self.note], keys)

    # ---- keys and mouse ---------------------------------------------------------------------------------
    def key(self, k):
        if self.typing:
            what, text = self.typing
            if k == "escape":
                self.typing = None
            elif k == "enter":
                self.typing = None
                if text.strip():
                    (self.open if what == "open" else self.save)(text.strip())
            elif k == "backspace":
                self.typing = (what, text[:-1])
            elif len(k) == 1 and len(text) < 1000:
                self.typing = (what, text + k)
            else:
                return False
        elif k == "o":
            self.typing = ("open", self.folder.rstrip("/") + "/" if self.folder else "~/")
        elif not self.picture:
            if k in ("up", "down"):
                self.at = max(0, min(len(self.entries) - 1, self.at + (1 if k == "down" else -1)))
            elif k == "enter" and not self.entries:
                self.browse("~")
            elif k == "enter":
                e = self.entries[self.at]
                if e["name"] == "..":
                    self.browse(self.folder.rstrip("/").rsplit("/", 1)[0] or "/")
                else:
                    (self.browse if e["dir"] else self.open)(self.folder.rstrip("/") + "/" + e["name"])
            else:
                return False
        elif k == "escape":
            self.picture = self.solid = self.mesh = None
            self.note = self.path = ""
        elif not self.solid:
            return False
        elif k in ("left", "right"):
            self.turn = (self.turn + (15 if k == "right" else -15)) % 360
        elif k in ("up", "down"):
            self.tilt = max(-90, min(90, self.tilt + (15 if k == "up" else -15)))
        elif k in ("+", "=", "-", "_"):
            self.thick = max(1, min(12, self.thick + (1 if k in "+=" else -1)))
            self.note = f"Thickness: {self.thick * 25} percent"
        elif k == "m":
            self.bends = not self.bends
        elif k == "p" and self.solid.parts:
            self.next_view()
        elif k == "b":
            self.kind = SHAPES[(SHAPES.index(self.kind) + 1) % len(SHAPES)]
            self.make()
        elif k == "s":
            self.typing = ("save", self.path.rsplit(".", 1)[0] + ".obj")
        else:
            return False
        return True

    def over(self, x, y):
        """The mouse moved with no button down. True when there is something new to draw."""
        was, self.hover = self.hover, None
        if self.solid and self.picture and not self.typing and self.bends:
            _, (sx, sy, big) = self.layout()
            if sx <= x < sx + big and sy <= y < sy + big:
                self.hover = (x, y)
        return self.hover != was

    def mouse(self, ev):
        x, y, cmd = ev["x"], ev["y"], ev["cmd"]
        if cmd == "pointer":
            if not self.drag:
                return self.over(x, y)
            dx, dy = x - self.drag[0], y - self.drag[1]
            if abs(dx) + abs(dy) < 4:
                return False
            self.turn, self.tilt = (self.turn + dx) % 360, max(-90, min(90, self.tilt + dy))
            self.drag = (x, y)
            return True
        if cmd == "scroll":
            return self.key("down" if ev["dy"] < 0 else "up") if not self.picture else self.key("+" if ev["dy"] > 0 else "-")
        if ev.get("button") != "left":
            return False
        if not ev["pressed"]:
            was, self.drag = self.drag, None
            return bool(was)
        for bx, by, bw, bh, key in self.buttons:
            if bx <= x < bx + bw and by <= y < by + bh:
                return self.key(key)
        if self.typing:
            return False
        if not self.picture:
            row = (y - 34) // 12 + max(0, self.at - self.rows() + 1)
            if y >= 34 and 0 <= row < len(self.entries):
                again, self.at = row == self.at, row
                return self.key("enter") if again else True
            return False
        (px, py, side), (sx, sy, big) = self.layout()
        w, h = self.shown(side)
        if px <= x < px + w and py <= y < py + h:   # a click on the picture: take the thing that is there
            cell = (y - py) * self.picture.width // w * self.picture.width + (x - px) * self.picture.width // w
            self.seed = min(cell, self.picture.width * self.picture.height - 1)
            self.make(True)
            return True
        if self.solid and sx <= x < sx + big and sy <= y < sy + big:
            self.drag = (x, y)
        return False


def main():
    app = App()
    s = Screen(app)
    late = False
    for ev in app.events():
        cmd = ev.get("cmd")
        if cmd == "hello":
            s.note = "Look for a picture in your folders, or type its path"
        elif cmd == "key":
            if not s.key(ev["key"]) and not late:
                continue
        elif cmd in ("pointer", "button", "scroll") and app.mode == "graphical":
            late = s.mouse(ev) or late
            if not late or cmd == "pointer" and app.more():
                continue                            # a newer place of the mouse is already here: draw that one
        elif cmd == "result" and ev.get("action") == "write":
            s.note = ("saved: " if ev.get("ok") else "not saved: ") + str(ev.get("detail", ""))
        elif not late:
            continue
        late = False
        s.draw()
