"""Every window in 3D: what an app draws flat is shown standing up, and it arrives by growing out of a point.

An app draws rectangles, lines and text; most rectangles are the parts of its window: a bar, a panel, a button. This
module looks at the drawing commands of one frame, finds those parts, and adds what makes them solid:

* **Parts.** The boxes the window is made of. A rounded box is many thin rectangles of one colour; they are one part.
* **Sides.** The mouse is the vanishing point: a part's foot lies towards it, more the further the part is off to the
  side, so a part shows the side that faces the mouse. **The face itself never moves**: it stays exactly where the app drew it and only its foot
  reaches back, so what you click is always what the app thinks is there.
* **Bend.** The mouse bends the space around it: the foot of every part near it is drawn towards it, and the
  sides curve on their way there. Big panels stay as they are, and the face stays where it is here as well.
* **Shadow.** Each part throws a shadow with a soft rim away from the light, in darker shades of what it stands on.
* **Arriving.** When an app opens, its parts grow out of points, the large ones first and then the small ones, a
  little too far, and close on their real size like a rubber band. Then the whole page is there.

Sides and shadows are put right behind the part they stand on, before anything else on it is drawn. So they can never
cover a word, a button or another part, and the password box is not touched at all: it is drawn later, by the OS.

A picture drawn as boxes is not a stack of windows: boxes that lie edge to edge with others are left flat. The owner
switches both halves in the Load Effect app; until that is opened once, both are on. This is the graphical surface
with those two things added (``kos/display.py`` has the drawing and knows nothing of this). Whole numbers only.
"""

from __future__ import annotations

from collections import Counter
from typing import Optional

from .display import GraphicalSurface
from .paths import Paths
from .reveal import SETTING_KEY, SETTING_SPACE, parse_setting, shade

MAX_PARTS = 48                  # the biggest are lifted, the rest stay flat
MAX_UNDER = 300                 # how many rectangles are looked at to find what a part stands on
ICON = 52                       # what is drawn on a part no bigger than this is its picture and stays on it
SMALL_W, SMALL_H = 16, 9        # anything smaller is a detail of the page, not a part of the window
MAX_ADDED = 6000                # drawing commands for sides and shadows in one frame
STEPS = (1, 3, 5, 7, 9, 8)      # sizes on arrival, in eighths: a little too far, then back
BEND_REACH = 3                  # the mouse bends space this far around it, in fifths of the screen's height
SHADOW = ((1, 76), (0, 55))    # (pixels wider all round, how bright of what lies under it, in percent)
MAX_KEPT = 20_000               # drawing commands kept to draw the page again when the mouse has moved
DEFAULTS = {"on": True, "three_d": True, "light": (-1, -1), "ms": 16}


def settings(paths: Paths) -> dict:
    """What the owner chose in the Load Effect app; on when it was never used, off when it cannot be read."""
    from .vault import Vault, VaultError
    try:
        saved = Vault(paths, directory=paths.state.joinpath("spaces", SETTING_SPACE)).get(SETTING_KEY)
    except (VaultError, OSError):
        return parse_setting(None)
    return dict(DEFAULTS) if saved is None else parse_setting(saved)


class Part:
    """One piece of the window. ``ops``: the rectangles it is made of (rounded corners are many thin ones), numbered
    ``first`` to ``last`` among the frame's commands. ``under``: the command it stands on; ``ground``: that one's colour."""
    __slots__ = ("first", "last", "ops", "x0", "y0", "x1", "y1", "color", "under", "ground")

    def __init__(self, at: int, op: list):
        self.first = self.last = at
        self.ops, self.color = [op], op[5]
        self.x0, self.y0, self.x1, self.y1 = op[1], op[2], op[1] + op[3], op[2] + op[4]
        self.under, self.ground = -1, "#000000"

    @property
    def area(self) -> int:
        return (self.x1 - self.x0) * (self.y1 - self.y0)

    def takes(self, op: list) -> bool:
        """Is this next rectangle, of the same colour, more of the same shape? The strips of a rounded box lie
        against it or within it, never beside it."""
        x0, y0, x1, y1 = op[1], op[2], op[1] + op[3], op[2] + op[4]
        return op[5] == self.color and y0 <= self.y1 + 6 and y1 >= self.y0 - 6 \
            and abs(x0 + x1 - self.x0 - self.x1) <= 2 and op[3] * 2 >= self.x1 - self.x0

    def add(self, at: int, op: list) -> None:
        self.last = at
        self.ops.append(op)
        self.x0, self.y0 = min(self.x0, op[1]), min(self.y0, op[2])
        self.x1, self.y1 = max(self.x1, op[1] + op[3]), max(self.y1, op[2] + op[4])


def _shared(a: Part, b: Part) -> int:
    """On how many sides ``a`` ends where ``b`` does, give or take the width of a rim."""
    return (abs(a.x0 - b.x0) < 4) + (abs(a.y0 - b.y0) < 4) + (abs(a.x1 - b.x1) < 4) + (abs(a.y1 - b.y1) < 4)


def _within(a: Part, b: Part, slack: int = 0) -> bool:
    return b.x0 <= a.x0 + slack and b.y0 <= a.y0 + slack and a.x1 <= b.x1 + slack and a.y1 <= b.y1 + slack


def parts(ops: list, width: int, height: int) -> list:
    """The window's parts in one frame, biggest first."""
    shapes: list = []
    base, cleared, boxes, open_part = "#000000", -1, 0, None
    begins, ends, tops, feet = Counter(), Counter(), Counter(), Counter()
    for i, op in enumerate(ops):
        if op[0] == "clear":
            shapes, base, cleared, boxes, open_part = [], op[1], i, 0, None     # what was there before is gone
            for c in (begins, ends, tops, feet):
                c.clear()
        elif op[0] == "rect" and op[3] > 0 and op[4] > 0:
            boxes += 1
            if open_part is not None and open_part.last == i - 1 and open_part.takes(op):
                open_part.add(i, op)
                continue
            open_part = Part(i, op)
            shapes.append(open_part)
    if cleared < 0:
        return []                                   # only a change to the page: what it stands on is not known
    for p in shapes:                                # by corner: a tile of a picture has others that begin where it ends
        begins[(p.x0, p.y0)] += 1
        ends[(p.x1, p.y0)] += 1
        tops[(p.x0, p.y0)] += 1
        feet[(p.x0, p.y1)] += 1
    tiles = {(p.x0, p.y0, p.x1 - p.x0, p.y1 - p.y0) for p in shapes}
    whole, crowded = width * height, boxes > 2500   # a page has hundreds of boxes, a picture thousands
    large = sorted((p for p in shapes if p.x1 - p.x0 >= SMALL_W and p.y1 - p.y0 >= SMALL_H), key=lambda p: -p.area)
    found: list = []
    for p in large[:MAX_UNDER]:
        if p.area * 10 >= whole * 9:
            continue                                # the page's own background
        near = (begins[(p.x1, p.y0)] > 0) + (ends[(p.x0, p.y0)] > 0) + (tops[(p.x0, p.y1)] > 0) + (feet[(p.x0, p.y0)] > 0)
        if (p.x0 <= 0 and p.x1 >= width and tops[(p.x0, p.y1)] and feet[(p.x0, p.y0)]
                or p.y0 <= 0 and p.y1 >= height and begins[(p.x1, p.y0)] and ends[(p.x0, p.y0)]):
            continue                                # a stripe right across, between two others: a background that fades
        w, h = p.x1 - p.x0, p.y1 - p.y0             # the corner of a grid has only two neighbours, of its own size
        beside = (p.x0 - w, p.y0, w, h) in tiles or (p.x1, p.y0, w, h) in tiles
        if near >= (1 if crowded else 3) or beside and ((p.x0, p.y0 - h, w, h) in tiles or (p.x0, p.y1, w, h) in tiles):
            continue
        # a rim, a gloss or the shadow the app drew itself belongs to another part and does not stand up on its own
        if any(q.first < p.first and _shared(p, q) >= 3 and _within(p, q, 3) or
               q.first > p.first and _shared(p, q) >= 2 and p.area < 2 * q.area and _overlap(p, q) * 10 >= p.area * 7 for q in found):
            continue
        if any(q.first < p.first and q.x1 - q.x0 <= ICON and q.y1 - q.y0 <= ICON and _within(p, q) for q in found):
            continue
        found.append(p)
        if len(found) >= MAX_PARTS:
            break
    reach = lift_for(width, height)
    # the biggest of all, thin stripes too: a background that fades is made of them
    grounds = shapes if len(shapes) <= MAX_UNDER else sorted(shapes, key=lambda p: -p.area)[:MAX_UNDER]
    for p in found:
        p.under, p.ground = cleared, base
        for q in grounds:
            if not p.under < q.last < p.first:
                continue
            # it lies under the part: around it, or right across behind it, like the stripes of a background
            across = q.x0 <= p.x0 and q.x1 >= p.x1 and q.y0 < p.y1 + reach and q.y1 > p.y0 - reach
            down = q.y0 <= p.y0 and q.y1 >= p.y1 and q.x0 < p.x1 + reach and q.x1 > p.x0 - reach
            # a part of the same size beside it, like the next icon in a row, is not under it
            if not _overlap(p, q):
                across = across and q.x1 - q.x0 >= 2 * (p.x1 - p.x0)
                down = down and q.y1 - q.y0 >= 2 * (p.y1 - p.y0)
            if across or down:
                p.under, p.ground = q.last, q.color
    return [p for p in found if p.color != p.ground]


def _overlap(a: Part, b: Part) -> int:
    return max(0, min(a.x1, b.x1) - max(a.x0, b.x0)) * max(0, min(a.y1, b.y1) - max(a.y0, b.y0))


def _tone(color: str, percent: int) -> str:
    return "#%06x" % shade(int(color[1:], 16), percent)


def _moved(p: Part, dx: int, dy: int, color: str) -> list:
    return [["rect", op[1] + dx, op[2] + dy, op[3], op[4], color] for op in p.ops]


def _toward(middle: int, eye: int, lift: int, size: int) -> int:
    """How far a part's foot lies from its face, towards the vanishing point; the further to the side, the more."""
    d = (eye * 2 - middle) * lift
    return (d + size) // (2 * size) if d >= 0 else -((size - d) // (2 * size))


def pull(p: Part, mouse: Optional[tuple], width: int, height: int) -> tuple:
    """How far the bent space moves this part's foot, towards the mouse. Nothing right at the mouse and nothing at the
    rim of the bend, so no part jumps when the mouse comes near."""
    if mouse is None or p.area * 3 > width * height:
        return 0, 0
    reach = min(width, height) * BEND_REACH // 5
    dx, dy = mouse[0] * 2 - p.x0 - p.x1, mouse[1] * 2 - p.y0 - p.y1             # twice, to stay whole
    far = 4 * reach * reach - dx * dx - dy * dy
    if far <= 0:
        return 0, 0
    size = 4 * 16 * reach ** 4                      # half the way at most, before it falls off
    return tuple((v * far * far * 2 + size) // (2 * size) if v >= 0 else -((-v * far * far * 2 + size) // (2 * size)) for v in (dx, dy))


def _shade_under(p: Part, dx: int, dy: int) -> list:
    """The part's shadow with a soft rim: a wide pale one, then a smaller and darker one on it."""
    out = []
    for wider, percent in SHADOW:
        tone = _tone(p.ground, percent)
        out += [["rect", op[1] + dx - wider, op[2] + dy - wider, op[3] + 2 * wider, op[4] + 2 * wider, tone] for op in p.ops]
    return out


def solid(p: Part, eye: tuple, light: tuple, lift: int, width: int, height: int, mouse: Optional[tuple] = None) -> list:
    """The shadow and the sides of one part, to be drawn on what it stands on: the part's own shape once for every
    pixel between its foot and its face, the foot first. Near the ``mouse`` space is bent: the foot is drawn
    towards it and the sides curve."""
    away = lift * 2 // 3
    out = _shade_under(p, away * ((light[0] < 0) - (light[0] > 0)), away * ((light[1] < 0) - (light[1] > 0)))
    dx, dy = _toward(p.x0 + p.x1, eye[0], lift, width), _toward(p.y0 + p.y1, eye[1], lift, height)
    mx, my = pull(p, mouse, width, height)
    dx, dy, curved = dx + mx, dy + my, bool(mx or my)
    side = _tone(p.color, 125 if dx * light[0] + dy * light[1] > 0 else 60)     # towards the light it is lighter
    n = max(abs(dx), abs(dy))
    for k in range(n, 0, -2 if n > 14 else -1):     # a part is far wider than two pixels: no gap shows
        # rounded to the nearest whole pixel, the same way on both sides of zero
        x, y = (2 * abs(dx) * k + n) // (2 * n), (2 * abs(dy) * k + n) // (2 * n)
        if curved:
            x, y = (2 * abs(dx) * k * k + n * n) // (2 * n * n), (2 * abs(dy) * k * k + n * n) // (2 * n * n)
        out += _moved(p, x if dx > 0 else -x, y if dy > 0 else -y, side)
    return out


def lift_for(width: int, height: int) -> int:
    return max(2, min(width, height) // 40)


def stand(ops: list, eye: tuple, light: tuple, width: int, height: int, mouse: Optional[tuple] = None) -> list:
    """The same frame with every part standing up. The app's own commands are all there, unchanged and in order."""
    lift, behind, added = lift_for(width, height), {}, 0
    for p in parts(ops, width, height):
        more = solid(p, eye, light, lift, width, height, mouse)
        added += len(more)
        if added > MAX_ADDED:
            break
        behind.setdefault(p.under, []).append((p.first, more))
    if not behind:
        return ops
    out = []
    for i, op in enumerate(ops):
        out.append(op)
        for _, more in sorted(behind.get(i, ()), key=lambda b: b[0]):
            out += more
    return out


def arrive(ops: list, width: int, height: int) -> list:
    """The frames before the page itself: every part growing out of the point in its middle. The large ones start
    first; each smaller half starts one frame later."""
    found = parts(ops, width, height)
    if not found:
        return []
    base = next((op for op in reversed(ops) if op[0] == "clear"), ["clear", "#000000"])
    late = [min(2, i * 3 // len(found)) for i in range(len(found))]
    order = sorted(range(len(found)), key=lambda i: found[i].first)
    out = []
    for step in range(len(STEPS) + max(late)):
        frame = [base]
        for i in order:
            k = step - late[i]
            if k < 0:
                continue
            p, size = found[i], STEPS[min(k, len(STEPS) - 1)]
            mx, my, w, h = p.x0 + p.x1, p.y0 + p.y1, (p.x1 - p.x0) * size, (p.y1 - p.y0) * size
            # twice the middle, sixteenths of the size: halves stay whole numbers this way
            x0, y0, x1, y1 = (8 * mx - w) // 16, (8 * my - h) // 16, (8 * mx + w) // 16, (8 * my + h) // 16
            if x0 < x1 and y0 < y1:
                frame.append(["rect", x0, y0, x1 - x0, y1 - y0, p.color])
        out.append(frame)
    return out


class StandingSurface(GraphicalSurface):
    """The graphical surface, with every page arriving and standing up as the owner chose."""

    def __init__(self, backend, status_in_frame: bool = False, *, look: Optional[dict] = None, **kw):
        super().__init__(backend, status_in_frame, **kw)
        self.look = dict(DEFAULTS if look is None else look)
        self.coming: list = []              # frames of the arrival still to be shown, the page itself last
        self.arrived = not self.look["on"]
        self.page: list = []                # what the app has drawn since it last cleared the screen
        self.eye = (self.width // 2, self.height // 2)
        self.mouse: Optional[tuple] = None  # where space is bent; None until the mouse is there

    def present(self, msg: dict) -> None:
        ops = msg["ops"]
        clears = any(op[0] == "clear" for op in ops)
        self._finish()
        self.page = list(ops) if clears else self.page + ops
        if len(self.page) > MAX_KEPT:
            self.page = []                  # too long to draw again: it stays as it is until the next clear
        if not self.arrived and clears:
            self.arrived = True
            self.coming = arrive(ops, self.width, self.height)
            if self.coming:
                self.coming.append(self._standing(ops))
                self.has_content = True
                return
        super().present({**msg, "ops": self._standing(ops) if clears else ops})

    def _standing(self, ops: list) -> list:
        return stand(ops, self.eye, self.look["light"], self.width, self.height, self.mouse) if self.look["three_d"] else ops

    def _finish(self) -> None:
        """Skip what is left of the arrival: the page itself is next."""
        if self.coming:
            last, self.coming = self.coming[-1], []
            super().present({"cmd": "frame", "ops": last})

    def set_modal(self, modal) -> None:
        if modal is not None:
            self._finish()                  # nothing moves behind a password box
        super().set_modal(modal)

    def set_pointer(self, x: int, y: int) -> None:
        super().set_pointer(x, y)
        # the mouse is the vanishing point, in sixths of the screen: a whole page is not drawn for every pixel
        eye = tuple((v * 6 // n * 2 + 1) * n // 12 for v, n in zip(self.pointer, (self.width, self.height)))
        step = max(1, self.width // 32)     # the bend follows more closely, still not pixel by pixel
        mouse = tuple(v // step * step + step // 2 for v in self.pointer)
        if self.look["three_d"] and (eye, mouse) != (self.eye, self.mouse) and not self.coming:
            self.eye, self.mouse = eye, mouse
            if self.page and not self.queue:
                super().present({"cmd": "frame", "ops": self._standing(self.page)})

    def render(self) -> None:
        more = len(self.coming) > 1
        if self.coming:
            super().present({"cmd": "frame", "ops": self.coming.pop(0)})
        super().render()
        self.deferred = self.deferred or more
        self.REDRAW_MS = self.look["ms"] if more else GraphicalSurface.REDRAW_MS
