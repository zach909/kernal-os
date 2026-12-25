"""The mouse pointer the OS draws: a plus in a diamond in a circle, an arrow, and a lens.

* **The mark.** The middle of the plus is the hot spot, the exact pixel a click lands on. The arrow
  outside the circle points the way the mouse last moved, and stays there while it rests.
* **Its colour.** Every pixel of the mark is white where the picture under it is dark and black where it
  is light. (Plain inversion, 255 - c, turns middle grey into middle grey: the pointer would vanish.)
* **The lens.** While the mouse moves, the picture around it bends outward, more the faster it goes, and
  settles back when it stops. The hot spot itself never moves, so what is under the plus is still what a
  click hits.

Only the OS draws this, onto the copy of the picture that is about to be shown: the app's own scene is
never changed and the app is told nothing. Whole numbers only.

Where ``kos-core`` is built, store/core/native/pointer.s draws the mark and the lens, and what is here is the
fallback: a change to a shape, a number or the colour rule is a change to both. ``Motion`` is only here.
"""

from __future__ import annotations

from array import array
from collections import deque
from dataclasses import dataclass
from functools import lru_cache
from math import isqrt
from operator import itemgetter

# --- how the mouse is moving -------------------------------------------------
# cos of 0, 11 1/4, 22 1/2 ... 90 degrees, times 1024 and rounded to whole numbers
_COS = (1024, 1004, 946, 851, 724, 569, 392, 200, 0)
HEADINGS = 32


def _cos(k: int) -> int:
    k %= HEADINGS
    if k > 16:
        k = HEADINGS - k
    return _COS[k] if k <= 8 else -_COS[16 - k]


# heading number -> its direction times 1024. 0 is right, 8 is down (screen y grows downward).
VECTORS = tuple((_cos(k), _cos(k - 8)) for k in range(HEADINGS))
UP_LEFT = 20


def heading_of(dx: int, dy: int) -> int:
    """The nearest of the 32 headings to a movement."""
    return max(range(HEADINGS), key=lambda k: dx * VECTORS[k][0] + dy * VECTORS[k][1])


class Motion:
    """Which way the mouse goes and how fast, from the positions it was seen at."""

    LEVELS = 8          # how many strengths of bend there are (0 is none)
    WINDOW_MS = 100     # speed is the distance covered in this long
    FALL_MS = 25        # the bend loses one level per this long once the mouse slows
    TURN = 4            # pixels (times the scale) to move before the arrow turns

    def __init__(self, width: int, scale: int = 1):
        self.full = max(1, width // 5)      # distance in one window that bends the most (2 screens a second)
        self.turn = self.TURN * scale
        self.heading = UP_LEFT
        self.level = 0
        self._last = None                   # (x, y) last seen
        self._anchor = None                 # (x, y) the arrow was last turned at
        self._steps: deque[tuple[int, int]] = deque()   # (when, distance in 1/16 pixels)
        self._eased = 0

    def move(self, x: int, y: int, now: int) -> None:
        if self._last is None:              # it appeared here; it did not travel here
            self._last = self._anchor = (x, y)
            return
        dx, dy = x - self._last[0], y - self._last[1]
        if not (dx or dy):
            return
        self._last = (x, y)
        self._steps.append((now, isqrt(256 * (dx * dx + dy * dy))))
        self._forget(now)
        ax, ay = x - self._anchor[0], y - self._anchor[1]
        if ax * ax + ay * ay >= self.turn * self.turn:
            self.heading = heading_of(ax, ay)
            self._anchor = (x, y)

    def _forget(self, now: int) -> None:
        while self._steps and now - self._steps[0][0] >= self.WINDOW_MS:
            self._steps.popleft()

    def step(self, now: int) -> int:
        """The bend level to draw now: rises at once with speed, falls back a level at a time."""
        self._forget(now)
        gone = sum(d for _, d in self._steps)
        target = min(self.LEVELS, gone * self.LEVELS // (16 * self.full))
        if target >= self.level:
            self.level, self._eased = target, now
        else:
            falls = (now - self._eased) // self.FALL_MS
            if falls > 0:
                self.level = max(target, self.level - falls)
                self._eased += falls * self.FALL_MS
        return self.level


# --- the lens ----------------------------------------------------------------
LENS_RADIUS = 40        # pixels, times the scale
MAX_LENS_RADIUS = 160   # bounds the work and memory on a very large screen
BEND_NUM, BEND_DEN = 3, 32      # each level pulls the middle in by another 3/32 (24/32 at the most)


def bend(d: int, dist2: int, radius: int, level: int) -> int:
    """Where along one axis the lens looks for the pixel ``d`` from the middle (``d`` >= 0), when that
    pixel is ``dist2`` (squared) from the middle: d * (1 - k * (1 - dist2/radius^2)^2), rounded.
    Nothing moves at the middle or at the rim, so there is no seam and the hot spot is true."""
    r2 = radius * radius
    if dist2 >= r2:
        return d
    whole = BEND_DEN * r2 * r2
    part = whole - BEND_NUM * level * (r2 - dist2) ** 2
    return (2 * d * part + whole) // (2 * whole)


@lru_cache(maxsize=Motion.LEVELS)
def _lens_map(radius: int, level: int) -> itemgetter:
    """For a square of side 2*radius+1: which pixel of it each pixel is taken from."""
    side = 2 * radius + 1
    quarter = [[(bend(dx, dx * dx + dy * dy, radius, level), bend(dy, dx * dx + dy * dy, radius, level))
                for dx in range(radius + 1)] for dy in range(radius + 1)]
    index = []
    for dy in range(-radius, radius + 1):
        row = quarter[abs(dy)]
        for dx in range(-radius, radius + 1):
            sx, sy = row[abs(dx)]
            index.append((radius + (sy if dy >= 0 else -sy)) * side + radius + (sx if dx >= 0 else -sx))
    return itemgetter(*index)


def lens_radius(width: int, height: int, scale: int) -> int:
    return max(1, min(LENS_RADIUS * scale, MAX_LENS_RADIUS, 2 * min(width, height) // 5))


def draw_lens(fb, x: int, y: int, radius: int, level: int, height: int = 0) -> None:
    """Bend the picture in ``fb`` around (x, y). Past the edge of the screen the edge pixel is repeated.
    With ``height``, rows from there down (the status line) are neither changed nor looked at."""
    if level <= 0:
        return
    side, w, h = 2 * radius + 1, fb.width, min(height or fb.height, fb.height)
    left, right = max(0, x - radius), min(w, x + radius + 1)
    pad_l, pad_r = left - (x - radius), (x + radius + 1) - right
    with memoryview(fb.buf) as raw, raw.cast("I") as px:
        patch = array("I")
        for yy in range(y - radius, y + radius + 1):
            start = max(0, min(h - 1, yy)) * w
            row = px[start + left:start + right].tolist()
            patch.extend(row[:1] * pad_l + row + row[-1:] * pad_r)
        bent = memoryview(array("I", _lens_map(radius, level)(patch)))
        for n in range(max(0, radius - y), min(side, h - y + radius)):
            start = (y - radius + n) * w
            px[start + left:start + right] = bent[n * side + pad_l:(n + 1) * side - pad_r]


# --- the mark ----------------------------------------------------------------
@dataclass(frozen=True)
class Shape:
    """Sizes in pixels at scale 1, from the hot spot outward."""
    arm: int        # the plus reaches this far
    diamond: int
    circle: int
    base: int       # the arrow starts here ...
    tip: int        # ... and ends here
    half: int       # half the arrow's width at its base


NORMAL = Shape(arm=3, diamond=6, circle=9, base=11, tip=17, half=4)
SMALL = Shape(arm=1, diamond=4, circle=6, base=8, tip=12, half=3)      # a terminal is only ~50 pixels high
SMALL_SCREEN = 120


def shape_for(width: int, height: int) -> Shape:
    return SMALL if min(width, height) < SMALL_SCREEN else NORMAL


def _points(scale: int) -> tuple[int, ...]:
    """Where to look inside a pixel, along one axis, in 1/8 pixels from its middle. At scale 1 a pixel is in
    or out; above that the edges are smoothed by looking at 16 points in each pixel."""
    return (0,) if scale == 1 else (-3, -1, 1, 3)


def _covered(scale: int, xs, ys, inside) -> list[tuple[int, int, int]]:
    points = _points(scale)
    weight = 16 // (len(points) ** 2)
    out = []
    for dy in ys:
        for dx in xs:
            cover = weight * sum(inside(8 * dx + i, 8 * dy + j) for j in points for i in points)
            if cover:
                out.append((dx, dy, cover))
    return out


@lru_cache(maxsize=4)
def body(shape: Shape, scale: int) -> tuple[tuple[int, int, int], ...]:
    """The plus, diamond and circle as (dx, dy, cover out of 16)."""
    half = 4 * scale                    # half a scale-1 pixel, in 1/8 screen pixels
    ring_in, ring_out = ((2 * shape.circle - 1) * half) ** 2, ((2 * shape.circle + 1) * half) ** 2
    # a slanted line of the same thickness is wider along the axes (7/5 is close to the root of 2)
    lean = half if scale == 1 else 7 * half // 5
    diamond, arm = 2 * shape.diamond * half, (2 * shape.arm + 1) * half

    def inside(px: int, py: int) -> bool:
        ax, ay = abs(px), abs(py)
        return (ax < half and ay < arm) or (ay < half and ax < arm) or \
            -lean <= ax + ay - diamond < lean or ring_in <= px * px + py * py < ring_out

    quarter = range((shape.circle + 1) * scale + 1)
    # the four quarters are mirror images; the set keeps the shared axes from being drawn twice
    return tuple(sorted({(sx * dx, sy * dy, c) for dx, dy, c in _covered(scale, quarter, quarter, inside)
                         for sx in (1, -1) for sy in (1, -1)}))


@lru_cache(maxsize=2 * HEADINGS)
def arrow(shape: Shape, scale: int, heading: int) -> tuple[tuple[int, int, int], ...]:
    """The arrowhead outside the circle, the same way."""
    vx, vy = VECTORS[heading]
    half = 4 * scale
    base, tip = 2 * shape.base * half * 1024, 2 * shape.tip * half * 1024
    slack = half * 1024 if scale == 1 else 0

    def inside(px: int, py: int) -> bool:
        along, across = px * vx + py * vy, abs(py * vx - px * vy)
        return base <= along + slack and along <= tip and \
            across * (shape.tip - shape.base) <= (tip - along) * shape.half + slack

    middle, reach = (shape.base + shape.tip) * scale // 2, (shape.half + 3) * scale
    cx, cy = middle * vx // 1024, middle * vy // 1024
    return tuple(_covered(scale, range(cx - reach, cx + reach + 1), range(cy - reach, cy + reach + 1), inside))


def draw_mark(fb, x: int, y: int, shape: Shape, scale: int, heading: int) -> None:
    buf, w, h = fb.buf, fb.width, fb.height
    for dx, dy, cover in body(shape, scale) + arrow(shape, scale, heading):
        px, py = x + dx, y + dy
        if 0 <= px < w and 0 <= py < h:
            i = (py * w + px) * 4
            b, g, r = buf[i], buf[i + 1], buf[i + 2]
            ink = 0 if 77 * r + 150 * g + 29 * b >= 128 * 256 else 255      # how bright it looks, not the mean
            if cover == 16:
                buf[i] = buf[i + 1] = buf[i + 2] = ink
            else:
                keep, add = 16 - cover, ink * cover
                buf[i], buf[i + 1], buf[i + 2] = \
                    (b * keep + add) // 16, (g * keep + add) // 16, (r * keep + add) // 16
