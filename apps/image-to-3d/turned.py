"""Things that are the same all the way round, when the picture does not show it plainly.

Two things hide it:

* **Something lies in front**: a label or a logo over one side. ``uncover`` finds the middle line that most of the thing
  agrees on; a rectangle that sticks out on one side only, in another colour, is not part of the thing. It is taken
  off, and what it covered is copied from the other side.
* **It is seen from above or below**: a can's round top then shows as an oval, and the outline alone would make a
  pillow of it. ``cylinder`` looks for two straight sides that end in the same oval; how flat the oval is tells the tilt.

Everything is in cells of the picture; x to the right, y down, z towards you. Standard library only.
"""

import math

from outline import pieces

LEAN = 0.15                     # sides that come together less than this do so because the far end looks smaller


def _spans(cells, w, axis, middle):
    """Along the axis: {place: (one side, other side)}, measured from the line through ``middle``."""
    ax, ay = axis
    out = {}
    for p in cells:
        dx, dy = p % w - middle[0], p // w - middle[1]
        t, v = int(math.floor(dx * ax + dy * ay + 0.500001)), dy * ax - dx * ay
        lo, hi = out.get(t, (v, v))
        out[t] = (min(lo, v), max(hi, v))
    return out


def middle_line(cells, w):
    """(axis, a point on it, share of the places that agree): the line that is halfway across at most places. What
    sticks out on one side only moves an average, but not what most places say."""
    mx, my = sum(p % w for p in cells) / len(cells), sum(p // w for p in cells) / len(cells)

    def at(degrees):
        a = math.radians(degrees)
        axis = (math.cos(a), math.sin(a))
        spans = _spans(cells, w, axis, (mx, my))
        halves = sorted((lo + hi) / 2 for lo, hi in spans.values())
        usual = halves[len(halves) // 2]
        good = sum(max(0.0, 1 - abs(v - usual) / 1.5) for v in halves) / len(halves)
        return good + 0.012 * abs(axis[1]), axis, (mx - usual * axis[1], my + usual * axis[0]), good, degrees
    best = max((at(d) for d in range(0, 180, 6)), key=lambda t: t[0])
    best = max((at(best[4] + d) for d in (-4, -3, -2, -1, 0, 1, 2, 3, 4)), key=lambda t: t[0])
    return best[1], best[2], best[3]


class Side:
    """A thing twisted like an S, seen from the side: the S lies in the line of sight, so it looks like a straight
    line. ``path``: places along it (how far along the line, how near to you, radius there), from one end to the
    other; the second half is the first turned half way round. ``axis``, ``middle``: the line in the picture."""

    def __init__(self, mask, w, h):
        cells = [p for p in range(w * h) if mask[p]]
        self.axis, self.middle, _ = middle_line(cells, w)
        spans = _spans(cells, w, self.axis, self.middle)
        places = sorted(spans)
        long = places[-1] - places[0] + 1
        half = (places[0] + places[-1]) / 2         # the S turns round the middle of the line
        self.middle = self.middle[0] + half * self.axis[0], self.middle[1] + half * self.axis[1]
        wide = {t - half: (spans[t][1] - spans[t][0] + 1) / 2 for t in places}
        sizes = sorted(wide.values())
        r = sizes[len(sizes) // 2]
        self.across = r
        bend = (long - 2 * r) / 4                   # an S is two bows, one above the other
        self.path = []
        if bend > 1.15 * r:                         # thin enough for whole bows
            for k in range(49):                     # the upper bow, from its tip round to the middle
                a = 1.5 * math.pi * k / 48
                self.path.append((-bend - bend * math.sin(a), bend * math.cos(a), r))
            self.path += [(-t, -z, q) for t, z, q in self.path[-2::-1]]
            self.full = True
        else:                                       # a thick one can only sway
            near = sorted(wide)
            half = long / 2
            for k in range(33):
                t = -half + half * k / 32
                here = min(near, key=lambda n: abs(n - t))
                other = min(near, key=lambda n: abs(n + t))
                q = max(0.6, (wide[here] + wide[other]) / 2)
                self.path.append((t, 0.6 * r * math.sin(-math.pi * t / half), q))
            self.path += [(-t, -z, q) for t, z, q in self.path[-2::-1]]
            self.full = False


def _twin(x, y, axis, middle):
    dx, dy = x - middle[0], y - middle[1]
    k = 2 * (dx * axis[0] + dy * axis[1])
    return int(math.floor(middle[0] + k * axis[0] - dx + 0.5)), int(math.floor(middle[1] + k * axis[1] - dy + 0.5))


def _middle_color(colors):
    return tuple(sorted(c[i] for c in colors)[len(colors) // 2] for i in range(3))


def uncover(rgb, mask, w, h):
    """(mask, colours, box) without the label that lies in front, or None when there is none. ``box`` is where it was."""
    cells = [p for p in range(w * h) if mask[p]]
    axis, middle, good = middle_line(cells, w)
    if good < 0.5:
        return None
    extra = bytearray(w * h)
    for p in cells:
        x, y = _twin(p % w, p // w, axis, middle)
        extra[p] = not (0 <= x < w and 0 <= y < h and mask[y * w + x])
    # the edge of the thing is never the same to the cell on both sides: only what is wider than that counts
    thick = bytearray(e and sum(extra[q] for q in (p - 1, p + 1, p - w, p + w) if 0 <= q < w * h) >= 3
                      for p, e in enumerate(extra))
    groups = [g for g in pieces(thick, w, h) if len(g) > 0.015 * len(cells)]
    if len(groups) != 1:
        return None
    label = groups[0]
    x0, x1 = min(p % w for p in label), max(p % w for p in label)
    y0, y1 = min(p // w for p in label), max(p // w for p in label)
    if len(label) < 0.8 * (x1 - x0 + 1) * (y1 - y0 + 1):
        return None                                 # not a rectangle: a handle, a beak, an arm
    out = set(label)
    rest = [p for p in cells if not extra[p]]
    body, own = _middle_color([rgb[p] for p in rest]), _middle_color([rgb[p] for p in label])
    # a grey thing's label may be grey as well; then its print gives it away
    unlike = sum(math.dist(rgb[p], body) > 45 for p in label) / len(label)
    if math.dist(body, own) < 45 and unlike < 0.5:
        return None
    x0, x1, y0, y1 = max(0, x0 - 1), min(w - 1, x1 + 1), max(0, y0 - 1), min(h - 1, y1 + 1)

    # how far it reaches in over the thing: column by column, while it is unlike the thing just beside it
    def covered(x):
        beside = [rgb[y * w + x] for y in (*range(y0 - 5, y0 - 1), *range(y1 + 2, y1 + 6)) if 0 <= y < h and mask[y * w + x]]
        here = [rgb[y * w + x] for y in range(y0 + 1, y1) if mask[y * w + x]]
        if not beside or not here:
            return False
        usual = _middle_color(beside)
        return sum(math.dist(c, usual) for c in here) / len(here) > 30
    side = 1 if (x0 + x1) / 2 > middle[0] else -1
    x = x0 if side > 0 else x1
    while 0 < x - side < w - 1 and (covered(x - side) or covered(x - 2 * side) or (x - side) * side > max(
            (p % w) * side for p in rest)):
        x -= side
    if side > 0:
        x0 = x
    else:
        x1 = x
    new, color = bytearray(mask), list(rgb)
    inside = lambda a, b: x0 <= a <= x1 and y0 <= b <= y1           # noqa: E731
    for y in range(y0, y1 + 1):
        for x in range(x0, x1 + 1):
            a, b = _twin(x, y, axis, middle)
            if inside(a, b):                        # both sides are covered: the nearest place in this row that is not
                a, b = (x0 - 1 if side > 0 else x1 + 1), y
            seen = 0 <= a < w and 0 <= b < h
            new[y * w + x] = seen and mask[b * w + a]
            if seen:
                color[y * w + x] = rgb[b * w + a]
    for p in out:                                   # nothing of it is left outside the box
        if not inside(p % w, p // w):
            new[p] = 0
    groups = pieces(new, w, h)
    if not groups:
        return None
    new = bytearray(w * h)
    for p in groups[0]:
        new[p] = 1
    left = groups[0]
    twins = sum(1 for p in left if (lambda a, b: 0 <= a < w and 0 <= b < h and new[b * w + a])(*_twin(p % w, p // w, axis, middle)))
    if twins < 0.95 * len(left):
        return None                                 # it does not make the thing symmetrical, so it proves nothing
    return new, color, (x0, y0, x1, y1)


class Cylinder:
    """``near`` and ``far``: the middle (x, y) of the round end you see and of the other one; ``radius``; ``tilt``: the sine
    of the angle by which the near end leans towards you; ``reach``: from the middle to each end; ``axis`` points to the near end."""

    def __init__(self, near, far, radius, tilt):
        self.near, self.far, self.radius, self.tilt = near, far, radius, tilt
        dx, dy = near[0] - far[0], near[1] - far[1]
        flat = math.hypot(dx, dy)
        self.lean = math.sqrt(1 - tilt * tilt)
        self.up = (dx / flat, dy / flat)
        self.reach = flat / self.lean / 2
        self.middle = ((near[0] + far[0]) / 2, (near[1] + far[1]) / 2)
        self.axis = (self.up[0] * self.lean, self.up[1] * self.lean, tilt)
        self.side = (-self.up[1], self.up[0], 0.0)                              # across, level with the picture
        self.out = (-self.up[0] * tilt, -self.up[1] * tilt, self.lean)          # across, towards you

    def place(self, along, angle, r=None):
        """A point (x, y, z) on it: ``along`` from the far end (-1) to the near end (1), ``angle`` 0 towards you."""
        r = self.radius if r is None else r
        a, b, c = along * self.reach, r * math.sin(angle), r * math.cos(angle)
        x, y, z = (a * u + b * v + c * n for u, v, n in zip(self.axis, self.side, self.out))
        return self.middle[0] + x, self.middle[1] + y, z

    def height(self, x, y):
        """How near to you its surface is at (x, y); at places just outside it, the height of the edge."""
        dx, dy = x - self.middle[0], y - self.middle[1]
        t, v = dx * self.up[0] + dy * self.up[1], dx * self.side[0] + dy * self.side[1]
        c = math.sqrt(max(0.0, self.radius ** 2 - v * v))
        a = (t + c * self.tilt) / self.lean                                     # on the round side
        if a <= self.reach:
            return max(-self.reach, a) * self.tilt + c * self.lean
        c = (self.reach * self.lean - t) / self.tilt                            # on the round end
        return self.reach * self.tilt + max(-self.radius, min(self.radius, c)) * self.lean


def cylinder(rgb, mask, w, h):
    """The Cylinder whose picture this is, or None. Its outline is the same on both sides of the line along it, and
    just as much of the line across it: both are tried."""
    cells = [p for p in range(w * h) if mask[p]]
    axis, middle, good = middle_line(cells, w)
    if good < 0.75:
        return None
    x, y = sum(p % w for p in cells) / len(cells), sum(p // w for p in cells) / len(cells)
    both = _along(rgb, mask, w, h, cells, axis, middle), _along(rgb, mask, w, h, cells, (-axis[1], axis[0]), (x, y))
    return max((c for c in both if c), key=lambda c: c.tilt, default=None)      # taken crosswise, the ends are nearly flat


def _along(rgb, mask, w, h, cells, axis, middle):
    # each line along the axis: where it starts and where it ends
    lines = {v: ends for v, ends in _spans(cells, w, (-axis[1], axis[0]), middle).items()}
    ends = {v: (-hi, -lo) for v, (lo, hi) in lines.items()}
    spans = _spans(cells, w, axis, middle)
    places = sorted(spans)
    long = places[-1] - places[0] + 1
    # the sides: straight, and nearly level with each other. How long they are is not known: try long ones first
    for part in (0.33, 0.26, 0.2):
        third = places[int(len(places) * (0.5 - part / 2)):int(len(places) * (0.5 + part / 2)) + 1]
        n, mt = len(third), sum(third) / len(third)
        wide = [(spans[t][1] - spans[t][0] + 1) / 2 for t in third]
        mr = sum(wide) / n
        if n < 6 or mr < 5:
            return None
        slope = sum((t - mt) * (r - mr) for t, r in zip(third, wide)) / sum((t - mt) ** 2 for t in third)
        if max(abs(r - mr - slope * (t - mt)) for t, r in zip(third, wide)) < 1.2 and abs(slope) * long < LEAN * 2 * mr:
            break
    else:
        return None

    def oval(which, sign):
        """One end as an oval: (its middle along the axis, how far it bulges, the worst miss)."""
        rows = [(math.sqrt(max(0.0, 1 - (v / mr) ** 2)), sign * (e[which] + 0.5 * sign)) for v, e in ends.items() if abs(v) < 0.88 * mr]
        if len(rows) < 6:
            return None
        ma, mb = sum(a for a, _ in rows) / len(rows), sum(b for _, b in rows) / len(rows)
        bulge = sum((a - ma) * (b - mb) for a, b in rows) / sum((a - ma) ** 2 for a, _ in rows)
        start = mb - bulge * ma
        off = sorted(abs(b - start - bulge * a) for a, b in rows)
        return start * sign, bulge, off[len(off) * 9 // 10]                     # a nick or a hair does not count
    low, high = oval(0, -1), oval(1, 1)
    if not low or not high or max(low[2], high[2]) > 1.6 or min(low[1], high[1]) < 0.08 * mr:
        return None                                 # flat ends, or not round ones
    bulge = (low[1] + high[1]) / 2
    if abs(low[1] - high[1]) > max(1.5, 0.35 * bulge) or bulge > 0.92 * mr or high[0] - low[0] < 0.3 * mr:
        return None

    # the end you see has its whole rim in the picture: the other half of the oval is an edge inside the thing
    def rim(start, sign):
        steps = []
        for k in range(-8, 9):
            v = k / 10 * mr
            at = start - sign * bulge * math.sqrt(1 - (v / mr) ** 2)

            def tone(t):
                x, y = middle[0] + t * axis[0] - v * axis[1], middle[1] + t * axis[1] + v * axis[0]
                p = int(math.floor(y + 0.5)) * w + int(math.floor(x + 0.5))
                return rgb[p] if 0 <= p < w * h and mask[p] else None
            pairs = [(tone(at + d), tone(at + d + 2)) for d in (-3, -2, -1, 0, 1)]
            steps.append([math.dist(a, b) if a and b else 0.0 for a, b in pairs])
        # at the same distance nearly all along it: a stripe or the light crosses it at some places only
        return max(sorted(column)[len(steps) // 3] for column in zip(*steps))
    first, last = rim(low[0], -1), rim(high[0], 1)
    if max(first, last) < 9 or max(first, last) < 1.3 * min(first, last):
        return None
    # the oval that is seen whole is the better measure of the tilt when both are not the same
    near, far = (low, high) if first > last else (high, low)
    tilt = min(0.95, (2 * near[1] + far[1]) / 3 / mr)
    spot = lambda t: (middle[0] + t * axis[0], middle[1] + t * axis[1])     # noqa: E731
    return Cylinder(spot(near[0]), spot(far[0]), mr, tilt)
