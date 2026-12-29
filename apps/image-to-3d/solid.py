"""From an outline to a solid thing: thin sheet, balloon, light, symmetry, back, colour.

``build(picture)`` runs every step in this order:

1.  the outline (``outline.py``): window, rubber band, negative space;
2.  the perspective points of the whole picture (``perspective.py``);
3.  the first shape. A thin even sheet with the outline's shape is blown up like a balloon, held down where the
    negative space touches it, until it holds the volume that the distances from the negative space predict;
4.  the sun, a thing to measure with like the perspective points: its direction from the thrown shadow when there is one;
    the light on that shape and the shadows (``light.py``);
5.  the perspective points of the thing itself, once more, with the shadows taken away. A box's near corner found
    here gives its flat sides exactly, and they are used in place of the balloon;
6.  depth from the gradient: inside a patch of one colour, how dark a cell is says its angle to the light, and the
    balloon's surface is turned to that angle. A change of colour says nothing about depth;
7.  symmetry: the same all the way round (half of it is enough to see that), mirrored, twisted like an S, or none.
    It evens out the front and makes the back;
8.  the back is kept more even than the front: nothing in the picture says what is on it. It grows into the room there
    is: where two fronts of negative space touch, the further from the outline, the more;
9.  colour: the middle of the nearby cells of the same patch without the extremes, light taken out.

Heights are in cells, towards you. Standard library only.
"""

import math

import light as lighting
import outline
import parts
import perspective
import turned
from outline import around

GRID = 96                       # the longest side of the picture as it is worked on
ROUND, MIRROR, TWIST, SIDE, PLAIN = "round", "mirrored", "twisted", "twisted, from the side", "none"
KINDS = (ROUND, MIRROR, TWIST, SIDE, PLAIN)     # SIDE is never found, only chosen: from the side an S is a plain line
SHADING = 0.65                  # how much of the turn the light asks for is made
SURE = 0.07                     # brightness that differs less than this from the first shape's is left alone


class Solid:
    """The finished thing and every step on the way. ``front`` and ``back``: heights per cell (back below front);
    ``color`` and ``back_color``: (r, g, b) per cell."""
    cylinder = side = None
    parts = ()                                      # a Solid for each part it is made of; none when it is one piece


def _neighbours(mask, w, h):
    return [(p, around(p, w, h)) for p in range(w * h) if mask[p]]


def balloon(mask, w, h, away):
    """Blow a thin even sheet up. It ends where the air pushes as hard everywhere as the skin pulls back (that is
    Poisson's equation), which makes a disc a ball and a stripe a tube."""
    cells = [(p, [q for q in around(p, w, h) if mask[q]], len(around(p, w, h))) for p in range(w * h) if mask[p]]
    u = [1.0 if m else 0.0 for m in mask]           # the thin even sheet
    deepest = max(away)
    pull = 2 / (1 + math.sin(math.pi / max(4.0, 2 * deepest)))
    for turn in range(int(40 + 5 * deepest)):
        moved = 0.0
        for p, near, sides in cells:
            s = 4.0
            for q in near:
                s += u[q]
            # the empty cell beside the outline is held at zero, half a cell out; past the picture's edge is free
            d = (s / sides - u[p]) * pull
            u[p] += d
            if d > moved:
                moved = d
        if moved < 0.004 * deepest:
            break
    skin = [math.sqrt(v) if v > 0 else 0.0 for v in u]
    # the volume to reach, from the distances to the negative space: between a tube's and a ball's
    area, reach = len(cells), sum(away[p] - 0.5 for p, _, _ in cells)
    slim = min(1.0, math.pi * deepest * deepest / area)
    volume = reach * (math.pi / 2 + (2 - math.pi / 2) * slim)
    k = volume / (sum(skin) or 1.0)
    return [v * k for v in skin], 2 * volume


def slopes(z, mask, w, h):
    """How steeply the height changes to the right and down at each cell, from the cells of the thing only."""
    out = [(0.0, 0.0)] * (w * h)
    for p in range(w * h):
        if not mask[p]:
            continue
        x, y = p % w, p // w
        left, right = x > 0 and mask[p - 1], x < w - 1 and mask[p + 1]
        up, down = y > 0 and mask[p - w], y < h - 1 and mask[p + w]
        # at the outline the height falls to zero half a cell further on
        a = z[p - 1] if left else 0.0
        b = z[p + 1] if right else 0.0
        c = z[p - w] if up else 0.0
        d = z[p + w] if down else 0.0
        out[p] = ((b - a) / 2, (d - c) / 2)
    return out


def normals(slope):
    out = []
    for gx, gy in slope:
        n = math.sqrt(gx * gx + gy * gy + 1)
        out.append((-gx / n, -gy / n, 1 / n))
    return out


def by_light(rgb, w, h, mask, which, lamp, first, z):
    """Turn the surface to the angle its darkness says, and add the slopes up to heights again."""
    lx, ly, lz = lamp.way
    want = [None] * (w * h)
    for p in range(w * h):
        if not mask[p] or lamp.shadow[p]:
            continue
        nx, ny, nz = first[p]
        seen = (lighting.brightness(rgb[p]) / lamp.paint[p] - lamp.shade) / (1 - lamp.shade)
        now = nx * lx + ny * ly + nz * lz
        if seen < 0.04 or now < 0.04 or nz < 0.25:
            continue                                # turned away from the light, or nearly edge-on: nothing to read
        off = min(1.0, seen) - now
        if abs(off) <= SURE:
            continue
        seen = now + (off - math.copysign(SURE, off)) * SHADING
        # the smallest turn that brings the surface to that angle: stay in the plane of the light and the first normal
        tx, ty, tz = nx - now * lx, ny - now * ly, nz - now * lz
        n = math.sqrt(tx * tx + ty * ty + tz * tz)
        if n < 0.02:
            continue
        s = math.sqrt(max(0.0, 1 - seen * seen)) / n
        mx, my, mz = seen * lx + s * tx, seen * ly + s * ty, max(0.2, seen * lz + s * tz)
        want[p] = (max(-1.0, min(1.0, -mx / mz + nx / nz)), max(-1.0, min(1.0, -my / mz + ny / nz)))
    # heights whose steps are the first shape's steps plus what the light adds; pulled softly to the first shape
    extra = [0.0] * (w * h)
    hold = 0.02
    cells = []
    for p in range(w * h):
        if not mask[p]:
            continue
        links, push = [], 0.0
        for q in around(p, w, h):
            if not mask[q]:
                continue
            links.append(q)
            if which[p] != which[q] or not want[p] or not want[q]:
                continue                            # another colour, or nothing to read: no step added here
            axis = 0 if q in (p - 1, p + 1) else 1
            step = (want[p][axis] + want[q][axis]) / 2
            push += -step if q > p else step
        rim = 4 - len(links)                        # the outline does not move
        cells.append((p, links, push, 1 / (len(links) + rim + hold)))
    for _ in range(120):
        for p, links, push, k in cells:
            s = push
            for q in links:
                s += extra[q]
            extra[p] += (s * k - extra[p]) * 1.7
    return [max(0.15 * z[p], z[p] + extra[p]) if mask[p] else 0.0 for p in range(w * h)]


# ---- symmetry -----------------------------------------------------------------------------------------------

class Symmetry:
    """``kind`` is one of KINDS; ``middle`` a point, ``axis`` a unit vector along the axis (for round and mirrored).
    ``scores``: how well the outline and colours fit each kind, 0..1."""

    def __init__(self, kind, middle, axis, scores):
        self.kind, self.middle, self.axis, self.scores = kind, middle, axis, scores

    def twin(self, x, y):
        """The place that is the same as (x, y)."""
        dx, dy = x - self.middle[0], y - self.middle[1]
        if self.kind == TWIST:
            return self.middle[0] - dx, self.middle[1] - dy
        k = 2 * (dx * self.axis[0] + dy * self.axis[1])
        return self.middle[0] + k * self.axis[0] - dx, self.middle[1] + k * self.axis[1] - dy


def _overlap(mask, w, h, cells, spot):
    """How much of the thing lands on itself when every cell moves to its ``spot``."""
    hit = 0
    for p in cells:
        x, y = spot(p % w, p // w)
        x, y = int(x + 0.5), int(y + 0.5)
        if 0 <= x < w and 0 <= y < h and mask[y * w + x]:
            hit += 1
    return hit / (2 * len(cells) - hit)


def symmetry(mask, w, h, paint):
    """The kind of symmetry the outline has, checked against the colours."""
    cells = [p for p in range(w * h) if mask[p]]
    few = cells[::max(1, len(cells) // 700)]
    cx, cy = sum(p % w for p in cells) / len(cells), sum(p // w for p in cells) / len(cells)

    def colors(s):                                  # 1 when twins have the same paint
        off = n = 0
        for p in few:
            x, y = s.twin(p % w, p // w)
            x, y = int(x + 0.5), int(y + 0.5)
            if 0 <= x < w and 0 <= y < h and mask[y * w + x]:
                a, b = paint[p], paint[y * w + x]
                off, n = off + abs(a - b) / max(a, b, 1.0), n + 1
        return 1 - off / n if n else 0.0

    def mirrored(angle, shift, who):
        axis = (math.cos(angle), math.sin(angle))
        s = Symmetry(MIRROR, (cx - shift * axis[1], cy + shift * axis[0]), axis, {})
        # an upright axis is what most things have: it wins when two fit as well
        return _overlap(mask, w, h, who, s.twin) + 0.012 * abs(axis[1]), s
    tries = [mirrored(math.radians(a), 0.0, few) + (a,) for a in range(0, 180, 6)]
    _, _, a = max(tries, key=lambda t: t[0])
    _, best = max((mirrored(math.radians(a + d), s, few) for d in (-4, -2, 0, 2, 4) for s in (-1.0, 0.0, 1.0)),
                  key=lambda t: t[0])
    twist = Symmetry(TWIST, (cx, cy), best.axis, {})
    mirror_score = _overlap(mask, w, h, cells, best.twin)
    twist_score = _overlap(mask, w, h, cells, twist.twin)
    mirror_color, twist_color = colors(best), colors(twist)
    # all the way round: every line across the axis must be one stretch, without gaps
    filled, widths = _across(mask, w, h, cells, best)
    round_score = mirror_score * (1.0 if filled > 0.95 else 0.0)
    best.scores = {ROUND: round_score, MIRROR: mirror_score, TWIST: twist_score}
    best.widths = widths
    if round_score > 0.88 and mirror_color > 0.75:
        best.kind = ROUND
    elif twist_score > 0.80 and twist_score > mirror_score + 0.04 and twist_color > 0.7:
        twist.scores, twist.widths = best.scores, widths
        return twist
    elif not (mirror_score > 0.84 and mirror_color > 0.7):
        best.kind = PLAIN
    return best


def _across(mask, w, h, cells, s):
    """Along the axis: (how much of the space between the two sides is filled, {place: (one side, other side)})."""
    ends, count = {}, {}
    ax, ay = s.axis
    for p in cells:
        dx, dy = p % w - s.middle[0], p // w - s.middle[1]
        t, v = int(math.floor(dx * ax + dy * ay + 0.5)), dy * ax - dx * ay
        lo, hi = ends.get(t, (v, v))
        ends[t], count[t] = (min(lo, v), max(hi, v)), count.get(t, 0) + 1
    room = sum(hi - lo + 1 for lo, hi in ends.values())
    return min(1.0, len(cells) / room), ends


def _which_axis(s, mask, w, h, light, shadow):
    """A bar and a coin seen from the side have one outline, but not one light: along the axis of a round thing the
    light stays the same, across it it changes. When the outline fits both ways, turn it round the way the light says;
    when the light does not say, the long way."""
    cells = [p for p in range(w * h) if mask[p]]
    other = Symmetry(MIRROR, (sum(p % w for p in cells) / len(cells), sum(p // w for p in cells) / len(cells)),
                     (-s.axis[1], s.axis[0]), s.scores)
    filled, widths = _across(mask, w, h, cells, other)
    if filled < 0.95 or _overlap(mask, w, h, cells, other.twin) < 0.88:
        return

    def change(axis):
        """How much the light changes from place to place along ``axis``."""
        lines = {}
        for p in cells:
            if not shadow[p] and all(mask[q] for q in around(p, w, h)):
                lines.setdefault(round(p % w * axis[0] + p // w * axis[1]), []).append(light[p])
        means = [(sum(v) / len(v), len(v)) for v in lines.values()]
        n = sum(k for _, k in means) or 1
        mean = sum(m * k for m, k in means) / n
        return sum((m - mean) ** 2 * k for m, k in means) / n
    here, there = change(s.axis), change(other.axis)
    if max(here, there) > 1.6 * min(here, there) and max(here, there) > 0.0004:
        turn = there < here
    else:
        turn = len(widths) > 1.1 * len(s.widths)
    if turn:
        s.middle, s.axis, s.widths = other.middle, other.axis, widths


def revolved(mask, w, h, s):
    """The shape turned all the way round its axis: at each place along it a circle as wide as the thing is there."""
    keys = sorted(s.widths)
    radius = {t: (s.widths[t][1] - s.widths[t][0]) / 2 + 0.5 for t in keys}
    even = {}
    for t in keys:                                  # the outline goes in steps; the circle should not
        near = [radius[k] for k in range(t - 2, t + 3) if k in radius]
        even[t] = sum(near) / len(near) if len(near) == 5 else radius[t]
    ax, ay = s.axis
    out = [0.0] * (w * h)
    for p in range(w * h):
        if mask[p]:
            dx, dy = p % w - s.middle[0], p // w - s.middle[1]
            t, v = dx * ax + dy * ay, dy * ax - dx * ay
            lo = int(math.floor(t))
            a, b = even.get(lo, even.get(lo + 1, 0.0)), even.get(lo + 1, even.get(lo, 0.0))
            r = a + (b - a) * (t - lo)
            out[p] = math.sqrt(max(0.3, r * r - v * v))
    return out


def smooth(z, mask, w, h, times):
    """Even heights out. Squares are averaged, so the edge keeps standing up straight as a balloon's does."""
    u = [v * v for v in z]
    cells = _neighbours(mask, w, h)
    for _ in range(times):
        new = list(u)
        for p, near in cells:
            new[p] = (2 * u[p] + sum(u[q] for q in near)) / (2 + len(near))
        # the cells at the outline would sink; keep them
        for p, near in cells:
            if any(not mask[q] for q in near) or len(near) < 4:
                new[p] = u[p]
        u = new
    return [math.sqrt(v) for v in u]


# ---- colour -------------------------------------------------------------------------------------------------

def _inside_colors(s, which):
    """Cells on the outline, and slivers between two patches, are a mix of two colours. They get the patch of the nearest
    cell that is not. Returns (the patch of every cell, the cells whose own colour may be used)."""
    w, h, mask = s.w, s.h, s.mask
    size = {}
    for p in range(w * h):
        if mask[p]:
            size[which[p]] = size.get(which[p], 0) + 1
    least = max(8, sum(mask) // 200)
    core = bytearray(m and size[which[p]] >= least and s.outline.away[p] >= 1.9 for p, m in enumerate(mask))
    out, queue, at = list(which), [p for p in range(w * h) if core[p]], 0
    seen, far = bytearray(core), {p: 0 for p in queue}
    while at < len(queue):
        p = queue[at]
        at += 1
        for q in around(p, w, h):
            if mask[q] and not seen[q] and far[p] < 4:
                seen[q], out[q], far[q] = 1, out[p], far[p] + 1
                queue.append(q)
    for p in range(w * h):                          # a part too thin to have an inside keeps its own colours
        if mask[p] and not seen[p]:
            core[p] = 1
    return out, core


def paint_over(rgb, w, h, mask, which, reach=1, least=0.25):
    """Each cell's colour from the cells near it that are the same patch and in ``mask``: the extremes (a quarter at each end) are
    cut out and the rest is averaged."""
    out = [(0.0, 0.0, 0.0)] * (w * h)
    for p in range(w * h):
        if which[p] < 0:
            continue
        x, y, near, wide = p % w, p // w, [], reach
        while not near and wide < reach + 5:
            near = [rgb[q] for yy in range(max(0, y - wide), min(h, y + wide + 1)) for q in
                    range(yy * w + max(0, x - wide), yy * w + min(w, x + wide + 1)) if mask[q] and which[q] == which[p]]
            wide += 1
        near = near or [rgb[p]]
        cut = int(len(near) * least)
        color = []
        for i in range(3):
            v = sorted(c[i] for c in near)[cut:len(near) - cut or None]
            color.append(sum(v) / len(v))
        out[p] = tuple(color)
    return out


# ---- the whole way ------------------------------------------------------------------------------------------

def build(picture, seed=None, kind=None):
    """A Solid from a Picture. ``seed``: a cell of the thing to take. ``kind``: use this symmetry, whatever fits."""
    w, h, rgb = picture.width, picture.height, picture.rgb
    s = Solid()
    s.picture, s.w, s.h = picture, w, h
    s.outline = o = outline.find(picture, seed)
    s.label = None                                  # what lay in front of it
    if kind in (None, ROUND, SIDE):
        clear = turned.uncover(rgb, o.mask, w, h)
        if clear:
            o.mask, rgb, s.label = clear
            o.away = outline.distance(o.mask, w, h)
            o.holes = bytearray(w * h)
        s.cylinder = turned.cylinder(rgb, o.mask, w, h) if kind != SIDE else None
        s.side = turned.Side(o.mask, w, h) if kind == SIDE else None
    sun = lighting.by_shadow(o.mask, o.shadow, w, h)
    _work_out(s, rgb, kind, sun)
    # a cylinder, a box, or a shape the user chose is one piece already
    if kind is None and not s.cylinder and not s.corner:
        s.parts = _parts(s, rgb, sun)
    return s


def _parts(s, rgb, sun):
    """The thing taken apart: each part goes the whole way again, by itself."""
    w, h, out = s.w, s.h, []
    # what is the same when it is turned is only parted where it has a sharp waist: a vase's neck is still the vase
    for mask, own in parts.find(s.mask, w, h, s.symmetry.kind not in (ROUND, TWIST)):
        one = Solid()
        one.picture, one.w, one.h, one.label = s.picture, w, h, None
        one.outline = o = outline.Outline()
        o.mask, o.shadow, o.holes = mask, s.outline.shadow, bytearray(w * h)
        o.away = outline.distance(mask, w, h)
        colors = parts.behind(rgb, mask, own, w, h)
        c = one.cylinder = turned.cylinder(colors, mask, w, h)
        if c and c.reach < 0.8 * c.radius:          # a coin turned to you looks like any ball: take it as a ball
            one.cylinder = None
        _work_out(one, colors, None, sun, s)
        out.append(one)
    return out


def _work_out(s, rgb, kind, sun, whole=None):
    """Everything after the outline: lines, light, symmetry, heights and colours. ``whole``: what ``s`` is a part of."""
    w, h, o = s.w, s.h, s.outline
    s.seen = rgb                                    # the picture's colours, without the label
    s.mask = mask = o.mask
    s.lines = perspective.lines(rgb, w, h)
    s.directions = perspective.directions(s.lines, w, h)

    z, s.volume = balloon(mask, w, h, o.away)
    clean = lighting.calm(rgb, w, h, mask)
    which, groups = lighting.patches(clean, w, h, mask)
    s.patches = len([g for g in groups if len(g) >= 24])
    s.sun = sun
    s.light = lamp = lighting.find(clean, w, h, mask, which, groups, normals(slopes(z, mask, w, h)), s.sun)

    # once more without the shadows: the thing's own lines
    wide = outline.distance([not m for m in mask], w, h)
    own = bytearray(d < 2.5 and not (o.shadow[p] and d > 1.5) and not lamp.shadow[p] for p, d in enumerate(wide))
    s.own_lines = perspective.lines(rgb, w, h, own)
    s.own_directions = perspective.directions(s.own_lines, w, h, 2) if len(s.own_lines) >= 3 else []
    s.corner = None
    if _angular(mask, w, h) and not s.cylinder and not whole:
        s.corner = perspective.corner(s.own_lines, s.own_directions, o.away, w, h)
        s.corner = _sides(s, clean, groups)
    if not s.corner:                                # two lines are enough at a corner; anywhere else it takes three
        s.own_directions = [d for d in s.own_directions if len(d.lines) >= 3]
    s.camera = None if whole else perspective.camera(s.own_directions, w, h)       # a camera is for the whole picture

    s.symmetry = sym = symmetry(mask, w, h, lamp.paint)
    if sym.kind == ROUND:
        _which_axis(sym, mask, w, h, [lighting.brightness(clean[p]) / (lamp.paint[p] or 1.0) for p in range(w * h)], lamp.shadow)
    if kind:
        sym.kind = kind
        if kind == TWIST:
            cells = [p for p in range(w * h) if mask[p]]
            sym.middle = sum(p % w for p in cells) / len(cells), sum(p // w for p in cells) / len(cells)
    if s.corner and kind in (None, TWIST):
        _box(s)
    elif s.cylinder:
        s.corner, sym.kind = None, ROUND
        sym.middle, sym.axis = s.cylinder.middle, s.cylinder.up
        cells = [p for p in range(w * h) if mask[p]]
        s.front, s.back = [0.0] * (w * h), [0.0] * (w * h)
        for p in cells:                             # the far side is the near side turned half way round the middle
            s.front[p] = s.cylinder.height(p % w, p // w)
            s.back[p] = min(s.front[p], -s.cylinder.height(2 * sym.middle[0] - p % w, 2 * sym.middle[1] - p // w))
        s.light = lamp = lighting.find(clean, w, h, mask, which, groups, normals(slopes(s.front, mask, w, h)), s.sun)
    else:
        s.corner = None
        if sym.kind == ROUND:
            z = revolved(mask, w, h, sym)
        first = normals(slopes(z, mask, w, h))
        if sym.kind == ROUND:                       # a better first shape tells the light better
            s.light = lamp = lighting.find(clean, w, h, mask, which, groups, first, s.sun)
        z = by_light(clean, w, h, mask, which, lamp, first, z)
        if sym.kind != PLAIN:                       # what one half shows, the other half has too
            z = _halves(z, mask, w, h, sym)
        s.front = smooth(z, mask, w, h, 1)
        even = smooth(z, mask, w, h, 6)
        if sym.kind == TWIST:
            even = [_at(even, mask, w, h, *sym.twin(p % w, p // w), even[p]) if mask[p] else 0.0 for p in range(w * h)]
        elif sym.kind == PLAIN:
            even = [0.85 * v for v in even]
        if sym.kind != ROUND:                       # you cannot see the back: there it may fill all the room there is
            room = smooth(grown(mask, w, h, o.away), mask, w, h, 2)
            even = [max(a, b) for a, b in zip(even, room)]
        s.back = [-v for v in even]
    _colors(s, clean, which)


def grown(mask, w, h, away):
    """The negative space comes in from all sides at once. Where two of its fronts touch, there is room for a ball that
    reaches just to them, so the further from the outline they touch, the bigger it is. All those balls together."""
    out = [0.0] * (w * h)
    for p in range(w * h):
        r = away[p]
        if not mask[p] or any(away[q] >= r + 0.8 for q in around(p, w, h, True)):
            continue                                # the front is still on its way here, it touches no other
        x, y, reach = p % w, p // w, int(r)
        for yy in range(max(0, y - reach), min(h, y + reach + 1)):
            for xx in range(max(0, x - reach), min(w, x + reach + 1)):
                k = r * r - (xx - x) ** 2 - (yy - y) ** 2
                if k > out[yy * w + xx] and mask[yy * w + xx]:
                    out[yy * w + xx] = k            # squared until the end
    return [math.sqrt(v) for v in out]


def _sides(s, clean, groups):
    """The box's near corner that fits the shades best: the one the lines gave, or one looked for by the sides. A side
    is the same colour in a different shade; what is another colour is paint and says nothing here."""
    w, h, mask = s.w, s.h, s.mask
    cells = [p for p in range(w * h) if mask[p] and s.outline.away[p] > 2]
    if len(cells) < 60:
        return s.corner
    usual = turned._middle_color([clean[p] for p in cells])
    level = sum(usual) or 1.0
    tone = {}
    for p in cells[::max(1, len(cells) // 700)]:
        here = sum(clean[p]) or 1.0
        if max(abs(a / here - b / level) for a, b in zip(clean[p], usual)) < 0.07:
            tone[p] = lighting.brightness(clean[p])
    if len(tone) < 0.5 * len(cells) / max(1, len(cells) // 700):
        return s.corner                             # painted all over
    band = _hull([(p % w + dx, p // w + dy) for p in range(w * h) if mask[p] for dx in (0, 1) for dy in (0, 1)])
    found, good = perspective.by_shade(band, tone, w)
    known = perspective.shades(s.corner, tone, w) if s.corner else 0.0
    return found if good > 0.75 and known < 0.8 else s.corner


def _angular(mask, w, h):
    """Could this outline be a box's? A box fills most of its rubber band and has no dents or holes."""
    cells = [p for p in range(w * h) if mask[p]]
    band = _hull([(p % w + dx, p // w + dy) for p in cells for dx in (0, 1) for dy in (0, 1)])
    area = abs(sum(a[0] * b[1] - a[1] * b[0] for a, b in zip(band, band[1:] + band[:1]))) / 2
    return len(cells) > 0.93 * area


def _hull(points):
    """The rubber band round some points when it is pulled tight."""
    pts, out = sorted(set(points)), []
    for order in (pts, pts[::-1]):
        part = []
        for p in order:
            while len(part) > 1 and (part[-1][0] - part[-2][0]) * (p[1] - part[-2][1]) <= \
                    (part[-1][1] - part[-2][1]) * (p[0] - part[-2][0]):
                part.pop()
            part.append(p)
        out += part[:-1]
    return out


def _box(s):
    """Flat sides from the near corner. The far corner is the near one turned half way round the middle, so the back
    is the front, twisted: the hidden sides are the ones you see, seen from behind."""
    w, h, mask, c = s.w, s.h, s.mask, s.corner
    cells = [p for p in range(w * h) if mask[p]]
    mx, my = sum(p % w for p in cells) / len(cells), sum(p // w for p in cells) / len(cells)
    front = {p: c.height(p % w, p // w) for p in cells}
    far = {p: c.height(2 * mx - p % w, 2 * my - p // w) for p in cells}
    rim = [p for p in cells if s.outline.away[p] < 1.5]
    level = sum(front[p] + far[p] for p in rim) / (2 * len(rim))
    s.front, s.back = [0.0] * (w * h), [0.0] * (w * h)
    for p in cells:
        a, b = front[p] - level, level - far[p]
        if a < b:                                   # they cross a little at the outline: meet in the middle
            a = b = (a + b) / 2
        s.front[p], s.back[p] = a, b
    for z in (s.front, s.back):                     # where the lines were a little off, the sides end in splinters
        new = {}
        for p in cells:
            if s.outline.away[p] < 4:
                near = sorted([z[q] for q in around(p, w, h, True) if mask[q]] + [z[p]])
                new[p] = near[len(near) // 2]
        for p, v in new.items():
            z[p] = v
    s.symmetry = Symmetry(TWIST, (mx, my), s.symmetry.axis, s.symmetry.scores)


def _box_light(sides, sun):
    """The way to the light from the shades of the sides: [(the way it faces, how bright)]. The darker a side, the
    closer it is to parallel with the sun's rays; past parallel it gets only the light that is everywhere."""
    best = (1e18, (0.0, -0.6, 0.8))
    for a in range(0, 360, 10) if sun is None else (0,):
        turn = math.radians(a) if sun is None else sun
        for e in range(8, 88, 4):
            high = math.radians(e)
            way = (math.cos(turn) * math.cos(high), math.sin(turn) * math.cos(high), math.sin(high))
            fall = [(max(0.0, sum(a * b for a, b in zip(n, way))), v) for n, v in sides]
            # brightness = everywhere + strength * fall; nearly a third of full light is everywhere in most pictures
            for rest in (0.2, 0.3, 0.4, 0.5):
                k = [rest + (1 - rest) * f for f, _ in fall]
                size = sum(a * v for a, (_, v) in zip(k, fall)) / sum(a * a for a in k)
                left = sum((v - size * a) ** 2 for a, (_, v) in zip(k, fall)) * (1 + abs(rest - 0.3))
                left += 0.5 + 0.02 * abs(e - 45)    # when several fit, the least odd one
                if left < best[0]:
                    best = (left, way)
    return best[1]


def _at(z, mask, w, h, x, y, other):
    """The height at a place between cells; ``other`` when the thing is not there."""
    x0, y0 = int(math.floor(x)), int(math.floor(y))
    total = weight = 0.0
    for dx, dy in ((0, 0), (1, 0), (0, 1), (1, 1)):
        xx, yy = x0 + dx, y0 + dy
        if 0 <= xx < w and 0 <= yy < h and mask[yy * w + xx]:
            k = (1 - abs(x - xx)) * (1 - abs(y - yy))
            total, weight = total + k * z[yy * w + xx], weight + k
    return total / weight if weight > 0.2 else other


def _halves(z, mask, w, h, sym):
    return [(z[p] + _at(z, mask, w, h, *sym.twin(p % w, p // w), z[p])) / 2 if mask[p] else 0.0 for p in range(w * h)]


def _colors(s, clean, which):
    """The front's colours with the light taken out, and the back's: the twin's place, evened out more."""
    w, h, mask, lamp, sym = s.w, s.h, s.mask, s.light, s.symmetry
    if s.corner:
        # each side has one angle to the light, so each has one brightness; the darkest is the light that is everywhere
        ways = {id(side): side[2] for side in s.corner.sides}
        cells = {k: [] for k in ways}
        for p in range(w * h):
            if mask[p]:
                cells[id(s.corner.side(p % w, p // w))].append(p)
        tone = {k: sorted(lighting.brightness(clean[p]) for p in c)[len(c) // 2] for k, c in cells.items() if c}
        most = max(tone.values())
        lit = [1.0] * (w * h)
        for k, c in cells.items():
            for p in c:
                lit[p] = max(0.2, tone[k] / most)
        lamp.way = _box_light([(ways[k], v) for k, v in tone.items()], s.sun)
        lamp.lit = lit
    lit = lamp.lit
    flat = []
    for p in range(w * h):
        if not mask[p]:
            flat.append((0.0, 0.0, 0.0))
            continue
        k = lighting.brightness(clean[p]) / lamp.paint[p] if lamp.shadow[p] and lamp.paint[p] else lit[p]
        flat.append(tuple(min(255.0, v / max(0.25, k)) for v in clean[p]))
    which, core = _inside_colors(s, which)
    s.color = paint_over(flat, w, h, core, which, 2)
    even = paint_over(flat, w, h, core, which, 3)
    s.back_color = [(0.0, 0.0, 0.0)] * (w * h)
    for p in range(w * h):
        if mask[p]:
            q = p
            if sym.kind == TWIST:
                x, y = sym.twin(p % w, p // w)
                x, y = int(x + 0.5), int(y + 0.5)
                if 0 <= x < w and 0 <= y < h and mask[y * w + x]:
                    q = y * w + x
            s.back_color[p] = even[q]
