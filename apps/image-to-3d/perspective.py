"""Perspective: where the lines of the picture go.

Straight edges are found first. Lines that are parallel in the world all run to one point in the picture, so wherever
**three lines** agree on a point, that point is a perspective point (a vanishing point; it can be far outside the
picture, or endlessly far for lines that are parallel in the picture too). At most three are kept, one for each
direction of a box: left, right and up.

The second use of "three lines" is a **corner**: a point inside the thing where one line of each direction ends. The
three edges of a box meet at right angles, and only one position in space looks like that, so the three sides follow
from the corner alone. Standard library only.
"""

import math


def edges(rgb, w, h):
    """How sharply the picture changes at each cell, and in which direction: (strength, gx, gy)."""
    out = [(0.0, 0.0, 0.0)] * (w * h)
    for y in range(1, h - 1):
        for x in range(1, w - 1):
            p = y * w + x
            best = (0.0, 0.0, 0.0)
            a, b, c, d, e, f, g, i = (rgb[p - w - 1], rgb[p - w], rgb[p - w + 1], rgb[p - 1], rgb[p + 1], rgb[p + w - 1], rgb[p + w],
                                      rgb[p + w + 1])
            for k in range(3):
                gx = c[k] + 2 * e[k] + i[k] - a[k] - 2 * d[k] - f[k]
                gy = f[k] + 2 * g[k] + i[k] - a[k] - 2 * b[k] - c[k]
                m = gx * gx + gy * gy
                if m > best[0]:
                    best = (m, gx, gy)
            out[p] = (math.sqrt(best[0]) / 8, best[1], best[2])
    return out


class Line:
    """A straight edge from (x0, y0) to (x1, y1)."""

    def __init__(self, x0, y0, x1, y1):
        self.x0, self.y0, self.x1, self.y1 = x0, y0, x1, y1
        self.length = math.hypot(x1 - x0, y1 - y0)
        self.dx, self.dy = (x1 - x0) / self.length, (y1 - y0) / self.length
        self.mx, self.my = (x0 + x1) / 2, (y0 + y1) / 2

    def miss(self, x, y):
        """How far the point is from the whole line."""
        return abs((x - self.mx) * self.dy - (y - self.my) * self.dx)

    def aim(self, point):
        """How many degrees the line points away from a perspective point (x, y, z); z 0 is endlessly far."""
        vx, vy = point[0] - self.mx * point[2], point[1] - self.my * point[2]
        n = math.hypot(vx, vy)
        return math.degrees(math.asin(min(1.0, abs(vx * self.dy - vy * self.dx) / n))) if n > 1e-9 else 0.0


ANGLES = 90


def lines(rgb, w, h, cells=None, most=24):
    """The straight edges, longest support first; only those on ``cells`` when given."""
    found = edges(rgb, w, h)
    strong = sorted((e[0] for e in found), reverse=True)
    limit = max(5.0, strong[len(strong) // 12] * 0.5)
    points = {}
    for y in range(1, h - 1):
        for x in range(1, w - 1):
            p = y * w + x
            m, gx, gy = found[p]
            if m < limit or (cells is not None and not cells[p]):
                continue
            # keep the ridge of the edge, placed between the cells where it really is
            ux, uy = gx / (8 * m), gy / (8 * m)
            if abs(ux) >= abs(uy):
                before, after = found[p - 1][0], found[p + 1][0]
            else:
                before, after = found[p - w][0], found[p + w][0]
            if m < before or m < after or before + after >= 2 * m:
                continue
            move = (after - before) / (2 * (2 * m - before - after))
            points[p] = (x + move, y, math.atan2(uy, ux) % math.pi, m) if abs(ux) >= abs(uy) else \
                        (x, y + move, math.atan2(uy, ux) % math.pi, m)
    turn = [(math.cos(k * math.pi / ANGLES), math.sin(k * math.pi / ANGLES)) for k in range(ANGLES)]
    votes = {}
    for p, (x, y, a, m) in points.items():
        k0 = round(a * ANGLES / math.pi)
        for k in range(k0 - 5, k0 + 6):
            c, s = turn[k % ANGLES]
            votes.setdefault((k % ANGLES, round(x * c + y * s)), []).append(p)
    out, shortest = [], max(8, 0.13 * max(w, h))
    # each candidate is tried once, best first; cells already used by a line do not count again
    for (k, r), who in sorted(votes.items(), key=lambda v: -len(v[1])):
        if len(out) >= most or len(who) < shortest * 0.6:
            break
        c, s = turn[k]
        near = [(y * c - x * s, x, y, p) for p, (x, y, a, m) in points.items()
                if abs(x * c + y * s - r) < 1.6 and abs((a - k * math.pi / ANGLES + math.pi / 2) % math.pi - math.pi / 2) < 0.3]
        near.sort()
        runs = [[]]
        for n in near:
            if runs[-1] and n[0] - runs[-1][-1][0] > 3.2:
                runs.append([])
            runs[-1].append(n)
        run = max(runs, key=len)
        line = _straight(run) if len(run) >= shortest * 0.6 else None
        if line is None or line.length < shortest:
            continue
        out.append(line)
        for p in [p for p, (x, y, _, _) in points.items() if line.miss(x, y) < 1.8
                  and -2 < (x - line.x0) * line.dx + (y - line.y0) * line.dy < line.length + 2]:
            del points[p]
    return out


def _straight(run):
    """The line through the points of one run, or None when they bend."""
    n = len(run)
    mx, my = sum(r[1] for r in run) / n, sum(r[2] for r in run) / n
    xx = sum((r[1] - mx) ** 2 for r in run)
    yy = sum((r[2] - my) ** 2 for r in run)
    xy = sum((r[1] - mx) * (r[2] - my) for r in run)
    a = math.atan2(2 * xy, xx - yy) / 2
    dx, dy = math.cos(a), math.sin(a)
    along = sorted(((r[1] - mx) * dx + (r[2] - my) * dy, (r[2] - my) * dx - (r[1] - mx) * dy) for r in run)
    length = along[-1][0] - along[0][0]
    if length < 4:
        return None
    third = max(1, n // 3)
    ends = [v for _, v in along[:third]] + [v for _, v in along[-third:]]
    middle = [v for _, v in along[third:-third]] or [0.0]
    # a circle bends by about length * length / 18 / radius: a short line must be straighter than a long one
    bend = max(0.1, min(0.3, length * length / 18 / 96))
    if abs(sum(ends) / len(ends) - sum(middle) / len(middle)) > bend or max(abs(v) for _, v in along) > 1.7:
        return None
    lo, hi = along[0][0], along[-1][0]
    return Line(mx + lo * dx, my + lo * dy, mx + hi * dx, my + hi * dy)


class Direction:
    """One direction of the world: the perspective ``point`` (x, y, z; z 0 is endlessly far) and its lines."""

    def __init__(self, point, members):
        self.point, self.lines = point, members

    def at(self, x, y):
        """Which way this direction runs at a place in the picture (a unit vector, either way round)."""
        vx, vy = self.point[0] - x * self.point[2], self.point[1] - y * self.point[2]
        n = math.hypot(vx, vy) or 1.0
        return vx / n, vy / n

    @property
    def place(self):
        """(x, y) in the picture, or None when it is endlessly far."""
        return (self.point[0] / self.point[2], self.point[1] / self.point[2]) if abs(self.point[2]) > 1e-9 else None


CLOSE = 4.0                     # degrees a line may point past a perspective point and still belong to it


def directions(found, w, h, least=3):
    """The perspective points, strongest first: each needs ``least`` lines."""
    left, out = list(found), []
    while len(out) < 3 and len(left) >= least:
        best = (0.0, None, [])
        for i, a in enumerate(left):
            for b in left[i + 1:]:
                point = _meet(a, b, w, h)
                if point is None:
                    continue
                own = [ln for ln in left if ln.aim(point) < CLOSE]
                # two edges lying on one line say nothing about where it goes
                if _apart(own) < 0.05 * max(w, h) or len(own) < least:
                    continue
                score = sum(ln.length * (1 - ln.aim(point) / CLOSE * 0.5) for ln in own)
                if score > best[0]:
                    best = (score, point, own)
        if best[1] is None:
            break
        out.append(Direction(_settle(best[1], best[2], w, h), best[2]))
        left = [ln for ln in left if ln not in best[2]]
    return out


def _meet(a, b, w, h):
    cross = a.dx * b.dy - a.dy * b.dx
    if abs(cross) > math.sin(math.radians(50)):
        return None                                 # a corner, not two lines going the same way
    if abs(cross) < math.sin(math.radians(1.5)):
        s = 1 if a.dx * b.dx + a.dy * b.dy > 0 else -1
        return a.dx + s * b.dx, a.dy + s * b.dy, 0.0
    t = ((b.mx - a.mx) * b.dy - (b.my - a.my) * b.dx) / cross
    x, y = a.mx + t * a.dx, a.my + t * a.dy
    for ln in (a, b):                               # a perspective point is not on the edge itself
        if abs((x - ln.mx) * ln.dx + (y - ln.my) * ln.dy) < ln.length * 0.75:
            return None
    return x, y, 1.0


def _apart(own):
    if len(own) < 2:
        return 0.0
    return max(ln.miss(own[0].mx, own[0].my) for ln in own)


def _settle(point, own, w, h):
    """Move the point to where all of its lines fit best."""
    xx = yy = xy = bx = by = 0.0
    for ln in own:
        nx, ny, k = -ln.dy, ln.dx, ln.length ** 2
        d = nx * ln.mx + ny * ln.my
        xx, yy, xy, bx, by = xx + k * nx * nx, yy + k * ny * ny, xy + k * nx * ny, bx + k * nx * d, by + k * ny * d
    det = xx * yy - xy * xy
    if det > 1e-6 * (xx + yy) ** 2:
        new = ((yy * bx - xy * by) / det, (xx * by - xy * bx) / det, 1.0)
        if all(ln.aim(new) < CLOSE for ln in own) and math.hypot(new[0] - w / 2, new[1] - h / 2) < 60 * max(w, h):
            return new
    return point


def camera(found, w, h):
    """How far the camera was, in cells, from two perspective points of directions at right angles; None when the
    picture does not say (everything far away looks flat)."""
    places = [d.place for d in found if d.place]
    for i, a in enumerate(places):
        for b in places[i + 1:]:
            f2 = -((a[0] - w / 2) * (b[0] - w / 2) + (a[1] - h / 2) * (b[1] - h / 2))
            if f2 > (0.8 * max(w, h)) ** 2:
                return min(math.sqrt(f2), 20.0 * max(w, h))
    return None


class Corner:
    """The near corner of a box at (x, y). ``ways``: its three edges as unit vectors in space, going away from the
    corner (x right, y down, z towards you, so z is negative)."""

    def __init__(self, x, y, ways):
        self.x, self.y, self.ways = x, y, ways
        # the side between two edges faces the opposite way of the third
        self.sides = []
        for k in range(3):
            i, j = (k + 1) % 3, (k + 2) % 3
            self.sides.append((i, j, tuple(-v for v in ways[k])))

    def side(self, x, y):
        """Which side a place in the picture is on: the two edges it lies between."""
        px, py = x - self.x, y - self.y
        best, which = -1e9, self.sides[0]
        for s in self.sides:
            a, b = self.ways[s[0]], self.ways[s[1]]
            det = a[0] * b[1] - a[1] * b[0]
            if abs(det) < 1e-9:
                continue
            u, v = (px * b[1] - py * b[0]) / det, (a[0] * py - a[1] * px) / det
            if min(u, v) > best:
                best, which = min(u, v), s
        return which

    def height(self, x, y):
        """How far towards you the box's surface is there; 0 at the corner, which is nearest."""
        n = self.side(x, y)[2]
        return -(n[0] * (x - self.x) + n[1] * (y - self.y)) / n[2]


def corner(found, ways, away, w, h):
    """The corner where three lines, one of each direction, end; None when there is none inside the thing. Two edges
    that meet are enough when the third can hardly be seen (two sides equally dark): it then runs the way the third
    of the ``ways`` (directions) does there."""
    reach, best, pick = 0.09 * max(w, h), 1e9, None
    for i, a in enumerate(found):
        for j in range(i + 1, len(found)):
            b = found[j]
            cross = a.dx * b.dy - a.dy * b.dx
            if abs(cross) < 0.2:
                continue
            t = ((b.mx - a.mx) * b.dy - (b.my - a.my) * b.dx) / cross
            x, y = a.mx + t * a.dx, a.my + t * a.dy
            if not (0 <= x < w and 0 <= y < h) or away[int(y) * w + int(x)] < 0.05 * max(w, h):
                continue
            (gap_a, way_a), (gap_b, way_b) = _end(a, x, y), _end(b, x, y)
            if max(gap_a, gap_b) > reach:
                continue
            thirds = []
            for c in found:
                gap, way = _end(c, x, y)
                if c is not a and c is not b and c.miss(x, y) < 0.03 * max(w, h) and gap < reach:
                    thirds.append((c.miss(x, y) + gap / 3 - 0.1 * c.length, way))
            for d in ways:
                if len(d.lines) >= 2 and a not in d.lines and b not in d.lines:
                    dx, dy = d.at(x, y)
                    side = -1 if dx * (way_a[0] + way_b[0]) + dy * (way_a[1] + way_b[1]) > 0 else 1
                    thirds.append((3.0, (side * dx, side * dy)))
            for cost, way in thirds:
                score = cost + (gap_a + gap_b) / 3 - 0.1 * (a.length + b.length)
                if score < best:
                    square = _square([way_a, way_b, way])
                    if square:
                        best, pick = score, Corner(x, y, square)
    return pick


def _end(line, x, y):
    """(how far the line's nearer end is, the direction from there along the line)."""
    a, b = math.hypot(line.x0 - x, line.y0 - y), math.hypot(line.x1 - x, line.y1 - y)
    return (a, (line.dx, line.dy)) if a <= b else (b, (-line.dx, -line.dy))


def _square(flat):
    """Three edges as seen in the picture -> three edges in space, at right angles to each other; None when no box
    looks like that. For right angles the picture's part and the depth's part of each pair must cancel out."""
    ab, bc, ca = (flat[i][0] * flat[(i + 1) % 3][0] + flat[i][1] * flat[(i + 1) % 3][1] for i in range(3))
    if not (ab < -0.03 and bc < -0.03 and ca < -0.03):
        return None
    depth = [math.sqrt(-ab * ca / bc), math.sqrt(-ab * bc / ca), math.sqrt(-bc * ca / ab)]
    out = []
    for (x, y), z in zip(flat, depth):
        n = math.sqrt(1 + z * z)
        out.append((x / n, y / n, -z / n))
    return out


def shades(c, tone, w):
    """How well the corner's three sides explain the shades: a side is one colour in one shade, so inside a side the
    shade stays and between sides it changes. 1: they explain all of it. ``tone``: {cell: brightness}."""
    sums = {}
    total = whole = square = 0.0
    for p, b in tone.items():
        t = sums.setdefault(c.side(p % w, p // w)[:2], [0, 0.0])
        t[0], t[1] = t[0] + 1, t[1] + b
        total, whole, square = total + 1, whole + b, square + b * b
    spread = square - whole * whole / total
    if len(sums) < 3 or min(n for n, _ in sums.values()) < 0.03 * total or spread < total * 9:
        return 0.0                                  # a side is missing, or it is all one shade
    return (sum(b * b / n for n, b in sums.values()) - whole * whole / total) / spread


def by_shade(band, tone, w):
    """(corner, how well it explains the shades) from the outline and the shades, for when the edges inside cannot be
    followed. A box's outline has six corners, and three of them, every other one, are joined to the near corner."""
    six = list(band)
    size = abs(_area(six))
    while len(six) > 6:                             # the corner that matters least goes first
        i = min(range(len(six)), key=lambda k: abs(_area([six[k - 1], six[k], six[(k + 1) % len(six)]])))
        del six[i]
    if len(six) < 6 or abs(_area(six)) < 0.94 * size:
        return None, 0.0
    ox, oy = sum(x for x, _ in six) / 6, sum(y for _, y in six) / 6
    best = (0.0, None)

    def at(x, y, three):
        ways = [(vx - x, vy - y) for vx, vy in three]
        if min(math.hypot(*v) for v in ways) < 3:
            return 0.0, None
        square = _square([(a / math.hypot(a, b), b / math.hypot(a, b)) for a, b in ways])
        c = Corner(x, y, square) if square else None
        return (shades(c, tone, w), c) if c else (0.0, None)
    for three in (six[0::2], six[1::2]):
        x, y = sum(v[0] for v in three) - 2 * ox, sum(v[1] for v in three) - 2 * oy
        now = at(x, y, three)
        for step in (6, 3, 1.5, 0.7):               # the camera is not endlessly far: the true place is near this one
            moved = True
            while moved:
                moved = False
                for dx, dy in ((step, 0), (-step, 0), (0, step), (0, -step)):
                    new = at(x + dx, y + dy, three)
                    if new[0] > now[0] + 1e-4:
                        now, x, y, moved = new, x + dx, y + dy, True
        if now[0] > best[0]:
            best = now
    return best[1], best[0]


def _area(points):
    return sum(a[0] * b[1] - a[1] * b[0] for a, b in zip(points, points[1:] + points[:1])) / 2
