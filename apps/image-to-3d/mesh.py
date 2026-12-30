"""The solid as corners and faces: to draw it from any side, and to save it.

Every cell of the thing gives one face in front and one behind. The corners on the outline belong to both, so the skin
is closed: no gaps, and a hole in the thing is a hole through the mesh. Standard library only.
"""

import math


class Mesh:
    """``points``: (x right, y up, z towards you), the middle at 0. ``faces``: point numbers, four or a few more each, turning left
    seen from outside. ``colors``: one (r, g, b) for each face. ``normals``: which way each face looks, evened out.
    ``at``: where its middle is in the picture, in cells. ``groups``: for a joined mesh, (first point, first face) of each part."""
    at, groups = (0.0, 0.0), ()


def make(s, step=1):
    """The mesh of a Solid. ``step`` 2 makes faces of 2 x 2 cells, for a smaller file."""
    if s.cylinder:
        return _all_round(s, step)
    if s.side:
        return _from_the_side(s, step)
    w, h = s.w, s.h
    if step > 1:
        small = _coarse(s, step)
        if sum(small.mask) >= 12:                   # a thin thing would be lost: keep its fine grid
            s, w, h = small, small.w, small.h
        else:
            step = 1
    mask, m = s.mask, Mesh()
    around = {}                                     # each corner of the grid: the cells of the thing touching it
    for p in range(w * h):
        if mask[p]:
            x, y = p % w, p // w
            for c in ((x, y), (x + 1, y), (x, y + 1), (x + 1, y + 1)):
                around.setdefault(c, []).append(p)
    place = _outline_even(around, mask, w, h)
    cx = sum(x for x, _ in place.values()) / len(place)
    cy = sum(y for _, y in place.values()) / len(place)
    front, back, points = {}, {}, []
    far = s.camera
    for c, cells in around.items():
        a = sum(s.front[p] for p in cells) / len(cells)
        b = sum(s.back[p] for p in cells) / len(cells)
        x, y = place[c]
        rim = len(cells) < 4
        heights = [(a + b) / 2 if s.corner else 0.0] if rim else [a, b]
        for i, z in enumerate(heights):
            px, py = x - cx, y - cy
            if far:                                 # what is nearer to the camera looks bigger than it is
                k = (far - z * step) / far
                ox, oy = cx - w / 2, cy - h / 2
                px, py = px * k + ox * (k - 1), py * k + oy * (k - 1)
            (front if i == 0 else back)[c] = len(points)
            points.append((px * step, -py * step, z * step))
        if rim:
            back[c] = front[c]
    m.points, m.faces, m.colors = points, [], []
    middles = {}

    def ring(p, x, y, which, z):
        """The corners of one cell's face. Where a side between two cells runs from outline to outline (the thing is
        one cell wide there), front and back would touch along it: a point in its middle keeps them apart."""
        corners, out = ((x, y), (x, y + 1), (x + 1, y + 1), (x + 1, y)), []
        for i, q in enumerate((p - 1, p + w, p + 1, p - w)):
            c, d = corners[i], corners[(i + 1) % 4]
            out.append(which[c])
            if front[c] == back[c] and front[d] == back[d] and _in(mask, w, h, x + (-1, 0, 1, 0)[i], y + (0, 1, 0, -1)[i]):
                key = (which is front, min(c, d), max(c, d))
                if key not in middles:
                    one, two = points[front[c]], points[front[d]]
                    level, high = (one[2] + two[2]) / 2, (z[p] + z[q]) / 2 * step
                    high = max(level + 0.05, high) if which is front else min(level - 0.05, high)
                    middles[key] = len(points)
                    points.append(((one[0] + two[0]) / 2, (one[1] + two[1]) / 2, high))
                out.append(middles[key])
        return out
    for p in range(w * h):
        if mask[p]:
            m.faces.append(ring(p, p % w, p // w, front, s.front))
            m.colors.append(s.color[p])
            m.faces.append(ring(p, p % w, p // w, back, s.back)[::-1])
            m.colors.append(s.back_color[p])
    m.normals = _normals(m, 0 if s.corner else 1)
    m.at = cx * step, cy * step
    m.size = max(math.sqrt(x * x + y * y + z * z) for x, y, z in m.points)
    return m


def _one_color(s):
    """The cylinder's colour when it has only one, else None. On polished metal the light makes stripes that run from
    end to end, all of one hue; print and paint do not. Such stripes are light, and light is not a colour."""
    c, columns = s.cylinder, []
    for i in range(-7, 8):
        a, column = i / 7 * 1.2, []
        for k in range(-8, 9):
            x, y, _ = c.place(k / 10, a)
            p = int(math.floor(y + 0.5)) * s.w + int(math.floor(x + 0.5))
            if 0 <= p < s.w * s.h and s.mask[p]:
                column.append(s.seen[p])
        if len(column) < 9:
            return None
        columns.append(column)
    every = [v for column in columns for v in column]
    cut = len(every) // 4                           # the middle, without the extremes
    usual = tuple(sum(sorted(v[i] for v in every)[cut:-cut]) / (len(every) - 2 * cut) for i in range(3))
    level = sum(usual) or 1.0
    odd = 0
    for column in columns:
        mean = sorted(sum(v) for v in column)[len(column) // 2]
        for v in column:
            here = sum(v) or 1.0
            hue = max(abs(a / here - b / level) for a, b in zip(v, usual))
            odd += abs(here - mean) > 75 or hue > 0.06 and here > 90
    if odd >= 0.08 * len(every):
        return None
    # as bright as where the light falls on it, though not as bright as its brightest gleam
    bright = sorted(sum(v) for v in every)[len(every) * 4 // 5]
    return tuple(min(255.0, v * bright / level) for v in usual)


def _all_round(s, step):
    """A cylinder, exactly round. What the picture shows is on the side towards you; the far side is the same again,
    seen as in a mirror, so the colours meet at the edges."""
    c, m = s.cylinder, Mesh()
    around, along = max(12, 72 // step), max(4, 32 // step)
    rounds = max(2, 8 // step)
    m.points, m.faces, m.colors = [], [], []
    usual = [s.color[p] for p in range(s.w * s.h) if s.mask[p]]

    def color(x, y):
        x, y = int(math.floor(x + 0.5)), int(math.floor(y + 0.5))
        if 0 <= x < s.w and 0 <= y < s.h and s.mask[y * s.w + x]:
            return s.color[y * s.w + x]
        return usual[len(usual) // 2]
    whole = _one_color(s)

    def ring(where, r):
        first = len(m.points)
        for i in range(around):
            x, y, z = c.place(where, 2 * math.pi * i / around, r)
            m.points.append((x - c.middle[0], c.middle[1] - y, z))
        return [first + i for i in range(around)]
    rings = [ring(2 * k / along - 1, c.radius) for k in range(along + 1)]
    inner = 1 - 1.2 / c.radius                      # the outermost cells are half background
    for k in range(along):
        # not from the rim itself: there the round side and the round end are in one cell
        where = max(-0.95, min(0.93, (2 * k + 1) / along - 1))
        for i in range(around):
            j, angle = (i + 1) % around, 2 * math.pi * (i + 0.5) / around
            a = math.atan2(math.sin(angle) * inner, abs(math.cos(angle)))       # the far side is the near side again
            x, y, _ = c.place(where, a, c.radius)
            m.faces.append([rings[k][i], rings[k][j], rings[k + 1][j], rings[k + 1][i]])
            m.colors.append(whole or color(x, y))
    for end, edge in ((1, rings[-1]), (-1, rings[0])):          # the end you see, and the other one just like it
        for k in range(rounds, 0, -1):
            r = c.radius * (k - 1) / rounds
            next_edge = ring(end, r) if k > 1 else None
            if k == 1:
                x, y, z = c.place(end, 0.0, 0.0)
                m.points.append((x - c.middle[0], c.middle[1] - y, z))
            for i in range(around):
                j = (i + 1) % around
                face = [edge[i], edge[j]] + ([next_edge[j], next_edge[i]] if next_edge else [len(m.points) - 1])
                x, y, _ = c.place(1, 2 * math.pi * (i + 0.5) / around, c.radius * (k - 0.5) / rounds * 0.93)
                m.faces.append(face if end > 0 else face[::-1])
                m.colors.append(whole or color(x, y))
            edge = next_edge
    if volume(m) < 0:
        m.faces = [f[::-1] for f in m.faces]
    m.normals = _normals(m, 0)
    m.at = c.middle[0] + 0.5, c.middle[1] + 0.5
    m.size = max(math.sqrt(x * x + y * y + z * z) for x, y, z in m.points)
    return m


def _from_the_side(s, step):
    """An S that lies in the line of sight: a tube along its path. Each place takes the colours the picture has at that
    height; the half you do not see is the half you see, turned round the middle."""
    d, m = s.side, Mesh()
    m.points, m.faces, m.colors = [], [], []
    path, around = d.path[::max(1, min(step, 4))], max(8, 32 // step)       # both halves stay the same: 96 and 64 divide
    ax, ay = d.axis
    usual = [s.color[p] for p in range(s.w * s.h) if s.mask[p]]

    def color(t, v):
        x, y = d.middle[0] + t * ax - v * ay, d.middle[1] + t * ay + v * ax
        x, y = int(math.floor(x + 0.5)), int(math.floor(y + 0.5))
        if 0 <= x < s.w and 0 <= y < s.h and s.mask[y * s.w + x]:
            return s.color[y * s.w + x]
        return usual[len(usual) // 2]
    # round ends: the last places get narrower, out to a point one radius further on
    stops = []
    for i, (t, z, r) in enumerate(path):
        a, b = path[max(0, i - 1)], path[min(len(path) - 1, i + 1)]
        k = math.hypot(b[0] - a[0], b[1] - a[1]) or 1.0
        stops.append((t, z, r, (b[0] - a[0]) / k, (b[1] - a[1]) / k))
    if d.full:
        first, last = stops[0], stops[-1]
        for sign, (t, z, r, dt, dz) in ((-1, first), (1, last)):
            for angle in (25, 50, 72):
                c = math.radians(angle)
                more = (t + sign * r * math.sin(c) * dt, z + sign * r * math.sin(c) * dz, r * math.cos(c), dt, dz)
                stops = [more] + stops if sign < 0 else stops + [more]

    def point(t, z, v):
        x, y = t * ax - v * ay, t * ay + v * ax
        m.points.append((x, -y, z))
        return len(m.points) - 1
    rings = []
    for t, z, r, dt, dz in stops:
        turn = [2 * math.pi * i / around for i in range(around)]
        rings.append([point(t - r * math.cos(a) * dz, z + r * math.cos(a) * dt, r * math.sin(a)) for a in turn])
    for k in range(len(rings) - 1):
        t, r = (stops[k][0] + stops[k + 1][0]) / 2, (stops[k][2] + stops[k + 1][2]) / 2
        for i in range(around):
            j = (i + 1) % around
            v = 0.9 * r * math.sin(2 * math.pi * (i + 0.5) / around)
            m.faces.append([rings[k][i], rings[k][j], rings[k + 1][j], rings[k + 1][i]])
            one, two = color(t, v), color(-t, -v)   # the twin half: both get the middle of the two
            m.colors.append(tuple((a + b) / 2 for a, b in zip(one, two)))
    for ring, (t, z, r, dt, dz), sign in ((rings[0], stops[0], -1), (rings[-1], stops[-1], 1)):
        tip = point(t + sign * dt * r * 0.3 * d.full, z + sign * dz * r * 0.3 * d.full, 0.0)
        for i in range(around):
            j = (i + 1) % around
            m.faces.append([ring[j], ring[i], tip] if sign < 0 else [ring[i], ring[j], tip])
            m.colors.append(color(t, 0.0))
    if volume(m) < 0:
        m.faces = [f[::-1] for f in m.faces]
    m.normals = _normals(m, 1 if d.full else 0)
    m.at = d.middle[0] + 0.5, d.middle[1] + 0.5
    m.size = max(math.sqrt(x * x + y * y + z * z) for x, y, z in m.points)
    return m


def _coarse(s, step):
    """The same solid on a grid ``step`` times coarser."""
    from solid import Solid
    from outline import _tidy
    w, h = (s.w + step - 1) // step, (s.h + step - 1) // step
    out = Solid()
    out.w, out.h, out.corner, out.camera = w, h, s.corner, s.camera / step if s.camera else None
    mask, cells = bytearray(w * h), {}
    for p in range(s.w * s.h):
        if s.mask[p]:
            cells.setdefault(p // s.w // step * w + p % s.w // step, []).append(p)
    for q, own in cells.items():
        mask[q] = 2 * len(own) >= step * step
    out.mask = mask = _tidy(mask, w, h)
    out.front, out.back = [0.0] * (w * h), [0.0] * (w * h)
    out.color, out.back_color = [(0.0, 0.0, 0.0)] * (w * h), [(0.0, 0.0, 0.0)] * (w * h)
    everything = [p for p in range(s.w * s.h) if s.mask[p]]
    for q in range(w * h):
        if not mask[q]:
            continue
        x, y = q % w * step, q // w * step
        own = cells.get(q) or [min(everything, key=lambda p: (p % s.w - x) ** 2 + (p // s.w - y) ** 2)]
        n = len(own)
        out.front[q] = sum(s.front[p] for p in own) / n / step
        out.back[q] = sum(s.back[p] for p in own) / n / step
        out.color[q] = tuple(sum(s.color[p][i] for p in own) / n for i in range(3))
        out.back_color[q] = tuple(sum(s.back_color[p][i] for p in own) / n for i in range(3))
    return out


def _outline_even(around, mask, w, h):
    """Where each grid corner goes: the ones on the outline move to the middle of their neighbours along it, twice,
    which turns the outline's steps into slopes."""
    place = {c: (float(c[0]), float(c[1])) for c in around}
    links = {}
    for (x, y), cells in around.items():
        for dx, dy, one, two in ((1, 0, (0, -1), (0, 0)), (0, 1, (-1, 0), (0, 0))):
            a = _in(mask, w, h, x + one[0], y + one[1])
            b = _in(mask, w, h, x + two[0], y + two[1])
            if a != b:                              # the outline runs along this side of a cell
                links.setdefault((x, y), []).append((x + dx, y + dy))
                links.setdefault((x + dx, y + dy), []).append((x, y))
    for _ in range(2):
        new = dict(place)
        for c, near in links.items():
            if len(near) == 2:
                (ax, ay), (bx, by), (x, y) = place[near[0]], place[near[1]], place[c]
                new[c] = ((ax + bx + 2 * x) / 4, (ay + by + 2 * y) / 4)
        place = new
    return place


def _in(mask, w, h, x, y):
    return bool(0 <= x < w and 0 <= y < h and mask[y * w + x])


def _normals(m, rounds):
    """Each face's direction; with ``rounds`` it is mixed with its neighbours', so a round thing looks round."""
    flat = []
    for f in m.faces:
        a, b, c, d = (m.points[f[0]], m.points[f[1]], m.points[f[2]], m.points[f[-1]])
        ux, uy, uz = c[0] - a[0], c[1] - a[1], c[2] - a[2]
        vx, vy, vz = d[0] - b[0], d[1] - b[1], d[2] - b[2]
        n = (uy * vz - uz * vy, uz * vx - ux * vz, ux * vy - uy * vx)
        k = math.sqrt(n[0] ** 2 + n[1] ** 2 + n[2] ** 2) or 1.0
        flat.append((n[0] / k, n[1] / k, n[2] / k))
    for _ in range(rounds):
        at = [[0.0, 0.0, 0.0] for _ in m.points]
        for f, n in zip(m.faces, flat):
            for i in f:
                v = at[i]
                v[0] += n[0]
                v[1] += n[1]
                v[2] += n[2]
        new = []
        for f in m.faces:
            x, y, z = (sum(at[i][k] for i in f) for k in range(3))
            k = math.sqrt(x * x + y * y + z * z) or 1.0
            new.append((x / k, y / k, z / k))
        flat = new
    return flat


def join(meshes, apart=0.0):
    """The parts put together as one mesh, each still closed by itself. ``apart``: pull them away from the middle, 1 for
    as far again as they are from it already."""
    boxes = []
    for m in meshes:
        x, y = m.at[0], -m.at[1]
        boxes.append((x + min(p[0] for p in m.points), x + max(p[0] for p in m.points),
                      y + min(p[1] for p in m.points), y + max(p[1] for p in m.points)))

    def middle(places):
        return (min(b[0] for b in places) + max(b[1] for b in places)) / 2, (min(b[2] for b in places) + max(b[3] for b in places)) / 2
    cx, cy = middle(boxes)
    # everything moves away from the biggest part, which comes first
    hx, hy = middle(boxes[:1])
    moves = []
    for m, box in zip(meshes, boxes):
        x, y = middle([box])
        moves.append((m.at[0] + (x - hx) * apart, -m.at[1] + (y - hy) * apart))
    if apart:
        cx, cy = middle([(a - m.at[0] + b[0], a - m.at[0] + b[1], c + m.at[1] + b[2], c + m.at[1] + b[3])
                         for m, b, (a, c) in zip(meshes, boxes, moves)])
    out = Mesh()
    out.points, out.faces, out.colors, out.normals, out.groups = [], [], [], [], []
    out.at = cx, -cy
    for m, (x, y) in zip(meshes, moves):
        first = len(out.points)
        out.groups.append((first, len(out.faces)))
        out.points += [(px + x - cx, py + y - cy, z) for px, py, z in m.points]
        out.faces += [[i + first for i in f] for f in m.faces]
        out.colors += m.colors
        out.normals += m.normals
    out.size = max(math.sqrt(x * x + y * y + z * z) for x, y, z in out.points)
    return out


def volume(m):
    """The space inside, in cubic cells. Only right for a closed skin."""
    total = 0.0
    for f in m.faces:
        a = m.points[f[0]]
        for i in range(1, len(f) - 1):
            b, c = m.points[f[i]], m.points[f[i + 1]]
            total += a[0] * (b[1] * c[2] - b[2] * c[1]) + a[1] * (b[2] * c[0] - b[0] * c[2]) + a[2] * (b[0] * c[1] - b[1] * c[0])
    return total / 6


def thicken(m, k):
    """The same mesh, ``k`` times as thick."""
    out = Mesh()
    out.points = [(x, y, z * k) for x, y, z in m.points]
    out.faces, out.colors, out.at, out.groups = m.faces, m.colors, m.at, m.groups
    out.normals = []
    for x, y, z in m.normals:                       # a flatter thing's sides look more to the front
        z /= k
        n = math.sqrt(x * x + y * y + z * z) or 1.0
        out.normals.append((x / n, y / n, z / n))
    out.size = max(math.sqrt(x * x + y * y + z * z) for x, y, z in out.points)
    return out


class Bend:
    """Space pushed outward around a point (x, y, z) of the view: most near it, nothing at ``reach`` and beyond. What
    is there goes along, so a line in space becomes a curve around the point."""
    FORCE = 0.8                     # below 1, space is never folded over itself
    DEEP = 0.35                     # depth counts half: what is behind the point is bent as well

    def __init__(self, x, y, z, reach):
        self.x, self.y, self.z, self.reach = x, y, z, reach

    def __call__(self, x, y, z):
        dx, dy, dz = x - self.x, y - self.y, z - self.z
        near = 1 - (dx * dx + dy * dy + (dz * self.DEEP) ** 2) / self.reach ** 2
        if near <= 0:
            return x, y, z
        k = 1 + self.FORCE * near * near
        return self.x + dx * k, self.y + dy * k, self.z + dz * k


def _facing(a, b, c, d):
    """The way a face with these corners looks, as a unit vector."""
    ux, uy, uz = c[0] - a[0], c[1] - a[1], c[2] - a[2]
    vx, vy, vz = d[0] - b[0], d[1] - b[1], d[2] - b[2]
    x, y, z = uy * vz - uz * vy, uz * vx - ux * vz, ux * vy - uy * vx
    n = math.sqrt(x * x + y * y + z * z) or 1.0
    return x / n, y / n, z / n


def draw(m, turn, tilt, width, height, lamp=(-0.45, 0.55, 0.7), dark=0.38, zoom=1.0, bend=None):
    """The mesh seen after turning it ``turn`` degrees round its upright axis and tipping it ``tilt`` degrees towards
    you: a list of (r, g, b) whole numbers or None (nothing there), row by row. The lamp stays where it is. ``bend``: a
    Bend in the places of this view (x right, y down, z towards you), or None."""
    ct, st = math.cos(math.radians(turn)), math.sin(math.radians(turn))
    cp, sp = math.cos(math.radians(tilt)), math.sin(math.radians(tilt))
    k = min(width, height) * 0.47 / m.size * zoom
    mx, my = width / 2 - 0.5, height / 2 - 0.5
    seen = []
    for x, y, z in m.points:
        x, z = x * ct + z * st, z * ct - x * st
        y, z = y * cp - z * sp, z * cp + y * sp
        seen.append((mx + x * k, my - y * k, z * k))
    flat = seen
    if bend:
        seen = [bend(*p) for p in flat]
    # the lamp and the eye, turned the other way: cheaper than turning every face
    def undo(x, y, z):
        y, z = y * cp + z * sp, z * cp - y * sp
        return x * ct - z * st, y, z * ct + x * st
    n = math.sqrt(sum(v * v for v in lamp))
    lx, ly, lz = undo(*(v / n for v in lamp))
    out, depth = [None] * (width * height), [-1e9] * (width * height)
    for f, color, (nx, ny, nz) in zip(m.faces, m.colors, m.normals):
        ring = [seen[i] for i in f]
        area = 0.0
        ax, ay, _ = ring[-1]
        for bx, by, _ in ring:
            area += bx * ay - ax * by
            ax, ay = bx, by
        if area <= 0:                               # it looks away from you
            continue
        xs, ys = [p[0] for p in ring], [p[1] for p in ring]
        x0, x1 = max(0, math.ceil(min(xs) - 0.02)), min(width - 1, math.floor(max(xs) + 0.02))
        y0, y1 = max(0, math.ceil(min(ys) - 0.02)), min(height - 1, math.floor(max(ys) + 0.02))
        if x0 > x1 or y0 > y1:
            continue
        z = sum(p[2] for p in ring) / len(ring)
        shade = nx * lx + ny * ly + nz * lz
        if bend and any(seen[i] is not flat[i] and seen[i] != flat[i] for i in f):     # the light sees the bend too
            four = f[0], f[1], f[2], f[-1]
            a, b = _facing(*(flat[i] for i in four)), _facing(*(seen[i] for i in four))
            # in the view y runs down, so these faces look the other way round
            shade += ((a[0] - b[0]) * lamp[0] - (a[1] - b[1]) * lamp[1] + (a[2] - b[2]) * lamp[2]) / n
        shade = dark + (1.04 - dark) * (shade if shade > 0 else 0.0)
        paint = None
        for y in range(y0, y1 + 1):
            for x in range(x0, x1 + 1):
                p = y * width + x
                if z <= depth[p]:
                    continue
                ax, ay, _ = ring[-1]
                for bx, by, _ in ring:
                    if (bx - ax) * (y - ay) - (by - ay) * (x - ax) > 0.02:
                        break
                    ax, ay = bx, by
                else:
                    if paint is None:
                        paint = tuple(min(255, int(c * shade)) for c in color)
                    out[p], depth[p] = paint, z
    # sides seen nearly edge-on can leave single dots open: close them with what is beside them
    fill = {}
    for p in range(width + 1, width * (height - 1) - 1):
        if out[p] is None:
            near = [c for c in (out[p - 1], out[p + 1], out[p - width], out[p + width]) if c]
            if len(near) >= 3 or len(near) == 2 and ((out[p - 1] and out[p + 1]) or (out[p - width] and out[p + width])):
                fill[p] = near[0]
    for p, c in fill.items():
        out[p] = c
    return out


def obj(m, name="thing"):
    """The mesh as an OBJ file's text, a colour after each point (Blender and MeshLab read them). Each part of a joined
    mesh is an object of its own there."""
    colors, count = [[0.0, 0.0, 0.0] for _ in m.points], [0] * len(m.points)
    for f, c in zip(m.faces, m.colors):
        for i in f:
            count[i] += 1
            for k in range(3):
                colors[i][k] += c[k]
    out = ["# Made by KOS Image to 3D"]
    starts = [*(m.groups or [(0, 0)]), (len(m.points), len(m.faces))]
    for i, ((p0, f0), (p1, f1)) in enumerate(zip(starts, starts[1:]), 1):
        out.append(f"o {name}" + (f"-{i}" if m.groups else ""))
        for (x, y, z), c, n in zip(m.points[p0:p1], colors[p0:p1], count[p0:p1]):
            r, g, b = (v / (n or 1) / 255 for v in c)
            out.append(f"v {x:.2f} {y:.2f} {z:.2f} {r:.2f} {g:.2f} {b:.2f}")
        out += ["f " + " ".join(str(i + 1) for i in f) for f in m.faces[f0:f1]]
    return "\n".join(out) + "\n"
