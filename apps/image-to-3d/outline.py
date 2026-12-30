"""Find the thing in the picture: a window grows out of a point, then a rubber band closes on the shape.

1. **What is behind it.** The colours along the picture's edge are the background: up to three surfaces (a wall, a
   floor, a sky), each allowed to get lighter or darker across the picture. What fits none of them is the thing.
2. **Window.** From a point inside the thing a window grows, by big steps first and small ones after, until none of
   its sides touches the thing any more.
3. **Rubber band.** The band starts as that window and is pressed inwards from all around by a ball: a big ball first,
   which closes on the large shape, then smaller ones, which get into the small dents.
4. **Negative space.** The empty space the band ended up in, and the holes it cannot reach. How far each cell of the
   thing is from the nearest empty one is worked out here too; the balloon in ``solid.py`` grows by it.

Grids are flat lists, row by row. Standard library only.
"""

import math

BALLS = (12, 6, 3, 1)           # sizes of the ball that presses the band in, as parts of 96 cells
MAX_SURFACES = 3


def _median(values):
    s = sorted(values)
    return s[len(s) // 2] if s else 0.0


def _solve(rows, right):
    """A small linear system by elimination; None when it has no single answer."""
    n = len(rows)
    m = [list(r) + [b] for r, b in zip(rows, right)]
    for i in range(n):
        k = max(range(i, n), key=lambda j: abs(m[j][i]))
        if abs(m[k][i]) < 1e-9:
            return None
        m[i], m[k] = m[k], m[i]
        for j in range(n):
            if j != i:
                f = m[j][i] / m[i][i]
                m[j] = [a - f * b for a, b in zip(m[j], m[i])]
    return [m[i][n] / m[i][i] for i in range(n)]


def _surface(points, rgb, w):
    """A colour that changes evenly across the picture, fitted to ``points``: ((c, cx, cy) for r, g and b)."""
    n = len(points)
    if n < 12:
        flat = [_median(rgb[p][c] for p in points) for c in range(3)]
        return [(v, 0.0, 0.0) for v in flat]
    sums = [[0.0] * 3 for _ in range(3)]
    right = [[0.0] * 3 for _ in range(3)]
    for p in points:
        row = (1.0, p % w / w, p // w / w)
        for i in range(3):
            for j in range(3):
                sums[i][j] += row[i] * row[j]
            for c in range(3):
                right[c][i] += row[i] * rgb[p][c]
    for i in range(1, 3):
        sums[i][i] += n * 0.002                     # points in one line say nothing about the other direction
    return [tuple(_solve(sums, right[c]) or (_median(rgb[p][c] for p in points), 0.0, 0.0)) for c in range(3)]


def _off(surface, color, x, y):
    return math.sqrt(sum((color[c] - s[0] - s[1] * x - s[2] * y) ** 2 for c, s in enumerate(surface)))


def background(rgb, w, h):
    """The surfaces behind the thing, from the picture's edge: a list of (surface, how much it varies)."""
    edge = sorted({y * w + x for y in range(h) for x in range(w) if x < 2 or y < 2 or x >= w - 2 or y >= h - 2})
    left, found = edge, []
    while left and len(found) < MAX_SURFACES and len(left) > len(edge) * 0.06:
        # start from the colour that most of what is left is near to
        sample = left[::max(1, len(left) // 60)]
        start = min(sample, key=lambda p: _median(math.dist(rgb[p], rgb[q]) for q in sample)
                    if not found else sum(min(60.0, math.dist(rgb[p], rgb[q])) for q in sample))
        near = [p for p in left if math.dist(rgb[p], rgb[start]) < 45]
        for _ in range(4):
            s = _surface(near, rgb, w)
            offs = {p: _off(s, rgb[p], p % w / w, p // w / w) for p in left}
            spread = _median(offs[p] for p in near)
            limit = max(10.0, 3.5 * spread)
            again = [p for p in left if offs[p] < limit]
            if not again or again == near:
                break
            near = again
        sides = {n for p in near for n, on in enumerate((p % w < 2, p % w >= w - 2, p // w < 2, p // w >= h - 2)) if on}
        if found and len(sides) < 2:                # it touches one side only: that is the thing, cut off by the frame
            left = [p for p in left if p not in set(near)]
            continue
        found.append((s, spread))
        left = [p for p in left if offs[p] >= max(16.0, 4 * spread)]
    return found


def difference(rgb, w, h, surfaces):
    """How far every cell's colour is from the nearest background surface."""
    out = []
    for i, c in enumerate(rgb):
        x, y = i % w / w, i // w / w
        out.append(min((_off(s, c, x, y) for s, _ in surfaces), default=255.0))
    return out


def _limit(values, least):
    """The value that best splits the numbers into two groups (Otsu), never under ``least``."""
    bins = [0] * 128
    for v in values:
        bins[min(127, int(v / 2))] += 1
    total, all_sum = len(values), sum(i * n for i, n in enumerate(bins))
    below = below_sum = 0
    best, at = -1.0, 0
    for i, n in enumerate(bins):
        below, below_sum = below + n, below_sum + i * n
        if below and below < total:
            a, b = below_sum / below, (all_sum - below_sum) / (total - below)
            score = below * (total - below) * (a - b) ** 2
            if score > best:
                best, at = score, i
    return max(least, min(60.0, (at + 1) * 2 * 0.6))      # a little under the split: a dim side is still the thing


def pieces(cells, w, h, corners=False):
    """Connected groups of the True cells, biggest first."""
    seen, out = bytearray(w * h), []
    for s in range(w * h):
        if not cells[s] or seen[s]:
            continue
        seen[s], group, at = 1, [s], 0
        while at < len(group):
            p = group[at]
            at += 1
            for q in around(p, w, h, corners):
                if cells[q] and not seen[q]:
                    seen[q] = 1
                    group.append(q)
        out.append(group)
    return sorted(out, key=len, reverse=True)


def around(p, w, h, corners=False):
    x, y = p % w, p // w
    out = []
    if x:
        out.append(p - 1)
    if x < w - 1:
        out.append(p + 1)
    if y:
        out.append(p - w)
    if y < h - 1:
        out.append(p + w)
    if corners:
        out += [p + dy * w + dx for dx, dy in ((-1, -1), (1, -1), (-1, 1), (1, 1)) if 0 <= x + dx < w and 0 <= y + dy < h]
    return out


def distance(cells, w, h):
    """How far each True cell is from the nearest cell that is not (beyond the picture's edge does not count):
    exact straight-line distance, in cells."""
    far = 1e9

    def one_way(f):                                 # squared distance along one line (Felzenszwalb and Huttenlocher)
        n = len(f)
        v, z, k = [0] * n, [0.0] * (n + 1), 0
        z[0], z[1] = -far, far
        for q in range(1, n):
            s = (f[q] + q * q - f[v[k]] - v[k] * v[k]) / (2 * q - 2 * v[k])
            while k and s <= z[k]:
                k -= 1
                s = (f[q] + q * q - f[v[k]] - v[k] * v[k]) / (2 * q - 2 * v[k])
            k += 1
            v[k], z[k], z[k + 1] = q, s, far
        out, k = [], 0
        for q in range(n):
            while z[k + 1] < q:
                k += 1
            out.append((q - v[k]) ** 2 + f[v[k]])
        return out
    big = float((w + h) ** 2)
    columns = [one_way([big if cells[y * w + x] else 0.0 for y in range(h)]) for x in range(w)]
    out = []
    for y in range(h):
        out += [math.sqrt(v) for v in one_way([columns[x][y] for x in range(w)])]
    return out


def window(cells, w, h, seed):
    """Grow a window out of the point ``seed`` until no side of it touches the thing: big steps, then small ones.
    Returns (every size it had, the last one), each as (x0, y0, x1, y1), the last cells included."""
    x0 = x1 = seed % w
    y0 = y1 = seed // w
    sizes = [(x0, y0, x1, y1)]

    def column(x, a, b):
        return any(cells[y * w + x] for y in range(a, b + 1))

    def row(y, a, b):
        return any(cells[y * w + x] for x in range(a, b + 1))
    for step in (max(w, h) // 8, max(w, h) // 24, 1):
        step = max(1, step)
        moved = True
        while moved:
            moved = False
            for _ in range(step):
                a = x0 - 1 if x0 and column(x0, y0, y1) else x0
                b = x1 + 1 if x1 < w - 1 and column(x1, y0, y1) else x1
                c = y0 - 1 if y0 and row(y0, x0, x1) else y0
                d = y1 + 1 if y1 < h - 1 and row(y1, x0, x1) else y1
                moved = moved or (a, c, b, d) != (x0, y0, x1, y1)
                x0, y0, x1, y1 = a, c, b, d
            if moved:
                sizes.append((x0, y0, x1, y1))
    return sizes, (x0, y0, x1, y1)


def press(cells, w, h, box):
    """The rubber band closing on the thing inside ``box``. For each ball size, the cells the ball cannot be rolled
    into from outside; the last one is the outline itself. A ball is a cell with ``size`` cells of room around it."""
    x0, y0, x1, y1 = box
    # one cell of empty space all round, so the ball can always start outside
    bw, bh = x1 - x0 + 3, y1 - y0 + 3
    room = bytearray(bw * bh)
    for y in range(y0, y1 + 1):
        for x in range(x0, x1 + 1):
            room[(y - y0 + 1) * bw + x - x0 + 1] = cells[y * w + x]
    away = distance([not c for c in room], bw, bh)
    stages = []
    for part in (*BALLS, 0):
        ball = part * max(w, h) / 96
        start = [p for p in range(bw * bh) if p % bw in (0, bw - 1) or p // bw in (0, bh - 1)]
        # from the frame the ball comes in from further out, so all of the frame counts as reached
        free = bytearray(bw * bh)
        queue = list(start)
        for p in start:
            free[p] = 1
        at = 0
        while at < len(queue):
            p = queue[at]
            at += 1
            for q in around(p, bw, bh):
                edge = min(q % bw, bw - 1 - q % bw, q // bw, bh - 1 - q // bw)
                if not free[q] and not room[q] and (away[q] > ball or edge < 1):
                    free[q] = 1
                    queue.append(q)
        if ball:                                    # the ball is as wide as its size, not a point
            near = distance([not f for f in free], bw, bh)
            free = [near[p] <= ball * 0.9 and not room[p] for p in range(bw * bh)]
        out = bytearray(w * h)
        for y in range(y0, y1 + 1):
            for x in range(x0, x1 + 1):
                out[y * w + x] = not free[(y - y0 + 1) * bw + x - x0 + 1]
        stages.append(out)
    return stages


def shadows(rgb, w, h, surfaces, cells):
    """The cells of ``cells`` that are only the background in shadow: the same colour as what is behind, evenly darker."""
    out = bytearray(w * h)
    for i in range(w * h):
        if not cells[i]:
            continue
        x, y = i % w / w, i // w / w
        for s, _ in surfaces:
            back = [max(1.0, a + b * x + c * y) for a, b, c in s]
            ratio = [v / b for v, b in zip(rgb[i], back)]
            mean = sum(ratio) / 3
            if 0.12 < mean < 0.97 and max(ratio) - min(ratio) < 0.10 * max(0.6, mean) and max(back) > 40:
                out[i] = 1
                break
    return out


class Outline:
    """What was found. ``mask`` is the thing, ``holes`` the empty space inside it, ``shadow`` the shadow it throws,
    ``away`` each cell's distance from empty space; ``windows``, ``box`` and ``bands`` are the steps, to be shown."""


def find(picture, seed=None):
    """The thing at ``seed`` (a cell), or the one that stands out most."""
    w, h, rgb = picture.width, picture.height, picture.rgb
    o = Outline()
    o.shadow = bytearray(w * h)
    o.surfaces = background(rgb, w, h)
    if picture.alpha and min(picture.alpha) < 128 < max(picture.alpha):     # the picture says itself what is empty
        cells = bytearray(a >= 128 for a in picture.alpha)
        o.surfaces = []
    else:
        diff = difference(rgb, w, h, o.surfaces)
        noise = max((n for _, n in o.surfaces), default=0.0)
        least = max(11.0, 3.5 * noise)
        # a strong shadow must not decide what counts as different: it is left out when the limit is chosen
        dark = shadows(rgb, w, h, o.surfaces, bytearray(d > least for d in diff))
        limit = _limit([d for d, k in zip(diff, dark) if not k], least)
        # what is clearly different, and everything fainter that is joined to it
        cells = bytearray(d > max(least, 0.4 * limit) for d in diff)
        for g in pieces(cells, w, h):
            if sum(diff[p] > limit for p in g) < max(3, len(g) * 0.1):
                for p in g:
                    cells[p] = 0
        dark = shadows(rgb, w, h, o.surfaces, cells)
        solid = bytearray(c and not d for c, d in zip(cells, dark))
        if sum(solid) > 0.45 * sum(cells) or _is_shadow(rgb, w, h, cells, dark):
            # what looks like shadow but is walled in by the thing is a dark part of the thing
            inside = press(solid, w, h, (0, 0, w - 1, h - 1))[2]
            deep = distance(inside, w, h)
            walled = bytearray(dark[i] and inside[i] and deep[i] > 1.5 for i in range(w * h))
            for i in range(w * h):
                if dark[i] and not walled[i]:
                    o.shadow[i], cells[i] = 1, 0
            # unless it is just as dark as the shadow outside: then it is that shadow, seen through a hole
            for g in _same_shadow(rgb, o.shadow, walled, w, h):
                for p in g:
                    o.shadow[p], cells[p] = 1, 0
    groups = [g for g in pieces(cells, w, h, True) if len(g) >= max(6, w * h // 1500)]
    if not groups:
        raise ValueError("nothing stands out from the background in this picture")
    if seed is None:
        # the biggest thing, nearer the middle counting for more
        def weight(g):
            mx, my = sum(p % w for p in g) / len(g), sum(p // w for p in g) / len(g)
            return len(g) * (1.2 - math.hypot(mx / w - 0.5, my / h - 0.5))
        group = max(groups, key=weight)
    else:
        group = min(groups, key=lambda g: min((p % w - seed % w) ** 2 + (p // w - seed // w) ** 2 for p in g))
    thing = bytearray(w * h)
    for p in group:
        thing[p] = 1
    near, dim = distance([not t for t in thing], w, h), _dim(o.surfaces, rgb, w, h)
    for g in groups:                                # a small piece joined to it by a dark bridge belongs to it
        gap = min(near[p] for p in g)
        if g is group or len(g) >= len(group) * 0.35 or gap > 0.09 * max(w, h):
            continue
        this = set(g)
        off = distance([i not in this for i in range(w * h)], w, h)
        bridge = [i for i in range(w * h) if (o.shadow[i] or dim[i]) and near[i] + off[i] <= gap + 2]
        if bridge or gap < 1.5:
            for p in g + bridge:
                thing[p], o.shadow[p] = 1, 0
    deep = distance(thing, w, h)
    middle = max(group, key=lambda p: deep[p])
    o.seed = middle if seed is None or not thing[seed] else seed
    o.windows, o.box = window(thing, w, h, o.seed)
    o.bands = press(thing, w, h, o.box)
    mask = bytearray(o.bands[-1])                   # the band's last place: the outline, with everything inside it
    o.holes = bytearray(w * h)
    gaps = bytearray(m and not t for m, t in zip(mask, thing))
    for g in pieces(gaps, w, h):                    # empty space inside: a hole if it shows the background
        shaded = sum(o.shadow[p] for p in g) > 0.8 * len(g)         # or the shadow that lies on it
        inner = set(g)
        wide = any(all(q in inner for q in around(p, w, h)) for p in g)     # a slit one cell wide is a dark line
        if wide and len(g) >= max(5, len(group) // 400) and (shaded or _sharp(g, thing, rgb, w, h)):
            for p in g:
                o.holes[p], mask[p] = 1, 0
    o.mask = _tidy(mask, w, h)
    if sum(o.mask) < 12:
        raise ValueError("the thing in this picture is too small")
    o.away = distance(o.mask, w, h)
    return o


def _sharp(gap, thing, rgb, w, h):
    """Has the gap a clear edge nearly all the way round? A hole has. A part of the thing that happens to have the
    background's colour fades into the rest of the thing somewhere."""
    clear = total = 0
    this = set(gap)
    for p in gap:
        for step in (1, -1, w, -w):
            a, b = p + step, p + 2 * step           # the cell in between is a mix of both sides
            if a not in this and 0 <= b < w * h and thing[a] and thing[b]:
                total += 1
                clear += math.dist(rgb[p], rgb[b]) > 26
    return clear >= 0.6 * total


def _grid(cells, w, h):
    out = bytearray(w * h)
    for p in cells:
        out[p] = 1
    return out


def _dim(surfaces, rgb, w, h):
    """The cells that belong to a background surface much darker than the lightest one: most often a big shadow. A
    thing's own dark side can have that very colour, so the thing may be joined up across them."""
    out = bytearray(w * h)
    if len(surfaces) > 1:
        for i, c in enumerate(rgb):
            x, y = i % w / w, i // w / w
            near = min(surfaces, key=lambda s: _off(s[0], c, x, y))
            light = [sum(a + b * x + d * y for a, b, d in s) for s, _ in surfaces]
            out[i] = light[surfaces.index(near)] < 0.7 * max(light)
    return out


def _is_shadow(rgb, w, h, cells, dark):
    """Is the dark part a shadow, when most of what was found is dark? A shadow lies flat: its darkness hardly
    changes, while a thing's own side goes from light to dark."""
    solid = sum(cells) - sum(dark)
    if solid < 0.12 * sum(cells):
        return False
    light = sorted(sum(rgb[i]) for i in range(w * h) if dark[i])
    return bool(light) and light[len(light) * 9 // 10] - light[len(light) // 10] < 60


def _same_shadow(rgb, shadow, walled, w, h):
    """The walled-in pieces that are as dark, and as even, as the shadow already found outside the thing."""
    known = sorted(sum(rgb[i]) for i in range(w * h) if shadow[i])
    if len(known) < 12:
        return []
    usual, out = known[len(known) // 2], []
    slack = max(12, 0.08 * usual)
    for g in pieces(walled, w, h):
        level = sorted(sum(rgb[p]) for p in g)
        even = level[len(level) * 9 // 10] - level[len(level) // 10] < 2.5 * slack
        if len(g) >= 5 and even and abs(level[len(level) // 2] - usual) < slack:
            out.append(g)
    return out


def _tidy(mask, w, h):
    """Rub off one-cell hairs and fill one-cell nicks; keep the biggest piece; no two cells joined by a corner alone."""
    for _ in range(2):
        out = bytearray(mask)
        for p in range(w * h):
            near = around(p, w, h, True)
            n = sum(mask[q] for q in near)
            if mask[p] and n <= 2:
                out[p] = 0
            elif not mask[p] and len(near) == 8 and n >= 7:
                out[p] = 1
        mask = out
    changed = True
    while changed:
        changed = False
        for y in range(h - 1):
            for x in range(w - 1):
                p = y * w + x
                a, b, c, d = mask[p], mask[p + 1], mask[p + w], mask[p + w + 1]
                if a and d and not b and not c:
                    mask[p + 1] = changed = True
                elif b and c and not a and not d:
                    mask[p] = changed = True
        for p in range(w * h):                      # a single cell sticking out has no inside to blow up
            if mask[p] and sum(mask[q] for q in around(p, w, h)) <= 1:
                mask[p], changed = 0, True
    groups = pieces(mask, w, h)
    return _grid(groups[0] if groups else (), w, h)
