"""Light: where it comes from, what is in shadow, and which changes are paint and not shape.

* **One colour at a time.** The thing is split into patches of one colour. Brightness only says something about shape
  inside a patch; from one patch to the next it may just be other paint.
* **Three points on each patch**: the middle of its light part, of its middle tone and of its dark part. The line from
  the dark one through the middle to the light one points at the light. Where the lines of several patches meet is
  the light itself; lines that do not meet mean it is far away, and they are averaged.
* **How high it is** comes from how dark the thing gets around its first, balloon-like shape: the darker, the bigger
  the angle to the light.
* **What does not fit.** A cell much darker than its place allows is in shadow. A cell that fits neither light nor
  perspective is seen as a colour of its own.

Directions are (x right, y down, z towards you). Standard library only.
"""

import math

from outline import around


def brightness(c):
    return 0.30 * c[0] + 0.59 * c[1] + 0.11 * c[2]


def calm(rgb, w, h, mask):
    """Each cell's colour as the middle one of its neighbours, so noise does not look like shape."""
    out = list(rgb)
    for p in range(w * h):
        if mask[p]:
            near = [rgb[q] for q in around(p, w, h, True) if mask[q]] + [rgb[p]]
            k = len(near) // 2
            out[p] = tuple(sorted(c[i] for c in near)[k] for i in range(3))
    return out


def same_color(a, b):
    """Is ``a`` the colour ``b`` in more or less light?"""
    bb = b[0] * b[0] + b[1] * b[1] + b[2] * b[2] + 1e-9
    k = (a[0] * b[0] + a[1] * b[1] + a[2] * b[2]) / bb
    off = math.sqrt(sum((x - k * y) ** 2 for x, y in zip(a, b)))
    return off < 4 + 0.045 * math.sqrt(a[0] * a[0] + a[1] * a[1] + a[2] * a[2]) \
        and abs(math.log((brightness(a) + 8) / (brightness(b) + 8))) < 0.30


def patches(rgb, w, h, mask):
    """The number of the one-coloured patch each cell is in (-1 outside), and the patches, biggest first."""
    which, out = [-1] * (w * h), []
    for s in range(w * h):
        if not mask[s] or which[s] >= 0:
            continue
        which[s], group, at = len(out), [s], 0
        while at < len(group):
            p = group[at]
            at += 1
            for q in around(p, w, h):
                if mask[q] and which[q] < 0 and same_color(rgb[p], rgb[q]):
                    which[q] = len(out)
                    group.append(q)
        out.append(group)
    order = sorted(range(len(out)), key=lambda i: -len(out[i]))
    place = {old: new for new, old in enumerate(order)}
    return [place.get(n, -1) for n in which], [out[i] for i in order]


class Light:
    """``way``: a unit vector from the thing to the light. ``shade``: how bright a side turned fully away is, 0..1.
    ``point``: where the lines met in the picture, or None. ``lines``: (light, middle, dark) of each patch used.
    ``paint``: each cell's own colour strength, light taken out. ``shadow``: cells darker than their place allows."""


def three_points(rgb, w, groups):
    """For each patch big enough: the middle of its light part, middle tone and dark part, and how much to trust it."""
    out = []
    total = sum(len(g) for g in groups)
    for g in groups[:12]:
        if len(g) < max(24, total * 0.03):
            continue
        order = sorted(g, key=lambda p: brightness(rgb[p]))
        n, part = len(order), max(4, len(order) // 8)

        def middle(cells):
            return sum(p % w for p in cells) / len(cells), sum(p // w for p in cells) / len(cells)
        dark, mid, light = middle(order[:part]), middle(order[(n - part) // 2:(n + part) // 2]), middle(order[-part:])
        contrast = brightness(rgb[order[-part // 2]]) - brightness(rgb[order[part // 2]])
        dx, dy = light[0] - dark[0], light[1] - dark[1]
        long = math.hypot(dx, dy)
        if contrast < 6 or long < 2:
            continue
        bend = abs((mid[0] - dark[0]) * dy - (mid[1] - dark[1]) * dx) / long / long
        out.append(((light, mid, dark), contrast * long / (1 + 4 * bend)))
    return out


def lines_meet(points):
    """Where the dark-to-light lines meet, when at least three agree on a place ahead of them; else None."""
    if len(points) < 3:
        return None
    xx = yy = xy = bx = by = 0.0
    for (light, _, dark), k in points:
        dx, dy = light[0] - dark[0], light[1] - dark[1]
        n = math.hypot(dx, dy)
        nx, ny = -dy / n, dx / n
        d = nx * dark[0] + ny * dark[1]
        xx, yy, xy, bx, by = xx + k * nx * nx, yy + k * ny * ny, xy + k * nx * ny, bx + k * nx * d, by + k * ny * d
    det = xx * yy - xy * xy
    if det < 0.02 * (xx + yy) ** 2:
        return None
    x, y = (yy * bx - xy * by) / det, (xx * by - xy * bx) / det
    good = 0
    for (light, _, dark), _ in points:
        dx, dy = light[0] - dark[0], light[1] - dark[1]
        off = abs((x - dark[0]) * dy - (y - dark[1]) * dx) / math.hypot(dx, dy)
        good += (x - dark[0]) * dx + (y - dark[1]) * dy > 0 and off < 0.12 * math.hypot(x - dark[0], y - dark[1])
    return (x, y) if good >= 3 else None


def _fit(samples, way):
    """The best brightness = a + b * (cosine of the angle to the light), for each patch on its own.
    Returns (how much is left over, a, b of the biggest patch)."""
    left, first = 0.0, None
    for cells in samples:
        n = len(cells)
        sc = sb = scc = scb = sbb = 0.0
        for nx, ny, nz, b in cells:
            c = nx * way[0] + ny * way[1] + nz * way[2]
            if c < 0:
                c = 0.0
            sc, sb, scc, scb, sbb = sc + c, sb + b, scc + c * c, scb + c * b, sbb + b * b
        var = scc - sc * sc / n
        slope = max(0.0, (scb - sc * sb / n) / var) if var > 1e-6 else 0.0
        base = (sb - slope * sc) / n
        if base < 0:
            base, slope = 0.0, max(0.0, scb / scc) if scc else 0.0
        left += sbb + n * base * base + slope * slope * scc - 2 * base * sb - 2 * slope * scb + 2 * base * slope * sc
        if first is None:
            first = (base, slope)
    return left, first


def by_shadow(mask, shadow, w, h):
    """The direction (an angle in the picture) to the sun, measured from the shadow the thing throws, or None. A shadow
    is the thing's own outline moved straight away from the sun: the move that covers the dark cells best is found."""
    dark = [p for p in range(w * h) if shadow[p]]
    cells = [p for p in range(w * h) if mask[p]]
    if len(dark) < max(30, 0.05 * len(cells)):
        return None
    free = bytearray(not m for m in mask)
    some = [(p % w, p // w) for p in cells[::max(1, len(cells) // 500)]]
    share = len(cells) / len(some)

    def fit(angle, far):
        dx, dy = far * math.cos(angle), far * math.sin(angle)
        hit = out = 0
        for x, y in some:
            x, y = int(x + dx + 0.5), int(y + dy + 0.5)
            if 0 <= x < w and 0 <= y < h and free[y * w + x]:
                out += 1
                hit += shadow[y * w + x]
        return hit * share / (len(dark) + (out - hit) * share), angle, far
    best = max(fit(math.radians(a), far) for a in range(0, 360, 15) for far in range(3, max(w, h) // 2, 4))
    best = max(fit(best[1] + math.radians(a), best[2] + far) for a in (-9, -6, -3, 0, 3, 6, 9) for far in (-2, 0, 2))
    return best[1] + math.pi if best[0] > 0.6 else None


def find(rgb, w, h, mask, which, groups, normals, sun=None):
    """The light on the thing. ``normals``: the way each cell of the first shape faces. ``sun``: its direction in the
    picture when the thrown shadow has measured it."""
    out = Light()
    used = three_points(rgb, w, groups)
    out.lines = [p for p, _ in used]
    out.point = lines_meet(used)
    cells = [p for p in range(w * h) if mask[p]]
    cx, cy = sum(p % w for p in cells) / len(cells), sum(p // w for p in cells) / len(cells)
    if out.point:
        gx, gy = out.point[0] - cx, out.point[1] - cy
    else:
        gx = sum((p[0][0] - p[2][0]) / math.dist(p[0], p[2]) * k for p, k in used)
        gy = sum((p[0][1] - p[2][1]) / math.dist(p[0], p[2]) * k for p, k in used)
    guess = math.atan2(gy, gx) if used and math.hypot(gx, gy) > 1e-9 else None
    # brightness against angle, on a sample of the bigger patches
    samples = []
    for g in groups[:8]:
        if len(g) >= max(24, len(cells) * 0.03):
            pick = g[::max(1, len(g) // 300)]
            samples.append([(*normals[p], brightness(rgb[p])) for p in pick])
    if not samples:
        samples = [[(*normals[p], brightness(rgb[p])) for p in cells[::max(1, len(cells) // 300)]]]
    best = (1e18, (0.0, -0.6, 0.8), (1.0, 0.0))

    def tried(turns, highs):
        nonlocal best
        for a in turns:
            for e in highs:
                way = (math.cos(a) * math.cos(e), math.sin(a) * math.cos(e), math.sin(e))
                left, fit = _fit(samples, way)
                if guess is not None:               # the lines have a say: a direction far from theirs must fit better
                    left *= 1.3 - 0.3 * math.cos(a - guess)
                if left < best[0]:
                    best = (left, way, fit)
    if sun is not None:
        guess = sun
    tried([k * math.pi / 12 for k in range(24)] if sun is None else [sun], [math.radians(e) for e in (10, 25, 40, 55, 70, 85)])
    way = best[1]
    a, e = math.atan2(way[1], way[0]), math.asin(way[2])
    tried([a + math.radians(d) for d in ((-8, -4, 0, 4, 8) if sun is None else (-3, 0, 3))], [min(1.55, max(0.05, e + math.radians(d))) for d in (-10, -5, 0, 5, 10)])
    _, out.way, (base, slope) = best
    out.shade = min(0.95, max(0.12, base / (base + slope))) if base + slope > 0 else 0.5
    # each patch's own paint: what its cells would show in full light
    lit = [0.0] * (w * h)
    for p in cells:
        n = normals[p]
        lit[p] = out.shade + (1 - out.shade) * max(0.0, n[0] * out.way[0] + n[1] * out.way[1] + n[2] * out.way[2])
    out.lit = lit
    out.paint, out.shadow = [0.0] * (w * h), bytearray(w * h)
    for g in groups:
        ratio = sorted(brightness(rgb[p]) / lit[p] for p in g)
        paint = max(1.0, ratio[len(ratio) * 6 // 10])
        for p in g:
            out.paint[p] = paint
            if brightness(rgb[p]) < 0.62 * paint * lit[p] and lit[p] > out.shade + 0.25 * (1 - out.shade):
                out.shadow[p] = 1
    return out
