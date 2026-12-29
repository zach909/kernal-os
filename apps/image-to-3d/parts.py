"""One thing -> the parts it is made of: a mug's body and its handle, a duck's body, head and beak.

The same idea as everywhere in this app, large changes first and then small. A ball half as big as the biggest one that
fits is rolled about inside the outline. What it can reach is the main part; what it cannot reach and still sticks out
is something joined to it: a handle, a beak, a leg. Two big parts can also meet at a waist: there two negative spaces
come close to each other, and the thing is cut where they are nearest.

Each part is finished behind its neighbours by the rubber band's own rule: the balls that fit in it reach in there as
well, so a part is whole by itself. ``find`` gives masks; ``solid.py`` makes a solid of each. Standard library only.
"""

import math

from outline import _tidy, around, distance, pieces

DENT = 0.6                      # an even edge has half of a circle round it; a corner poking in has three quarters
REACH = 5                       # how far round a place to look for a dent, in cells at least
MOST = 8                        # more parts than this are details
WAIST = 0.8                     # a waist this narrow, against the smaller of the two sides, parts them


def _dents(mask, w, h, r):
    """{cell of the outline: how much of a circle round it is the thing}, only where the negative space pokes in: there
    it is more than half."""
    disk = [(x, y) for y in range(-int(r), int(r) + 1) for x in range(-int(r), int(r) + 1) if x * x + y * y <= r * r]
    share = {}
    for p in range(w * h):
        if mask[p] and (any(not mask[q] for q in around(p, w, h))):
            x0, y0 = p % w, p // w
            n = sum(1 for x, y in disk if 0 <= x0 + x < w and 0 <= y0 + y < h and mask[(y0 + y) * w + x0 + x])
            share[p] = (n - int(r)) / len(disk)     # without half of its own row, so that an even edge has a half
    return {p: v for p, v in share.items() if v > DENT}


def _cuts(mask, w, h, least, dents, longest):
    """Two dents facing each other, with only the thing between them: cut there, at the shortest place. Two masks, or
    one when there is no such place."""
    away = distance(mask, w, h)
    # once cut, the dent is gone, also from the part that keeps its edge
    still = _dents(mask, w, h, max(REACH, 0.35 * max(away)))
    ends = [p for p in still if p in dents]
    pairs = []
    for i, p in enumerate(ends):
        for q in ends[i + 1:]:
            far = math.hypot(p % w - q % w, p // w - q // w)
            middle = (p // w + q // w) // 2 * w + (p % w + q % w) // 2
            if 2 <= far <= longest * max(away) and away[middle] >= 0.4 * far + 0.5:     # not round the same corner
                pairs.append(((far + 1) / (still[p] + still[q] - 0.9), far, p, q))
    pairs.sort()
    size, tried = sum(mask), 0
    for _, far, p, q in pairs:
        n = int(2 * far) + 2
        line = {round(p // w + (q // w - p // w) * i / n) * w + round(p % w + (q % w - p % w) * i / n) for i in range(n + 1)}
        if not all(mask[c] for c in line):
            continue
        tried += 1
        if tried > 100:
            break
        rest = bytearray(mask)
        for c in line:
            rest[c] = 0
        two = [g for g in pieces(rest, w, h) if len(g) >= 4]
        if len(two) < 2 or len(two[1]) < max(least, 0.45 * far * far) or len(two[0]) + len(two[1]) < 0.9 * size - len(line):
            continue
        one, other = (_only(g, w * h) for g in two[:2])
        if far > 1.2 * max(away) and 2 * min(max(distance(m, w, h)) for m in (one, other)) < 0.85 * far:
            continue                                # as wide as the parts themselves: a chest and a belly are one body
        for c in range(w * h):                      # the cut itself, and crumbs, belong to the bigger one
            if mask[c] and not other[c]:
                one[c] = 1
        return [one, other]
    return [mask]


def _whole(own, mask, w, h):
    """A part, closed where it was cut off: a round end as wide as the cut, reaching into what it was joined to. The
    wider of the two needs none, there the cut only took something off its side."""
    away = distance(own, w, h)
    top, out = max(away), bytearray(own)
    edge = bytearray(own[p] and any(mask[q] and not own[q] for q in around(p, w, h)) for p in range(w * h))
    for g in pieces(edge, w, h, True):
        x, y = sum(p % w for p in g) / len(g), sum(p // w for p in g) / len(g)
        r = max(math.hypot(p % w - x, p // w - y) for p in g) + 0.5
        if r > 1.3 * top + 1 or r < 0.7 * top:
            continue
        for p in range(w * h):
            if mask[p] and (p % w - x) ** 2 + (p // w - y) ** 2 <= r * r:
                out[p] = 1
    return out


def _only(cells, size):
    out = bytearray(size)
    for p in cells:
        out[p] = 1
    return out


def _limbs(mask, w, h, least):
    """(the main part, [what sticks out of it]) as masks; the second is empty when nothing does."""
    away = distance(mask, w, h)
    big = max(away)
    if big < 4:
        return mask, []
    ball = 0.5 * big
    # the ball's middle can be wherever there is room for it; it reaches ``ball`` further than that
    middle = bytearray(a >= ball for a in away)
    main = pieces(middle, w, h)[0]
    here = bytearray(w * h)
    for p in main:
        here[p] = 1
    off = distance([not v for v in here], w, h)
    reached = bytearray(m and off[p] < ball for p, m in enumerate(mask))
    rest = bytearray(m and not r for m, r in zip(mask, reached))
    limbs = []
    for g in pieces(rest, w, h):
        if len(g) < least:
            continue
        far = max(off[p] for p in g) - ball         # how far it sticks out
        foot = sum(1 for p in g if any(reached[q] for q in around(p, w, h)))
        thick = max(away[p] for p in g)
        # a corner of a box cannot be reached by a ball either, but it does not stick out: it is as wide as it is long
        if far > 0.42 * big and far > 1.6 * thick or far > 0.3 * big and far > 1.1 * foot and foot < big:
            limbs.append(g)
    if not limbs:
        return mask, []
    taken = {p for g in limbs for p in g}
    body = bytearray(m and p not in taken for p, m in enumerate(mask))
    return body, [_only(g, w * h) for g in limbs]


def _waists(mask, w, h, least):
    """The masks of the parts that meet at a waist; one mask when there is none."""
    away = distance(mask, w, h)
    order = sorted((p for p in range(w * h) if mask[p]), key=lambda p: -away[p])
    home, top = {}, {}

    def root(a):
        while home[a] != a:
            home[a] = home[home[a]]
            a = home[a]
        return a
    # from the widest places down: each hill of the distance grows until it touches another; that place is the waist
    label = {}
    for p in order:
        near = {root(label[q]) for q in around(p, w, h, True) if q in label}
        if not near:
            home[p], top[p], label[p] = p, away[p], p
            continue
        best = max(near, key=lambda a: top[a])
        label[p] = best
        for a in near:
            if a != best and (away[p] > WAIST * top[a] or top[a] < 4):
                home[a] = best                      # hardly narrower: the same part
    groups = {}
    for p, a in label.items():
        groups.setdefault(root(a), []).append(p)
    # a small one goes to the neighbour it touches most
    big = {a: g for a, g in groups.items() if len(g) >= least}
    if len(big) < 2:
        return [mask]
    of = {p: a for a, g in big.items() for p in g}
    left = [p for a, g in groups.items() if a not in big for p in g]
    while left:
        later = []
        for p in left:
            near = [of[q] for q in around(p, w, h) if q in of]
            if near:
                of[p] = max(set(near), key=near.count)
            else:
                later.append(p)
        if len(later) == len(left):
            break
        left = later
    return [_only([p for p, b in of.items() if b == a], w * h) for a in big]


def find(mask, w, h, limbs=True):
    """The parts of the thing, biggest first: [(the whole part, the cells of it that are seen)], both masks. The whole
    ones overlap where they are joined. [] when it is one piece. ``limbs`` False: only where it has a sharp waist."""
    size = sum(mask)
    least = max(14, size // 90)
    done, todo = [], [bytearray(mask)]
    dents = _dents(mask, w, h, max(REACH, 0.35 * max(distance(mask, w, h))))
    while todo and len(done) + len(todo) < MOST:
        it = todo.pop(0)
        cut = _cuts(it, w, h, least, dents, 1.2)    # narrow places first, then limbs, then the wide places
        if len(cut) > 1:
            todo += cut
            continue
        body, more = _limbs(it, w, h, least) if limbs else (it, [])
        if more:
            todo += [body, *more]
            continue
        cut = _cuts(it, w, h, least, dents, 2.2)
        if len(cut) < 2 and limbs:
            cut = _waists(it, w, h, 4 * least)
        if len(cut) > 1:
            todo += cut
        else:
            done.append(it)
    out = [(_tidy(_whole(m, mask, w, h), w, h), m) for m in done + todo]
    out = [(m, own) for m, own in out if sum(m) >= least]
    return sorted(out, key=lambda m: -sum(m[0])) if len(out) > 1 else []


def behind(rgb, mask, own, w, h):
    """The colours of one part. Where its neighbour hides it, it has the colour of the nearest place that is seen."""
    out, queue, at = list(rgb), [p for p in range(w * h) if own[p]], 0
    seen = bytearray(own)
    # not from its last cells: there two parts are mixed in one cell
    joined = {p for p in queue if any(mask[q] and not own[q] for q in around(p, w, h, True))}
    if len(joined) < len(queue):
        queue = [p for p in queue if p not in joined]
        for p in joined:
            seen[p] = 0
    while at < len(queue):
        p = queue[at]
        at += 1
        for q in around(p, w, h):
            if mask[q] and not seen[q]:
                seen[q], out[q] = 1, out[p]
                queue.append(q)
    return out
