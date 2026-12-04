from __future__ import annotations
import qnum
import re
from collections import Counter
from kos.sdk import Canvas
from specs import R
from ui import Editor, Message, Screen, TextView
MAXTEXT = 200000
MAXVAULT = 390000

def put_safe(host, key: str, value: str) -> str:
    """Store in the vault if it fits; return a short status for the screen."""
    if len(value) > MAXVAULT:
        return 'too big to save'
    return f'saved {key}' if host.put(key, value) else 'could not save'
MAXV, MAXT, MAXLINES = (5000, 10000, 40000)

class Mesh:

    def __init__(self, verts, tris, name='model', bad=0):
        self.verts, self.tris, self.name, self.bad = (verts, tris, name, bad)

def parse_obj(text: str) -> Mesh:
    """Wavefront OBJ: `v` and `f` lines only. Bad lines are counted and skipped, never fatal."""
    verts, raw, bad = ([], [], 0)
    for line in text[:MAXTEXT].splitlines()[:MAXLINES]:
        p = line.split()
        if not p or p[0].startswith('#'):
            continue
        if p[0] == 'v' and len(p) >= 4:
            try:
                xyz = tuple((qnum.Q(a) for a in p[1:4]))
            except ValueError:
                bad += 1
                continue
            if len(verts) < MAXV and all((qnum.isfinite(a) and abs(a) <= qnum.Q(1000000, 1) for a in xyz)):
                verts.append(xyz)
            else:
                bad += 1
        elif p[0] == 'f' and len(p) >= 4:
            raw.append((p[1:17], len(verts)))
    tris = []
    for toks, n_then in raw:
        idx = []
        for tok in toks:
            try:
                i = int(tok.split('/')[0])
            except ValueError:
                idx = None
                break
            j = i - 1 if i > 0 else n_then + i
            if i == 0 or not 0 <= j < len(verts):
                idx = None
                break
            idx.append(j)
        if idx is None or len(idx) < 3:
            bad += 1
            continue
        for k in range(1, len(idx) - 1):
            if len(tris) < MAXT:
                tris.append((idx[0], idx[k], idx[k + 1]))
    return Mesh(verts, tris, 'model', bad)

def _sub(a, b):
    return (a[0] - b[0], a[1] - b[1], a[2] - b[2])

def _cross(a, b):
    return (a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0])

def _dot(a, b):
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]

def bbox(m: Mesh):
    if not m.verts:
        return None
    return (tuple((min((v[i] for v in m.verts)) for i in range(3))), tuple((max((v[i] for v in m.verts)) for i in range(3))))

def area(m: Mesh) -> qnum.Q:
    total = qnum.Q(0, 1)
    for a, b, c in m.tris:
        cr = _cross(_sub(m.verts[b], m.verts[a]), _sub(m.verts[c], m.verts[a]))
        total += qnum.Q(1, 2) * qnum.sqrt(_dot(cr, cr))
    return total

def signed_volume(m: Mesh) -> qnum.Q:
    return qnum.qdiv(sum((_dot(m.verts[a], _cross(m.verts[b], m.verts[c])) for a, b, c in m.tris)), qnum.Q(6, 1))

def is_closed(m: Mesh) -> bool:
    """Every edge is used once in each direction (after welding equal vertices): a consistently oriented closed surface."""
    if len(m.tris) < 4:
        return False
    weld, canon = ({}, [])
    for v in m.verts:
        canon.append(weld.setdefault(tuple((round(c, 6) for c in v)), len(weld)))
    edges = Counter()
    for a, b, c in m.tris:
        a, b, c = (canon[a], canon[b], canon[c])
        if a == b or b == c or a == c:
            return False
        edges.update([(a, b), (b, c), (c, a)])
    return all((n == 1 and edges.get((y, x)) == 1 for (x, y), n in edges.items()))

def volume(m: Mesh):
    """Volume of a closed, consistently wound mesh, else None."""
    return abs(signed_volume(m)) if is_closed(m) else None

def _outward(verts, tris, name) -> Mesh:
    m = Mesh(verts, tris, name)
    if signed_volume(m) < 0:
        m.tris = [(a, c, b) for a, b, c in tris]
    return m

def primitive(kind: str) -> Mesh:
    if kind == 'cube':
        v = [(x - qnum.Q(1, 2), y - qnum.Q(1, 2), z - qnum.Q(1, 2)) for z in (0, 1) for y in (0, 1) for x in (0, 1)]
        quads = [(0, 4, 6, 2), (1, 3, 7, 5), (0, 1, 5, 4), (2, 6, 7, 3), (0, 2, 3, 1), (4, 5, 7, 6)]
        return Mesh(v, [t for q in quads for t in ((q[0], q[1], q[2]), (q[0], q[2], q[3]))], 'cube')
    if kind == 'pyramid':
        v = [(-qnum.Q(1, 2), 0, -qnum.Q(1, 2)), (qnum.Q(1, 2), 0, -qnum.Q(1, 2)), (qnum.Q(1, 2), 0, qnum.Q(1, 2)), (-qnum.Q(1, 2), 0, qnum.Q(1, 2)), (0, 1, 0)]
        return Mesh(v, [(0, 1, 2), (0, 2, 3)] + [(i, 4, (i + 1) % 4) for i in range(4)], 'pyramid')
    if kind == 'sphere':
        st, sl, r = (8, 12, qnum.Q(1, 2))
        v = [(0, r, 0)] + [(r * qnum.sin(qnum.qdiv(qnum.pi * i, st)) * qnum.cos(qnum.qdiv(2 * qnum.pi * j, sl)), r * qnum.cos(qnum.qdiv(qnum.pi * i, st)), r * qnum.sin(qnum.qdiv(qnum.pi * i, st)) * qnum.sin(qnum.qdiv(2 * qnum.pi * j, sl))) for i in range(1, st) for j in range(sl)] + [(0, -r, 0)]
        n, t = (len(v) - 1, [])
        for j in range(sl):
            t.append((0, 1 + j, 1 + (j + 1) % sl))
        for i in range(st - 2):
            for j in range(sl):
                a, b = (1 + i * sl + j, 1 + i * sl + (j + 1) % sl)
                t += [(a, a + sl, b + sl), (a, b + sl, b)]
        s = 1 + (st - 2) * sl
        for j in range(sl):
            t.append((n, s + (j + 1) % sl, s + j))
        return _outward(v, t, 'sphere')
    if kind == 'torus':
        nu, nv, R, r = (16, 8, qnum.Q(2, 5), qnum.Q(3, 20))
        v = [((R + r * qnum.cos(qnum.qdiv(2 * qnum.pi * j, nv))) * qnum.cos(qnum.qdiv(2 * qnum.pi * i, nu)), r * qnum.sin(qnum.qdiv(2 * qnum.pi * j, nv)), (R + r * qnum.cos(qnum.qdiv(2 * qnum.pi * j, nv))) * qnum.sin(qnum.qdiv(2 * qnum.pi * i, nu))) for i in range(nu) for j in range(nv)]
        t = []
        for i in range(nu):
            for j in range(nv):
                a, b = (i * nv + j, (i + 1) % nu * nv + j)
                c, d = ((i + 1) % nu * nv + (j + 1) % nv, i * nv + (j + 1) % nv)
                t += [(a, b, c), (a, c, d)]
        return _outward(v, t, 'torus')
    raise ValueError('unknown primitive')

def _num(v: qnum.Q) -> str:
    return f'{v:.6g}'

def to_stl(m: Mesh) -> str:
    name = re.sub('[^A-Za-z0-9_-]', '_', m.name)[:40] or 'model'
    out = [f'solid {name}']
    for a, b, c in m.tris:
        A, B, C = (m.verts[a], m.verts[b], m.verts[c])
        n = _cross(_sub(B, A), _sub(C, A))
        ln = qnum.sqrt(_dot(n, n)) or qnum.Q(1, 1)
        out.append('facet normal ' + ' '.join((_num(qnum.qdiv(x, ln)) for x in n)))
        out.append('  outer loop')
        out += ['    vertex ' + ' '.join((_num(x) for x in p)) for p in (A, B, C)]
        out += ['  endloop', 'endfacet']
    return '\n'.join(out + [f'endsolid {name}']) + '\n'

def to_obj(m: Mesh) -> str:
    return '\n'.join(['# KOS 3D Model Viewer'] + ['v ' + ' '.join((_num(x) for x in v)) for v in m.verts] + [f'f {a + 1} {b + 1} {c + 1}' for a, b, c in m.tris]) + '\n'

def wire(m: Mesh, yaw: qnum.Q, pitch: qnum.Q, zoom: qnum.Q, W: int, H: int, xs: qnum.Q=qnum.Q(1, 1)) -> list:
    """Orthographic wireframe as integer segments (x0,y0,x1,y1) inside a W x H area. xs stretches x (text cells are 2:1)."""
    if not m.verts:
        return []
    lo, hi = bbox(m)
    c = [qnum.qdiv(lo[i] + hi[i], 2) for i in range(3)]
    rad = max((qnum.sqrt(sum(((v[i] - c[i]) ** 2 for i in range(3)))) for v in m.verts)) or qnum.Q(1, 1)
    k = qnum.qdiv(max(qnum.Q(1, 20), min(zoom, 50)) * qnum.Q(9, 20) * min(qnum.qdiv(W, xs), H), rad)
    cy_, sy_, cp, sp = (qnum.cos(yaw), qnum.sin(yaw), qnum.cos(pitch), qnum.sin(pitch))
    pts = []
    for v in m.verts:
        x, y, z = (v[0] - c[0], v[1] - c[1], v[2] - c[2])
        x, z = (x * cy_ + z * sy_, -x * sy_ + z * cy_)
        y = y * cp - z * sp
        pts.append((max(-9999, min(9999, round(qnum.qdiv(W, 2) + xs * k * x))), max(-9999, min(9999, round(qnum.qdiv(H, 2) - k * y)))))
    edges = set()
    for a, b, d in m.tris:
        for u, v in ((a, b), (b, d), (d, a)):
            edges.add((min(u, v), max(u, v)))
    return [(*pts[a], *pts[b]) for a, b in sorted(edges)[:4000]]

def ascii_wire(segs: list, W: int, H: int) -> list:
    g = [[' '] * W for _ in range(H)]
    for x0, y0, x1, y1 in segs:
        dx, dy = (abs(x1 - x0), -abs(y1 - y0))
        sx, sy, err = (1 if x0 < x1 else -1, 1 if y0 < y1 else -1, dx + dy)
        for _ in range(dx - dy + 2):
            if 0 <= x0 < W and 0 <= y0 < H:
                g[y0][x0] = '#'
            if x0 == x1 and y0 == y1:
                break
            e2 = 2 * err
            if e2 >= dy:
                err += dy
                x0 += sx
            if e2 <= dx:
                err += dx
                y0 += sy
    return [''.join(r) for r in g]

def info_lines(m: Mesh) -> list:
    bb = bbox(m)
    if not bb:
        return ['empty model']
    v = volume(m)
    return [f'{m.name}: {len(m.verts)} vertices, {len(m.tris)} triangles' + (f', {m.bad} bad lines skipped' if m.bad else ''), 'bounding box min ' + ' '.join((_num(x) for x in bb[0])) + '  max ' + ' '.join((_num(x) for x in bb[1])), 'size ' + ' x '.join((_num(bb[1][i] - bb[0][i]) for i in range(3))), f'surface area {area(m):.6g}', 'volume ' + (f'{v:.6g}' if v is not None else 'n/a (mesh is not a closed, consistently wound surface)')]

class Viewer(Screen):
    title = '3D Model Viewer'
    KINDS = {'1': 'cube', '2': 'pyramid', '3': 'sphere', '4': 'torus'}

    def __init__(self, host):
        self.host, self.yaw, self.pitch, self.zoom, self.msg = (host, qnum.Q(3, 5), qnum.Q(2, 5), qnum.Q(1, 1), '')
        self.mesh = primitive('cube')
        saved = host.get('model.obj')
        if saved:
            m = parse_obj(saved)
            if m.tris:
                self.mesh = m
        self.help = 'arrows rotate  +/- zoom  1-4 shapes  o load OBJ  i info  x STL  e OBJ  r reset'

    def canvas(self, w, h):
        c = Canvas().clear('#101418')
        for x0, y0, x1, y1 in wire(self.mesh, self.yaw, self.pitch, self.zoom, w, h - 14):
            c.line(x0, y0 + 14, x1, y1 + 14, '#7fd1ff')
        return c.text(3, 2, f'{self.mesh.name} {len(self.mesh.tris)} tris  {self.msg}'[:100], '#ffffff')

    def render(self, w, h):
        rows = max(4, h - 4)
        segs = wire(self.mesh, self.yaw, self.pitch, self.zoom, max(10, w - 2), rows, qnum.Q(2, 1))
        return [' ' + r for r in ascii_wire(segs, max(10, w - 2), rows)] + [' ' + info_lines(self.mesh)[0][:w - 2], ' ' + self.msg]

    def key(self, k):
        self.msg = ''
        step = qnum.radians(15)
        if k == 'left':
            self.yaw -= step
        elif k == 'right':
            self.yaw += step
        elif k == 'up':
            self.pitch -= step
        elif k == 'down':
            self.pitch += step
        elif k in ('+', '='):
            self.zoom = min(qnum.Q(8, 1), self.zoom * qnum.Q(6, 5))
        elif k == '-':
            self.zoom = max(qnum.Q(1, 5), qnum.qdiv(self.zoom, qnum.Q(6, 5)))
        elif k == 'r':
            self.yaw, self.pitch, self.zoom = (qnum.Q(3, 5), qnum.Q(2, 5), qnum.Q(1, 1))
        elif k in self.KINDS:
            self.mesh = primitive(self.KINDS[k])
        elif k == 'i':
            return ('push', TextView('Model info', info_lines(self.mesh)))
        elif k == 'x':
            self.msg = put_safe(self.host, 'export-model.stl', to_stl(self.mesh))
        elif k == 'e':
            self.msg = put_safe(self.host, 'export-model.obj', to_obj(self.mesh))
        elif k == 'o':

            def save(text):
                m = parse_obj(text)
                if m.tris:
                    self.mesh = m
                    self.host.put('model.obj', text[:MAXVAULT])
            return ('push', Editor('Paste OBJ', self.host.get('model.obj') or '', on_save=save, hint='Ctrl-S load'))
