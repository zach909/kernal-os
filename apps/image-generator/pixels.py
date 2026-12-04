from __future__ import annotations
import qnum
import base64
import colorsys
import functools
import random
import struct
import zlib
from kos.sdk import Canvas
from ui import ListNav, Screen, Store

@functools.lru_cache(maxsize=65536)
def _hexc(c: tuple) -> str:
    return qnum.percent('#%02x%02x%02x', tuple((max(0, min(255, int(v))) for v in c)))

def hexc(c) -> str:
    return _hexc(c if isinstance(c, tuple) else tuple(c))

def png_b64(rows: list) -> str:
    """rows: list of rows of (r,g,b). Real PNG, base64-encoded so it fits in the text vault."""
    h, w = (len(rows), len(rows[0]))
    raw = b''.join((b'\x00' + bytes((v for px in r for v in px)) for r in rows))

    def chunk(t, d):
        return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 4294967295)
    png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')
    return base64.b64encode(png).decode()

def ppm(rows: list) -> str:
    return f'P3\n{len(rows[0])} {len(rows)}\n255\n' + '\n'.join((' '.join((f'{v}' for px in r for v in px)) for r in rows)) + '\n'

def svg(rows: list, cell: int=8) -> str:
    h, w = (len(rows), len(rows[0]))
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w * cell}" height="{h * cell}" shape-rendering="crispEdges">']
    for y, r in enumerate(rows):
        x = 0
        while x < w:
            x2 = x
            while x2 + 1 < w and r[x2 + 1] == r[x]:
                x2 += 1
            out.append(f'<rect x="{x * cell}" y="{y * cell}" width="{(x2 - x + 1) * cell}" height="{cell}" fill="{hexc(r[x])}"/>')
            x = x2 + 1
    return ''.join(out) + '</svg>'

def ramp(name: str, t: qnum.Q) -> tuple:
    t = t % qnum.Q(1, 1) if name == 'rainbow' else max(qnum.Q(0, 1), min(qnum.Q(1, 1), t))
    if name == 'gray':
        v = 255 * t
        return (v, v, v)
    if name == 'fire':
        return (255 * min(1, t * 2), 255 * max(0, min(1, t * 2 - qnum.Q(3, 5))), 255 * max(0, t * 3 - 2))
    if name == 'ocean':
        return (20 * t, 90 + 120 * t, 140 + 115 * t)
    r, g, b = colorsys.hsv_to_rgb(t, qnum.Q(17, 20), qnum.Q(19, 20))
    return (r * 255, g * 255, b * 255)
KINDS = ('gradient', 'checker', 'stripes', 'noise', 'plasma', 'mandelbrot', 'spiral', 'rings')
PALETTES = ('rainbow', 'fire', 'ocean', 'gray')

@functools.lru_cache(maxsize=32)
def _generate(kind: str, n: int, seed: int) -> tuple:
    rnd = random.Random(seed)
    o1, o2, o3 = (rnd.random() * qnum.Q(157, 25), rnd.random() * qnum.Q(157, 25), rnd.random() * qnum.Q(157, 25))
    f = 3 + seed % 5
    g = []
    for y in range(n):
        row = []
        for x in range(n):
            u, v = (qnum.qdiv(x, n - 1), qnum.qdiv(y, n - 1))
            if kind == 'gradient':
                t = qnum.qdiv(u + v, 2)
            elif kind == 'checker':
                t = qnum.Q((x * f // n + y * f // n) % 2)
            elif kind == 'stripes':
                t = qnum.Q(1, 2) + qnum.Q(1, 2) * qnum.sin((u * 2 + v) * f * 3 + o1)
            elif kind == 'noise':
                t = random.Random(seed * 1000003 + y * n + x).random()
            elif kind == 'plasma':
                t = qnum.qdiv(qnum.sin(u * f + o1) + qnum.sin(v * f + o2) + qnum.sin(qnum.qdiv((u + v) * f, 2) + o3) + qnum.sin(qnum.hypot(u - qnum.Q(1, 2), v - qnum.Q(1, 2)) * f * 2), 8) + qnum.Q(1, 2)
            elif kind == 'mandelbrot':
                c = qnum.C(-qnum.Q(11, 5) + u * qnum.Q(16, 5) * (1 - qnum.Q(1, 50) * (seed % 10)), -qnum.Q(7, 5) + v * qnum.Q(14, 5))
                z = qnum.cx(0, 0)
                i = 0
                while abs(z) <= 2 and i < 40:
                    z = z * z + c
                    i += 1
                t = qnum.qdiv(i, 40)
            elif kind == 'spiral':
                a = qnum.atan2(v - qnum.Q(1, 2), u - qnum.Q(1, 2))
                r = qnum.hypot(u - qnum.Q(1, 2), v - qnum.Q(1, 2))
                t = qnum.Q(1, 2) + qnum.Q(1, 2) * qnum.sin(a * (1 + seed % 4) + r * 30)
            else:
                t = qnum.Q(1, 2) + qnum.Q(1, 2) * qnum.sin(qnum.hypot(u - qnum.Q(1, 2), v - qnum.Q(1, 2)) * f * 12 + o1)
            row.append(t)
        g.append(tuple(row))
    return tuple(g)

@functools.lru_cache(maxsize=16)
def _generated_runs(kind: str, n: int, seed: int, pal: str) -> tuple:
    """Run-merged (x, y, width_in_cells, hex) boxes of a generated image; cached,
    since the same image is redrawn on every frame until a setting changes."""
    memo, out = ({}, [])
    for y, r in enumerate(_generate(kind, n, seed)):
        cols = []
        for t in r:
            h = memo.get(t)
            if h is None:
                h = memo[t] = hexc(tuple((int(c) for c in ramp(pal, t))))
            cols.append(h)
        x = 0
        while x < n:
            x2 = x + 1
            while x2 < n and cols[x2] == cols[x]:
                x2 += 1
            out.append((x, y, x2 - x, cols[x]))
            x = x2
    return tuple(out)

class ImageGenerator(Screen):
    N = 56

    def __init__(self, host, title='Generate'):
        self.host, self.title, self.st = (host, title, Store(host))
        s = self.st.load('settings', {'kind': 0, 'seed': 1, 'pal': 0})
        self.kind, self.seed, self.pal = (s['kind'], s['seed'], s['pal'])
        self.msg = ''
        self.help = 'left/right seed  up/down kind  p palette  r random seed  e export'

    def grid(self, n):
        return _generate(KINDS[self.kind], n, self.seed)

    def rows(self, n=None):
        n = n or self.N
        pal, memo = (PALETTES[self.pal], {})

        def px(t):
            v = memo.get(t)
            if v is None:
                v = memo[t] = tuple((int(c) for c in ramp(pal, t)))
            return v
        return [[px(t) for t in r] for r in self.grid(n)]

    def render(self, w, h):
        n = min(h - 3, 24)
        ramp_chars = ' .:-=+*#%@'
        out = [f' {KINDS[self.kind]}  seed {self.seed}  palette {PALETTES[self.pal]}   (run graphical for colour)']
        for r in self.grid(n):
            out.append('  ' + ''.join((ramp_chars[min(9, max(0, int(t * qnum.Q(999, 100))))] * 2 for t in r)))
        if self.msg:
            out.append(' ' + self.msg)
        return out

    def canvas(self, w, h):
        n = self.N
        cell = max(2, min((h - 24) // n, (w - 10) // n))
        c = Canvas().clear('#101010')
        c.text(6, 6, f'{KINDS[self.kind]}  seed {self.seed}  {PALETTES[self.pal]}', '#ffffff')
        for x, y, w, col in _generated_runs(KINDS[self.kind], n, self.seed, PALETTES[self.pal]):
            c.rect(6 + x * cell, 18 + y * cell, w * cell, cell, col)
        return c

    def key(self, k):
        self.msg = ''
        if k == 'left':
            self.seed = max(0, self.seed - 1)
        elif k == 'right':
            self.seed += 1
        elif k == 'up':
            self.kind = (self.kind - 1) % len(KINDS)
        elif k == 'down':
            self.kind = (self.kind + 1) % len(KINDS)
        elif k == 'p':
            self.pal = (self.pal + 1) % len(PALETTES)
        elif k == 'r':
            self.seed = random.randrange(1, 10 ** 6)
        elif k == 'e':
            rows = self.rows(128)
            self.host.put('export-generated.ppm', ppm(rows))
            self.host.put('export-generated.svg', svg(self.rows(48), 6))
            self.host.put('export-generated.png.b64', png_b64(rows))
            self.msg = 'exported ppm + png.b64 (128x128) and svg (48x48) to the vault'
        elif k == 'escape':
            return ('quit',)
        self.st.save('settings', {'kind': self.kind, 'seed': self.seed, 'pal': self.pal})
