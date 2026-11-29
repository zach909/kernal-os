from __future__ import annotations
import qnum
import base64
import functools
import struct
import zlib
from kos.sdk import Canvas
from ui import ListNav, Screen, Store
PALETTE = ['#000000', '#ffffff', '#e03c31', '#f5a623', '#f8e71c', '#417505', '#4a90e2', '#9013fe', '#8b572a', '#9b9b9b']

def rgb(hexcol: str) -> tuple:
    return (int(hexcol[1:3], 16), int(hexcol[3:5], 16), int(hexcol[5:7], 16))

@functools.lru_cache(maxsize=65536)
def _hexc(c: tuple) -> str:
    return qnum.percent('#%02x%02x%02x', tuple((max(0, min(255, int(v))) for v in c)))

def hexc(c) -> str:
    return _hexc(c if isinstance(c, tuple) else tuple(c))

def rect_runs(canvas, ox: int, oy: int, cell: int, rows) -> None:
    """Draw a grid of colours, merging horizontal runs of one colour into a single
    rect. Pixel-for-pixel the same picture as one rect per cell, far fewer ops."""
    for y, r in enumerate(rows):
        x, n = (0, len(r))
        while x < n:
            x2, col = (x + 1, r[x])
            while x2 < n and r[x2] == col:
                x2 += 1
            canvas.rect(ox + x * cell, oy + y * cell, (x2 - x) * cell, cell, col)
            x = x2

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

class ImageEditor(Screen):
    N = 24

    def __init__(self, host, title='Image'):
        self.host, self.title, self.st = (host, title, Store(host))
        n = self.N
        self.px = self.st.load('pixels', None) or [['#ffffff'] * n for _ in range(n)]
        self.cx = self.cy = 0
        self.color = 0
        self.undo: list = []
        self.msg = ''
        self.help = 'arrows move  space paint  0-9 colour  f fill  h/v flip  r rotate  i invert  g gray  u undo  c clear  s save  e export'

    def snap(self):
        self.undo.append([r[:] for r in self.px])
        del self.undo[:-30]

    def commit(self):
        self.st.save('pixels', self.px)

    def paint(self, x, y):
        if 0 <= x < self.N and 0 <= y < self.N and (self.px[y][x] != PALETTE[self.color]):
            self.px[y][x] = PALETTE[self.color]

    def fill(self, x, y):
        old, new = (self.px[y][x], PALETTE[self.color])
        if old == new:
            return
        stack = [(x, y)]
        while stack:
            a, b = stack.pop()
            if 0 <= a < self.N and 0 <= b < self.N and (self.px[b][a] == old):
                self.px[b][a] = new
                stack += [(a + 1, b), (a - 1, b), (a, b + 1), (a, b - 1)]

    def render(self, w, h):
        ch = {c: str(i) for i, c in enumerate(PALETTE)}
        out = [f' colour {self.color} = {PALETTE[self.color]}   cursor {self.cx},{self.cy}   (graphical mode shows real colours)']
        for y in range(self.N):
            out.append('  ' + ''.join((('[' if (x, y) == (self.cx, self.cy) else ' ') + ch.get(self.px[y][x], '?') + (']' if (x, y) == (self.cx, self.cy) else ' ') for x in range(self.N))))
        if self.msg:
            out.append(' ' + self.msg)
        return out[:h]

    def canvas(self, w, h):
        cell = max(4, min((h - 40) // self.N, (w - 20) // self.N))
        c = Canvas().clear('#202020')
        ox, oy = (10, 30)
        rect_runs(c, ox, oy, cell, self.px)
        c.rect(ox + self.cx * cell, oy + self.cy * cell, cell, 1, '#ff00ff').rect(ox + self.cx * cell, oy + self.cy * cell + cell - 1, cell, 1, '#ff00ff')
        for i, col in enumerate(PALETTE):
            c.rect(10 + i * 18, 6, 16, 16, col)
            if i == self.color:
                c.rect(10 + i * 18, 22, 16, 2, '#ffffff')
        self._geo = (ox, oy, cell)
        return c

    def event(self, ev):
        if ev['cmd'] == 'button' and ev.get('pressed') and hasattr(self, '_geo'):
            ox, oy, cell = self._geo
            x, y = ((ev['x'] - ox) // cell, (ev['y'] - oy) // cell)
            if 0 <= x < self.N and 0 <= y < self.N:
                self.snap()
                self.paint(x, y)
                self.cx, self.cy = (x, y)
                self.commit()
            elif 6 <= ev['y'] <= 22 and 10 <= ev['x'] < 10 + 18 * len(PALETTE):
                self.color = (ev['x'] - 10) // 18

    def key(self, k):
        self.msg = ''
        n = self.N
        if k == 'left':
            self.cx = max(0, self.cx - 1)
        elif k == 'right':
            self.cx = min(n - 1, self.cx + 1)
        elif k == 'up':
            self.cy = max(0, self.cy - 1)
        elif k == 'down':
            self.cy = min(n - 1, self.cy + 1)
        elif k == ' ':
            self.snap()
            self.paint(self.cx, self.cy)
            self.commit()
        elif len(k) == 1 and k.isdigit() and (int(k) < len(PALETTE)):
            self.color = int(k)
        elif k == 'f':
            self.snap()
            self.fill(self.cx, self.cy)
            self.commit()
        elif k == 'h':
            self.snap()
            self.px = [r[::-1] for r in self.px]
            self.commit()
        elif k == 'v':
            self.snap()
            self.px = self.px[::-1]
            self.commit()
        elif k == 'r':
            self.snap()
            self.px = [list(r) for r in zip(*self.px[::-1])]
            self.commit()
        elif k == 'i':
            self.snap()
            self.px = [[hexc(tuple((255 - v for v in rgb(c)))) for c in r] for r in self.px]
            self.commit()
        elif k == 'g':
            self.snap()
            self.px = [[hexc((lambda t: (t, t, t))(sum(rgb(c)) // 3)) for c in r] for r in self.px]
            self.commit()
        elif k == 'u' and self.undo:
            self.px = self.undo.pop()
            self.commit()
        elif k == 'c':
            self.snap()
            self.px = [[PALETTE[1]] * n for _ in range(n)]
            self.commit()
        elif k == 'e':
            rows = [[rgb(c) for c in r] for r in self.px]
            self.host.put('export-image.ppm', ppm(rows))
            self.host.put('export-image.svg', svg(rows))
            self.host.put('export-image.png.b64', png_b64(rows))
            self.msg = 'exported image.ppm / .svg / .png.b64 to the vault'
        elif k == 'escape':
            return ('quit',)
