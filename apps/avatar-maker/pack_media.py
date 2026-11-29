from __future__ import annotations
import qnum
import base64
import re
import struct
import zlib
from kos.sdk import Canvas
from packkit import shared_items
from ui import Message, Prompt, Screen
MAXVAULT = 390000

def put_safe(host, key: str, value: str) -> str:
    """Store in the vault if it fits; return a short status for the screen."""
    if len(value) > MAXVAULT:
        return 'too big to save'
    return f'saved {key}' if host.put(key, value) else 'could not save'
_SIG = b'\x89PNG\r\n\x1a\n'

def png_encode(rows: list) -> bytes:
    """rows: list of rows of (r,g,b). 8-bit RGB PNG."""
    h, w = (len(rows), len(rows[0]))
    raw = b''.join((b'\x00' + bytes((v for px in r for v in px)) for r in rows))

    def chunk(t, d):
        return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 4294967295)
    return _SIG + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')
N = 16
OPT = [('face', 3), ('hair', 4), ('eyes', 4), ('mouth', 4), ('skin', 6), ('haircol', 8), ('bg', 6)]
NAMES = {'face': ['round', 'oval', 'square'], 'hair': ['none', 'short', 'long', 'spiky'], 'eyes': ['dot', 'wide', 'sleepy', 'glasses'], 'mouth': ['smile', 'flat', 'open', 'smirk']}
SKIN = ['#f9d5b8', '#e8b98d', '#c68e5b', '#8d5a36', '#5b3a24', '#fbe7c6']
HAIRC = ['#2b1b10', '#5a3a1a', '#b5651d', '#e6c15a', '#c0392b', '#8e44ad', '#3b82c4', '#d8d8d8']
BGC = ['#cfe8f3', '#f3e1cf', '#d9f0d2', '#eadcf5', '#f5f0c8', '#444a54']
INK, WHITE, LIP = ('#2a1a1a', '#ffffff', '#8b1a1a')

def hex_rgb(h: str) -> tuple:
    return tuple((int(h[i:i + 2], 16) for i in (1, 3, 5)))

def seed_parts(seed: int) -> dict:
    """Deterministic parts from a seed (xorshift32, no randomness from the system)."""
    x = int(seed) * 2654435761 + 12345 & 4294967295 or 1
    out = {}
    for k, n in OPT:
        x ^= x << 13 & 4294967295
        x ^= x >> 17
        x ^= x << 5 & 4294967295
        out[k] = x % n
    return out

def _face(shape, x, y, g=qnum.Q(0, 1)):
    if shape == 0:
        return qnum.qdiv(x - qnum.Q(15, 2), qnum.Q(11, 2) + g) ** 2 + qnum.qdiv(y - qnum.Q(17, 2), qnum.Q(11, 2) + g) ** 2 <= 1
    if shape == 1:
        return qnum.qdiv(x - qnum.Q(15, 2), qnum.Q(9, 2) + g) ** 2 + qnum.qdiv(y - 8, 6 + g) ** 2 <= 1
    return 3 - g <= x <= 12 + g and 3 - g <= y <= 13 + g

def avatar_rows(p: dict, over: dict | None=None) -> list:
    """16x16 grid of (r,g,b) from a parts dict (indices are taken modulo the option count)."""
    q = {k: int(p.get(k, 0)) % n for k, n in OPT}
    g = [[hex_rgb(BGC[q['bg']])] * N for _ in range(N)]
    skin, hair = (hex_rgb(SKIN[q['skin']]), hex_rgb(HAIRC[q['haircol']]))
    over = over or {}
    hair = over.get('hair', hair)
    if 'bg' in over:
        g = [[over['bg']] * N for _ in range(N)]
    ink, white, lip = (hex_rgb(INK), hex_rgb(WHITE), hex_rgb(LIP))
    sh, hs = (q['face'], q['hair'])

    def put(x, y, c):
        if 0 <= x < N and 0 <= y < N:
            g[y][x] = c
    for y in range(N):
        for x in range(N):
            if hs == 2 and 3 <= y <= 14 and _face(sh, x, y, 2):
                put(x, y, hair)
    for y in range(N):
        for x in range(N):
            if _face(sh, x, y):
                put(x, y, skin)
    if hs:
        for y in range(6):
            for x in range(N):
                if _face(sh, x, y, 1):
                    put(x, y, hair)
        if hs == 3:
            for x in (4, 7, 10):
                put(x, 1, hair)
                put(x, 2, hair)
    e = q['eyes']
    for cx in (5, 10):
        if e == 0:
            put(cx, 7, ink)
        elif e == 1:
            for dx in (-1, 0):
                for dy in (6, 7):
                    put(cx + dx, dy, white)
            put(cx, 7, ink)
        elif e == 2:
            put(cx - 1, 7, ink)
            put(cx, 7, ink)
        else:
            for dx in range(-2, 2):
                put(cx + dx, 6, ink)
                put(cx + dx, 8, ink)
            put(cx - 2, 7, ink)
            put(cx + 1, 7, ink)
            put(cx, 7, ink)
    if e == 3:
        put(7, 7, ink)
        put(8, 7, ink)
    m = q['mouth']
    if m == 0:
        for x, y in ((5, 10), (6, 11), (7, 11), (8, 11), (9, 11), (10, 10)):
            put(x, y, ink)
    elif m == 1 or m == 3:
        for x in range(6, 10):
            put(x, 11, ink)
        if m == 3:
            put(10, 10, ink)
    else:
        for x in (7, 8):
            for y in (11, 12):
                put(x, y, lip)
    return g

def avatar_svg(rows: list, cell: int=16) -> str:
    h, w = (len(rows), len(rows[0]))
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w * cell}" height="{h * cell}" shape-rendering="crispEdges">']
    for y, r in enumerate(rows):
        x = 0
        while x < w:
            x2 = x
            while x2 + 1 < w and r[x2 + 1] == r[x]:
                x2 += 1
            out.append(f'<rect x="{x * cell}" y="{y * cell}" width="{(x2 - x + 1) * cell}" height="{cell}" fill="#%02x%02x%02x"/>' % tuple(r[x]))
            x = x2 + 1
    return ''.join(out) + '</svg>'

class Avatar(Screen):
    title = 'Avatar Maker'

    def __init__(self, host):
        self.host, self.msg, self.sel, self.over, self.pi = (host, '', 0, {}, -1)
        try:
            self.parts = {k: int(v) % n for (k, n), v in zip(OPT, qnum.jloads(host.get('avatar') or '[]'))}
        except (ValueError, TypeError):
            self.parts = {}
        if len(self.parts) != len(OPT):
            self.parts = seed_parts(1)
        self.help = 'up/down part  left/right change  r random  d seed  c palette  s save  p PNG  v SVG'

    def label(self, k, i):
        return NAMES[k][i] if k in NAMES else f'#{i + 1}'

    def canvas(self, w, h):
        c = Canvas().clear('#202020')
        rows, cell = (avatar_rows(self.parts, self.over), max(4, min(w - 160, h - 20) // N))
        for y, r in enumerate(rows):
            for x, px in enumerate(r):
                c.rect(8 + x * cell, 16 + y * cell, cell, cell, qnum.percent('#%02x%02x%02x', tuple(px)))
        for i, (k, n) in enumerate(OPT):
            c.text(16 + N * cell, 18 + i * 12, ('> ' if i == self.sel else '  ') + f'{k}: {self.label(k, self.parts[k])}', '#ffffff')
        return c.text(3, 2, self.msg or 'Avatar Maker', '#ffffff')

    def render(self, w, h):
        rows, chars, legend = (avatar_rows(self.parts, self.over), {}, ' .:-=+*#%@')
        art = []
        for r in rows:
            line = ''
            for px in r:
                line += chars.setdefault(px, legend[len(chars) % len(legend)]) * 2
            art.append('  ' + line)
        side = [('> ' if i == self.sel else '  ') + f'{k}: {self.label(k, self.parts[k])}' for i, (k, n) in enumerate(OPT)]
        return art[:h - 2] + [''] + side[:max(0, h - len(art) - 2)] + ['  ' + self.msg]

    def save(self):
        return self.host.put('avatar', qnum.jdumps([self.parts[k] for k, _n in OPT]))

    def key(self, k):
        self.msg = ''
        name, n = OPT[self.sel]
        if k == 'up':
            self.sel = (self.sel - 1) % len(OPT)
        elif k == 'down':
            self.sel = (self.sel + 1) % len(OPT)
        elif k == 'left':
            self.parts[name] = (self.parts[name] - 1) % n
        elif k == 'right':
            self.parts[name] = (self.parts[name] + 1) % n
        elif k == 'r':
            self.seed = getattr(self, 'seed', 0) + 1
            self.parts = seed_parts(self.seed)
        elif k == 'd':

            def got(t):
                try:
                    self.parts = seed_parts(int(t.strip()[:12] or '0'))
                except ValueError:
                    self.parts = seed_parts(sum(map(ord, t)))
            return ('push', Prompt('Seed', 'Seed (a number or any text):', on_done=got))
        elif k == 'c':
            pals, note = shared_palettes(self.host)
            if not pals:
                self.over, self.msg = ({}, note[:90])
            else:
                self.pi = (self.pi + 1) % len(pals)
                name, cols = pals[self.pi]
                self.over = {'hair': cols[0], 'bg': cols[-1]}
                self.msg = f'palette {name}'
        elif k == 's':
            self.msg = 'saved' if self.save() else 'could not save'
        elif k == 'p':
            self.msg = put_safe(self.host, 'export-avatar.png.b64', base64.b64encode(png_encode(avatar_rows(self.parts, self.over))).decode())
        elif k == 'v':
            self.msg = put_safe(self.host, 'export-avatar.svg', avatar_svg(avatar_rows(self.parts, self.over)))

def shared_palettes(host) -> tuple:
    """(list of (name, [rgb...]) from the palettes folder, note). Works without the grant: the note says so."""
    items = shared_items(host, 'palettes')
    out = []
    for r in items:
        cols = []
        for c in str(r.get('colors', '')).split(',')[:16]:
            c = c.strip().lower()
            if re.fullmatch('#[0-9a-f]{6}', c):
                cols.append(hex_rgb(c))
        if cols:
            out.append((str(r.get('name', 'palette'))[:30], cols))
    return (out, '' if items else 'no saved palettes available (none yet, or this app has no grant for the palettes folder): using built-in colours')
