from __future__ import annotations
import qnum
import html
import re
from kos.sdk import Canvas
from packkit import shared_items
from ui import Editor, Message, Prompt, Screen
MAXVAULT = 390000

def put_safe(host, key: str, value: str) -> str:
    """Store in the vault if it fits; return a short status for the screen."""
    if len(value) > MAXVAULT:
        return 'too big to save'
    return f'saved {key}' if host.put(key, value) else 'could not save'

def hex_rgb(h: str) -> tuple:
    return tuple((int(h[i:i + 2], 16) for i in (1, 3, 5)))
MAXKF, MAXTIME, SIZE = (50, qnum.Q(60, 1), 200)
SHAPES = ('circle', 'rect', 'triangle')
DEMO = '0 circle 30 100 30 #e74c3c\n1 circle 100 40 50 #f1c40f\n2 rect 170 100 40 #3498db\n3 triangle 100 160 60 #2ecc71\n'
_HEX = re.compile('#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})')

def parse_keyframes(text: str):
    """Lines `time shape x y size #colour` -> (sorted keyframes, list of "line N: reason")."""
    frames, errs = ([], [])
    for n, line in enumerate(text[:20000].splitlines(), 1):
        if not line.strip() or line.strip().startswith('#'):
            continue
        p = line.split()
        try:
            if len(p) != 6 or p[1] not in SHAPES or (not _HEX.fullmatch(p[5])):
                raise ValueError('need: time shape x y size #colour')
            t, x, y, s = (qnum.Q(v) for v in (p[0], p[2], p[3], p[4]))
            if not all((qnum.isfinite(v) for v in (t, x, y, s))) or not 0 <= t <= MAXTIME or (not 0 <= x <= SIZE) or (not 0 <= y <= SIZE) or (not 1 <= s <= SIZE):
                raise ValueError(f'time 0..{MAXTIME:g}, x/y 0..{SIZE}, size 1..{SIZE}')
            col = p[5].lower()
            if len(col) == 4:
                col = '#' + ''.join((c * 2 for c in col[1:]))
        except ValueError as e:
            errs.append(f'line {n}: {e}')
            continue
        if len(frames) >= MAXKF:
            errs.append(f'line {n}: at most {MAXKF} keyframes')
            break
        frames.append({'t': t, 'shape': p[1], 'x': x, 'y': y, 'size': s, 'color': col})
    return (sorted(frames, key=lambda f: f['t']), errs)

def _mix(a: str, b: str, f: qnum.Q) -> str:
    return qnum.percent('#%02x%02x%02x', tuple((int(hex_rgb(a)[i] + (hex_rgb(b)[i] - hex_rgb(a)[i]) * f + qnum.Q(1, 2)) for i in range(3))))

def state_at(frames: list, t: qnum.Q) -> dict:
    """Interpolated keyframe at time t (numbers and colour linear, shape steps)."""
    if t <= frames[0]['t']:
        return dict(frames[0])
    for a, b in zip(frames, frames[1:]):
        if a['t'] <= t < b['t']:
            f = qnum.qdiv(t - a['t'], b['t'] - a['t'])
            out = {k: a[k] + (b[k] - a[k]) * f for k in ('x', 'y', 'size')}
            return {**out, 't': t, 'shape': a['shape'], 'color': _mix(a['color'], b['color'], f)}
    return dict(frames[-1])

def _f(v: qnum.Q) -> str:
    return qnum.percent('%.3f', v).rstrip('0').rstrip('.') or '0'

def anim_svg(frames: list, title: str='animation') -> str:
    """SMIL animated SVG, 200x200 viewBox. All text is escaped."""
    if not frames:
        raise ValueError('no keyframes')
    fs = [dict(f) for f in frames[:MAXKF]]
    if fs[0]['t'] > 0:
        fs.insert(0, {**fs[0], 't': qnum.Q(0, 1)})
    if fs[-1]['t'] <= 0:
        fs.append({**fs[-1], 't': qnum.Q(1, 1)})
    dur = fs[-1]['t']
    kt = ';'.join((_f(qnum.qdiv(f['t'], dur)) for f in fs))
    anim = lambda attr, vals, extra='': f'''<animate attributeName="{attr}" values="{';'.join(vals)}" keyTimes="{kt}" dur="{_f(dur)}s" repeatCount="indefinite"{extra}/>'''
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}" width="{SIZE * 2}" height="{SIZE * 2}">', f'<title>{html.escape(title, quote=True)}</title>', f'<rect width="{SIZE}" height="{SIZE}" fill="#ffffff"/>']
    for shape in [s for s in SHAPES if any((f['shape'] == s for f in fs))]:
        f0, col = (fs[0], [f['color'] for f in fs])
        if shape == 'circle':
            head, attrs = (f'''<circle cx="{_f(f0['x'])}" cy="{_f(f0['y'])}" r="{_f(qnum.qdiv(f0['size'], 2))}" fill="{f0['color']}"''', [anim('cx', [_f(f['x']) for f in fs]), anim('cy', [_f(f['y']) for f in fs]), anim('r', [_f(qnum.qdiv(f['size'], 2)) for f in fs])])
        elif shape == 'rect':
            head, attrs = (f'''<rect x="{_f(f0['x'] - qnum.qdiv(f0['size'], 2))}" y="{_f(f0['y'] - qnum.qdiv(f0['size'], 2))}" width="{_f(f0['size'])}" height="{_f(f0['size'])}" fill="{f0['color']}"''', [anim('x', [_f(f['x'] - qnum.qdiv(f['size'], 2)) for f in fs]), anim('y', [_f(f['y'] - qnum.qdiv(f['size'], 2)) for f in fs]), anim('width', [_f(f['size']) for f in fs]), anim('height', [_f(f['size']) for f in fs])])
        else:
            pts = lambda f: f"{_f(f['x'])},{_f(f['y'] - qnum.qdiv(f['size'], 2))} {_f(f['x'] + qnum.qdiv(f['size'], 2))},{_f(f['y'] + qnum.qdiv(f['size'], 2))} {_f(f['x'] - qnum.qdiv(f['size'], 2))},{_f(f['y'] + qnum.qdiv(f['size'], 2))}"
            head, attrs = (f'''<polygon points="{pts(f0)}" fill="{f0['color']}"''', [anim('points', [pts(f) for f in fs])])
        attrs.append(anim('fill', col))
        attrs.append(anim('opacity', ['1' if f['shape'] == shape else '0' for f in fs], ' calcMode="discrete"'))
        out.append(head + f''' opacity="{('1' if f0['shape'] == shape else '0')}">''' + ''.join(attrs) + f"</{head[1:head.index(' ')]}>")
    return '\n'.join(out + ['</svg>']) + '\n'

def shape_rows(shape: str, x: qnum.Q, y: qnum.Q, size: qnum.Q) -> list:
    """Scanline spans (x, y, width) in 200x200 space for the preview."""
    r, rows = (qnum.qdiv(size, 2), [])
    for yy in range(max(0, int(y - r)), min(SIZE, int(y + r) + 1)):
        if shape == 'circle':
            half = qnum.sqrt(max(qnum.Q(0, 1), r * r - (yy + qnum.Q(1, 2) - y) ** 2))
        elif shape == 'rect':
            half = r
        else:
            half = max(qnum.Q(0, 1), qnum.qdiv(yy - (y - r), size) * r)
        if half > 0:
            rows.append((int(max(0, x - half)), yy, max(1, int(min(SIZE, x + half)) - int(max(0, x - half)))))
    return rows

class Animator(Screen):
    title = 'Animation Maker'
    STEPS = 20

    def __init__(self, host):
        self.host, self.msg, self.i, self.name, self.pi = (host, '', 0, 'animation', -1)
        self.text = host.get('keyframes') or DEMO
        self.frames, errs = parse_keyframes(self.text)
        if not self.frames:
            self.text = DEMO
            self.frames, _ = parse_keyframes(DEMO)
        self.help = 'left/right frame  e edit  x export SVG  n name  d demo  c palette colours'

    def now(self):
        dur = self.frames[-1]['t']
        return (state_at(self.frames, qnum.qdiv(dur * self.i, self.STEPS)), qnum.qdiv(dur * self.i, self.STEPS))

    def canvas(self, w, h):
        st, t = self.now()
        c, sc = (Canvas().clear('#e8e8e8'), max(1, min(w, h - 14) // SIZE))
        c.rect(0, 14, SIZE * sc, SIZE * sc, '#ffffff')
        for x, y, wd in shape_rows(st['shape'], st['x'], st['y'], st['size']):
            c.rect(x * sc, 14 + y * sc, wd * sc, sc, st['color'])
        return c.text(3, 2, f"frame {self.i}/{self.STEPS}  t={t:.2f}s  {st['shape']}  {self.msg}"[:100], '#111111')

    def render(self, w, h):
        st, t = self.now()
        cols, rows = (40, 20)
        g = [['.'] * cols for _ in range(rows)]
        for x, y, wd in shape_rows(st['shape'], st['x'], st['y'], st['size']):
            for cx in range(x // 5, min(cols, (x + wd - 1) // 5 + 1)):
                g[min(rows - 1, y // 10)][cx] = '#'
        return [f" frame {self.i}/{self.STEPS}  t={t:.2f}s  {st['shape']} at ({st['x']:.0f},{st['y']:.0f}) size {st['size']:.0f} {st['color']}"] + [' ' + ''.join(r) for r in g][:max(1, h - 3)] + [' ' + self.msg]

    def key(self, k):
        self.msg = ''
        if k == 'right':
            self.i = min(self.STEPS, self.i + 1)
        elif k == 'left':
            self.i = max(0, self.i - 1)
        elif k == 'home':
            self.i = 0
        elif k == 'end':
            self.i = self.STEPS
        elif k == 'd':
            self.text = DEMO
            self.frames, _ = parse_keyframes(DEMO)
            self.host.put('keyframes', DEMO)
            self.msg = 'demo loaded'
        elif k == 'c':
            pals, note = shared_palettes(self.host)
            if not pals:
                self.msg = note[:90]
            else:
                self.pi = (self.pi + 1) % len(pals)
                name, cols = pals[self.pi]
                for n, f in enumerate(self.frames):
                    f['color'] = hexc(cols[n % len(cols)])
                self.msg = f'palette {name} applied'
        elif k == 'x':
            self.msg = put_safe(self.host, 'export-animation.svg', anim_svg(self.frames, self.name))
        elif k == 'n':
            return ('push', Prompt('Name', 'Title of the animation:', self.name, on_done=lambda t: setattr(self, 'name', t.strip()[:60] or 'animation')))
        elif k == 'e':

            def save(text):
                fr, errs = parse_keyframes(text)
                if fr:
                    self.text, self.frames, self.i = (text, fr, 0)
                    self.host.put('keyframes', text[:20000])
                self.msg = f'{len(fr)} keyframes' + (f', {len(errs)} line(s) ignored: {errs[0]}' if errs else '')
            return ('push', Editor('Keyframes', self.text, on_save=save, hint='line: time shape x y size #colour'))

def hexc(c) -> str:
    return qnum.percent('#%02x%02x%02x', tuple(c))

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
