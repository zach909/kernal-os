from __future__ import annotations
from ui import Message, Prompt, Screen, Store
GLYPHS = {'0': '.###.#...##..###.#.###..##...#.###.', '1': '..#...##....#....#....#....#...###.', '2': '.###.#...#....#...#...#...#...#####', '3': '####.....#....#.###.....#....#####.', '4': '...#...##..#.#.#..#.#####...#....#.', '5': '######....####.....#....##...#.###.', '6': '..##..#...#....####.#...##...#.###.', '7': '#####....#...#...#...#....#....#...', '8': '.###.#...##...#.###.#...##...#.###.', '9': '.###.#...##...#.####....#...#..##..', 'A': '.###.#...##...#######...##...##...#', 'B': '####.#...##...#####.#...##...#####.', 'C': '.###.#...##....#....#....#...#.###.', 'D': '###..#..#.#...##...##...##..#.###..', 'E': '######....#....####.#....#....#####', 'F': '######....#....####.#....#....#....', 'G': '.###.#...##....#.####...##...#.####', 'H': '#...##...##...#######...##...##...#', 'I': '.###...#....#....#....#....#...###.', 'J': '..###...#....#....#....#.#..#..##..', 'K': '#...##..#.#.#..##...#.#..#..#.#...#', 'L': '#....#....#....#....#....#....#####', 'M': '#...###.###.#.##...##...##...##...#', 'N': '#...###..##.#.##..###...##...##...#', 'O': '.###.#...##...##...##...##...#.###.', 'P': '####.#...##...#####.#....#....#....', 'Q': '.###.#...##...##...##.#.##..#..##.#', 'R': '####.#...##...#####.#.#..#..#.#...#', 'S': '.####.....#.....###.....#....#####.', 'T': '#####..#....#....#....#....#....#..', 'U': '#...##...##...##...##...##...#.###.', 'V': '#...##...##...##...##...#.#.#...#..', 'W': '#...##...##...##.#.##.#.##.#.#.#.#.', 'X': '#...##...#.#.#...#...#.#.#...##...#', 'Y': '#...##...#.#.#...#....#....#....#..', 'Z': '#####....#...#...#...#...#....#####'}
GW, GH = (5, 7)
GRID = 15
HW_KEY = 'handwriting'

def normalise(cells: set) -> str:
    """Crop the drawing to its bounding box and scale it onto 5x7, nearest cell. '' if nothing is drawn."""
    if not cells:
        return ''
    xs = [x for x, _ in cells]
    ys = [y for _, y in cells]
    x0, y0, x1, y1 = (min(xs), min(ys), max(xs), max(ys))
    w, h = (x1 - x0 + 1, y1 - y0 + 1)
    out = []
    for gy in range(GH):
        for gx in range(GW):
            sx0, sx1 = (x0 + gx * w // GW, x0 + ((gx + 1) * w - 1) // GW)
            sy0, sy1 = (y0 + gy * h // GH, y0 + ((gy + 1) * h - 1) // GH)
            on = any(((x, y) in cells for x in range(sx0, max(sx0, sx1) + 1) for y in range(sy0, max(sy0, sy1) + 1)))
            out.append('#' if on else '.')
    if w * 3 < h:
        out = []
        for gy in range(GH):
            sy0, sy1 = (y0 + gy * h // GH, y0 + ((gy + 1) * h - 1) // GH)
            on = any(((x, y) in cells for x in range(x0, x1 + 1) for y in range(sy0, max(sy0, sy1) + 1)))
            out += ['.', '.', '#' if on else '.', '.', '.']
    return ''.join(out)

def similarity(a: str, b: str) -> int:
    """Cells that agree, with a near miss (a lit cell next to a lit cell) counting half: out of 2 * 35."""
    score = 0
    for i, (p, q) in enumerate(zip(a, b)):
        if p == q:
            score += 2
        elif p == '#':
            x, y = (i % GW, i // GW)
            near = any((0 <= x + dx < GW and 0 <= y + dy < GH and (b[(y + dy) * GW + x + dx] == '#') for dx in (-1, 0, 1) for dy in (-1, 0, 1)))
            score += 1 if near else 0
    return score

def recognise(cells: set, taught=None) -> list:
    """[(score, char)] best first. Your own samples are compared too, so teaching a shape improves it."""
    shape = normalise(cells)
    if not shape:
        return []
    cands = [(similarity(shape, g), ch) for ch, g in GLYPHS.items()]
    for ch, samples in (taught or {}).items():
        for s in samples:
            if isinstance(s, str) and len(s) == GW * GH:
                cands.append((similarity(shape, s) + 1, ch))
    best = {}
    for sc, ch in cands:
        best[ch] = max(best.get(ch, 0), sc)
    return sorted(((sc, ch) for ch, sc in best.items()), key=lambda t: (-t[0], t[1]))

class HandwritingScreen(Screen):
    title = 'Handwriting Input'
    help = 'arrows move   Space pen up/down   Enter read it   k keep   e erase   . space   Backspace delete   T teach   Esc leave'

    def __init__(self, host):
        self.store = Store(host)
        d = self.store.load(HW_KEY, {}) or {}
        self.text = str(d.get('text', ''))[:2000] if isinstance(d, dict) else ''
        taught = d.get('taught', {}) if isinstance(d, dict) else {}
        self.taught = {k: [s for s in v if isinstance(s, str)][:20] for k, v in taught.items() if isinstance(k, str) and len(k) == 1 and isinstance(v, list)} if isinstance(taught, dict) else {}
        self.cells, self.cx, self.cy, self.pen = (set(), GRID // 2, GRID // 2, False)
        self.guesses, self.msg = ([], '')

    def save(self):
        self.store.save(HW_KEY, {'text': self.text, 'taught': self.taught})

    def render(self, w, h):
        out = ['', '  ' + ('pen DOWN - moving draws' if self.pen else 'pen up - Space puts it down'), '']
        for y in range(GRID):
            row = ''
            for x in range(GRID):
                c = '#' if (x, y) in self.cells else '.'
                row += f'[{c}]' if (x, y) == (self.cx, self.cy) else f' {c} '
            out.append('  ' + row)
        g = '   '.join((f'{ch} ({sc * 100 // (2 * GW * GH)}%)' for sc, ch in self.guesses[:3]))
        out += ['', '  reads as: ' + (g or '-'), '  text: ' + self.text[-60:] + '_', '', '  ' + self.msg]
        return out

    def keep(self, ch):
        self.text = (self.text + ch)[-2000:]
        self.cells, self.guesses = (set(), [])
        self.save()

    def key(self, k):
        self.msg = ''
        if k == 'escape':
            self.save()
            return ('pop', None)
        moves = {'left': (-1, 0), 'right': (1, 0), 'up': (0, -1), 'down': (0, 1)}
        if k in moves:
            dx, dy = moves[k]
            self.cx = max(0, min(GRID - 1, self.cx + dx))
            self.cy = max(0, min(GRID - 1, self.cy + dy))
            if self.pen:
                self.cells.add((self.cx, self.cy))
        elif k == ' ':
            self.pen = not self.pen
            if self.pen:
                self.cells.add((self.cx, self.cy))
        elif k == 'enter':
            self.guesses = recognise(self.cells, self.taught)
            self.msg = 'nothing drawn' if not self.guesses else 'k keeps the first guess, or type the right character'
        elif k == 'k':
            if not self.guesses:
                self.guesses = recognise(self.cells, self.taught)
            if self.guesses:
                self.keep(self.guesses[0][1])
        elif k == 'e':
            self.cells, self.guesses = (set(), [])
        elif k == '.':
            self.keep(' ')
        elif k == 'backspace':
            self.text = self.text[:-1]
            self.save()
        elif k == 'T':
            if not self.cells:
                self.msg = 'draw the character first, then press T'
                return None
            shape = normalise(self.cells)

            def taught(ch):
                ch = ch.strip().upper()[:1]
                if not ch or ch not in GLYPHS:
                    return ('push', Message('Teach', ['Only 0-9 and A-Z can be taught.']))
                self.taught.setdefault(ch, []).append(shape)
                self.taught[ch] = self.taught[ch][-20:]
                self.keep(ch)
                return None
            return ('push', Prompt('Teach', 'Which character did you draw? (0-9 or A-Z)', '', taught))
        elif len(k) == 1 and k.upper() in GLYPHS and self.guesses:
            self.keep(k.upper())
        return None

def make_handwriting(host, e=None):
    return HandwritingScreen(host)
