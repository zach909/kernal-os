from __future__ import annotations
import qnum
import random
from ui import Message, Screen, Store

def _rng(seed):
    return random.Random(seed)

class Mines:

    def __init__(self, w=9, h=9, n=10, seed=None):
        self.w, self.h, self.n, self.rng = (w, h, min(n, w * h - 9), _rng(seed))
        self.mines, self.open, self.flags, self.dead = (None, set(), set(), False)

    def nbrs(self, i):
        r, c = divmod(i, self.w)
        return [(r + a) * self.w + c + b for a in (-1, 0, 1) for b in (-1, 0, 1) if (a or b) and 0 <= r + a < self.h and (0 <= c + b < self.w)]

    def count(self, i):
        return sum((1 for j in self.nbrs(i) if j in self.mines))

    def reveal(self, i):
        if self.dead or self.won() or i in self.flags or (i in self.open):
            return
        if self.mines is None:
            safe = {i, *self.nbrs(i)}
            self.mines = set(self.rng.sample([x for x in range(self.w * self.h) if x not in safe], self.n))
        if i in self.mines:
            self.dead = True
            return
        stack = [i]
        while stack:
            j = stack.pop()
            if j in self.open or j in self.flags:
                continue
            self.open.add(j)
            if self.count(j) == 0:
                stack += [x for x in self.nbrs(j) if x not in self.open]

    def flag(self, i):
        if self.dead or self.won() or i in self.open:
            return
        self.flags ^= {i}

    def won(self):
        return self.mines is not None and (not self.dead) and (len(self.open) == self.w * self.h - self.n)

class MinesScreen(Screen):
    title = 'Minesweeper'
    help = 'arrows move   Space/Enter reveal   f flag   n new   Esc back'

    def __init__(self, host, seed=None):
        self.st, self.seed = (Progress(host), seed)
        self.new()
        self.counted = False

    def new(self):
        self.g, self.cur, self.counted = (Mines(seed=self.seed), 40, False)

    def render(self, w, h):
        g = self.g
        out = ['', f'  mines {g.n}   flags {len(g.flags)}   ' + ('YOU WON' if g.won() else 'BOOM - you hit a mine' if g.dead else ''), '']
        for r in range(g.h):
            row = ''
            for c in range(g.w):
                i = r * g.w + c
                ch = '*' if g.dead and i in g.mines else 'F' if i in g.flags else '#' if i not in g.open else str(g.count(i)) if g.count(i) else ' '
                row += f'[{ch}]' if i == self.cur else f' {ch} '
            out.append('  ' + row)
        s = self.st.get('mines')
        return out + ['', f"  won {s.get('won', 0)}  lost {s.get('lost', 0)}   (no clock: nothing here runs on a timer)"]

    def key(self, k):
        g = self.g
        r, c = divmod(self.cur, g.w)
        if k == 'escape':
            return ('pop', None)
        if k == 'up':
            r = max(0, r - 1)
        elif k == 'down':
            r = min(g.h - 1, r + 1)
        elif k == 'left':
            c = max(0, c - 1)
        elif k == 'right':
            c = min(g.w - 1, c + 1)
        elif k in (' ', 'enter'):
            g.reveal(self.cur)
        elif k == 'f':
            g.flag(self.cur)
        elif k == 'n':
            self.new()
            return
        self.cur = r * g.w + c
        if (g.dead or g.won()) and (not self.counted):
            self.counted = True
            s = self.st.get('mines')
            s['won' if g.won() else 'lost'] = s.get('won' if g.won() else 'lost', 0) + 1
            self.st.put('mines', s)

class Progress:
    """Best scores and saved progress for Casual Games: one small JSON document in the vault."""
    KEY = 'casual-games'

    def __init__(self, host):
        self.store = Store(host)

    def _all(self):
        d = self.store.load(self.KEY)
        return d if isinstance(d, dict) else {}

    def get(self, name):
        d = self._all().get(name)
        return d if isinstance(d, dict) else {}

    def put(self, name, value):
        d = self._all()
        d[name] = value
        self.store.save(self.KEY, d)
