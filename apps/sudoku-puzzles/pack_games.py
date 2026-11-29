from __future__ import annotations
import qnum
import random
from ui import Message, Screen, Store

def _rng(seed):
    return random.Random(seed)

def solve(grid, limit=2, rng=None, cap=60000):
    """Backtracking with fewest-candidates-first. -> (solutions found up to `limit`, first solution, hit_cap)."""
    g = list(grid)
    rows, cols, box = ([0] * 9, [0] * 9, [0] * 9)
    for i, v in enumerate(g):
        if v:
            r, c = divmod(i, 9)
            bit = 1 << v
            if rows[r] & bit or cols[c] & bit or box[r // 3 * 3 + c // 3] & bit:
                return (0, None, False)
            rows[r] |= bit
            cols[c] |= bit
            box[r // 3 * 3 + c // 3] |= bit
    st = {'n': 0, 'nodes': 0, 'sol': None, 'cap': False}

    def rec():
        st['nodes'] += 1
        if st['nodes'] > cap:
            st['cap'] = True
            return
        best, bm, bn = (-1, 0, 10)
        for i in range(81):
            if g[i] == 0:
                r, c = divmod(i, 9)
                m = ~(rows[r] | cols[c] | box[r // 3 * 3 + c // 3]) & 1022
                n = bin(m).count('1')
                if n < bn:
                    best, bm, bn = (i, m, n)
                    if n <= 1:
                        break
        if best < 0:
            st['n'] += 1
            if st['sol'] is None:
                st['sol'] = list(g)
            return
        if bn == 0:
            return
        r, c = divmod(best, 9)
        b = r // 3 * 3 + c // 3
        ds = [d for d in range(1, 10) if bm >> d & 1]
        if rng:
            rng.shuffle(ds)
        for d in ds:
            bit = 1 << d
            g[best] = d
            rows[r] |= bit
            cols[c] |= bit
            box[b] |= bit
            rec()
            g[best] = 0
            rows[r] &= ~bit
            cols[c] &= ~bit
            box[b] &= ~bit
            if st['n'] >= limit or st['cap']:
                return
    rec()
    return (st['n'], st['sol'], st['cap'])

def make_sudoku(rng, clues=36):
    """-> (puzzle, solution). The puzzle has exactly one solution (checked); it may keep more clues than asked if removing more would break that."""
    full = solve([0] * 81, 1, rng)[1]
    puz, left = (list(full), 81)
    for i in rng.sample(range(81), 81):
        if left <= clues:
            break
        v, puz[i] = (puz[i], 0)
        n, _, capped = solve(puz, 2)
        if n != 1 or capped:
            puz[i] = v
        else:
            left -= 1
    return (puz, full)

def conflicts(g):
    bad = set()
    for unit in [[r * 9 + c for c in range(9)] for r in range(9)] + [[r * 9 + c for r in range(9)] for c in range(9)] + [[(br * 3 + r) * 9 + bc * 3 + c for r in range(3) for c in range(3)] for br in range(3) for bc in range(3)]:
        seen = {}
        for i in unit:
            if g[i]:
                if g[i] in seen:
                    bad |= {i, seen[g[i]]}
                seen[g[i]] = i
    return bad
LEVELS_SUDOKU = {'easy': 40, 'medium': 32, 'hard': 26}

def _valid_grid(g):
    return isinstance(g, list) and len(g) == 81 and all((isinstance(v, int) and (not isinstance(v, bool)) and (0 <= v <= 9) for v in g))

class SudokuScreen(Screen):
    title = 'Sudoku'
    help = 'arrows move  1-9 set  0/Backspace clear  c check  h hint  n new  l level  Esc back'

    def __init__(self, host, seed=None):
        self.st, self.rng, self.cur, self.msg, self.level = (Progress(host), _rng(seed), 0, '', 'easy')
        d = self.st.get('sudoku')
        if all((_valid_grid(d.get(k)) for k in ('given', 'grid', 'sol'))) and solve(d['given'], 2)[0] == 1:
            self.given, self.grid, self.sol = (d['given'], d['grid'], d['sol'])
            self.level = d.get('level') if d.get('level') in LEVELS_SUDOKU else 'easy'
        else:
            self.new()

    def new(self):
        self.given, self.sol = make_sudoku(self.rng, LEVELS_SUDOKU[self.level])
        self.grid = list(self.given)
        self.save()

    def save(self):
        d = self.st.get('sudoku')
        d.update(given=self.given, grid=self.grid, sol=self.sol, level=self.level)
        self.st.put('sudoku', d)

    def solved(self):
        return 0 not in self.grid and (not conflicts(self.grid))

    def render(self, w, h):
        out = ['', f"  level {self.level}   solved so far: {self.st.get('sudoku').get('solved', 0)}   ([x] cursor, x' = your entry)", '']
        for r in range(9):
            row = ''
            for c in range(9):
                i = r * 9 + c
                v = self.grid[i] or '.'
                row += f'[{v}]' if i == self.cur else f' {v}' + ("'" if self.grid[i] and (not self.given[i]) else ' ')
                if c in (2, 5):
                    row += '|'
            out.append('  ' + row)
            if r in (2, 5):
                out.append('  ' + '-' * 29)
        return out + ['', '  ' + ('SOLVED!' if self.solved() else self.msg)]

    def key(self, k):
        self.msg = ''
        r, c = divmod(self.cur, 9)
        if k == 'escape':
            return ('pop', None)
        if k == 'up':
            r = max(0, r - 1)
        elif k == 'down':
            r = min(8, r + 1)
        elif k == 'left':
            c = max(0, c - 1)
        elif k == 'right':
            c = min(8, c + 1)
        elif k == 'n':
            self.new()
            return
        elif k == 'l':
            names = list(LEVELS_SUDOKU)
            self.level = names[(names.index(self.level) + 1) % 3]
            self.new()
            return
        elif k == 'c':
            bad = conflicts(self.grid)
            wrong = [i for i in range(81) if self.grid[i] and self.grid[i] != self.sol[i]]
            self.msg = 'no mistakes so far' if not wrong else f'{len(wrong)} cell(s) are wrong' + (f', {len(bad)} clash' if bad else '')
        elif k == 'h' and (not self.given[self.cur]):
            self.grid[self.cur] = self.sol[self.cur]
            self.msg = 'hint filled in'
        elif len(k) == 1 and k in '0123456789' or k in ('backspace', 'delete'):
            if self.given[self.cur]:
                self.msg = 'that is a given number'
            else:
                self.grid[self.cur] = int(k) if k.isdigit() else 0
        self.cur = r * 9 + c
        if self.solved():
            d = self.st.get('sudoku')
            if not d.get('counted') or d.get('counted') != self.given:
                d['solved'] = d.get('solved', 0) + 1
                d['counted'] = list(self.given)
                self.st.put('sudoku', d)
        self.save()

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
