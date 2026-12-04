from __future__ import annotations
import qnum
import random
from ui import Menu, Message, Screen, Store

def _rng(seed):
    return random.Random(seed)

def _lines(d):
    rows = [[r * 4 + c for c in range(4)] for r in range(4)]
    cols = [[r * 4 + c for r in range(4)] for c in range(4)]
    return {'left': rows, 'right': [x[::-1] for x in rows], 'up': cols, 'down': [x[::-1] for x in cols]}[d]

def slide_row(row):
    """Slide a row toward index 0. Each tile merges at most once per move; the pair nearest the wall merges first."""
    tiles, out, score, i = ([x for x in row if x], [], 0, 0)
    while i < len(tiles):
        if i + 1 < len(tiles) and tiles[i] == tiles[i + 1]:
            out.append(tiles[i] * 2)
            score += tiles[i] * 2
            i += 2
        else:
            out.append(tiles[i])
            i += 1
    return (out + [0] * (len(row) - len(out)), score)

def move2048(board, d):
    nb, gained = (list(board), 0)
    for idx in _lines(d):
        row, s = slide_row([board[i] for i in idx])
        gained += s
        for i, v in zip(idx, row):
            nb[i] = v
    return (nb, gained)

class Game2048:

    def __init__(self, seed=None, board=None, score=0):
        self.rng, self.score = (_rng(seed), score)
        self.board = list(board) if board else [0] * 16
        if not board:
            self.spawn()
            self.spawn()

    def spawn(self):
        empty = [i for i, v in enumerate(self.board) if v == 0]
        if empty:
            self.board[self.rng.choice(empty)] = 4 if self.rng.random() < qnum.Q(1, 10) else 2

    def can_move(self):
        return any((move2048(self.board, d)[0] != self.board for d in ('left', 'right', 'up', 'down')))

    def step(self, d) -> bool:
        nb, g = move2048(self.board, d)
        if nb == self.board:
            return False
        self.board, self.score = (nb, self.score + g)
        self.spawn()
        return True

def _valid2048(b):
    return isinstance(b, list) and len(b) == 16 and all((isinstance(v, int) and (not isinstance(v, bool)) and (v == 0 or (v >= 2 and v & v - 1 == 0 and (v <= 1 << 17))) for v in b))

class Screen2048(Screen):
    title = '2048'
    help = 'arrows or w/a/s/d slide   n new game   Esc back'
    DIRS = {'left': 'left', 'right': 'right', 'up': 'up', 'down': 'down', 'a': 'left', 'd': 'right', 'w': 'up', 's': 'down'}

    def __init__(self, host, seed=None):
        self.st, self.seed, self.msg = (Progress(host), seed, '')
        d = self.st.get('2048')
        if _valid2048(d.get('board')) and isinstance(d.get('score'), int) and any(d['board']):
            self.g = Game2048(seed, d['board'], d['score'])
        else:
            self.g = Game2048(seed)

    def render(self, w, h):
        g = self.g
        out = ['', f"  score {g.score}   best {self.st.get('2048').get('best', 0)}", '']
        for r in range(4):
            out.append('  ' + ''.join((f"{g.board[r * 4 + c] or '.':>6}" for c in range(4))))
            out.append('')
        if max(g.board) >= 2048:
            out.append('  You made 2048! Keep going if you like.')
        if not g.can_move():
            out.append('  No moves left. Press n for a new game.')
        return out + ['  ' + self.msg]

    def key(self, k):
        self.msg = ''
        if k == 'escape':
            return ('pop', None)
        if k == 'n':
            self.g = Game2048(self.seed)
            self.save()
            return
        if k in self.DIRS:
            if self.g.step(self.DIRS[k]):
                self.save()
            else:
                self.msg = 'nothing moved'

    def save(self):
        d = self.st.get('2048')
        d.update(board=self.g.board, score=self.g.score, best=max(d.get('best', 0), self.g.score))
        self.st.put('2048', d)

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
_LINES = ((0, 1, 2), (3, 4, 5), (6, 7, 8), (0, 3, 6), (1, 4, 7), (2, 5, 8), (0, 4, 8), (2, 4, 6))
_memo: dict = {}

def ttt_winner(b):
    for x, y, z in _LINES:
        if b[x] and b[x] == b[y] == b[z]:
            return b[x]
    return 0

def _nega(b, turn):
    """Value for the player to move: positive wins (sooner is bigger), 0 draws."""
    key = (b, turn)
    if key in _memo:
        return _memo[key]
    if ttt_winner(b):
        v = -(b.count(0) + 1)
    elif 0 not in b:
        v = 0
    else:
        v = max((-_nega(b[:i] + (turn,) + b[i + 1:], -turn) for i in range(9) if b[i] == 0))
    _memo[key] = v
    return v

def ttt_best(b, turn):
    """The best cell (0-8) for `turn` (1 = X, -1 = O) on board tuple `b`; the first best cell on ties."""
    best, bv = (-1, -99)
    for i in range(9):
        if b[i] == 0:
            v = -_nega(b[:i] + (turn,) + b[i + 1:], -turn)
            if v > bv:
                best, bv = (i, v)
    return best

class TTTScreen(Screen):
    title = 'Tic-Tac-Toe'
    help = '1-9 place your mark   n new game (alternates who starts)   Esc back'

    def __init__(self, host):
        self.st, self.first, self.msg = (Progress(host), 1, '')
        self.reset()

    def reset(self):
        self.b, self.done = ((0,) * 9, False)
        if self.first == -1:
            self.b = self.put(ttt_best(self.b, 1), 1)

    def put(self, i, who):
        return self.b[:i] + (who,) + self.b[i + 1:]

    def render(self, w, h):
        me = 'O' if self.first == -1 else 'X'
        ch = {0: '.', 1: 'X', -1: 'O'}
        out = ['', f'  you are {me}; the computer plays perfectly - the best you can do is draw', '']
        for r in range(3):
            out.append('   ' + ' '.join((ch[self.b[r * 3 + c]] if self.b[r * 3 + c] else str(r * 3 + c + 1) for c in range(3))))
        s = self.st.get('ttt')
        return out + ['', '  ' + self.msg, f"  you: won {s.get('w', 0)} drew {s.get('d', 0)} lost {s.get('l', 0)}"]

    def finish(self):
        w = ttt_winner(self.b)
        if not w and 0 in self.b:
            return
        self.done = True
        me = 1 if self.first == 1 else -1
        key = 'd' if not w else 'w' if w == me else 'l'
        self.msg = {'d': 'Draw.', 'w': 'You win!', 'l': 'The computer wins.'}[key]
        s = self.st.get('ttt')
        s[key] = s.get(key, 0) + 1
        self.st.put('ttt', s)

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'n':
            self.first = -self.first
            self.msg = ''
            self.reset()
            return
        if self.done or not (len(k) == 1 and k in '123456789'):
            return
        i, me = (int(k) - 1, 1 if self.first == 1 else -1)
        if self.b[i]:
            self.msg = 'that cell is taken'
            return
        self.b = self.put(i, me)
        self.msg = ''
        self.finish()
        if not self.done:
            self.b = self.put(ttt_best(self.b, -me), -me)
            self.finish()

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

def casual(host, entry=None):
    return Menu('Casual Games', [('2048', lambda: ('push', Screen2048(host))), ('Minesweeper (9x9, 10 mines)', lambda: ('push', MinesScreen(host))), ('Sudoku (unique-solution puzzles)', lambda: ('push', SudokuScreen(host))), ('Tic-Tac-Toe (perfect opponent)', lambda: ('push', TTTScreen(host)))], intro=['', '  Turn-based: a key press moves the game on. Nothing runs on a timer.'])
