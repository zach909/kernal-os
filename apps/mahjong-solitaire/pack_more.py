from __future__ import annotations
import qnum
import random
from ui import Message, Screen, Store
ROWS, COLS = (4, 9)
TILES = 'ABCDEFGHIJKLMNOPQR'

def mj_free(board, i) -> bool:
    """A tile is free when it is there and its left or right neighbour in the row is gone (or it is at the edge)."""
    if board[i] is None:
        return False
    c = i % COLS
    left = c == 0 or board[i - 1] is None
    right = c == COLS - 1 or board[i + 1] is None
    return left or right

def mj_deal(seed) -> list:
    """Always solvable: the tiles are laid by undoing a play - pick two free places, give them one face, take them out."""
    rng = random.Random(seed)
    shape = [True] * (ROWS * COLS)
    order = []
    while any(shape):
        free = [i for i in range(len(shape)) if shape[i] and ((i % COLS == 0 or not shape[i - 1]) or (i % COLS == COLS - 1 or not shape[i + 1]))]
        if len(free) < 2:
            break
        a, b = rng.sample(free, 2)
        shape[a] = shape[b] = False
        order.append((a, b))
    faces = list(TILES)
    rng.shuffle(faces)
    board = [None] * (ROWS * COLS)
    for n, (a, b) in enumerate(order):
        board[a] = board[b] = faces[n % len(faces)]
    return board

class MahjongScreen(Screen):
    title = 'Mahjong Solitaire'
    help = 'arrows move   Space pick / drop   h hint   n new deal   Esc back'

    def __init__(self, host, seed=None):
        self.st, self.seed, self.msg = (Store(host), seed, '')
        self.new()

    def new(self):
        self.seed = self.seed + 1 if isinstance(self.seed, int) else random.randrange(10 ** 9)
        self.board, self.cur, self.pick, self.msg = (mj_deal(self.seed), 0, None, '')

    def moves(self):
        free = [i for i in range(len(self.board)) if mj_free(self.board, i)]
        return [(a, b) for n, a in enumerate(free) for b in free[n + 1:] if self.board[a] == self.board[b]]

    def render(self, w, h):
        out = ['', f'  tiles left {sum((t is not None for t in self.board))}   (a free tile has an empty side: [x] cursor, * picked)', '']
        for r in range(ROWS):
            row = ''
            for c in range(COLS):
                i = r * COLS + c
                t = self.board[i]
                ch = ' ' if t is None else t
                mark = '*' if i == self.pick else ' ' if mj_free(self.board, i) else '-'
                row += f'[{ch}{mark}]' if i == self.cur else f' {ch}{mark} '
            out.append('  ' + row)
        done = all((t is None for t in self.board))
        stuck = not done and (not self.moves())
        return out + ['', '  ' + ('You cleared the board!' if done else 'No moves left: press n for a new deal.' if stuck else self.msg)]

    def key(self, k):
        self.msg = ''
        r, c = divmod(self.cur, COLS)
        if k == 'escape':
            return ('pop', None)
        if k == 'up':
            r = max(0, r - 1)
        elif k == 'down':
            r = min(ROWS - 1, r + 1)
        elif k == 'left':
            c = max(0, c - 1)
        elif k == 'right':
            c = min(COLS - 1, c + 1)
        elif k == 'n':
            self.new()
            return
        elif k == 'h':
            m = self.moves()
            self.msg = f'try {divmod(m[0][0], COLS)} and {divmod(m[0][1], COLS)} (row, column)' if m else 'no pair is free'
        elif k in (' ', 'enter'):
            i = self.cur
            if not mj_free(self.board, i):
                self.msg = 'that tile is blocked'
            elif self.pick is None:
                self.pick = i
            elif self.pick == i:
                self.pick = None
            elif self.board[self.pick] == self.board[i]:
                self.board[self.pick] = self.board[i] = None
                self.pick = None
            else:
                self.msg = 'those do not match'
                self.pick = i
        self.cur = r * COLS + c
