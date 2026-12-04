from __future__ import annotations
import qnum
import re
from ui import Message, Screen, Store, TextInput, TextView
START = 'rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1'
SQS = [r * 16 + c for r in range(8) for c in range(8)]
KN = (33, 31, 18, 14, -33, -31, -18, -14)
KG = (1, -1, 16, -16, 15, -15, 17, -17)
DIAG, ORTH = ((15, -15, 17, -17), (1, -1, 16, -16))
MASK = {0: 13, 7: 14, 4: 12, 112: 7, 119: 11, 116: 3}
VAL = (0, 100, 320, 330, 500, 900, 0)
MATE = 30000
MAX_PLIES = 600

def sqname(s):
    return 'abcdefgh'[s & 7] + str((s >> 4) + 1)

class Position:
    """Board in 0x88 layout. Pieces: 1..6 = P N B R Q K, positive white, negative black."""

    def __init__(self):
        self.b = [0] * 128
        self.side, self.castle, self.ep, self.half, self.full = (1, 0, -1, 0, 1)
        self.k = {1: -1, -1: -1}

    @classmethod
    def from_fen(cls, fen: str) -> 'Position':
        if not isinstance(fen, str) or len(fen) > 100 or (not fen.isprintable()):
            raise ValueError('not a FEN')
        f = fen.split()
        if len(f) == 4:
            f += ['0', '1']
        if len(f) != 6:
            raise ValueError('FEN needs 6 fields (or the first 4)')
        p = cls()
        rows = f[0].split('/')
        if len(rows) != 8:
            raise ValueError('FEN needs 8 ranks')
        for i, row in enumerate(rows):
            rank, file = (7 - i, 0)
            for ch in row:
                if ch.isdigit() and ch != '0' and (ch != '9'):
                    file += int(ch)
                elif ch.lower() in 'pnbrqk' and ch.isalpha():
                    if file > 7:
                        raise ValueError('rank too long')
                    t = 'pnbrqk'.index(ch.lower()) + 1
                    p.b[rank * 16 + file] = t if ch.isupper() else -t
                    file += 1
                else:
                    raise ValueError('bad character in FEN board')
            if file != 8:
                raise ValueError('each rank needs 8 squares')
        if f[1] not in ('w', 'b'):
            raise ValueError('side to move must be w or b')
        p.side = 1 if f[1] == 'w' else -1
        for s in SQS:
            if abs(p.b[s]) == 6:
                if p.k[1 if p.b[s] > 0 else -1] >= 0:
                    raise ValueError('more than one king')
                p.k[1 if p.b[s] > 0 else -1] = s
            if abs(p.b[s]) == 1 and s >> 4 in (0, 7):
                raise ValueError('pawn on the first or last rank')
        if p.k[1] < 0 or p.k[-1] < 0:
            raise ValueError('each side needs a king')
        if f[2] != '-' and (not re.fullmatch('K?Q?k?q?', f[2])):
            raise ValueError('bad castling field')
        cs = 0
        for ch, bit, kq, rk in (('K', 1, 4, 7), ('Q', 2, 4, 0), ('k', 4, 116, 119), ('q', 8, 116, 112)):
            if ch in f[2] and f[2] != '-' and (p.b[kq] == (6 if ch.isupper() else -6)) and (p.b[rk] == (4 if ch.isupper() else -4)):
                cs |= bit
        p.castle = cs
        if f[3] != '-':
            if not re.fullmatch('[a-h][36]', f[3]):
                raise ValueError('bad en passant square')
            e = 'abcdefgh'.index(f[3][0]) + (int(f[3][1]) - 1) * 16
            if e >> 4 == (5 if p.side == 1 else 2) and p.b[e] == 0 and (p.b[e - 16 * p.side] == -p.side) and (p.b[e + 16 * p.side] == 0):
                p.ep = e
        if not (f[4].isdigit() and f[5].isdigit() and (len(f[4]) < 5) and (len(f[5]) < 5)):
            raise ValueError('bad move counters')
        p.half, p.full = (int(f[4]), max(1, int(f[5])))
        if p.attacked(p.k[-p.side], p.side):
            raise ValueError('the side not to move is in check')
        return p

    def fen(self) -> str:
        rows = []
        for r in range(7, -1, -1):
            s, n = ('', 0)
            for c in range(8):
                v = self.b[r * 16 + c]
                if v == 0:
                    n += 1
                    continue
                if n:
                    s += str(n)
                    n = 0
                ch = 'pnbrqk'[abs(v) - 1]
                s += ch.upper() if v > 0 else ch
            rows.append(s + (str(n) if n else ''))
        cs = ''.join((ch for ch, bit in (('K', 1), ('Q', 2), ('k', 4), ('q', 8)) if self.castle & bit)) or '-'
        return f"{'/'.join(rows)} {('w' if self.side == 1 else 'b')} {cs} {(sqname(self.ep) if self.ep >= 0 else '-')} {self.half} {self.full}"

    def attacked(self, sq, by) -> bool:
        b = self.b
        d = -16 if by == 1 else 16
        for o in (d - 1, d + 1):
            s = sq + o
            if not s & 136 and b[s] == by:
                return True
        for o in KN:
            s = sq + o
            if not s & 136 and b[s] == by * 2:
                return True
        for o in KG:
            s = sq + o
            if not s & 136 and b[s] == by * 6:
                return True
        for dirs, q in ((DIAG, by * 3), (ORTH, by * 4)):
            for o in dirs:
                s = sq + o
                while not s & 136:
                    v = b[s]
                    if v:
                        if v == q or v == by * 5:
                            return True
                        break
                    s += o
        return False

    def in_check(self) -> bool:
        return self.attacked(self.k[self.side], -self.side)

    def pseudo(self) -> list:
        b, side, out = (self.b, self.side, [])
        for sq in SQS:
            p = b[sq]
            if p * side <= 0:
                continue
            t = abs(p)
            if t == 1:
                fw, last = (16 * side, 6 if side == 1 else 1)
                to = sq + fw
                if not to & 136 and b[to] == 0:
                    if sq >> 4 == last:
                        out += [(sq, to, pr) for pr in (5, 4, 3, 2)]
                    else:
                        out.append((sq, to, 0))
                        if sq >> 4 == (1 if side == 1 else 6) and b[to + fw] == 0:
                            out.append((sq, to + fw, 0))
                for o in (fw - 1, fw + 1):
                    to = sq + o
                    if to & 136:
                        continue
                    if b[to] * side < 0 or (to == self.ep and b[to] == 0):
                        if sq >> 4 == last:
                            out += [(sq, to, pr) for pr in (5, 4, 3, 2)]
                        else:
                            out.append((sq, to, 0))
            elif t in (2, 6):
                for o in KN if t == 2 else KG:
                    to = sq + o
                    if not to & 136 and b[to] * side <= 0:
                        out.append((sq, to, 0))
            else:
                for o in DIAG if t == 3 else ORTH if t == 4 else KG:
                    to = sq + o
                    while not to & 136:
                        if b[to] * side > 0:
                            break
                        out.append((sq, to, 0))
                        if b[to]:
                            break
                        to += o
        ks = 4 if side == 1 else 116
        if b[ks] == side * 6 and self.castle & (3 if side == 1 else 12):
            en = -side
            if self.castle & (1 if side == 1 else 4) and b[ks + 1] == 0 and (b[ks + 2] == 0) and (b[ks + 3] == side * 4) and (not self.attacked(ks, en)) and (not self.attacked(ks + 1, en)) and (not self.attacked(ks + 2, en)):
                out.append((ks, ks + 2, 0))
            if self.castle & (2 if side == 1 else 8) and b[ks - 1] == 0 and (b[ks - 2] == 0) and (b[ks - 3] == 0) and (b[ks - 4] == side * 4) and (not self.attacked(ks, en)) and (not self.attacked(ks - 1, en)) and (not self.attacked(ks - 2, en)):
                out.append((ks, ks - 2, 0))
        return out

    def legal(self) -> list:
        side, out = (self.side, [])
        for m in self.pseudo():
            u = self.make(m)
            if not self.attacked(self.k[side], -side):
                out.append(m)
            self.unmake(m, u)
        return out

    def make(self, m):
        f, t, pr = m
        b, side = (self.b, self.side)
        p, cap = (b[f], b[t])
        capsq = t if cap else -1
        u = (p, cap, capsq, self.castle, self.ep, self.half)
        a = abs(p)
        if a == 1 and t == self.ep and (not cap) and (f & 7 != t & 7):
            capsq = t - 16 * side
            cap = b[capsq]
            b[capsq] = 0
            u = (p, cap, capsq, self.castle, self.ep, self.half)
        b[t] = side * pr if pr else p
        b[f] = 0
        if a == 6:
            self.k[side] = t
            if t - f == 2:
                b[f + 1] = b[f + 3]
                b[f + 3] = 0
            elif f - t == 2:
                b[f - 1] = b[f - 4]
                b[f - 4] = 0
        self.castle &= MASK.get(f, 15) & MASK.get(t, 15)
        self.ep = (f + t) // 2 if a == 1 and abs(t - f) == 32 else -1
        self.half = 0 if a == 1 or cap else self.half + 1
        if side == -1:
            self.full += 1
        self.side = -side
        return u

    def unmake(self, m, u):
        f, t, pr = m
        p, cap, capsq, self.castle, self.ep, self.half = u
        b = self.b
        self.side = side = -self.side
        if side == -1:
            self.full -= 1
        b[f] = p
        b[t] = 0
        if capsq >= 0:
            b[capsq] = cap
        if abs(p) == 6:
            self.k[side] = f
            if t - f == 2:
                b[f + 3] = b[f + 1]
                b[f + 1] = 0
            elif f - t == 2:
                b[f - 4] = b[f - 1]
                b[f - 1] = 0

    def key(self):
        """Repetition key: the en passant square counts only if a pawn could actually take."""
        ep = -1
        if self.ep >= 0:
            for o in (-1, 1):
                s = self.ep - 16 * self.side + o
                if not s & 136 and self.b[s] == self.side:
                    ep = self.ep
        return (tuple(self.b), self.side, self.castle, ep)

    def insufficient(self) -> bool:
        minors = []
        for s in SQS:
            v = abs(self.b[s])
            if v in (1, 4, 5):
                return False
            if v in (2, 3):
                minors.append((v, (s & 7) + (s >> 4) & 1))
        return len(minors) <= 1 or (all((v == 3 for v, _ in minors)) and len({c for _, c in minors}) == 1)

    def text(self, flip=False) -> list:
        ranks = range(8) if flip else range(7, -1, -1)
        files = range(7, -1, -1) if flip else range(8)
        out = []
        for r in ranks:
            out.append(f' {r + 1}  ' + ' '.join(('.' if not self.b[r * 16 + c] else 'PNBRQK'[abs(self.b[r * 16 + c]) - 1] if self.b[r * 16 + c] > 0 else 'pnbrqk'[abs(self.b[r * 16 + c]) - 1] for c in files)))
        out.append('    ' + ' '.join(('abcdefgh'[c] for c in files)))
        return out

def mstr(m) -> str:
    return sqname(m[0]) + sqname(m[1]) + ({5: 'q', 4: 'r', 3: 'b', 2: 'n'}[m[2]] if m[2] else '')

class Game:
    """A game in progress: the position, the move list (for undo), and the positions seen (for repetition)."""

    def __init__(self, fen=START):
        self.start = fen
        self.pos = Position.from_fen(fen)
        self.log: list = []
        self.seen = [self.pos.key()]

    def parse(self, text):
        """-> (move, error). A refusal says why."""
        if not isinstance(text, str):
            return (None, 'enter a move like e2e4')
        s = re.sub('[\\s\\-]', '', text.lower())
        m = re.fullmatch('([a-h][1-8])([a-h][1-8])([qrbn]?)', s)
        if not m:
            return (None, 'a move is two squares, like e2e4 (promotion: e7e8q)')
        f = 'abcdefgh'.index(m.group(1)[0]) + (int(m.group(1)[1]) - 1) * 16
        t = 'abcdefgh'.index(m.group(2)[0]) + (int(m.group(2)[1]) - 1) * 16
        pr = {'q': 5, 'r': 4, 'b': 3, 'n': 2}.get(m.group(3), 0)
        pos = self.pos
        p = pos.b[f]
        if not p:
            return (None, f'there is no piece on {m.group(1)}')
        if p * pos.side < 0:
            return (None, f"the piece on {m.group(1)} belongs to {('Black' if pos.side == 1 else 'White')}, not you")
        match = [x for x in pos.legal() if x[0] == f and x[1] == t]
        if match:
            if match[0][2] and (not pr):
                return (None, 'promotion needs a piece: add q, r, b or n (e7e8q)')
            if pr and (not match[0][2]):
                return (None, 'that move is not a promotion')
            return ((f, t, pr), '')
        if any((x[0] == f and x[1] == t for x in pos.pseudo())):
            return (None, 'your king is in check and that move does not end the check' if pos.in_check() else 'illegal: that would leave your king in check')
        return (None, f"a {'pnbrqk'[abs(p) - 1].upper()} cannot move from {m.group(1)} to {m.group(2)}")

    def play(self, text) -> str:
        if self.over():
            return 'the game is over: ' + self.status()
        if len(self.log) >= MAX_PLIES:
            return f'game limit of {MAX_PLIES} half-moves reached'
        m, err = self.parse(text)
        if err:
            return err
        self.push(m)
        return ''

    def push(self, m):
        self.log.append((mstr(m), m, self.pos.make(m)))
        self.seen.append(self.pos.key())

    def undo(self) -> bool:
        if not self.log:
            return False
        _, m, u = self.log.pop()
        self.pos.unmake(m, u)
        self.seen.pop()
        return True

    def status(self) -> str:
        pos = self.pos
        if not pos.legal():
            return 'checkmate: ' + ('Black' if pos.side == 1 else 'White') + ' wins' if pos.in_check() else 'draw: stalemate'
        if pos.insufficient():
            return 'draw: insufficient material'
        if self.seen.count(self.seen[-1]) >= 3:
            return 'draw: threefold repetition'
        if pos.half >= 100:
            return 'draw: fifty-move rule'
        return 'check' if pos.in_check() else ''

    def over(self) -> bool:
        return self.status().startswith(('checkmate', 'draw'))

def evaluate(pos: Position) -> int:
    s = 0
    for sq in SQS:
        v = pos.b[sq]
        if not v:
            continue
        a, c = (abs(v), 3 - max(abs((sq & 7) * 2 - 7), abs((sq >> 4) * 2 - 7)) // 2)
        x = VAL[a] + (6 * c if a in (2, 3) else 0)
        if a == 1:
            x += 4 * c + 3 * (sq >> 4 if v > 0 else 7 - (sq >> 4))
        s += x if v > 0 else -x
    return s * pos.side

def _order(pos, ms, first=None):
    b = pos.b

    def sc(m):
        v = 10 * VAL[abs(b[m[1]])] - VAL[abs(b[m[0]])] if b[m[1]] else 0
        return v + (VAL[m[2]] if m[2] else 0) + (1000000 if m == first else 0)
    return sorted(ms, key=sc, reverse=True)

class Searcher:

    def __init__(self, cap):
        self.cap, self.nodes, self.abort = (cap, 0, False)

    def go(self, pos, depth, alpha, beta, ply):
        self.nodes += 1
        if self.nodes > self.cap:
            self.abort = True
            return 0
        if depth == 0:
            return evaluate(pos)
        ms = pos.legal()
        if not ms:
            return -MATE + ply if pos.in_check() else 0
        for m in _order(pos, ms):
            u = pos.make(m)
            v = -self.go(pos, depth - 1, -beta, -alpha, ply + 1)
            pos.unmake(m, u)
            if self.abort:
                return 0
            if v > alpha:
                alpha = v
                if alpha >= beta:
                    break
        return alpha
LEVELS = {1: (1, 400), 2: (2, 4000), 3: (3, 12000)}

def best_move(pos: Position, level: int=2):
    """-> (move, score, nodes). Deterministic: same position, same answer."""
    depth, cap = LEVELS.get(level, LEVELS[2])
    ms = pos.legal()
    if not ms:
        return (None, 0, 0)
    se, best, bscore = (Searcher(cap), _order(pos, ms)[0], 0)
    for d in range(1, depth + 1):
        cur, cscore, alpha = (None, -MATE * 2, -MATE * 2)
        for m in _order(pos, ms, best):
            u = pos.make(m)
            v = -se.go(pos, d - 1, -MATE * 2, -alpha, 1)
            pos.unmake(m, u)
            if se.abort:
                break
            if v > cscore:
                cur, cscore = (m, v)
            alpha = max(alpha, v)
        if se.abort:
            break
        best, bscore = (cur, cscore)
        if abs(bscore) > MATE - 100:
            break
    return (best, bscore, se.nodes)

class ChessScreen(Screen):
    title = 'Chess'
    help = 'type a move (e2e4, e7e8q) + Enter   commands: help'
    KEY = 'chess'

    def __init__(self, host):
        self.host, self.store = (host, Store(host))
        self.inp, self.msg, self.flip = (TextInput(), '', False)
        self.cpu, self.level = (-1, 2)
        self.game = Game()
        d = self.store.load(self.KEY)
        if isinstance(d, dict):
            try:
                g = Game(d['start'])
                for t in d['moves'][:MAX_PLIES]:
                    m, err = g.parse(t)
                    if err:
                        raise ValueError(err)
                    g.push(m)
                self.game = g
                self.cpu = d['cpu'] if d.get('cpu') in (-1, 0, 1) else -1
                self.level = d['level'] if d.get('level') in LEVELS else 2
            except (KeyError, ValueError, TypeError, AttributeError):
                self.game = Game()

    def save(self):
        self.store.save(self.KEY, {'start': self.game.start, 'moves': [t for t, _, _ in self.game.log], 'cpu': self.cpu, 'level': self.level})

    def reply(self):
        g = self.game
        if self.cpu and g.pos.side == self.cpu and (not g.over()) and (len(g.log) < MAX_PLIES):
            m, _, n = best_move(g.pos, self.level)
            if m:
                g.push(m)
                self.msg = f'computer plays {mstr(m)} ({n} nodes searched)'

    def render(self, w, h):
        g = self.game
        out = [''] + ['  ' + l for l in g.pos.text(self.flip)] + ['']
        mv = [t for t, _, _ in g.log]
        pairs = [f'{i // 2 + 1}. ' + ' '.join(mv[i:i + 2]) for i in range(0, len(mv), 2)][-4:]
        st = g.status()
        out.append(f"  {('White' if g.pos.side == 1 else 'Black')} to move" + (f' - {st}' if st else '') + f"   (computer: {('off' if not self.cpu else 'Black' if self.cpu == -1 else 'White')}, level {self.level})")
        out.append('  moves: ' + (' '.join(pairs) if pairs else '-'))
        out.append('  ' + self.msg)
        out += ['', '  move> ' + self.inp.render()[:60]]
        return out

    def command(self, text):
        g, w = (self.game, text.split())
        c = w[0].lower() if w else ''
        if c == 'help':
            return ('push', Message('Chess help', ['Type a move: from-square then to-square (e2e4). Promotion: add q, r, b or n (e7e8q). Castle by moving the king two squares (e1g1).', 'Commands: undo, new, fen, load <FEN>, moves (legal moves), flip, cpu off|white|black, level 1|2|3.', 'The computer searches to a fixed depth with a node cap (no clock), so level 3 can still be beaten. Draws by stalemate, insufficient material, threefold repetition and the fifty-move rule are applied automatically.']))
        if c == 'undo':
            n = 0
            while g.undo():
                n += 1
                if not self.cpu or g.pos.side != self.cpu:
                    break
            self.msg = 'undone' if n else 'nothing to undo'
        elif c == 'new':
            self.game = Game()
            self.msg = 'new game'
        elif c == 'fen':
            return ('push', Message('FEN', [g.pos.fen()]))
        elif c == 'load':
            try:
                self.game = Game(text[4:].strip())
                self.msg = 'position loaded'
            except ValueError as e:
                self.msg = f'refused: {e}'
        elif c == 'moves':
            return ('push', TextView('Legal moves', ['  ' + ' '.join(sorted((mstr(m) for m in g.pos.legal())))]))
        elif c == 'flip':
            self.flip = not self.flip
        elif c == 'cpu' and len(w) == 2 and (w[1].lower() in ('off', 'white', 'black')):
            self.cpu = {'off': 0, 'white': 1, 'black': -1}[w[1].lower()]
            self.msg = 'computer: ' + w[1].lower()
            self.reply()
        elif c == 'level' and len(w) == 2 and (w[1] in ('1', '2', '3')):
            self.level = int(w[1])
            self.msg = f'level {self.level}'
        else:
            err = g.play(text)
            if err:
                self.msg = 'refused: ' + err
            else:
                self.msg = f'played {g.log[-1][0]}'
                self.reply()
        self.save()

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'enter':
            text, self.inp = (self.inp.value.strip()[:100], TextInput())
            return self.command(text) if text else None
        self.inp.key(k)
