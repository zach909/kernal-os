from __future__ import annotations
import qnum
import datetime as dt
import time
from ui import Confirm, ListNav, Prompt, Screen, Store, wrap
MAX_TEXT = 200

def clean(s, n: int=MAX_TEXT, keep_nl: bool=False) -> str:
    """Printable text only (control characters dropped), bounded."""
    if not isinstance(s, str):
        return ''
    ok = lambda c: c.isprintable() or (keep_nl and c == '\n')
    return ''.join((c for c in s if ok(c)))[:n].strip()

def day_of(now: qnum.Q, off=None) -> str:
    if off is None:
        return time.strftime('%Y-%m-%d', time.localtime(qnum.whole(now)))
    return dt.datetime.fromtimestamp(now, dt.timezone(dt.timedelta(seconds=off))).strftime('%Y-%m-%d')

def lst(d: dict, key: str, cap: int) -> list:
    v = d.get(key)
    return [x for x in v if isinstance(x, dict)][:cap] if isinstance(v, list) else []

class _App(Screen):
    """Vault-backed screen with one JSON document. `now` is a function so tests can freeze time."""
    KEY = 'data'

    def __init__(self, host, default: dict):
        self.host, self.st, self.now = (host, Store(host), qnum.now)
        d = self.st.load(self.KEY, None)
        d = d if isinstance(d, dict) else {}
        for k, v in default.items():
            if k not in d or (v is not None and (not isinstance(d[k], type(v)))):
                d[k] = v
        self.d, self.nav, self.msg = (d, ListNav(0), '')

    def save(self) -> None:
        if not self.st.save(self.KEY, self.d):
            self.msg = 'NOT SAVED: ' + (getattr(self.host, 'error', '') or 'could not save')

    def today(self) -> str:
        return day_of(self.now())

    def tail(self) -> list:
        return ['', ' ' + self.msg] if self.msg else []

    def next_id(self, key: str) -> int:
        return max([int(x.get('id', 0)) for x in self.d[key] if isinstance(x.get('id', 0), int)] + [0]) + 1
COLORS = ('yellow', 'pink', 'blue', 'green', 'white')

def note_order(notes: list) -> list:
    return sorted(notes, key=lambda n: (not n.get('p'), -int(n.get('id', 0))))

def box(n: dict, cw: int, selected: bool=False) -> list:
    """One note as 5 lines of exactly cw characters: a header (colour, pin), 3 text lines, a footer."""
    cw = max(10, cw)
    inner, fill = (cw - 2, '=' if selected else '-')
    head = (('*' if n.get('p') else '') + str(n.get('c', 'yellow')))[:inner].ljust(inner, fill)
    body = wrap(str(n.get('t', '')), inner)
    if len(body) > 3:
        body = body[:3]
        body[2] = body[2][:inner - 1] + '~'
    body += [''] * (3 - len(body))
    return ['+' + head + '+', *('|' + b[:inner].ljust(inner) + '|' for b in body), '+' + fill * inner + '+']

def grid(notes: list, w: int, sel: int, first_row: int=0, rows: int=99) -> tuple:
    """-> (lines, columns). Notes are laid out in columns of equal width."""
    cols = max(1, min(4, (w - 2) // 22))
    cw = (w - 2) // cols
    out = []
    for r in range(first_row, min(first_row + rows, (len(notes) + cols - 1) // cols)):
        boxes = [box(notes[i], cw, i == sel) for i in range(r * cols, min(len(notes), r * cols + cols))]
        out += [''.join((b[j] for b in boxes)) for j in range(5)]
    return (out, cols)

class Sticky(_App):
    KEY = 'notes'

    def __init__(self, host, entry=None):
        super().__init__(host, {'items': []})
        self.title = 'Sticky Notes'
        self.d['items'] = lst(self.d, 'items', 200)
        self.help = 'a quick add  e edit  c colour  p pin  d delete  arrows move'
        self.cols = 1

    def notes(self):
        return note_order(self.d['items'])

    def render(self, w, h):
        notes = self.notes()
        self.nav.resize(len(notes))
        _, self.cols = grid([], w, 0)
        per = max(1, (h - 3) // 5)
        row = self.nav.sel // self.cols
        first = max(0, row - per + 1) if row >= per else 0
        out, _ = grid(notes, w, self.nav.sel, first, per)
        if not notes:
            out = ['', '  No notes yet. Press a, type a few words, Enter.']
        return (out + self.tail())[:h]

    def key(self, k):
        self.msg = ''
        notes = self.notes()
        cur = notes[self.nav.sel] if notes else None
        step = {'left': -1, 'right': 1, 'up': -self.cols, 'down': self.cols}.get(k)
        if step is not None:
            self.nav.sel = max(0, min(len(notes) - 1, self.nav.sel + step))
        elif k == 'a' and len(self.d['items']) < 200:
            return ('push', Prompt('New note', 'Note (max 140 characters):', '', self.add))
        elif k == 'escape':
            return ('quit',)
        elif cur and k == 'e':
            return ('push', Prompt('Edit note', 'Note:', cur.get('t', ''), lambda v: self.edit(cur, v)))
        elif cur and k == 'c':
            cur['c'] = COLORS[(COLORS.index(cur['c']) + 1) % len(COLORS)] if cur.get('c') in COLORS else COLORS[0]
            self.save()
        elif cur and k == 'p':
            cur['p'] = not cur.get('p')
            self.save()
        elif cur and k == 'd':
            return ('push', Confirm('Delete this note?', lambda: (self.d['items'].remove(cur), self.save())[0]))

    def add(self, text):
        t = clean(text, 140)
        if t and len(self.d['items']) < 200:
            self.d['items'].append({'id': self.next_id('items'), 't': t, 'c': COLORS[self.next_id('items') % len(COLORS)], 'p': False})
            self.save()

    def edit(self, n, text):
        t = clean(text, 140)
        if t:
            n['t'] = t
            self.save()
