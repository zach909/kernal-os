from __future__ import annotations
import qnum
from packkit import shared_add
from ui import Confirm, Editor, ListNav, Message, Prompt, Screen, slug, wrap
MAXV = 390000

def clean(s, n: int, keep_nl: bool=False) -> str:
    """Printable text only, at most n characters; control characters become spaces."""
    s = str(s)[:n * 2 + 8]
    out = ''.join((c if c.isprintable() or (keep_nl and c == '\n') else ' ' for c in s))
    return out.strip()[:n]

def save_doc(host, key: str, doc) -> bool:
    raw = qnum.jdumps(doc, separators=(',', ':'), ensure_ascii=False)
    return len(raw) <= MAXV and bool(host.put(key, raw))

def load_doc(host, key: str, default):
    try:
        v = qnum.jloads(host.get(key) or '')
        return v if isinstance(v, type(default)) else default
    except (ValueError, TypeError):
        return default

class Pick(Screen):
    """A list of (label, payload); Enter calls on_pick(payload); extra single keys call keys[k](payload)."""

    def __init__(self, title, rows, on_pick, keys=None, help='up/down   Enter open   Esc back'):
        self.title, self.rows, self.on_pick, self.keys, self.help = (title, rows, on_pick, keys or {}, help)
        self.nav = ListNav(len(rows))

    def render(self, w, h):
        if not self.rows:
            return ['', '  (nothing here)']
        top, end = self.nav.window(h)
        return [('> ' if i == self.nav.sel else '  ') + self.rows[i][0][:max(10, w - 4)] for i in range(top, end)]

    def key(self, k):
        if self.nav.key(k):
            return None
        if k == 'escape':
            return ('pop', None)
        if not self.rows:
            return None
        pay = self.rows[self.nav.sel][1]
        if k == 'enter':
            return self.on_pick(pay)
        if k in self.keys:
            return self.keys[k](pay)
        return None
BOOK_MAX, BM_MAX, HL_MAX = (150000, 50, 200)

def book_text(raw: str) -> str:
    raw = raw.replace('\r\n', '\n').replace('\r', '\n').replace('\t', '    ')
    return ''.join((c for c in raw[:BOOK_MAX] if c == '\n' or c.isprintable()))

def book_layout(lines, width):
    rows = []
    for i, l in enumerate(lines):
        for seg in wrap(l, max(10, width)):
            rows.append((i, seg))
    return rows

def book_chapters(lines):
    out = []
    for i, l in enumerate(lines):
        s = l.lstrip('#')
        if l.startswith('#') and len(l) - len(s) <= 6 and s.startswith(' ') and s.strip():
            out.append((len(l) - len(s), s.strip()[:60], i))
    return out

def book_find(lines, q, start=0):
    """Index of the first line at or after start containing q (case-insensitive), wrapping round; -1 if none."""
    q = q.lower()
    if not q or not lines:
        return -1
    for k in range(len(lines)):
        i = (start + k) % len(lines)
        if q in lines[i].lower():
            return i
    return -1

class Reader(Screen):

    def __init__(self, host, bid):
        self.host, self.bid = (host, bid)
        self.lines = (host.get('b-' + bid) or '').split('\n')
        self.meta = load_doc(host, 'm-' + bid, {})
        for k, v in (('t', bid), ('top', 0), ('bm', []), ('hl', [])):
            self.meta.setdefault(k, v)
        self.title, self.width, self.rows, self.top, self.ph, self.q = (self.meta['t'], 0, [], 0, 18, '')
        self.help = 'space/PgDn next  b/PgUp prev  c chapters  m mark  g marks  / find  n next  h highlight  H notes'

    def _layout(self, w):
        if w != self.width:
            self.width, self.rows = (w, book_layout(self.lines, w - 4))
            self.goto(self.meta['top'], save=False)

    def goto(self, src, save=True):
        self.top = next((r for r, (i, _) in enumerate(self.rows) if i >= src), max(0, len(self.rows) - 1))
        self.moved(save)

    def moved(self, save=True):
        self.top = max(0, min(self.top, max(0, len(self.rows) - 1)))
        self.meta['top'] = self.rows[self.top][0] if self.rows else 0
        if save:
            save_doc(self.host, 'm-' + self.bid, self.meta)

    def pct(self):
        return 100 * (self.top + min(self.ph, len(self.rows) - self.top)) // max(1, len(self.rows))

    def render(self, w, h):
        self._layout(w)
        self.ph = max(1, h - 2)
        hl = {x['l'] for x in self.meta['hl']}
        bm = {x['l'] for x in self.meta['bm']}
        out, last = ([f' {self.title[:40]}  {self.pct()}%  page {self.top // self.ph + 1}/{max(1, -(-len(self.rows) // self.ph))}', ''], -1)
        for i, seg in self.rows[self.top:self.top + self.ph]:
            mark = ('*' if i in hl else '#' if i in bm else ' ') if i != last else ' '
            out.append(f' {mark} {seg}')
            last = i
        return out

    def key(self, k):
        if k in ('pagedown', ' ', 'right'):
            self.top += self.ph
        elif k in ('pageup', 'b', 'left'):
            self.top -= self.ph
        elif k == 'down':
            self.top += 1
        elif k == 'up':
            self.top -= 1
        elif k == 'home':
            self.top = 0
        elif k == 'end':
            self.top = len(self.rows)
        elif k == 'escape':
            return ('pop', None)
        elif k == 'c':
            ch = book_chapters(self.lines)
            return ('push', Pick('Chapters', [('  ' * (lv - 1) + t, i) for lv, t, i in ch], lambda i: self.jump(i)))
        elif k == 'm':
            return ('push', Prompt('Bookmark', 'Label (optional)', on_done=self.mark))
        elif k == 'g':
            rows = [(f"line {x['l'] + 1}: {x['n'] or self.lines[x['l']][:50]}", x['l']) for x in self.meta['bm']]
            return ('push', Pick('Bookmarks', rows, lambda i: self.jump(i), {'d': self.unmark}, 'Enter go   d delete   Esc back'))
        elif k == '/':
            return ('push', Prompt('Find', 'Find in this book', on_done=self.find))
        elif k == 'n':
            if self.q:
                self.jump_find(self.q, self.meta['top'] + 1)
            return None
        elif k == 'h':
            return ('push', Prompt('Highlight', "Note for this page's first line (optional)", on_done=self.highlight))
        elif k == 'H':
            rows = [(f"line {x['l'] + 1}: {self.lines[x['l']][:40]} -- {x['n']}", x['l']) for x in self.meta['hl']]
            return ('push', Pick('Highlights and notes', rows, lambda i: self.jump(i), {'d': self.unhl, 'f': self.card}, 'Enter go   d delete   f make a flashcard   Esc back'))
        else:
            return None
        self.moved()
        return None

    def jump(self, i):
        self.goto(i)
        return ('pop', None)

    def mark(self, label):
        i = self.meta['top']
        if len(self.meta['bm']) < BM_MAX and (not any((x['l'] == i for x in self.meta['bm']))):
            self.meta['bm'].append({'l': i, 'n': clean(label, 60)})
            save_doc(self.host, 'm-' + self.bid, self.meta)

    def unmark(self, i):
        self.meta['bm'] = [x for x in self.meta['bm'] if x['l'] != i]
        save_doc(self.host, 'm-' + self.bid, self.meta)
        return ('pop', None)

    def highlight(self, note):
        i = self.meta['top']
        if len(self.meta['hl']) < HL_MAX:
            self.meta['hl'] = [x for x in self.meta['hl'] if x['l'] != i] + [{'l': i, 'n': clean(note, 200)}]
            save_doc(self.host, 'm-' + self.bid, self.meta)

    def card(self, i):
        n = next((x['n'] for x in self.meta['hl'] if x['l'] == i), '')
        return ('push', Message('Flashcard', make_card(self.host, n or f'{self.title}, line {i + 1}', self.lines[i], 'Reading')))

    def unhl(self, i):
        self.meta['hl'] = [x for x in self.meta['hl'] if x['l'] != i]
        save_doc(self.host, 'm-' + self.bid, self.meta)
        return ('pop', None)

    def jump_find(self, q, start):
        i = book_find(self.lines, q, start)
        if i >= 0:
            self.goto(i)
        return i

    def find(self, q):
        self.q = clean(q, 60)
        if self.jump_find(self.q, 0) < 0:
            return ('push', Message('Find', ['Not found.']))

class Library(Screen):
    title = 'Book Reader'
    help = 'Enter read   n new book   d delete   Esc quit'

    def __init__(self, host):
        self.host, self.nav, self.ids = (host, ListNav(0), [])

    def on_enter(self):
        self.ids = sorted((k[2:] for k in self.host.keys() if k.startswith('m-')))[:BM_MAX]
        self.nav.resize(len(self.ids))

    def meta(self, bid):
        return load_doc(self.host, 'm-' + bid, {})

    def render(self, w, h):
        if not self.ids:
            return ['', '  No books yet. Press n to add one: type or paste plain text or Markdown.', f'  Headings (# Title) become chapters. A book is cut at {BOOK_MAX} characters.']
        top, end = self.nav.window(h)
        out = []
        for i in range(top, end):
            m = self.meta(self.ids[i])
            out.append(('> ' if i == self.nav.sel else '  ') + f"{m.get('t', self.ids[i])[:50]}  line {m.get('top', 0) + 1}")
        return out

    def key(self, k):
        if self.nav.key(k):
            return None
        if k == 'n':
            return ('push', Prompt('New book', 'Title', on_done=self.new))
        if k == 'enter' and self.ids:
            return ('push', Reader(self.host, self.ids[self.nav.sel]))
        if k == 'd' and self.ids:
            bid = self.ids[self.nav.sel]
            return ('push', Confirm(f'Delete this book and its notes?', lambda: self.delete(bid)))

    def delete(self, bid):
        self.host.delete('b-' + bid)
        self.host.delete('m-' + bid)
        self.on_enter()

    def new(self, title):
        title = clean(title, 60)
        if not title:
            return None
        if len(self.ids) >= BM_MAX:
            return ('push', Message('Book Reader', ['The library is full.']))
        bid, n = (slug(title)[:40], 2)
        while bid in self.ids:
            bid = slug(title)[:36] + f'-{n}'
            n += 1

        def put(text):
            self.host.put('b-' + bid, book_text(text))
            old = load_doc(self.host, 'm-' + bid, {})
            save_doc(self.host, 'm-' + bid, {'t': title, 'top': 0, 'bm': old.get('bm', []), 'hl': old.get('hl', [])})
            self.on_enter()
        return ('push', Editor(f'Add: {title}', '', put, hint='Ctrl-S store the book'))
DECK_MAX, CARD_MAX, SIDE_MAX, SESSION = (30, 700, 200, 50)

def make_card(host, front, back, deck='Reference') -> list:
    """For apps that only use the shared space: add one card, or say plainly why not."""
    ok = shared_add(host, 'decks', {'deck': deck, 'front': clean(front, SIDE_MAX), 'back': clean(back, SIDE_MAX)})
    return [qnum.percent("Card added to deck '%s'. Open Flashcards to study it.", deck)] if ok else ["Could not add the card: this app has no write access to the shared 'decks' folder (or it is full).", "Grant it with your password: kos grant APP space:decks --level write (APP is this app's name)."]
