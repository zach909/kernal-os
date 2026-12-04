from __future__ import annotations
import qnum
import random
from packkit import shared_add
from search import Index
from ui import Confirm, Editor, ListNav, Menu, Message, Prompt, Screen, TextView, wrap
MAXV = 390000
MAXIN = 200000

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

class Importer(Editor):
    """Paste text, Ctrl-S imports it with do(text) -> message (shown in the status line), then clears."""

    def __init__(self, title, hint, do):
        super().__init__(title, '', None, hint=hint)
        self.do = do

    def key(self, k):
        r = super().key(k)
        if len(self.area.text) > MAXIN:
            self.area.set_text(self.area.text[:MAXIN])
            self.flash = 'text cut to the size limit'
        return r

    def save(self):
        self.flash = clean(self.do(self.area.text[:MAXIN]), 70)
        self.area.set_text('')
        self.area.dirty = False
REF_KEY, REF_MAX = ('ref', 600)

def ref_parse(line: str):
    """'term | definition | tag, tag' -> dict or None."""
    p = [x.strip() for x in str(line)[:2000].split('|', 2)]
    if len(p) < 2:
        return None
    t, d = (clean(p[0], 60), clean(p[1], 600))
    if not t or not d:
        return None
    tags = []
    for g in (p[2] if len(p) > 2 else '').split(','):
        g = clean(g, 20).lower()
        if g and g not in tags and (len(tags) < 8):
            tags.append(g)
    return {'t': t, 'd': d, 'g': tags}

def ref_prefix(entries, q):
    q = q.strip().lower()
    return sorted((e for e in entries if q and e['t'].lower().startswith(q)), key=lambda e: e['t'].lower())

def lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

def ref_fuzzy(entries, q, limit=20):
    """Entries whose term is within a few edits of q (or of its same-length start), closest first."""
    q = q.strip().lower()[:60]
    if not q:
        return []
    lim, out = (max(1, len(q) // 3), [])
    for e in entries:
        t = e['t'].lower()
        d = min(lev(q, t), lev(q, t[:len(q)]) + 1)
        if d <= lim:
            out.append((d, t, e))
    out.sort(key=lambda x: (x[0], x[1]))
    return [e for _, _, e in out[:limit]]

def ref_search(entries, q, limit=20):
    idx = Index({str(e['id']): f"{e['t']} {e['t']} {e['d']} {' '.join(e['g'])}" for e in entries})
    by = {str(e['id']): e for e in entries}
    return [by[k] for k, _, _ in idx.search(q, limit)]

def ref_export(entries) -> str:
    return '\n'.join((f"{e['t']} | {e['d']} | {', '.join(e['g'])}" for e in entries))

def ref_view(e) -> list:
    return [e['t'], 'tags: ' + (', '.join(e['g']) or '-'), '', *wrap(e['d'], 74)]

class RefLibrary(Menu):

    def __init__(self, host, rng=None):
        self.host, self.rng = (host, rng or random.Random())
        super().__init__('Reference Library', [('Look up by start of term', lambda: self.ask('Term starts with', ref_prefix)), ('Fuzzy lookup (typos)', lambda: self.ask('Term (typos allowed)', ref_fuzzy)), ('Search text (BM25)', lambda: self.ask('Search words', ref_search)), ('Browse all', lambda: self.results('All entries', sorted(self.load()['e'], key=lambda e: e['t'].lower()))), ('Random entry', self.random), ('Add an entry', lambda: ('push', Prompt('Add', 'term | definition | tags (tags optional)', on_done=self.add))), ('Import entries (one per line)', self.importer), ('Export', self.export), ('About', lambda: ('push', Message('About', ['A personal reference library: you add or import the entries.', 'It ships NO dictionary data. Format: term | definition | tags, one per line.', f'Up to {REF_MAX} entries; a definition is cut at 600 characters.'])))])

    def load(self):
        d = load_doc(self.host, REF_KEY, {})
        d.setdefault('nid', 1)
        d.setdefault('e', [])
        return d

    def add_many(self, lines):
        d, n, bad = (self.load(), 0, 0)
        have = {(e['t'].lower(), e['d']) for e in d['e']}
        for line in lines[:REF_MAX]:
            if not line.strip():
                continue
            e = ref_parse(line)
            if not e or (e['t'].lower(), e['d']) in have:
                bad += 1
                continue
            if len(d['e']) >= REF_MAX:
                bad += 1
                break
            e['id'] = d['nid']
            d['nid'] += 1
            d['e'].append(e)
            have.add((e['t'].lower(), e['d']))
            n += 1
        if n and (not save_doc(self.host, REF_KEY, d)):
            return ('not saved: the library is full', 0)
        return (f'added {n}, skipped {bad}', n)

    def add(self, text):
        msg, n = self.add_many([text])
        return ('push', Message('Add', [msg if n else "Not added (needs 'term | definition', or it is a duplicate or the library is full)."]))

    def importer(self):
        return ('push', Importer('Import', 'Ctrl-S import', lambda t: self.add_many(t.split('\n'))[0]))

    def ask(self, label, fn):

        def go(q):
            return self.results(f'{label}: {q[:30]}', fn(self.load()['e'], q))
        return ('push', Prompt(label, label, on_done=go))

    def results(self, title, es):
        rows = [(f"{e['t']} - {e['d']}", e['id']) for e in es]
        return ('push', Pick(title, rows, self.open, help='up/down   Enter open   Esc back'))

    def open(self, eid):
        for e in self.load()['e']:
            if e['id'] == eid:
                v = TextView(e['t'], ref_view(e))
                v.help = 'up/down scroll   f make a flashcard   Esc back'
                kv = v.key
                v.key = lambda k, e=e, kv=kv: ('push', Message('Flashcard', make_card(self.host, e['t'], e['d']))) if k == 'f' else kv(k)
                return ('push', v)
        return None

    def random(self):
        es = self.load()['e']
        if not es:
            return ('push', Message('Random', ['The library is empty. Add or import entries first.']))
        return self.open(self.rng.choice(es)['id'])

    def export(self):
        text = ref_export(self.load()['e'])
        self.host.put('ref-export.txt', text[:MAXV])
        return ('push', TextView("Export (also kept as ref-export.txt in this app's vault)", text.split('\n')))
DECK_MAX, CARD_MAX, SIDE_MAX, SESSION = (30, 700, 200, 50)

def make_card(host, front, back, deck='Reference') -> list:
    """For apps that only use the shared space: add one card, or say plainly why not."""
    ok = shared_add(host, 'decks', {'deck': deck, 'front': clean(front, SIDE_MAX), 'back': clean(back, SIDE_MAX)})
    return [qnum.percent("Card added to deck '%s'. Open Flashcards to study it.", deck)] if ok else ["Could not add the card: this app has no write access to the shared 'decks' folder (or it is full).", "Grant it with your password: kos grant APP space:decks --level write (APP is this app's name)."]
