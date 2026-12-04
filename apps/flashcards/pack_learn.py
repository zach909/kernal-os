from __future__ import annotations
import qnum
import csv
import io
from records import Data
from specs import R
from ui import Confirm, Editor, ListNav, Message, Prompt, Screen, SpaceHost, wrap
MAXV = 390000
MAXIN = 200000

def clean(s, n: int, keep_nl: bool=False) -> str:
    """Printable text only, at most n characters; control characters become spaces."""
    s = str(s)[:n * 2 + 8]
    out = ''.join((c if c.isprintable() or (keep_nl and c == '\n') else ' ' for c in s))
    return out.strip()[:n]

def load_doc(host, key: str, default):
    try:
        v = qnum.jloads(host.get(key) or '')
        return v if isinstance(v, type(default)) else default
    except (ValueError, TypeError):
        return default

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
DECK_MAX, CARD_MAX, SIDE_MAX, SESSION = (30, 700, 200, 50)
SPEC = R('decks', 'Flashcards', 'card', 'deck*; front*; back*')

def num(v, default, cast=qnum.Q):
    try:
        return cast(v)
    except (TypeError, ValueError, OverflowError):
        return default

def sm2(card: dict, q: int, today: int) -> dict:
    """One review of the published SuperMemo SM-2 algorithm. q is the 0-5 grade.
    q >= 3: interval 1 day, then 6, then previous interval * EF (rounded half up), repetitions + 1.
    q < 3: start again (repetitions 0, interval 1) with EF unchanged.
    EF' = EF + 0.1 - (5-q)(0.08 + (5-q)0.02) when q >= 3 (applied after the interval is chosen), never below 1.3."""
    q = max(0, min(5, int(q)))
    ef, n, i = (card['ef'], card['n'], card['i'])
    if q >= 3:
        i = 1 if n == 0 else 6 if n == 1 else qnum.floor(i * ef + qnum.Q(1, 2))
        n += 1
        ef = max(qnum.Q(13, 10), ef + qnum.Q(1, 10) - (5 - q) * (qnum.Q(2, 25) + (5 - q) * qnum.Q(1, 50)))
    else:
        n, i = (0, 1)
    return {**card, 'ef': ef, 'n': n, 'i': i, 'due': today + i, 's': 1}

def card_of(rec: dict, today: int) -> dict:
    """A record from the shared space as a card; missing or odd fields mean a new card due today."""
    ef = num(rec.get('ef'), qnum.Q(5, 2))
    return {'id': rec.get('_id'), 'd': str(rec.get('deck', ''))[:40], 'f': str(rec.get('front', ''))[:SIDE_MAX], 'b': str(rec.get('back', ''))[:SIDE_MAX], 'r': 1 if num(rec.get('r'), 0, int) else 0, 'ef': max(qnum.Q(13, 10), min(qnum.Q(5, 1), ef)) if ef == ef else qnum.Q(5, 2), 'n': max(0, num(rec.get('n'), 0, int)), 'i': max(0, num(rec.get('i'), 0, int)), 'due': num(rec.get('due'), today, int), 's': 1 if num(rec.get('s'), 0, int) else 0}

class Cards:

    def __init__(self, host):
        self.host, self.data = (host, Data(SpaceHost(host, 'decks'), SPEC))

    def cards(self, deck, today) -> list:
        return [card_of(r, today) for r in self.data.items if isinstance(r, dict) and str(r.get('deck', '')) == deck]

    def names(self) -> list:
        extra = load_doc(self.host, 'names', [])
        return sorted({str(x)[:40] for x in extra if x} | {str(r.get('deck', ''))[:40] for r in self.data.items if r.get('deck')})[:DECK_MAX]

    def add_deck(self, name):
        names = [x for x in load_doc(self.host, 'names', []) if x != name][:DECK_MAX]
        self.host.put('names', qnum.jdumps(names + [name]))

    def add_many(self, deck, pairs, both, today) -> int:
        """Add (front, back) pairs, plus reverse cards when both. Skips duplicates; stops at the caps. One save."""
        have = {(str(r.get('front')), str(r.get('back')), num(r.get('r'), 0, int)) for r in self.data.items if str(r.get('deck')) == deck}
        n, d = (0, self.data.d)
        for f, b in pairs:
            f, b = (clean(f, SIDE_MAX), clean(b, SIDE_MAX))
            for rv in (0, 1) if both else (0,):
                if not f or not b or (f, b, rv) in have or (len(d['items']) >= CARD_MAX):
                    continue
                d['items'].append({'deck': deck, 'front': f, 'back': b, 'r': rv, 'ef': qnum.Q(5, 2), 'n': 0, 'i': 0, 'due': today, 's': 0, '_id': d['next'], '_at': ''})
                d['next'] += 1
                n += 1
                have.add((f, b, rv))
        if n:
            if len(qnum.jdumps(d, separators=(',', ':'))) > MAXV:
                del d['items'][-n:]
                return 0
            self.data.save()
            if self.data.error:
                return 0
        return n

    def import_csv(self, deck, text, both, today) -> int:
        pairs = []
        try:
            for row in csv.reader(io.StringIO(text[:MAXIN])):
                if len(row) >= 2:
                    pairs.append((row[0], row[1]))
        except csv.Error:
            pass
        return self.add_many(deck, pairs[:CARD_MAX], both, today)

    def save_card(self, c: dict) -> None:
        for r in self.data.items:
            if r.get('_id') == c['id']:
                r.update(ef=c['ef'], n=c['n'], i=c['i'], due=c['due'], s=c['s'], r=c['r'])
        self.data.save()

    def delete_deck(self, name):
        self.data.d['items'] = [r for r in self.data.items if str(r.get('deck', '')) != name]
        self.data.save()
        self.host.put('names', qnum.jdumps([x for x in load_doc(self.host, 'names', []) if x != name]))
        rv = load_doc(self.host, 'rv', {})
        rv.pop(name, None)
        self.host.put('rv', qnum.jdumps(rv))

    def review(self, deck, ok: bool):
        rv = load_doc(self.host, 'rv', {})
        t = rv.get(deck) if isinstance(rv.get(deck), list) and len(rv.get(deck)) == 2 else [0, 0]
        rv[deck] = [t[0] + 1, t[1] + (1 if ok else 0)]
        self.host.put('rv', qnum.jdumps(rv))

    def rv(self, deck) -> list:
        v = load_doc(self.host, 'rv', {}).get(deck)
        return v if isinstance(v, list) and len(v) == 2 else [0, 0]

def deck_due(cards, today):
    return sorted((c for c in cards if c['due'] <= today), key=lambda c: (c['due'], c['id'] or 0))

def deck_stats(cards, rv, today) -> dict:
    seen = [c for c in cards if c['s']]
    tot, ok = rv
    return {'cards': len(cards), 'new': sum((1 for c in cards if not c['s'])), 'due': sum((1 for c in cards if c['due'] <= today)), 'overdue': sum((1 for c in seen if c['due'] < today)), 'mature': sum((1 for c in seen if c['i'] >= 21)), 'avg_ef': round(qnum.qdiv(sum((c['ef'] for c in seen)), len(seen)), 2) if seen else qnum.Q(0, 1), 'reviews': tot, 'retention': round(qnum.qdiv(100 * ok, tot)) if tot else 0, 'next7': [sum((1 for c in seen if c['due'] == today + d)) for d in range(1, 8)]}

class Study(Screen):

    def __init__(self, host, deck, clock):
        self.store, self.deck, self.clock, self.shown, self.again, self.done = (Cards(host), deck, clock, False, set(), 0)
        cs = self.store.cards(deck, clock())
        self.by = {c['id']: c for c in cs}
        self.queue = [c['id'] for c in deck_due(cs, clock())[:SESSION]]
        self.title = 'Study: ' + deck
        self.help = 'Space show answer   0-5 grade (0 blackout ... 5 perfect)   Esc stop'

    def render(self, w, h):
        if not self.queue:
            return ['', f'  Session finished: {self.done} reviews.', '  Esc to go back.']
        c = self.by[self.queue[0]]
        q, a = (c['b'], c['f']) if c['r'] else (c['f'], c['b'])
        out = ['', f'  {len(self.queue)} left', '', *('  ' + x for x in wrap(q, w - 4))]
        if self.shown:
            out += ['', '  ----', *('  ' + x for x in wrap(a, w - 4)), '', '  Grade: 0 1 2 3 4 5']
        return out

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if not self.queue:
            return None
        if not self.shown:
            if k in (' ', 'enter'):
                self.shown = True
            return None
        if len(k) == 1 and k in '012345':
            q, cid = (int(k), self.queue.pop(0))
            if cid not in self.again:
                self.by[cid] = sm2(self.by[cid], q, self.clock())
                self.store.save_card(self.by[cid])
                self.store.review(self.deck, q >= 3)
                self.done += 1
            if q < 4:
                self.queue.append(cid)
                self.again.add(cid)
            self.shown = False
        return None

class DeckScreen(Screen):
    help = 's study  a add  A add+reverse  i import CSV  I import CSV+reverse  t stats  Esc back'

    def __init__(self, host, deck, clock):
        self.host, self.deck, self.clock, self.title = (host, deck, clock, deck)

    def stats(self):
        st = Cards(self.host)
        return deck_stats(st.cards(self.deck, self.clock()), st.rv(self.deck), self.clock())

    def render(self, w, h):
        s = self.stats()
        return ['', f"  {s['cards']} cards: {s['due']} due, {s['new']} new, {s['overdue']} overdue", '', qnum.percent('  s  study the due cards (up to %d per session)', SESSION), '  a  add a card (front | back)', '  A  add a card and its reverse', '  i  import CSV (front,back)', '  I  import CSV with reverse cards', '  t  statistics']

    def add(self, text, both):
        f, _, b = text.partition('|')
        n = Cards(self.host).add_many(self.deck, [(f, b)], both, self.clock())
        return ('push', Message('Add', [f'Added {n} card(s).' if n else "Not added (needs 'front | back', not a duplicate, deck not full)."]))

    def imp(self, both):

        def do(text):
            n = Cards(self.host).import_csv(self.deck, text, both, self.clock())
            return f'imported {n} cards' if n else 'nothing imported'
        return ('push', Importer('Import CSV', 'Ctrl-S import  front,back per line', do))

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 's':
            return ('push', Study(self.host, self.deck, self.clock))
        if k in ('a', 'A'):
            return ('push', Prompt('Add', 'front | back', on_done=lambda t: self.add(t, k == 'A')))
        if k in ('i', 'I'):
            return self.imp(k == 'I')
        if k == 't':
            s = self.stats()
            return ('push', Message('Statistics', [f"cards {s['cards']}   new {s['new']}   due {s['due']}   overdue {s['overdue']}", f"mature (interval >= 21 days) {s['mature']}   average ease {s['avg_ef']}", f"reviews {s['reviews']}   retention (grade >= 3) {s['retention']}%", 'due in the next 7 days: ' + ' '.join(map(str, s['next7']))]))

class Decks(Screen):
    title = 'Flashcards'
    help = 'Enter open   n new deck   d delete deck   Esc quit'

    def __init__(self, host, clock=None):
        from datetime import date
        self.host, self.nav, self.names = (host, ListNav(0), [])
        self.clock = clock or (lambda: date.today().toordinal())

    def on_enter(self):
        self.names = Cards(self.host).names()
        self.nav.resize(len(self.names))

    def render(self, w, h):
        if not self.names:
            return ['', '  No decks yet. Press n to make one.', '  Scheduling is SM-2; grade 0-5 after seeing the answer.']
        st, today = (Cards(self.host), self.clock())
        top, end = self.nav.window(h)
        out = []
        for i in range(top, end):
            s = deck_stats(st.cards(self.names[i], today), [0, 0], today)
            out.append(('> ' if i == self.nav.sel else '  ') + f"{self.names[i][:40]}  due {s['due']}  new {s['new']}  total {s['cards']}")
        return out

    def key(self, k):
        if self.nav.key(k):
            return None
        if k == 'n':
            return ('push', Prompt('New deck', 'Deck name', on_done=self.new))
        if k == 'enter' and self.names:
            return ('push', DeckScreen(self.host, self.names[self.nav.sel], self.clock))
        if k == 'd' and self.names:
            name = self.names[self.nav.sel]
            return ('push', Confirm('Delete this deck and its cards?', lambda: (Cards(self.host).delete_deck(name), self.on_enter())[1]))

    def new(self, name):
        name = clean(name, 40)
        if name and len(self.names) < DECK_MAX:
            Cards(self.host).add_deck(name)
            self.on_enter()
