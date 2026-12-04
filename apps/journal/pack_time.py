from __future__ import annotations
import qnum
import datetime as dt
import re
import time
from ui import Confirm, Editor, ListNav, Prompt, Screen, Store, TextView, wrap
MAX_TEXT = 200
MAX_LONG = 4000
_ISO = re.compile('^\\d{4}-\\d{2}-\\d{2}$')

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

def to_date(s):
    if not isinstance(s, str) or not _ISO.match(s):
        return None
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        return None

def streaks(days, today: str) -> tuple:
    """(current, longest) run of consecutive days. The current run still counts if it ended yesterday."""
    t = to_date(today)
    ords = sorted({d.toordinal() for d in map(to_date, days or ()) if d and t and (d <= t)})
    longest = run = 0
    prev = None
    for o in ords:
        run = run + 1 if prev is not None and o == prev + 1 else 1
        longest, prev = (max(longest, run), o)
    cur = run if ords and t and (ords[-1] >= t.toordinal() - 1) else 0
    return (cur, longest)

def last_days(days, today: str, n: int=7) -> int:
    """How many distinct days of the last n (ending today) are in `days`."""
    t = to_date(today)
    if not t:
        return 0
    lo = t - dt.timedelta(days=n - 1)
    return len({d for d in map(to_date, days or ()) if d and lo <= d <= t})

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
MOODS = ('great', 'good', 'ok', 'low', 'bad')

def j_search(entries: list, q: str) -> list:
    q = q.lower()
    return [e for e in entries if not q or q in (str(e.get('x', '')) + ' ' + str(e.get('m', '')) + ' ' + str(e.get('d', ''))).lower()]

def j_sorted(entries: list) -> list:
    return sorted(entries, key=lambda e: (str(e.get('d', '')), str(e.get('tm', '')), int(e.get('id', 0))), reverse=True)

def on_this_day(entries: list, today: str) -> list:
    """Entries written on the same month and day in an earlier year (a 29 Feb entry only matches 29 Feb)."""
    return [e for e in j_sorted(entries) if to_date(e.get('d')) and str(e['d'])[5:] == today[5:] and (str(e['d'])[:4] < today[:4])]

def j_export(entries: list) -> str:
    out, last = (['# Journal', ''], None)
    for e in reversed(j_sorted(entries)):
        if e.get('d') != last:
            out += [f"## {e.get('d')}", '']
            last = e.get('d')
        out += [f"### {e.get('tm', '')}" + (f" - {e['m']}" if e.get('m') else ''), '', str(e.get('x', '')), '']
    return '\n'.join(out)

def j_parse_head(s: str, today: str):
    """'good 2026-11-05' -> (mood, date); tokens in any order, both optional. None if a token is not understood."""
    mood, day = ('', today)
    for tok in clean(s, 40).lower().split():
        if tok in MOODS:
            mood = tok
        elif to_date(tok) and tok <= today:
            day = tok
        else:
            return None
    return (mood, day)

class Journal(_App):
    KEY = 'journal'

    def __init__(self, host, entry=None):
        super().__init__(host, {'items': []})
        self.title, self.query = ('Journal', '')
        self.d['items'] = [e for e in lst(self.d, 'items', 2000) if to_date(e.get('d'))]
        self.help = 'a new entry  Enter read  e edit  d delete  / search  o on this day  s streak  x export Markdown'

    def rows(self):
        return j_sorted(j_search(self.d['items'], self.query))

    def render(self, w, h):
        rows = self.rows()
        self.nav.resize(len(rows))
        cur, best = streaks([e['d'] for e in self.d['items']], self.today())
        out = [f" {len(self.d['items'])} entries   writing streak {cur} day(s), best {best}" + (f"   search='{self.query}'" if self.query else ''), '']
        if not rows:
            out.append('  Press a to write the first entry.')
        top, end = self.nav.window(h - 5)
        for i in range(top, end):
            e = rows[i]
            out.append(f"{('>' if i == self.nav.sel else ' ')} {e['d']} {str(e.get('tm', '')):<5} {str(e.get('m', '')):<5} {(str(e.get('x', '')).splitlines()[0][:40] if e.get('x') else '')}")
        return (out + self.tail())[:h]

    def key(self, k):
        self.msg = ''
        rows = self.rows()
        cur = rows[self.nav.sel] if rows else None
        if self.nav.key(k):
            return None
        if k == 'a' and len(self.d['items']) < 2000:
            return ('push', Prompt('New entry', 'Mood (great/good/ok/low/bad) and optional date YYYY-MM-DD, or empty:', '', self.start))
        if k == '/':
            return ('push', Prompt('Search', 'Search for (empty clears):', self.query, lambda v: setattr(self, 'query', clean(v, 60))))
        if k == 'escape':
            if self.query:
                self.query = ''
            else:
                return ('quit',)
        elif k == 's':
            days = [e['d'] for e in self.d['items']]
            c, b = streaks(days, self.today())
            return ('push', TextView('Streak', [f'Current streak: {c} day(s)', f'Longest streak: {b} day(s)', f'Days written in the last 7: {last_days(days, self.today())}/7', f'Entries: {len(days)} on {len(set(days))} day(s)']))
        elif k == 'o':
            ot = on_this_day(self.d['items'], self.today())
            lines = [f"{e['d']}  {e.get('m', '')}" for e in ot for _ in [0]] and [x for e in ot for x in (f"{e['d']} {e.get('tm', '')} {e.get('m', '')}", *wrap(str(e.get('x', '')), 70), '')]
            return ('push', TextView('On this day', lines or ['No entries from earlier years on this date.']))
        elif k == 'x':
            md = j_export(self.d['items'])
            self.host.put('journal.md', md)
            return ('push', TextView('Export (Markdown, also saved as vault key journal.md)', md.split('\n')))
        elif cur and k == 'enter':
            return ('push', TextView(cur['d'], wrap(str(cur.get('x', '')), 74)))
        elif cur and k == 'e':
            return ('push', self.editor(cur))
        elif cur and k == 'd':
            return ('push', Confirm('Delete this entry?', lambda: (self.d['items'].remove(cur), self.save())[0]))

    def start(self, text):
        p = j_parse_head(text, self.today())
        if p is None:
            self.msg = 'use a mood word and/or a date YYYY-MM-DD (not in the future)'
            return None
        e = {'id': self.next_id('items'), 'd': p[1], 'tm': time.strftime('%H:%M', time.localtime(qnum.whole(self.now()))), 'm': p[0], 'x': ''}
        return ('push', self.editor(e))

    def editor(self, e):

        def on_save(text):
            x = clean(text, MAX_LONG, keep_nl=True)
            if not x:
                return
            e['x'] = x
            if e not in self.d['items'] and len(self.d['items']) < 2000:
                self.d['items'].append(e)
            self.save()
        return Editor('Entry ' + e['d'], str(e.get('x', '')), on_save=on_save)
