from __future__ import annotations
import qnum
import datetime as dt
import re
import time
from ui import Confirm, ListNav, Prompt, Screen, Store, TextView, bar, wrap
MAX_TEXT = 200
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

def h_toggle(h: dict, day: str) -> bool:
    """Check or un-check one day. Bounded to 800 stored days. False if `day` is not a real date."""
    if not to_date(day):
        return False
    days = [d for d in h.get('days', []) if to_date(d)]
    days = [d for d in days if d != day] if day in days else sorted({*days, day})[-800:]
    h['days'] = days
    return True

def h_line(h: dict, today: str) -> str:
    cur, best = streaks(h.get('days', []), today)
    pct = round(qnum.qdiv(100 * last_days(h.get('days', []), today), 7))
    return f"[{('x' if today in h.get('days', []) else ' ')}] {str(h.get('n', ''))[:22]:<22} streak {cur:>3}  best {best:>3}  week {pct:>3}% {bar(pct, 100, 10)}"

class Habits(_App):
    KEY = 'habits'

    def __init__(self, host, entry=None):
        super().__init__(host, {'items': []})
        self.title = 'Habit Tracker'
        self.d['items'] = lst(self.d, 'items', 50)
        self.help = 'a add habit  space check today  y check yesterday  d delete  s weekly summary'

    def render(self, w, h):
        self.nav.resize(len(self.d['items']))
        t = self.today()
        out = [f" {t}   today's check-offs: {sum((1 for x in self.d['items'] if t in x.get('days', [])))}/{len(self.d['items'])}", '']
        if not self.d['items']:
            out.append('  Press a to add a habit.')
        out += [f"{('>' if i == self.nav.sel else ' ')} {h_line(x, t)}" for i, x in enumerate(self.d['items'][:h - 4])]
        return (out + self.tail())[:h]

    def key(self, k):
        self.msg = ''
        cur = self.d['items'][self.nav.sel] if self.d['items'] else None
        if self.nav.key(k):
            return None
        if k == 'a' and len(self.d['items']) < 50:
            return ('push', Prompt('New habit', 'Habit name:', '', self.add))
        if k == 'escape':
            return ('quit',)
        if cur and k in (' ', 'y'):
            day = self.today() if k == ' ' else (to_date(self.today()) - dt.timedelta(days=1)).isoformat()
            h_toggle(cur, day)
            self.save()
        elif cur and k == 'd':
            return ('push', Confirm('Delete this habit and its history?', lambda: (self.d['items'].remove(cur), self.save())[0]))
        elif k == 's':
            return ('push', TextView('Weekly summary', self.summary()))

    def add(self, text):
        n = clean(text, 40)
        if n and len(self.d['items']) < 50:
            self.d['items'].append({'id': self.next_id('items'), 'n': n, 'days': []})
            self.save()

    def summary(self) -> list:
        t, out = (self.today(), [])
        for x in self.d['items']:
            cells = ''.join(('#' if (to_date(t) - dt.timedelta(days=6 - i)).isoformat() in x.get('days', []) else '.' for i in range(7)))
            out.append(f"{str(x.get('n', ''))[:22]:<22} {cells}  {last_days(x.get('days', []), t)}/7")
        tot = sum((last_days(x.get('days', []), t) for x in self.d['items']))
        n = 7 * len(self.d['items'])
        return [f'Last 7 days, oldest to today ({t})', '', *out, '', f'Overall completion: {(round(qnum.qdiv(100 * tot, n)) if n else 0)}%  {bar(tot, n, 30)}']
