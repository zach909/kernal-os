from __future__ import annotations
import qnum
import calendar
import datetime as dt
import re
import time
from packkit import shared_items
from ui import Confirm, ListNav, Prompt, Screen, Store, wrap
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

def parse_date(s, today: str):
    """'', today, tomorrow, +N, or YYYY-MM-DD -> ISO string, or None if not understood."""
    t = clean(s, 20).lower()
    base = to_date(today)
    if base is None:
        return None
    if t in ('', 'today'):
        return today
    if t == 'tomorrow':
        return (base + dt.timedelta(days=1)).isoformat()
    if re.fullmatch('\\+\\d{1,4}', t):
        return (base + dt.timedelta(days=int(t[1:]))).isoformat()
    d = to_date(t)
    return d.isoformat() if d else None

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
REPEATS = ('none', 'daily', 'weekly', 'weekdays', 'monthly')

def add_months(d: dt.date, n: int, dom: int) -> dt.date:
    y, m = divmod(d.year * 12 + d.month - 1 + n, 12)
    return dt.date(y, m + 1, min(dom, calendar.monthrange(y, m + 1)[1]))

def next_due(due: str, rep: str, dom: int=0):
    d = to_date(due)
    if d is None:
        return None
    if rep == 'daily':
        return (d + dt.timedelta(days=1)).isoformat()
    if rep == 'weekly':
        return (d + dt.timedelta(days=7)).isoformat()
    if rep == 'weekdays':
        d += dt.timedelta(days=1)
        while d.weekday() > 4:
            d += dt.timedelta(days=1)
        return d.isoformat()
    if rep == 'monthly':
        return add_months(d, 1, dom or d.day).isoformat()
    return None

def rem_done(r: dict, today: str) -> None:
    """Finish a reminder. A repeating one moves to its first occurrence after today instead of closing."""
    nd, n = (next_due(r.get('due', ''), r.get('rep', 'none'), r.get('dom', 0)), 0)
    while nd and nd <= today and (n < 400):
        nd, n = (next_due(nd, r['rep'], r.get('dom', 0)), n + 1)
    if nd:
        r['due'], r['done_n'] = (nd, r.get('done_n', 0) + 1)
    else:
        r['done'] = True

def rem_snooze(r: dict, today: str, days: int=1) -> None:
    base = max(to_date(r.get('due', '')) or to_date(today), to_date(today))
    r['due'] = (base + dt.timedelta(days=max(1, min(days, 365)))).isoformat()
    r['done'] = False

def rem_class(r: dict, today: str) -> str:
    if r.get('done'):
        return 'done'
    due = r.get('due', '')
    return 'overdue' if due < today else 'today' if due == today else 'upcoming'

def rem_sorted(rems: list, today: str, query: str='', show_done: bool=False) -> list:
    order = {'overdue': 0, 'today': 1, 'upcoming': 2, 'done': 3}
    q = query.lower()
    rows = [r for r in rems if (show_done or not r.get('done')) and (not q or q in str(r.get('t', '')).lower())]
    return sorted(rows, key=lambda r: (order[rem_class(r, today)], str(r.get('due', '')), str(r.get('t', ''))))
TASKS_GONE = 'Tasks folder: nothing shared with this app (the owner grants it with: kos grant APP space:tasks).'

def open_tasks(host) -> list:
    """Tasks from the shared `tasks` folder that are not finished: [(title, due)]. [] without a grant."""
    out = []
    for r in shared_items(host, 'tasks'):
        if str(r.get('status', '')).strip().lower() in ('done', 'completed', 'cancelled', 'closed'):
            continue
        title = clean(str(r.get('title', '')), 60)
        if title:
            out.append((title, str(r.get('due', '')) if to_date(r.get('due')) else ''))
    return out

def task_due(tasks: list, today: str, days: int=7) -> list:
    """Open tasks that are overdue, due today or due within `days`: [(class, due, title)], soonest first."""
    t = to_date(today)
    if not t:
        return []
    hi = (t + dt.timedelta(days=days)).isoformat()
    rows = [('overdue' if d < today else 'today' if d == today else 'upcoming', d, n) for n, d in tasks if d and d <= hi]
    return sorted(rows, key=lambda r: (r[1], r[2]))

class Reminders(_App):
    KEY = 'reminders'

    def __init__(self, host, entry=None):
        super().__init__(host, {'items': []})
        self.title, self.query, self.show_done = ('Reminders', '', False)
        self.d['items'] = [r for r in lst(self.d, 'items', 500) if to_date(r.get('due')) and r.get('rep', 'none') in REPEATS]
        self.help = 'a add  space done  s snooze 1 day  S snooze 7  d delete  / search  v show done'

    def rows(self):
        return rem_sorted(self.d['items'], self.today(), self.query, self.show_done)

    def render(self, w, h):
        rows, today = (self.rows(), self.today())
        self.nav.resize(len(rows))
        cnt = {k: sum((1 for r in self.d['items'] if rem_class(r, today) == k)) for k in ('overdue', 'today', 'upcoming')}
        out = [f" {cnt['overdue']} overdue   {cnt['today']} today   {cnt['upcoming']} upcoming" + (f"   search='{self.query}'" if self.query else ''), '']
        if not rows:
            out.append('  Nothing here. Press a to add a reminder. (They show when this app is open; nothing pops up on its own.)')
        top, end = self.nav.window(h - 13)
        for i in range(top, end):
            r = rows[i]
            out.append(f"{('>' if i == self.nav.sel else ' ')} {rem_class(r, today).upper():<8} {r['due']}  {str(r.get('t', ''))[:44]}" + ('' if r.get('rep', 'none') == 'none' else f"  [{r['rep']}]"))
        tasks = open_tasks(self.host)
        due = task_due(tasks, today)
        out += ['', ' Tasks (from the shared tasks folder, due within 7 days):']
        out += [f'   {c.upper():<8} {d}  {n[:44]}' for c, d, n in due[:8]] if due else ['   none due' if tasks else '   ' + TASKS_GONE]
        return (out + self.tail())[:h]

    def key(self, k):
        self.msg = ''
        rows = self.rows()
        cur = rows[self.nav.sel] if rows else None
        if self.nav.key(k):
            return None
        if k == 'a' and len(self.d['items']) < 500:
            return ('push', Prompt('New reminder', 'What?', '', self.ask_date))
        if k == '/':
            return ('push', Prompt('Search', 'Search for (empty clears):', self.query, lambda v: setattr(self, 'query', clean(v, 60))))
        if k == 'v':
            self.show_done = not self.show_done
        elif k == 'escape':
            if self.query:
                self.query = ''
            else:
                return ('quit',)
        elif cur and k == ' ':
            rem_done(cur, self.today())
            self.save()
        elif cur and k in ('s', 'S'):
            rem_snooze(cur, self.today(), 1 if k == 's' else 7)
            self.save()
        elif cur and k == 'd':
            return ('push', Confirm('Delete this reminder?', lambda: (self.d['items'].remove(cur), self.save())[0]))

    def ask_date(self, text):
        t = clean(text, MAX_TEXT)
        return ('push', Prompt('When', 'Date (YYYY-MM-DD, today, tomorrow, +N; empty = today):', '', lambda v: self.ask_rep(t, v))) if t else None

    def ask_rep(self, t, v):
        due = parse_date(v, self.today())
        if not due:
            self.msg = 'date not understood'
            return None
        return ('push', Prompt('Repeat', 'Repeat (none/daily/weekly/weekdays/monthly; empty = none):', '', lambda r: self.create(t, due, r)))

    def create(self, t, due, rep):
        rep = clean(rep, 12).lower() or 'none'
        if rep not in REPEATS:
            self.msg = 'repeat must be one of: ' + ', '.join(REPEATS)
            return
        self.d['items'].append({'id': self.next_id('items'), 't': t, 'due': due, 'rep': rep, 'dom': to_date(due).day, 'done': False})
        self.save()
