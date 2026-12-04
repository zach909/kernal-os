from __future__ import annotations
import time
import calendar as cal
import datetime as dt
from records import Data, Field, RecordForm, Spec, validate
from ui import Confirm, ListNav, Message, Prompt, Screen, Store, TextView, now_stamp
REPEATS = ('none', 'daily', 'weekly', 'monthly', 'yearly')
EVENT_SPEC = Spec('calendar', 'Calendar', 'event', [Field('title', 'Title', required=True), Field('date', 'Date', 'date', required=True), Field('start', 'Start HH:MM'), Field('end', 'End HH:MM'), Field('repeat', 'Repeats', 'choice', REPEATS, 'none'), Field('until', 'Repeat until', 'date'), Field('notes', 'Notes', 'long')], list_cols=('date', 'start', 'title'))

def parse_day(s: str) -> dt.date:
    return dt.date.fromisoformat(s)

def occurs(ev: dict, day: dt.date) -> bool:
    try:
        d0 = parse_day(ev['date'])
    except (KeyError, ValueError):
        return False
    if day < d0:
        return False
    if ev.get('until') and day > parse_day(ev['until']):
        return False
    r = ev.get('repeat', 'none')
    if r == 'none':
        return day == d0
    if r == 'daily':
        return True
    if r == 'weekly':
        return (day - d0).days % 7 == 0
    if r == 'monthly':
        return day.day == d0.day
    if r == 'yearly':
        return (day.month, day.day) == (d0.month, d0.day)
    return False

def on_day(events: list, day: dt.date) -> list:
    return sorted((e for e in events if occurs(e, day)), key=lambda e: e.get('start') or '')

def mins(hhmm: str) -> int | None:
    try:
        h, m = hhmm.split(':')
        v = int(h) * 60 + int(m)
        return v if 0 <= v < 1440 else None
    except (ValueError, AttributeError):
        return None

def overlaps(a: dict, b: dict) -> bool:
    s1, e1, s2, e2 = (mins(a.get('start', '')), mins(a.get('end', '')), mins(b.get('start', '')), mins(b.get('end', '')))
    if None in (s1, s2):
        return False
    e1 = e1 if e1 is not None else s1 + 30
    e2 = e2 if e2 is not None else s2 + 30
    return s1 < e2 and s2 < e1

class CalendarView(Screen):

    def __init__(self, host, title='Calendar'):
        self.title = title
        self.data = Data(host, EVENT_SPEC)
        self.day = dt.date.fromisoformat(time.strftime('%Y-%m-%d'))
        self.nav = ListNav(0)
        self.msg = ''
        self.help = 'arrows day  PgUp/PgDn month  t today  a add  Enter pick event  d delete  l list  Esc quit'

    def render(self, w, h):
        d = self.day
        out = [f'  {cal.month_name[d.month]} {d.year}', '   Mo  Tu  We  Th  Fr  Sa  Su']
        for week in cal.Calendar().monthdatescalendar(d.year, d.month):
            row = '  '
            for x in week:
                if x.month != d.month:
                    row += '    '
                    continue
                mark = '*' if on_day(self.data.items, x) else ' '
                row += f'[{x.day:>2}]' if x == d else f' {x.day:>2}{mark}'
            out.append(row)
        evs = on_day(self.data.items, d)
        self.nav.resize(len(evs))
        out += ['', f"  {d.isoformat()} {d.strftime('%A')}  -  {len(evs)} event(s)"]
        for i, e in enumerate(evs):
            clash = any((o is not e and overlaps(e, o) for o in evs))
            out.append(f"{('>' if i == self.nav.sel else ' ')} {e.get('start', ''):>5}-{e.get('end', ''):<5} {e['title']}" + ('  (repeats ' + e['repeat'] + ')' if e.get('repeat', 'none') != 'none' else '') + ('  ! overlaps' if clash else ''))
        if self.msg:
            out += ['', ' ' + self.msg]
        return out

    def key(self, k):
        self.msg = ''
        D = dt.timedelta
        if k == 'left':
            self.day -= D(days=1)
        elif k == 'right':
            self.day += D(days=1)
        elif k == 'up':
            self.nav.key('up')
        elif k == 'down':
            self.nav.key('down')
        elif k in ('pageup', 'pagedown'):
            m = self.day.month - 1 + (1 if k == 'pagedown' else -1)
            y, m = (self.day.year + m // 12, m % 12 + 1)
            self.day = self.day.replace(year=y, month=m, day=min(self.day.day, cal.monthrange(y, m)[1]))
        elif k == 't':
            self.day = dt.date.fromisoformat(time.strftime('%Y-%m-%d'))
        elif k == 'a':
            rec = {f.key: f.default for f in EVENT_SPEC.fields}
            rec['date'] = self.day.isoformat()
            return ('push', _prefilled(self.data, rec, self._add))
        elif k == 'd':
            evs = on_day(self.data.items, self.day)
            if evs:
                ev = evs[min(self.nav.sel, len(evs) - 1)]
                return ('push', Confirm(f"Delete '{ev['title']}'?", lambda: self.data.remove(ev)))
        elif k == 'enter':
            evs = on_day(self.data.items, self.day)
            if evs:
                return ('push', RecordForm(self.data, evs[min(self.nav.sel, len(evs) - 1)], self.data.update))
        elif k == 'l':
            return ('push', TextView('Upcoming 30 days', self.agenda(30)))
        elif k == 'escape':
            return ('quit',)

    def _add(self, rec):
        self.data.add(rec)
        self.msg = 'event added'

    def agenda(self, days: int) -> list:
        out, d0 = ([], self.day)
        for i in range(days):
            day = d0 + dt.timedelta(days=i)
            for e in on_day(self.data.items, day):
                out.append(f"{day.isoformat()} {e.get('start', ''):>5} {e['title']}")
        return out or ['nothing scheduled']

def _prefilled(data: Data, rec: dict, on_done) -> Screen:
    f = RecordForm(data, None, on_done)
    f.rec.update(rec)
    return f
