from __future__ import annotations
import time
import calendar as cal
import datetime as dt
from records import Data, Field, Spec, validate
from ui import ListNav, Message, Prompt, Screen, Store, TextView, now_stamp
REPEATS = ('none', 'daily', 'weekly', 'monthly', 'yearly')
EVENT_SPEC = Spec('calendar', 'Calendar', 'event', [Field('title', 'Title', required=True), Field('date', 'Date', 'date', required=True), Field('start', 'Start HH:MM'), Field('end', 'End HH:MM'), Field('repeat', 'Repeats', 'choice', REPEATS, 'none'), Field('until', 'Repeat until', 'date'), Field('notes', 'Notes', 'long')], list_cols=('date', 'start', 'title'))

def mins(hhmm: str) -> int | None:
    try:
        h, m = hhmm.split(':')
        v = int(h) * 60 + int(m)
        return v if 0 <= v < 1440 else None
    except (ValueError, AttributeError):
        return None

class SlotScheduler(Screen):
    """Working hours + slot length; pick a free slot and book it. Double
    booking is impossible: a booked slot is not offered and is re-checked."""
    CFG = {'days': [0, 1, 2, 3, 4], 'open': '09:00', 'close': '17:00', 'slot': 30, 'horizon': 14}

    def __init__(self, host, title='Appointments', calendar_host=None, contacts=None):
        self.title, self.st = (title, Store(host))
        self.calendar_host, self.contacts = (calendar_host, contacts)
        self.cfg = {**self.CFG, **self.st.load('config', {})}
        self.book = self.st.load('bookings', [])
        self.nav = ListNav(0)
        self.msg = ''
        self.help = 'up/down slot  Enter book  c cancel booking  o hours  b bookings  Esc quit'

    def slots(self) -> list:
        today = dt.date.fromisoformat(time.strftime('%Y-%m-%d'))
        taken = {(b['date'], b['time']) for b in self.book}
        o, c, step = (mins(self.cfg['open']), mins(self.cfg['close']), int(self.cfg['slot']))
        out = []
        for i in range(int(self.cfg['horizon'])):
            d = today + dt.timedelta(days=i)
            if d.weekday() not in self.cfg['days']:
                continue
            t = o
            while t + step <= c:
                hhmm = f'{t // 60:02d}:{t % 60:02d}'
                if (d.isoformat(), hhmm) not in taken:
                    out.append((d.isoformat(), hhmm))
                t += step
        return out

    def render(self, w, h):
        s = self.slots()
        self.nav.resize(len(s))
        top, end = self.nav.window(h - 4)
        out = [f" Free slots ({self.cfg['open']}-{self.cfg['close']}, {self.cfg['slot']} min) - {len(self.book)} booked"]
        out += [f"{('>' if i == self.nav.sel else ' ')} {s[i][0]} {dt.date.fromisoformat(s[i][0]).strftime('%a')} {s[i][1]}" for i in range(top, end)]
        if self.msg:
            out += ['', ' ' + self.msg]
        return out

    def key(self, k):
        self.msg = ''
        if self.nav.key(k):
            return
        s = self.slots()
        if k == 'enter' and s:
            d, t = s[self.nav.sel]
            return ('push', Prompt('Book', f'Name for {d} {t}:', '', lambda v: self._book(d, t, v), suggest=self.contacts))
        if k == 'b':
            return ('push', TextView('Bookings', [f"{b['date']} {b['time']}  {b['who']}" for b in sorted(self.book, key=lambda b: (b['date'], b['time']))] or ['none']))
        if k == 'c':
            return ('push', Prompt('Cancel', 'Cancel booking at (YYYY-MM-DD HH:MM):', '', self._cancel))
        if k == 'o':
            return ('push', Prompt('Hours', 'open-close slotMinutes (e.g. 08:00-16:00 20):', f"{self.cfg['open']}-{self.cfg['close']} {self.cfg['slot']}", self._hours))
        if k == 'escape':
            return ('quit',)

    def _book(self, d, t, who):
        who = who.strip()
        if not who:
            return
        if any((b['date'] == d and b['time'] == t for b in self.book)):
            self.msg = 'slot already taken'
            return
        self.book.append({'date': d, 'time': t, 'who': who, 'at': now_stamp()})
        self.st.save('bookings', self.book)
        self.msg = f'booked {d} {t} for {who}'
        if self.calendar_host is not None:
            cal = Data(self.calendar_host, EVENT_SPEC)
            end = mins(t) + int(self.cfg['slot'])
            cal.add({'title': f'Appointment: {who}', 'date': d, 'start': t, 'end': f'{end // 60:02d}:{end % 60:02d}', 'repeat': 'none', 'until': '', 'notes': ''})
            self.msg += '; on the shared calendar' if not cal.error else f'; NOT on the calendar: {cal.error}'

    def _cancel(self, v):
        n = len(self.book)
        p = v.split()
        self.book = [b for b in self.book if not (len(p) == 2 and b['date'] == p[0] and (b['time'] == p[1]))]
        self.st.save('bookings', self.book)
        self.msg = 'cancelled' if len(self.book) < n else 'no such booking'

    def _hours(self, v):
        try:
            span, step = v.split()
            a, b = span.split('-')
            if mins(a) is None or mins(b) is None or mins(a) >= mins(b) or (not 5 <= int(step) <= 480):
                raise ValueError
            self.cfg.update(open=a, close=b, slot=int(step))
            self.st.save('config', self.cfg)
            self.msg = 'hours updated'
        except ValueError:
            self.msg = 'format: 08:00-16:00 20'
