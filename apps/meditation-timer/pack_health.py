from __future__ import annotations
import qnum
import datetime as dt
import time
from ui import Menu, Prompt, Screen, Store, TextView, today, wrap
CAP = 2000

def d_of(s):
    """ISO date string -> date, or None."""
    try:
        return dt.date.fromisoformat(s) if isinstance(s, str) and len(s) == 10 else None
    except ValueError:
        return None

def n_of(v, lo=-qnum.Q(1000000000, 1), hi=qnum.Q(1000000000, 1)):
    """Any value -> finite float within [lo, hi], else None."""
    try:
        n = qnum.Q(v)
    except (TypeError, ValueError):
        return None
    return n if qnum.isfinite(n) and lo <= n <= hi else None

def streak(dates, today_s: str) -> int:
    """Consecutive days ending today (or yesterday, if today is still empty) that are in `dates`."""
    have = {x for x in dates if d_of(x)}
    d = d_of(today_s)
    if d is None:
        return 0
    if d.isoformat() not in have:
        d -= dt.timedelta(days=1)
    n = 0
    while d.isoformat() in have and n < 100000:
        n += 1
        d -= dt.timedelta(days=1)
    return n

class RootMenu(Menu):

    def key(self, k):
        if k == 'escape':
            return ('quit',)
        return super().key(k)

def push(screen):
    return lambda: ('push', screen)
PATTERNS = {'Box breathing (4-4-4-4)': [('Inhale', 4, 0, 1), ('Hold', 4, 1, 1), ('Exhale', 4, 1, 0), ('Hold', 4, 0, 0)], '4-7-8 breathing': [('Inhale', 4, 0, 1), ('Hold', 7, 1, 1), ('Exhale', 8, 1, 0)], 'Coherent breathing (5-5)': [('Inhale', 5, 0, 1), ('Exhale', 5, 1, 0)]}

def phase_at(phases, elapsed):
    """-> (phase index, seconds into phase, cycle number from 1, lung level 0..1)."""
    total = sum((p[1] for p in phases))
    e = max(qnum.Q(0, 1), qnum.Q(elapsed))
    cycle, r = (int(e // total) + 1, e % total)
    for i, (_n, s, lo, hi) in enumerate(phases):
        if r < s:
            return (i, r, cycle, lo + qnum.qdiv((hi - lo) * r, s))
        r -= s
    return (0, qnum.Q(0, 1), cycle, phases[0][2])

def load_sessions(host) -> list:
    s = Store(host).load('sessions', [])
    return [x for x in s if isinstance(x, dict) and d_of(x.get('d')) and (n_of(x.get('s'), 0, 86400) is not None)][-CAP:] if isinstance(s, list) else []

def add_session(host, day, pattern, seconds) -> bool:
    s = load_sessions(host)
    s.append({'d': day, 'p': str(pattern)[:40], 's': int(max(0, min(seconds, 14400)))})
    return Store(host).save('sessions', s[-CAP:])

def session_report(sessions, today_s) -> list:
    days = {x['d'] for x in sessions}
    mins = sum((x['s'] for x in sessions)) // 60
    out = [f'Streak: {streak(days, today_s)} day(s)   Sessions: {len(sessions)}   Total: {mins} min', '']
    out += [f"  {x['d']}  {x['s'] // 60:>3}:{x['s'] % 60:02d}  {x.get('p', '')}" for x in reversed(sessions[-30:])] or ['  none yet']
    return out

class Breath(Screen):
    """Text breathing guide. No timer thread: the screen reads the clock whenever it is drawn,
    so it updates on each key press (any key refreshes). Space steps manually."""

    def __init__(self, host, name, clock=qnum.now):
        self.host, self.name, self.phases, self.clock = (host, name, PATTERNS[name], clock)
        self.title = name
        self.minutes, self.t0, self.manual, self.step, self.msg = (5, None, False, 0, '')
        self.mark = self.clock()

    def elapsed(self):
        return 0 if self.t0 is None else max(0, self.clock() - self.t0)

    @property
    def help(self):
        return 'space next phase   m clock/manual   f finish+log   Esc discard' if self.t0 is not None else '+/- minutes   m clock/manual   Enter start   Esc back'

    def render(self, w, h):
        out = ['', '  ' + '  '.join((f'{n} {s}s' for n, s, _a, _b in self.phases)), '']
        if self.t0 is None:
            return out + [f"  Length {self.minutes} min, mode: {('manual (space steps)' if self.manual else 'clock')}.", '', '  Press Enter to start. Sit comfortably; breathe through the nose.', self.msg and '  ' + self.msg]
        e, total = (self.elapsed(), self.minutes * 60)
        if self.manual:
            i, cyc, lvl, left = (self.step % len(self.phases), self.step // len(self.phases) + 1, self.phases[self.step % len(self.phases)][3], None)
        else:
            i, into, cyc, lvl = phase_at(self.phases, e)
            left = qnum.ceil(self.phases[i][1] - into)
        n = self.phases[i][0]
        out += [f'  {n.upper():<8}' + (f' {left} s' if left is not None else ''), '', '  [' + '#' * round(lvl * 30) + '.' * (30 - round(lvl * 30)) + ']', '', f'  cycle {cyc}    time {int(e) // 60:02d}:{int(e) % 60:02d} of {self.minutes:02d}:00']
        if e >= total:
            out += ['', '  Time is up. Press f to finish and log the session.']
        out += ['', '  The screen redraws when you press a key (no background timer).']
        return out

    def key(self, k):
        self.msg = ''
        if k == 'escape':
            return ('pop', None)
        if k == 'm':
            self.manual = not self.manual
        elif self.t0 is None:
            if k in ('+', '='):
                self.minutes = min(60, self.minutes + 1)
            elif k in ('-', '_'):
                self.minutes = max(1, self.minutes - 1)
            elif k == 'enter':
                self.t0, self.step = (self.clock(), 0)
        elif k == ' ':
            self.step += 1
        elif k == 'f':
            secs = int(self.elapsed())
            ok = add_session(self.host, time.strftime('%Y-%m-%d', time.localtime(qnum.whole(self.clock()))), self.name, secs)
            return ('pop', None) if ok else ('push', TextView('Not saved', ['Could not save: ' + (self.host.error or 'storage refused')]))

def make_meditation(host, entry, clock=qnum.now):

    def log_hand(v):
        n = n_of(v.strip(), 1, 600)
        if n is None:
            return ('push', TextView('Not saved', ['Enter minutes, 1 to 600.']))
        add_session(host, today(), 'by hand', int(n * 60))
    ents = [(n, push(Breath(host, n, clock))) for n in PATTERNS]
    ents += [('Session log and streak', lambda: ('push', TextView('Sessions', session_report(load_sessions(host), today())))), ('Log a session by hand', lambda: ('push', Prompt('Log session', 'Minutes meditated:', '', log_hand)))]
    return RootMenu('Meditation Timer', ents, ['  A text guide for breathing. No audio.', ''])
