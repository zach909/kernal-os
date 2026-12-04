from __future__ import annotations
import qnum
import datetime as dt
import re
import time
from packkit import shared_items
from ui import ListNav, Menu, Prompt, Screen, Store, TextView, wrap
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

def fmt_hms(secs: qnum.Q) -> str:
    n = int(abs(secs))
    return ('-' if secs < 0 and n else '') + f'{n // 3600}:{n % 3600 // 60:02d}:{n % 60:02d}'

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
WORK, SHORT, LONG, EVERY, MAX_SESSION = (25 * 60, 5 * 60, 15 * 60, 4, 12 * 3600)

def pomo_plan(work=WORK, short=SHORT, long=LONG, every=EVERY) -> list:
    """One full cycle: work, short break, ... and a long break after the `every`-th work phase."""
    return [p for i in range(1, every + 1) for p in (('work', work), ('long break' if i == every else 'break', long if i == every else short))]

def pomo_at(elapsed: qnum.Q, **cfg) -> dict:
    """Where a session is `elapsed` seconds after it started: phase, seconds left in it, work phases finished,
    and seconds of focused (work-phase) time so far."""
    plan = pomo_plan(**cfg)
    cyc = sum((s for _p, s in plan))
    elapsed = max(qnum.Q(0, 1), min(qnum.Q(elapsed), MAX_SESSION))
    full, rest = divmod(elapsed, cyc)
    works = sum((1 for p, _s in plan if p == 'work'))
    wsecs = [s for p, s in plan if p == 'work'][0]
    done, focused = (int(full) * works, int(full) * works * wsecs)
    for p, s in plan:
        if rest < s:
            if p == 'work':
                focused += rest
            return {'phase': p, 'left': s - rest, 'pomodoros': done, 'focused': focused}
        rest -= s
        if p == 'work':
            done, focused = (done + 1, focused + s)
    return {'phase': plan[0][0], 'left': plan[0][1], 'pomodoros': done, 'focused': focused}

def sum_days(rows: dict, today: str, n: int) -> int:
    t = to_date(today)
    if not t:
        return 0
    return sum((int(rows.get((t - dt.timedelta(days=i)).isoformat(), 0)) for i in range(n)))

def per_task(log: list) -> dict:
    """Focused minutes per task title."""
    out: dict = {}
    for e in log:
        t, m = (e.get('task'), e.get('min', 0))
        if isinstance(t, str) and t and isinstance(m, int):
            out[t] = out.get(t, 0) + m
    return out

def day_sums(entries: list, key: str) -> dict:
    out: dict = {}
    for e in entries:
        if to_date(e.get('d')) and isinstance(e.get(key, 0), (int, qnum.Q)):
            out[e['d']] = out.get(e['d'], 0) + e.get(key, 0)
    return out

class Focus(_App):
    KEY = 'focus'

    def __init__(self, host, entry=None):
        super().__init__(host, {'log': [], 'dist': [], 'screen': {}, 'run': None, 'task': ''})
        self.title = 'Focus Manager'
        self.d['log'], self.d['dist'] = (lst(self.d, 'log', 1000), lst(self.d, 'dist', 1000))
        if not isinstance(self.d['run'], (int, qnum.Q)):
            self.d['run'] = None
        self.help = 's start/stop session  x log a distraction  m report screen time (self-reported)  k pick a task  t totals'

    def stop(self) -> str:
        now = self.now()
        info = pomo_at(now - self.d['run'])
        n = sum((1 for e in self.d['dist'] if e.get('at', 0) >= self.d['run']))
        self.d['log'].append({'d': day_of(now), 'min': int(info['focused'] // 60), 'pomo': info['pomodoros'], 'dist': n, 'task': clean(self.d.get('task', ''), 60)})
        del self.d['log'][:-1000]
        self.d['run'] = None
        self.save()
        return f"logged {int(info['focused'] // 60)} focused minute(s), {info['pomodoros']} pomodoro(s)"

    def totals(self) -> list:
        t = self.today()
        mins, pomo = (day_sums(self.d['log'], 'min'), day_sums(self.d['log'], 'pomo'))
        dist = {}
        for e in self.d['dist']:
            d = day_of(e.get('at', 0))
            dist[d] = dist.get(d, 0) + 1
        scr = {k: v for k, v in self.d['screen'].items() if isinstance(v, int)}
        return [f'Today:     focus {sum_days(mins, t, 1)} min, {sum_days(pomo, t, 1)} pomodoro(s), {sum_days(dist, t, 1)} distraction(s), screen time {sum_days(scr, t, 1)} min', f'7 days:    focus {sum_days(mins, t, 7)} min, {sum_days(pomo, t, 7)} pomodoro(s), {sum_days(dist, t, 7)} distraction(s), screen time {sum_days(scr, t, 7)} min', *[f'Task {n[:40]:<40} {m} min' for n, m in sorted(per_task(self.d['log']).items(), key=lambda x: -x[1])[:10]], '', 'Screen time is what you typed in: KOS apps cannot measure other apps or your device.']

    def render(self, w, h):
        out = ['']
        if self.d['run'] is None:
            out.append('  No session running. Press s to start (25 min work, 5 min break, 15 min break after 4 rounds).')
        else:
            i = pomo_at(self.now() - self.d['run'])
            out.append(f"  {i['phase'].upper()}  {fmt_hms(i['left'])} left   pomodoros done {i['pomodoros']}   focused {int(i['focused'] // 60)} min")
            out.append('  The phase is worked out from the start time whenever you look; nothing beeps.')
        out.insert(1, f"  Task: {self.d.get('task') or '(none picked, press k)'}")
        if not open_tasks(self.host):
            out.append('  ' + TASKS_GONE)
        out += ['', *('  ' + x for x in self.totals())]
        return (out + self.tail())[:h]

    def key(self, k):
        self.msg = ''
        if k == 's':
            if self.d['run'] is None:
                self.d['run'] = self.now()
                self.save()
            else:
                self.msg = self.stop()
        elif k == 'x':
            return ('push', Prompt('Distraction', 'What distracted you? (optional)', '', self.distract))
        elif k == 'm':
            return ('push', Prompt('Screen time', 'Minutes of screen time today (self-reported):', '', self.screen_time))
        elif k == 'k':
            ts = open_tasks(self.host)[:15]
            return ('push', Menu('Pick a task', [('(no task)', lambda: self.pick('')), *((n, lambda n=n: self.pick(n)) for n, _d in ts)]))
        elif k == 't':
            return ('push', TextView('Totals', self.totals()))
        elif k == 'escape':
            return ('quit',)

    def pick(self, name):
        self.d['task'] = name
        self.save()
        return ('pop', None)

    def distract(self, text):
        if len(self.d['dist']) >= 1000:
            del self.d['dist'][:100]
        self.d['dist'].append({'at': self.now(), 't': clean(text, 80)})
        self.save()

    def screen_time(self, text):
        t = text.strip()
        if not re.fullmatch('\\d{1,4}', t) or int(t) > 1440:
            self.msg = 'enter minutes, 0-1440'
            return
        self.d['screen'][self.today()] = int(t)
        for old in sorted(self.d['screen'])[:-60]:
            del self.d['screen'][old]
        self.save()
