from __future__ import annotations
import qnum
import datetime as dt
from packkit import shared_items
from records import Data, RecordForm, RecordList
from specs import R
from ui import Menu, Prompt, Screen, Store, TextView, bar, table, today, wrap
CAP = 2000
TEXT, LONG = (200, 2000)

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

def fmt(n) -> str:
    return str(int(n)) if n == int(n) else f'{n:.2f}'.rstrip('0').rstrip('.')

def week_start(d: dt.date) -> dt.date:
    return d - dt.timedelta(days=d.weekday())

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

class Vault(Data):
    """Data with bounds: printable text only, length caps, numbers clamped, a record cap."""

    def __init__(self, host, spec, key):
        super().__init__(host, spec, key)
        if not isinstance(self.d, dict) or not isinstance(self.d.get('items'), list) or (not isinstance(self.d.get('next'), int)):
            self.d = {'next': 1, 'items': []}
        self.d['items'] = [r for r in self.d['items'] if isinstance(r, dict) and isinstance(r.get('_id'), int)][:CAP]

    def extra(self, rec: dict) -> None:
        pass

    def derive(self, rec: dict) -> dict:
        for f in self.spec.fields:
            v = ''.join((c for c in str(rec.get(f.key, '')) if c.isprintable()))
            v = v[:LONG if f.kind == 'long' else TEXT]
            if f.kind == 'number' and v:
                n = n_of(v, 0, qnum.Q(1000000, 1))
                v = fmt(n) if n is not None else ''
            if f.key == 'date' and (not v):
                v = today()
            rec[f.key] = v
        self.extra(rec)
        return rec

    def add(self, rec):
        if len(self.items) >= CAP:
            self.error = f'limit of {CAP} records reached'
            return rec
        return super().add(rec)

class SubList(RecordList):
    """RecordList that goes back (not quits) on Esc, so it can sit under a menu."""

    def key(self, k):
        if k == 'escape' and (not (self.query or self.filt)):
            return ('pop', None)
        return super().key(k)

class RootMenu(Menu):

    def key(self, k):
        if k == 'escape':
            return ('quit',)
        return super().key(k)

def items_of(host, key):
    d = Store(host).load(key) or {}
    it = d.get('items') if isinstance(d, dict) else None
    return [r for r in it if isinstance(r, dict)] if isinstance(it, list) else []

def bmi(weight, wunit, height, hunit):
    """-> BMI rounded to 0.1, or None. Units: kg|lb and cm|in|m."""
    w, h = (n_of(weight, 0, qnum.Q(100000, 1)), n_of(height, 0, qnum.Q(100000, 1)))
    if not w or not h:
        return None
    w *= qnum.Q(45359237, 100000000) if (wunit or 'kg').strip().lower() in ('lb', 'lbs') else 1
    hu = (hunit or 'cm').strip().lower()
    h *= {'in': qnum.Q(127, 5000), 'inch': qnum.Q(127, 5000), 'm': qnum.Q(1, 1)}.get(hu, qnum.Q(1, 100))
    if not (1 <= w <= 700 and qnum.Q(3, 10) <= h <= qnum.Q(13, 5)):
        return None
    return round(qnum.qdiv(w, h * h), 1)

def bmi_category(b) -> str:
    return 'underweight' if b < qnum.Q(37, 2) else 'normal' if b < 25 else 'overweight' if b < 30 else 'obese'

def latest(items, kind):
    rows = [r for r in items if r.get('kind') == kind and d_of(r.get('date'))]
    return max(rows, key=lambda r: (r['date'], r.get('_id', 0))) if rows else None

def sleep_hours(bed, wake):
    """'23:30','07:00' -> 7.5 (wraps past midnight). None if unreadable or zero."""

    def hm(s):
        p = str(s).strip().split(':')
        if len(p) != 2 or not all((x.isdigit() and len(x) <= 2 for x in p)):
            return None
        h, m = (int(p[0]), int(p[1]))
        return h * 60 + m if h < 24 and m < 60 else None
    a, b = (hm(bed), hm(wake))
    if a is None or b is None or a == b:
        return None
    return round(qnum.qdiv((b - a) % 1440, 60), 2)

def _in(rows, start, end):
    return [r for r in rows if (d := d_of(r.get('date'))) is not None and start <= d <= end]

def _sum(rows, k):
    return sum((n_of(r.get(k), 0, qnum.Q(1000000, 1)) or 0 for r in rows))

def weekly_totals(acts, today_s, weeks=4) -> list:
    """[(monday, sessions, minutes, km, kcal)] newest first; weeks start Monday."""
    t = d_of(today_s)
    if t is None:
        return []
    out = []
    for i in range(weeks):
        m = week_start(t) - dt.timedelta(days=7 * i)
        rows = _in(acts, m, m + dt.timedelta(days=6))
        out.append((m.isoformat(), len(rows), fmt(_sum(rows, 'minutes')), fmt(round(_sum(rows, 'distance_km'), 2)), fmt(_sum(rows, 'calories'))))
    return out

def sleep_average(sleeps, today_s, days=7):
    """Average hours/night over the last `days` days, or None."""
    t = d_of(today_s)
    if t is None:
        return None
    hs = [h for r in _in(sleeps, t - dt.timedelta(days=days - 1), t) if (h := n_of(r.get('hours'), qnum.Q(1, 100), 24)) is not None]
    return round(qnum.qdiv(sum(hs), len(hs)), 2) if hs else None

def goal_progress(g, acts, sleeps, today_s):
    """-> (value, target, percent) for this day/week (week starts Monday)."""
    t = d_of(today_s)
    start = t if g.get('period') == 'day' else week_start(t)
    A, Z = (_in(acts, start, t), _in(sleeps, start, t))
    m = g.get('metric')
    if m == 'active_minutes':
        v = _sum(A, 'minutes')
    elif m == 'distance_km':
        v = _sum(A, 'distance_km')
    elif m == 'calories':
        v = _sum(A, 'calories')
    elif m == 'sessions':
        v = len(A)
    elif m == 'sleep_hours':
        hs = [n_of(r.get('hours'), qnum.Q(1, 100), 24) for r in Z]
        hs = [h for h in hs if h is not None]
        v = qnum.qdiv(sum(hs), len(hs)) if hs else 0
    else:
        v = 0
    tg = n_of(g.get('target'), 0, qnum.Q(1000000, 1)) or 0
    return (round(v, 2), tg, round(qnum.qdiv(100 * v, tg)) if tg > 0 else 0)

def health_context(health) -> list:
    """Latest weight, heart rate and BMI from the shared 'health' space (read-only context)."""
    w, hr, h = (latest(health, 'weight'), latest(health, 'heart rate'), latest(health, 'height'))
    if not (w or hr):
        return ['Health Records context: none available (nothing recorded there, or this app has not been granted', '  read access: kos grant APP space:health --level read). Everything else works without it.']
    out = ['From Health Records (read only):']
    if w:
        out.append(f"  latest weight {w.get('value')} {w.get('unit', '')} ({w['date']})")
    if hr:
        out.append(f"  latest heart rate {hr.get('value')} {hr.get('unit', '')} ({hr['date']})")
    b = bmi(w.get('value'), w.get('unit'), h.get('value'), h.get('unit')) if w and h else None
    if b:
        out.append(f'  BMI {b} ({bmi_category(b)})')
    return out

def fitness_report(acts, sleeps, goals, today_s, health=()) -> list:
    if d_of(today_s) is None:
        return ['bad date']
    out = ['Weekly totals (weeks start Monday)', '']
    out += table([list(w) for w in weekly_totals(acts, today_s)], ['Week of', 'Sessions', 'Minutes', 'km', 'kcal'])
    avg = sleep_average(sleeps, today_s)
    out += ['', f"Activity streak: {streak([r.get('date') for r in acts], today_s)} day(s)", 'Sleep, 7-day average: ' + (f'{avg} h/night' if avg is not None else 'no data'), '', 'Goals (this day/week)']
    for g in goals[:50]:
        v, tg, pct = goal_progress(g, acts, sleeps, today_s)
        out.append(f"  {str(g.get('goal', ''))[:22]:<22} {fmt(v)}/{fmt(tg)} {str(g.get('metric', ''))}  {pct}%  {bar(min(pct, 100), 100, 16)}")
    if not goals:
        out.append('  none set')
    return out + ['', *health_context(list(health)), '', 'Entered by hand. Connected health devices and trackers are not supported.']

class Sleeps(Vault):

    def extra(self, rec):
        h = sleep_hours(rec.get('bed'), rec.get('wake'))
        rec['hours'] = fmt(h) if h is not None else ''
S_ACT = R('activity', 'Activity log', 'activity', 'date: date; type: choice(walk|run|cycle|swim|strength|yoga|other)=walk; minutes: number*; distance_km: number; calories: number; note', list_cols=('date', 'type', 'minutes', 'distance_km', 'calories'))
S_SLEEP = R('sleep', 'Sleep log', 'night', 'date: date; bed*; wake*; hours; note', list_cols=('date', 'bed', 'wake', 'hours'))
S_GOAL = R('goals', 'Goals', 'goal', 'goal*; metric: choice(active_minutes|distance_km|sessions|calories|sleep_hours)=active_minutes; period: choice(week|day)=week; target: number*', list_cols=('goal', 'metric', 'period', 'target'))

def make_fitness(host, entry):

    def summary():
        return ('push', TextView('Fitness summary', fitness_report(items_of(host, 'acts'), items_of(host, 'sleep'), items_of(host, 'goals'), today(), shared_items(host, 'health'))))

    def lst(spec, key, cls=Vault):
        return lambda: ('push', SubList(cls(host, spec, key)))
    ents = [('Weekly summary, goals and streak', summary), ('Activity log', lst(S_ACT, 'acts')), ('Sleep log', lst(S_SLEEP, 'sleep', Sleeps)), ('Goals', lst(S_GOAL, 'goals'))]
    return RootMenu('Fitness Tracker', ents, ['  Manual entry. Connected health devices are not supported.', ''])
