from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R
MAX_TEXT = 200
BIG = 10 ** 12

def clean(s, n: int=MAX_TEXT) -> str:
    """Printable text only (control characters dropped), bounded."""
    return ''.join((c for c in s if c.isprintable()))[:n].strip() if isinstance(s, str) else ''

def fr(v, default=qnum.Q(0)) -> qnum.Q:
    """A stored number as an exact Fraction; anything odd (empty, text, NaN, huge) is `default`."""
    try:
        x = qnum.Q(str(v).strip().replace(',', ''))
    except (ValueError, ZeroDivisionError, TypeError):
        return default
    return x if abs(x) <= BIG else default

def hm(x) -> str:
    """Whole minutes as 1h05 (anything odd counts as 0)."""
    m = max(0, int(fr(x)))
    return f'{m // 60}h{m % 60:02d}'

def _sum_by(items, key, val):
    t = {}
    for r in items:
        k = clean(str(r.get(key) or '?'), 40) or '?'
        t[k] = t.get(k, qnum.Q(0)) + fr(r.get(val))
    return t

def screen_time_report(items):
    days = _sum_by(items, 'date', 'minutes')
    goal = 120
    out = [f'{len(items)} entr(ies). Daily goal {goal} minutes (change nothing here: it is a fixed reading line).', '']
    for d, m in sorted(days.items())[-14:]:
        out.append(f'  {d:<12} {hm(m)}  ' + ('OVER' if m > goal else 'ok'))
    return out + ['', 'By app/device:'] + [f'  {k:<24} {v} min' for k, v in sorted(_sum_by(items, 'app', 'minutes').items(), key=lambda x: -x[1])[:10]]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
SCREENTIME = _spec('screentime', 'Screen Time Log', 'entry', 'date: date; app*; minutes: number', list_cols=('date', 'app', 'minutes'), amount='minutes', group='app', report=screen_time_report, report_label='Daily totals')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
