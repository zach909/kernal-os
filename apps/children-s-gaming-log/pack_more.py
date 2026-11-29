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

def gaming_report(items):
    t = _sum_by(items, 'child', 'minutes')
    return [f'{len(items)} session(s)', ''] + [f'  {k:<20} {hm(v)}' for k, v in sorted(t.items())] + ['', 'Typed in by hand: no console or game reports to this app.']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
GAMING = _spec('kidgaming', "Children's Gaming Log", 'session', 'child*; game; date: date; minutes: number', list_cols=('child', 'game', 'date', 'minutes'), amount='minutes', group='child', report=gaming_report, report_label='Time per child')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
