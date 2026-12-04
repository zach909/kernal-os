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

def rnd(x: qnum.Q) -> int:
    """Round half up to a whole number (exact)."""
    return (x * 2 + 1) // 2 if x >= 0 else -((-x * 2 + 1) // 2)

def money(x: qnum.Q) -> str:
    c = rnd(x * 100)
    sign = '-' if c < 0 else ''
    c = abs(c)
    return f'{sign}{c // 100:,}.{c % 100:02d}'

def _sum_by(items, key, val):
    t = {}
    for r in items:
        k = clean(str(r.get(key) or '?'), 40) or '?'
        t[k] = t.get(k, qnum.Q(0)) + fr(r.get(val))
    return t

def trip_report(items):
    t = _sum_by(items, 'trip', 'cost')
    out = ['Cost by trip (booked and planned):', ''] + [f'  {k:<26} {money(v):>12}' for k, v in sorted(t.items())]
    k = _sum_by(items, 'kind', 'cost')
    out += ['', 'By kind:'] + [f'  {a:<26} {money(b):>12}' for a, b in sorted(k.items())]
    return out + ['', f'Total {money(sum(t.values(), qnum.Q(0)))}', 'Prices are what you typed; nothing is looked up or booked.']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
TRIPS = _spec('trips', 'Trip Planner', 'booking', 'trip*; kind: choice(flight|stay|activity|transport|food|other)=activity; date: date; place; cost: money; status: choice(idea|booked|done)=idea; notes: long', status='status', done=('done',), amount='cost', group='trip', list_cols=('trip', 'kind', 'date', 'cost', 'status'), report=trip_report, report_label='Cost by trip')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make
NOTE_OFFLINE = 'Single-user and offline: it keeps what you type in your own vault and calculates from it.'

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
