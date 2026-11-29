from __future__ import annotations
import qnum
from qnum import qdiv as div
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

def pct(a, b) -> str:
    """a/b as a whole percent plus the exact per-1000 figure; '-' when b is zero."""
    a, b = (fr(a), fr(b))
    return '-' if b == 0 else f'{rnd(div(a * 100, b))}% ({rnd(div(a * 1000, b))} per 1000)'

def _sum_by(items, key, val):
    t = {}
    for r in items:
        k = clean(str(r.get(key) or '?'), 40) or '?'
        t[k] = t.get(k, qnum.Q(0)) + fr(r.get(val))
    return t

def ads_app_report(items):
    req, imp, rev = (sum((fr(r.get(k)) for r in items), qnum.Q(0)) for k in ('requests', 'impressions', 'revenue'))
    out = [f'Requests {req}   shown {imp}   revenue {money(rev)}', f'Fill rate {pct(imp, req)}', f"Revenue per 1000 shown (eCPM) {(money(div(rev * 1000, imp)) if imp else '-')}", '']
    return out + ['By app:'] + [f'  {k:<28} {money(v):>12}' for k, v in sorted(_sum_by(items, 'app', 'revenue').items(), key=lambda x: -x[1])]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
ADAPP = _spec('adapp', 'App Ad Revenue', 'day', 'date: date; app*; requests: number; impressions: number; revenue: money', amount='revenue', group='app', list_cols=('date', 'app', 'requests', 'impressions', 'revenue'), report=ads_app_report, report_label='Earnings')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
