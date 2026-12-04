from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R
BIG = 10 ** 12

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

def hm(x) -> str:
    """Whole minutes as 1h05 (anything odd counts as 0)."""
    m = max(0, int(fr(x)))
    return f'{m // 60}h{m % 60:02d}'

def flight_report(items):
    ok = [r for r in items if fr(r.get('price'), None) is not None and r.get('price', '') != '']
    out = [f'{len(items)} itinerary(ies) saved; {len(ok)} with a price', '']
    if ok:
        c = min(ok, key=lambda r: fr(r['price']))
        out.append(f"Cheapest: {c.get('route', '?')} {c.get('date', '')} {money(fr(c['price']))}")
        s = min(ok, key=lambda r: (fr(r.get('minutes'), BIG), fr(r['price'])))
        out.append(f"Shortest: {s.get('route', '?')} {hm(s.get('minutes'))}")
        d = [r for r in ok if fr(r.get('stops')) == 0]
        out.append(f'Non-stop options: {len(d)}')
    return out + ['', 'Fares are typed in by you; this app does not search airlines.']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
FLIGHTS = _spec('flights', 'Flight Planner', 'itinerary', 'route*; date: date; airline; price: money; minutes: number; stops: number=0; notes: long', list_cols=('route', 'date', 'price', 'stops'), amount='price', report=flight_report, report_label='Compare')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
