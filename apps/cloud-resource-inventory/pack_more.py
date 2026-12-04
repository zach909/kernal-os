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

def cloud_report(items):
    live = [r for r in items if r.get('status') != 'deleted']
    t = _sum_by(live, 'kind', 'monthly_cost')
    return [f'{len(live)} resource(s) not deleted; monthly cost {money(sum(t.values(), qnum.Q(0)))}', ''] + [f'  {k:<20} {money(v):>12}' for k, v in sorted(t.items(), key=lambda x: -x[1])] + ['', 'Costs are your own figures; no cloud account is read.']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
CLOUD = _spec('cloudres', 'Cloud Resource Inventory', 'resource', 'name*; kind: choice(compute|storage|database|network|other)=compute; region; monthly_cost: money; status: choice(running|stopped|deleted)=running', status='status', done=('deleted',), amount='monthly_cost', group='kind', list_cols=('name', 'kind', 'region', 'monthly_cost', 'status'), report=cloud_report, report_label='Monthly cost')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
