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

def compare_report(items):
    by = {}
    for r in items:
        by.setdefault(clean(str(r.get('product') or '?'), 40), []).append(r)
    out = []
    for p, rs in sorted(by.items()):
        priced = [r for r in rs if r.get('price') not in (None, '')]
        if not priced:
            continue
        c = min(priced, key=lambda r: fr(r['price']))
        out.append(f"{p:<28} best {money(fr(c['price'])):>10} at {c.get('store', '?')}   ({len(priced)} offer(s))")
    return out or ['add two or more offers for the same product to compare them']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
COMPARE = _spec('compare', 'Product Comparison', 'offer', 'product*; store; price: money; rating: number; link: url; notes: long', list_cols=('product', 'store', 'price', 'rating'), group='product', report=compare_report, report_label='Best price')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
