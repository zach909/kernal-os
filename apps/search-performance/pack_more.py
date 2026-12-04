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

def pct(a, b) -> str:
    """a/b as a whole percent plus the exact per-1000 figure; '-' when b is zero."""
    a, b = (fr(a), fr(b))
    return '-' if b == 0 else f'{rnd(div(a * 100, b))}% ({rnd(div(a * 1000, b))} per 1000)'

def search_perf_report(items):
    imp, clk = (sum((fr(r.get(k)) for r in items), qnum.Q(0)) for k in ('impressions', 'clicks'))
    out = [f'{len(items)} row(s)   impressions {imp}   clicks {clk}   CTR {pct(clk, imp)}', '', 'Top queries by clicks:']
    for r in sorted(items, key=lambda r: -fr(r.get('clicks')))[:10]:
        out.append(f"  {clean(str(r.get('query', '?')), 40):<40} {fr(r.get('clicks')):>6} clicks  CTR {pct(r.get('clicks'), r.get('impressions'))}")
    near = [r for r in items if 10 < fr(r.get('position')) <= 20]
    return out + ['', f'Close to page one (average position 11-20): {len(near)}'] + [f"  {r.get('query')}" for r in near[:10]]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
SEARCHPERF = _spec('searchperf', 'Search Performance', 'row', 'query*; page; impressions: number; clicks: number; position: number', list_cols=('query', 'impressions', 'clicks', 'position'), report=search_perf_report, report_label='Top queries')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
