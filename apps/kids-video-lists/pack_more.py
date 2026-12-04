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

def kids_report(items):
    ok = [r for r in items if r.get('approved') == 'yes']
    return [f'{len(ok)} approved of {len(items)} video(s)', ''] + [f"  age {r.get('min_age', '?'):>2}+  {r.get('title')}" for r in sorted(ok, key=lambda r: int(fr(r.get('min_age'))))[:30]]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
KIDS = _spec('kidsvideo', 'Kids Video Lists', 'video', 'title*; channel; min_age: number=0; approved: choice(yes|no)=no; notes: long', list_cols=('title', 'channel', 'min_age', 'approved'), report=kids_report, report_label='Approved list')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
