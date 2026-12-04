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

def experiment_report(items):
    rated = [r for r in items if fr(r.get('rating')) > 0]
    best = max(rated, key=lambda r: fr(r.get('rating')), default=None)
    return [f'{len(items)} run(s) logged; {len(rated)} rated'] + ([f"Best: {best.get('model')} / {best.get('title')} rated {fr(best.get('rating'))} of 10"] if best else []) + ['', 'This logs runs you did elsewhere; it runs no model.']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
EXPERIMENTS = _spec('aiexp', 'AI Experiment Log', 'run', 'title*; model; params; rating: number; result: long', list_cols=('title', 'model', 'rating'), report=experiment_report, report_label='Best run')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
