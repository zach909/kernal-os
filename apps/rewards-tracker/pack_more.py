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

def rewards_report(items):
    earned = sum((fr(r.get('points')) for r in items if r.get('kind') == 'earned'), qnum.Q(0))
    spent = sum((fr(r.get('points')) for r in items if r.get('kind') == 'redeemed'), qnum.Q(0))
    return [f'Earned {earned}   redeemed {spent}   balance {earned - spent}', '', 'Nothing here earns or redeems points on any service; it counts the ones you type in.']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
REWARDS = _spec('rewards', 'Rewards Tracker', 'entry', 'activity*; kind: choice(earned|redeemed)=earned; points: number; date: date', list_cols=('activity', 'kind', 'points', 'date'), report=rewards_report, report_label='Balance')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
