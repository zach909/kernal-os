from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R

def completeness(items):
    out = []
    for r in items:
        miss = [k for k in ('phone', 'hours', 'address') if not r.get(k)]
        if miss:
            out.append(f"  {r.get('name', '?')}: missing {', '.join(miss)}")
    return [f'{len(items)} listing(s); {len(out)} incomplete'] + out

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
LISTINGS = _spec('listings', 'Business Listings', 'listing', 'name*; category; address; phone: phone; hours; website: url; status: choice(draft|verified)=draft', status='status', done=('verified',), report=completeness, report_label='Completeness')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
