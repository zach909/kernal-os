from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R

def lost_report(items):
    lost = [r for r in items if r.get('status') == 'lost']
    return [f'{len(lost)} item(s) still lost of {len(items)}'] + [f"  {r.get('item')}: last seen {r.get('last_seen') or '?'} on {r.get('date') or '?'}" for r in lost]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
LOST = _spec('lost', 'Lost and Found Registry', 'item', 'item*; last_seen; date: date; status: choice(lost|found)=lost; notes: long', status='status', done=('found',), report=lost_report, report_label='Still lost')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
