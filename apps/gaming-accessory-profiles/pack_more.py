from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R

def accessory_report(items):
    return [f"{len(items)} profile(s) for {len({r.get('accessory') for r in items})} accessory(ies)", '', 'A profile is a note of the bindings you want. No device is configured.']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
ACCESS = _spec('accessories', 'Gaming Accessory Profiles', 'profile', 'accessory*; game; profile; bindings: long', list_cols=('accessory', 'game', 'profile'), report=accessory_report, report_label='Summary')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
