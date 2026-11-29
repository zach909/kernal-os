from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R

def font_report(items):
    return [f"{len(items)} font(s); without a licence noted: {sum((not r.get('licence') for r in items))}"] + [f"  {r.get('font')}: no licence recorded" for r in items if not r.get('licence')][:15]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
FONTS = _spec('fonts', 'Font Catalogue', 'font', 'font*; family; style: choice(serif|sans|mono|script|display)=sans; licence; used_for', list_cols=('font', 'family', 'style', 'licence'), report=font_report, report_label='Licence check')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
