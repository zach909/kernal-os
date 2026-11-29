from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R
MAX_TEXT = 200

def clean(s, n: int=MAX_TEXT) -> str:
    """Printable text only (control characters dropped), bounded."""
    return ''.join((c for c in s if c.isprintable()))[:n].strip() if isinstance(s, str) else ''

def K(v, n: int=40) -> str:
    """A record value as a short printable group key."""
    return clean(str(v), n) or '?' if v not in (None, '') else '?'

def guide_report(items):
    out = []
    by = {}
    for r in items:
        by.setdefault((K(r.get('channel')), K(r.get('date'))), []).append(r)
    for (ch, d), rs in sorted(by.items(), key=lambda x: str(x[0])):
        for i, a in enumerate(rs):
            for b in rs[i + 1:]:
                if K(a.get('start') or '') < K(b.get('end') or '99:99') and K(b.get('start') or '') < K(a.get('end') or '99:99'):
                    out.append(f"OVERLAP {ch} {d}: {a.get('program')} and {b.get('program')}")
    return out or ['no overlapping programmes']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
GUIDE = _spec('tvguide', 'Live TV Guide', 'programme', 'program*; channel; date: date; start; end; record: choice(yes|no)=no', list_cols=('program', 'channel', 'date', 'start'), report=guide_report, report_label='Overlaps')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
