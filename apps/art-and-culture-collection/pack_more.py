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

def art_report(items):
    by = {}
    for r in items:
        by[K(r.get('museum'))] = by.get(K(r.get('museum')), 0) + 1
    return ['Works by collection:'] + [f'  {k:<30} {v}' for k, v in sorted(by.items())]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
ART = _spec('art', 'Art and Culture Collection', 'work', 'title*; artist; year; museum; period; notes: long', list_cols=('title', 'artist', 'year', 'museum'), report=art_report, report_label='By collection')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
