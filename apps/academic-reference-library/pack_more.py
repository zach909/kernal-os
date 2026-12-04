from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R
MAX_TEXT = 200

def clean(s, n: int=MAX_TEXT) -> str:
    """Printable text only (control characters dropped), bounded."""
    return ''.join((c for c in s if c.isprintable()))[:n].strip() if isinstance(s, str) else ''

def cite(r) -> str:
    """One reference in a plain author-year style. Missing parts are left out, never invented."""
    a, y, t, v = (clean(str(r.get(k, '')), 160) for k in ('authors', 'year', 'title', 'venue'))
    return ' '.join((p for p in (a if a.endswith('.') else f'{a}.' if a else '', f'({y}).' if y else '(n.d.).', f'{t}.' if t else '', f'{v}.' if v else '') if p))

def bibliography(items):
    rows = sorted((cite(r) for r in items), key=str.lower)
    return [f'{len(rows)} reference(s), sorted by author:', ''] + (rows or ['(none yet)'])

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
SCHOLAR = _spec('scholar', 'Academic Reference Library', 'reference', 'title*; authors; year; venue; tags: tags; abstract: long', list_cols=('title', 'authors', 'year'), report=bibliography, report_label='Bibliography')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
