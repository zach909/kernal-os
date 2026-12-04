from __future__ import annotations
import qnum
import re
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

def isbn13_ok(s: str) -> bool:
    d = re.sub('[\\s-]', '', s or '')
    if len(d) == 13 and d.isdigit():
        return sum((int(c) * (1 if i % 2 == 0 else 3) for i, c in enumerate(d))) % 10 == 0
    if len(d) == 10 and re.fullmatch('\\d{9}[\\dXx]', d):
        return sum(((10 - i) * (10 if c in 'Xx' else int(c)) for i, c in enumerate(d))) % 11 == 0
    return False

def books_report(items):
    bad = [r for r in items if r.get('isbn') and (not isbn13_ok(r['isbn']))]
    out = [f'{len(items)} book(s) in the catalogue', '']
    by = {}
    for r in items:
        by[K(r.get('shelf') or 'unshelved')] = by.get(K(r.get('shelf') or 'unshelved'), 0) + 1
    out += ['By shelf:'] + [f'  {k:<18} {v}' for k, v in sorted(by.items())]
    out += ['', f'ISBNs that fail their check digit: {len(bad)}'] + [f"  {r.get('title', '?')}: {r.get('isbn')}" for r in bad[:20]]
    return out

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
BOOKS = _spec('bookcat', 'Book Catalogue', 'book', 'title*; author; isbn; shelf; read: choice(unread|reading|read)=unread', status='read', done=('read',), list_cols=('title', 'author', 'shelf', 'read'), report=books_report, report_label='ISBN check')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
