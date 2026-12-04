from __future__ import annotations
import qnum
from packkit import app
from records import Data, RecordList
from specs import R
MAX_TEXT = 200
BIG = 10 ** 12

def clean(s, n: int=MAX_TEXT) -> str:
    """Printable text only (control characters dropped), bounded."""
    return ''.join((c for c in s if c.isprintable()))[:n].strip() if isinstance(s, str) else ''

def fr(v, default=qnum.Q(0)) -> qnum.Q:
    """A stored number as an exact Fraction; anything odd (empty, text, NaN, huge) is `default`."""
    try:
        x = qnum.Q(str(v).strip().replace(',', ''))
    except (ValueError, ZeroDivisionError, TypeError):
        return default
    return x if abs(x) <= BIG else default

def K(v, n: int=40) -> str:
    """A record value as a short printable group key."""
    return clean(str(v), n) or '?' if v not in (None, '') else '?'

def channel_report(items):
    c = {}
    for r in items:
        c[K(r.get('status') or 'idea')] = c.get(K(r.get('status') or 'idea'), 0) + 1
    out = ['By stage: ' + ', '.join((f'{k} {v}' for k, v in sorted(c.items()))), '']
    pub = [r for r in items if r.get('status') == 'published']
    return out + ['Most viewed:'] + [f"  {clean(str(r.get('title', '?')), 40):<40} {fr(r.get('views'))} views" for r in sorted(pub, key=lambda r: -fr(r.get('views')))[:5]]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
CHANNEL = _spec('channel', 'Video Channel Manager', 'video', 'title*; status: choice(idea|filmed|edited|published)=idea; date: date; views: number; notes: long', status='status', done=('published',), list_cols=('title', 'status', 'date', 'views'), report=channel_report, report_label='Pipeline')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
