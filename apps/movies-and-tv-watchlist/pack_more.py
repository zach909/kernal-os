from __future__ import annotations
import qnum
from qnum import qdiv as div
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

def watch_report(items):
    c = {}
    for r in items:
        c[K(r.get('status'))] = c.get(K(r.get('status')), 0) + 1
    done = [fr(r.get('rating')) for r in items if fr(r.get('rating')) > 0]
    return [', '.join((f'{k} {v}' for k, v in sorted(c.items()))) or 'nothing yet'] + ([f'Mean rating {div(sum(done, qnum.Q(0)), len(done))} of 10 over {len(done)}'] if done else [])

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
WATCH = _spec('watch', 'Movies and TV Watchlist', 'title', 'title*; kind: choice(movie|series|documentary)=movie; where; status: choice(to watch|watching|watched)=to watch; rating: number; notes: long', status='status', done=('watched',), list_cols=('title', 'kind', 'status', 'rating'), report=watch_report, report_label='Summary')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
