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

def release_report(items):
    t = {}
    for r in items:
        t.setdefault(K(r.get('app')), []).append(r)
    return [f"{a}: latest {max(rs, key=lambda r: K(r.get('date') or '')).get('version', '?')} on {max(rs, key=lambda r: K(r.get('date') or '')).get('track', '?')}  ({len(rs)} release(s))" for a, rs in sorted(t.items())] or ['no releases yet']

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
RELEASES = _spec('releases', 'App Release Tracker', 'release', 'app*; version*; track: choice(internal|beta|production)=internal; status: choice(draft|in review|live)=draft; date: date; notes: long', status='status', done=('live',), list_cols=('app', 'version', 'track', 'status'), report=release_report, report_label='Latest per app')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
