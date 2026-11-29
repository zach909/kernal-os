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

def tag_report(items):
    seen, out = ({}, [])
    for r in items:
        seen.setdefault((K(r.get('site')), K(r.get('trigger')), K(r.get('vendor'))), []).append(K(r.get('name')))
    dup = {k: v for k, v in seen.items() if len(v) > 1}
    out.append(f"{len(items)} tag(s); paused {sum((r.get('status') == 'paused' for r in items))}; duplicates {len(dup)}")
    return out + [f"  duplicate: {', '.join(map(str, v))} (same site, trigger and vendor)" for v in dup.values()]

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
TAGS = _spec('tags', 'Tag Manager', 'tag', 'name*; site; trigger; vendor; status: choice(active|paused|retired)=active; notes: long', status='status', done=('retired',), list_cols=('name', 'site', 'trigger', 'status'), report=tag_report, report_label='Duplicates')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
