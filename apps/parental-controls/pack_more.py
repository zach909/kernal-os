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

def policy_report(items):
    by = {}
    for r in items:
        by.setdefault(K(r.get('child')), []).append(r)
    out = ['Rules written down per child (nothing here is enforced on a device):', '']
    for k, rs in sorted(by.items()):
        on = [r for r in rs if r.get('status') == 'on']
        out.append(f'{k}: {len(on)} active of {len(rs)}')
        out += [f"    {r.get('kind')}: {r.get('value')}" for r in on]
    return out

def _spec(id, title, item, f, **kw):
    kw.setdefault('report_label', 'Report')
    return R(id, title, item, f, **kw)
PARENTAL = _spec('parental', 'Parental Controls', 'rule', 'child*; device; kind: choice(time limit|blocked app|bedtime|content filter|other)=time limit; value; status: choice(on|off)=on', list_cols=('child', 'kind', 'value', 'status'), group='child', report=policy_report, report_label='Rules per child')

def _reg(spec):

    def make(host, e):
        r = RecordList(Data(host, spec))
        r.title = e.title
        return r
    return make

def _r(title, spec, scope, note, **kw):
    return app(title, _reg(spec), scope, note, **kw)
