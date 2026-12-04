from __future__ import annotations
import qnum
import re
from records import Field, KINDS, Spec
_F = re.compile('^([a-z][a-z0-9_]*)\\s*:\\s*([a-z]+)(?:\\(([^)]*)\\))?(\\*)?(?:\\s*=\\s*(.*))?$')

def fields(s: str) -> list:
    out = []
    for part in [p.strip() for p in s.split(';') if p.strip()]:
        if ':' not in part:
            name, eq, dflt = part.partition('=')
            req = name.strip().endswith('*')
            part = f"{name.strip().rstrip('*')}: text{('*' if req else '')}" + (f'={dflt}' if eq else '')
        m = _F.match(part)
        assert m, part
        key, kind, ch, req, default = m.groups()
        assert kind in KINDS, (key, kind)
        out.append(Field(key, key.replace('_', ' ').title(), kind, tuple((c.strip() for c in (ch or '').split('|') if c.strip())), (default or '').strip(), bool(req)))
    return out

def R(id, title, item, f, **kw) -> Spec:
    kw['calc'] = tuple((tuple(c.split('=', 1)) if isinstance(c, str) else c for c in kw.get('calc', ())))
    kw['calc'] = tuple(((k.strip(), v.strip()) for k, v in kw['calc']))
    return Spec(id, title, item, fields(f), **kw)
S = {'edl': R('edl', 'Edit decision list', 'clip', 'clip*; source; track: choice(V1|V2|A1|A2)=V1; tc_in*; tc_out*; transition: choice(cut|dissolve)=cut; notes', report=lambda items: _lazy_extras_edl(items), report_label='EDL (CMX-style)', list_cols=('clip', 'track', 'tc_in', 'tc_out', 'transition'), scope='Plans an edit as a timeline and exports an EDL for a real editor. It does not decode or render video.')}

def _lazy_extras_edl(*a, **k):
    from extras import edl
    return edl(*a, **k)
