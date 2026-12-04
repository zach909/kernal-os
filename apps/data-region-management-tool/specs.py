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

def region_violations(items):
    return [f"{r['dataset']}: stored in {r.get('stored_region')} but allowed only in {r.get('allowed_regions')}" for r in items if r.get('compliant') == 'VIOLATION'] or ['no residency violations']
S = {'regions': R('regions', 'Data residency', 'dataset', 'dataset*; owner; stored_region: choice(us|eu|uk|apac|other)=us; allowed_regions*; compliant', calc=('compliant=IF(CONTAINS(allowed_regions,stored_region),"yes","VIOLATION")',), group='stored_region', report=region_violations, report_label='Residency violations', list_cols=('dataset', 'stored_region', 'allowed_regions', 'compliant'))}
