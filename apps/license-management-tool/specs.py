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

def license_risk(items):
    out = []
    for r in items:
        try:
            used, seats = (qnum.Q(r.get('used') or 0), qnum.Q(r.get('seats') or 0))
        except ValueError:
            continue
        if used > seats:
            out.append(f"{r['product']}: OVER-USED {used:g}/{seats:g} seats (compliance exposure)")
        elif seats and qnum.qdiv(used, seats) < qnum.Q(1, 2):
            out.append(f"{r['product']}: only {qnum.qdiv(100 * used, seats):.0f}% used - consider reducing seats")
    return out or ['no licence problems']
S = {'licenses': R('licenses', 'Licences', 'licence', 'product*; vendor; seats: number*; used: number; expires: date; cost: money; free: number; utilization_pct: number', calc=('free=seats-used', 'utilization_pct=IF(seats>0,ROUND(used/seats*100,0),0)'), amount='cost', due='expires', report=license_risk, report_label='Licence risk', list_cols=('product', 'seats', 'used', 'utilization_pct', 'expires'))}
