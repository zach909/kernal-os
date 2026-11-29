from __future__ import annotations
import qnum
import re
from collections import defaultdict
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

def utilization(items):
    t = defaultdict(qnum.Q)
    for r in items:
        try:
            t[r.get('person'), r.get('week')] += qnum.Q(r.get('hours') or 0)
        except ValueError:
            pass
    return [f'{p:<18} week of {w}  {h:>5.1f} h  ' + ('OVER-ALLOCATED (>40h)' if h > 40 else 'under 50%' if h < 20 else 'ok') for (p, w), h in sorted(t.items(), key=lambda x: (str(x[0][0]), str(x[0][1])))] or ['no allocations']
S = {'resources': R('alloc', 'Allocations', 'allocation', 'person*; project*; week: date; hours: number; role', amount='hours', group='person', report=utilization, report_label='Utilisation (40 h week)', list_cols=('person', 'project', 'week', 'hours'))}
