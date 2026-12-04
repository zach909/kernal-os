from __future__ import annotations
import qnum
import re
import time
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

def today() -> str:
    return time.strftime('%Y-%m-%d')

def sla(items):
    od = [r for r in items if r.get('sla_due') and r['sla_due'] < today() and (r.get('step') not in ('approved', 'rejected'))]
    return [f"OVERDUE {r['process']} (requester {r.get('requester', '?')}, due {r['sla_due']}, at {r.get('step')})" for r in od] or ['nothing past its SLA']
S = {'processes': R('processes', 'Approvals', 'request', 'process*; step: choice(submitted|manager-review|finance-review|approved|rejected)=submitted; requester; amount: money; submitted: date; sla_due: date; notes: long', status='step', done=('approved', 'rejected'), amount='amount', due='sla_due', report=sla, report_label='SLA breaches', list_cols=('process', 'requester', 'amount', 'step', 'sla_due'))}
