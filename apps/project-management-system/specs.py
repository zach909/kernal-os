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

def portfolio(items):
    out = []
    for r in items:
        try:
            b, s = (qnum.Q(r.get('budget') or 0), qnum.Q(r.get('spent') or 0))
        except ValueError:
            continue
        flag = 'OVER BUDGET' if s > b > 0 else 'high risk' if r.get('risk') == 'high' else ''
        out.append(f"{r['name'][:24]:<24} {s:>10,.0f} / {b:>10,.0f}  {(qnum.qdiv(100 * s, b) if b else 0):>5.0f}%  {flag}")
    return out or ['no projects']
S = {'projects': R('projects', 'Projects', 'project', 'name*; owner; client; budget: money; spent: money; start: date; end: date; status: choice(proposed|active|on-hold|done)=proposed; risk: choice(low|medium|high)=low; remaining: money', calc=('remaining=budget - spent',), status='status', done=('done',), amount='budget', due='end', start='start', report=portfolio, report_label='Budget health', list_cols=('name', 'owner', 'budget', 'remaining', 'status'))}
