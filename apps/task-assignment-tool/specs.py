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

def workload(items):
    t = defaultdict(lambda: [0, qnum.Q(0, 1)])
    for r in items:
        if r.get('status') not in ('done', 'declined'):
            t[r.get('assignee', '?')][0] += 1
            try:
                t[r.get('assignee', '?')][1] += qnum.Q(r.get('workload_h') or 0)
            except ValueError:
                pass
    return [f'{a:<20} {n:>3} open task(s)  {h:>6.1f} h' for a, (n, h) in sorted(t.items(), key=lambda x: -x[1][1])] or ['nothing assigned']
S = {'assignments': R('assign', 'Assignments', 'task', 'task*; assignee*; assigned_by; priority: choice(low|medium|high)=medium; due: date; status: choice(assigned|accepted|in-progress|done|declined)=assigned; workload_h: number', status='status', done=('done', 'declined'), due='due', report=workload, report_label='Workload by person', list_cols=('task', 'assignee', 'priority', 'due', 'status'))}
