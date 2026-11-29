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
S = {'tasks': R('tasks', 'Tasks', 'task', 'title*; project; assignee; priority: choice(low|medium|high|urgent)=medium; status: choice(todo|doing|blocked|done)=todo; due: date; est_hours: number; notes: long', status='status', done=('done',), due='due', list_cols=('title', 'assignee', 'priority', 'status', 'due')), 'courses': R('courses', 'Courses', 'course', 'title*; code; instructor; level: choice(intro|intermediate|advanced)=intro; hours: number; start: date; status: choice(draft|open|running|done)=draft; description: long', status='status', done=('done',), list_cols=('title', 'code', 'instructor', 'status')), 'learners': R('learners', 'Learners', 'learner', 'name*; email: email; course; progress: percent; status: choice(enrolled|active|completed|dropped)=enrolled; enrolled_on: date', status='status', done=('completed', 'dropped'), list_cols=('name', 'course', 'progress', 'status'))}
