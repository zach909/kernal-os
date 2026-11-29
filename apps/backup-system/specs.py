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

def backup_health(items):
    out = []
    for r in items:
        why = []
        if r.get('last_result') in ('failed', 'never'):
            why.append(f"last result: {r.get('last_result')}")
        if r.get('verified') != 'yes':
            why.append('restore never verified')
        if why:
            out.append(f"{r['job']}: " + '; '.join(why))
    return out or ['all jobs succeeded and were verified']
S = {'backups': R('backups', 'Backup jobs', 'job', 'job*; source; destination; schedule; kind: choice(full|incremental|differential)=full; last_run: date; last_result: choice(ok|failed|never)=never; retention_days: number; verified: bool=no', status='last_result', done=('ok',), report=backup_health, report_label='Backup health', list_cols=('job', 'kind', 'last_run', 'last_result', 'verified'), scope='A register of backup jobs, results and restore tests. Apps cannot read your files, so it does not copy any.')}
