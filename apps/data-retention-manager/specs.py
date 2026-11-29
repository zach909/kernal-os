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

def disposal_due(items):
    out = [f"{r['dataset']}: expired {r['expires']}" for r in items if r.get('expires') and r['expires'] < today() and (r.get('legal_hold') != 'yes')]
    held = [f"{r['dataset']}: HOLD (would have expired {r.get('expires')})" for r in items if r.get('expires') and r['expires'] < today() and (r.get('legal_hold') == 'yes')]
    return ['DISPOSE (past retention, no hold):'] + (out or ['  none']) + ['', 'RETAINED BY LEGAL HOLD:'] + (held or ['  none'])
S = {'retention': R('retention', 'Retention schedule', 'dataset', 'dataset*; class; created: date*; retain_days: number*; legal_hold: bool=no; expires: date', calc=('expires=DATEADD(created,retain_days)',), due='expires', report=disposal_due, report_label='Disposal due', list_cols=('dataset', 'created', 'retain_days', 'expires', 'legal_hold'))}
