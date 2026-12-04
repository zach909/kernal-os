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

def coverage(items):
    by = defaultdict(lambda: [0, 0])
    for r in items:
        by[r.get('framework', '?')][1] += 1
        if r.get('status') in ('implemented', 'verified'):
            by[r.get('framework', '?')][0] += 1
    return [f'{f:<10} {d}/{n} controls implemented ({100 * d // n}%)' for f, (d, n) in sorted(by.items())] or ['no controls']
S = {'compliance': R('controls', 'Controls', 'control', 'control*; framework: choice(SOC2|ISO27001|GDPR|HIPAA|PCI|other)=SOC2; owner; status: choice(not-started|in-progress|implemented|verified)=not-started; evidence: url; next_review: date', status='status', done=('implemented', 'verified'), due='next_review', group='framework', report=coverage, report_label='Coverage by framework', list_cols=('control', 'framework', 'owner', 'status'))}
