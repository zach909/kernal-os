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

def booking_conflicts(items):
    by = defaultdict(list)
    for r in items:
        if r.get('status') != 'cancelled':
            by[r.get('resource'), r.get('date')].append(r)
    out = []
    for (res, d), rs in by.items():
        for i, a in enumerate(rs):
            for b in rs[i + 1:]:
                if a.get('from') and b.get('from') and (a['from'] < (b.get('to') or '99:99')) and (b['from'] < (a.get('to') or '99:99')):
                    out.append(f"CONFLICT {res} on {d}: {a['person']} {a['from']}-{a.get('to', '')} overlaps {b['person']} {b['from']}-{b.get('to', '')}")
    return out or ['no double bookings']
S = {'workplace': R('bookings', 'Workplace bookings', 'booking', 'resource*; kind: choice(desk|room|equipment|parking)=desk; person*; date: date*; from; to; status: choice(requested|confirmed|cancelled)=requested', status='status', done=('cancelled',), report=booking_conflicts, report_label='Double-booking check', list_cols=('resource', 'person', 'date', 'from', 'status'))}
