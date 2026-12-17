from __future__ import annotations
import qnum
import csv
import io
import re
from dataclasses import dataclass, field
from typing import Optional
from ui import Confirm, Editor, ListNav, Message, Prompt, Screen, Store, TextInput, TextView, now_stamp, run, today, wrap
KINDS = ('text', 'long', 'number', 'money', 'percent', 'date', 'choice', 'bool', 'email', 'phone', 'url', 'tags')
_EMAIL = re.compile('^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$')
_DATE = re.compile('^\\d{4}-\\d{2}-\\d{2}$')
_PHONE = re.compile('^\\+?[0-9 ()\\-.]{5,20}$')

@dataclass
class Field:
    key: str
    label: str
    kind: str = 'text'
    choices: tuple = ()
    default: str = ''
    required: bool = False

    def __post_init__(self):
        assert self.kind in KINDS, self.kind
        if self.kind == 'choice':
            assert self.choices, f'{self.key}: choice field needs choices'

@dataclass
class Spec:
    id: str
    title: str
    item: str
    fields: list
    list_cols: tuple = ()
    status: str = ''
    done: tuple = ()
    amount: str = ''
    due: str = ''
    group: str = ''
    blurb: str = ''
    seed: tuple = ()
    calc: tuple = ()
    start: str = ''
    report: object = None
    report_label: str = 'Report'
    scope: str = ''
    profile: object = None
    profile_label: str = 'Profile'
    badge: object = None
    forget: object = None

    def field(self, key: str) -> Field:
        return next((f for f in self.fields if f.key == key))

    def cols(self) -> tuple:
        return self.list_cols or tuple((f.key for f in self.fields[:3]))

def validate(f: Field, raw: str) -> tuple[bool, str]:
    """-> (ok, normalised value or error message)"""
    v = raw.strip()
    if not v:
        return (not f.required, 'required' if f.required else '')
    k = f.kind
    if k in ('number', 'money', 'percent'):
        try:
            n = qnum.Q(v.replace(',', '').lstrip('$€£'))
        except ValueError:
            return (False, 'must be a number')
        if k == 'percent' and (not 0 <= n <= 100):
            return (False, 'must be 0-100')
        return (True, str(int(n)) if n == int(n) else f'{n:.2f}'.rstrip('0').rstrip('.'))
    if k == 'date':
        if not _DATE.match(v):
            return (False, 'use YYYY-MM-DD')
        y, m, d = (int(v[:4]), int(v[5:7]), int(v[8:]))
        if not (1 <= m <= 12 and 1 <= d <= _dim(y, m)):
            return (False, 'not a real date')
        return (True, v)
    if k == 'choice':
        for c in f.choices:
            if c.lower() == v.lower():
                return (True, c)
        return (False, 'one of: ' + ', '.join(f.choices))
    if k == 'bool':
        if v.lower() in ('y', 'yes', 'true', '1', 'x'):
            return (True, 'yes')
        if v.lower() in ('n', 'no', 'false', '0'):
            return (True, 'no')
        return (False, 'yes or no')
    if k == 'email':
        return (True, v) if _EMAIL.match(v) else (False, 'not an email address')
    if k == 'phone':
        return (True, v) if _PHONE.match(v) else (False, 'not a phone number')
    if k == 'url':
        return (True, v) if re.match('^https?://\\S+$', v) else (False, 'must start with http(s)://')
    if k == 'tags':
        return (True, ', '.join(sorted({t.strip().lower() for t in v.split(',') if t.strip()})))
    return (True, v)

def _dim(y: int, m: int) -> int:
    if m == 2:
        return 29 if y % 4 == 0 and (y % 100 or y % 400 == 0) else 28
    return 30 if m in (4, 6, 9, 11) else 31

class Data:
    """The records of one app, kept in the vault."""

    def __init__(self, host, spec: Spec, key: str='records'):
        self.spec, self.store, self.key = (spec, Store(host), key)
        d = self.store.load(key) or None
        if d is None:
            d = {'next': 1, 'items': []}
            for s in spec.seed:
                d['items'].append({**s, '_id': d['next'], '_at': now_stamp()})
                d['next'] += 1
        self.d = d

    @property
    def items(self) -> list:
        return self.d['items']
    error = ''

    def save(self) -> None:
        ok = self.store.save(self.key, self.d)
        self.error = '' if ok else getattr(self.store.host, 'error', '') or 'could not save'

    def derive(self, rec: dict) -> dict:
        if self.spec.calc:
            from tools import _row_eval
            from sheet import SheetError, to_str
            for key, expr in self.spec.calc:
                try:
                    rec[key] = to_str(_row_eval(expr, rec))
                except SheetError as e:
                    rec[key] = e.code
        return rec

    def add(self, rec: dict) -> dict:
        rec = self.derive({**rec, '_id': self.d['next'], '_at': now_stamp()})
        self.d['next'] += 1
        self.items.append(rec)
        self.save()
        return rec

    def update(self, rec: dict) -> None:
        self.derive(rec)
        for i, r in enumerate(self.items):
            if r['_id'] == rec['_id']:
                self.items[i] = rec
        self.save()

    def remove(self, rec: dict) -> None:
        self.d['items'] = [r for r in self.items if r['_id'] != rec['_id']]
        self.save()

    def is_overdue(self, r: dict) -> bool:
        s = self.spec
        if not s.due or not r.get(s.due):
            return False
        if s.status and r.get(s.status) in s.done:
            return False
        return r[s.due] < today()

    def to_csv(self, rows: Optional[list]=None) -> str:
        out = io.StringIO()
        w = csv.writer(out, lineterminator='\n')
        w.writerow([f.label for f in self.spec.fields])
        for r in self.items if rows is None else rows:
            w.writerow([r.get(f.key, '') for f in self.spec.fields])
        return out.getvalue()

    def import_csv(self, text: str) -> tuple[int, list]:
        """Header row (labels or keys, any order) + rows. -> (added, errors)"""
        rows = list(csv.reader(io.StringIO(text.strip('\n'))))
        if not rows:
            return (0, ['empty'])
        names = {f.label.lower(): f for f in self.spec.fields}
        names.update({f.key.lower(): f for f in self.spec.fields})
        cols = [names.get(h.strip().lower()) for h in rows[0]]
        if not any(cols):
            return (0, ['first line must be a header with field names'])
        added, errs = (0, [])
        for n, row in enumerate(rows[1:], 2):
            rec, bad = ({}, None)
            for f, v in zip(cols, row):
                if f is None:
                    continue
                ok, val = validate(f, v)
                if not ok:
                    bad = f'line {n}: {f.label} {val}'
                    break
                rec[f.key] = val
            if bad:
                errs.append(bad)
                continue
            for f in self.spec.fields:
                rec.setdefault(f.key, f.default)
            self.add(rec)
            added += 1
        return (added, errs)

class RecordForm(Screen):
    """Edit one record, one field at a time, with validation."""

    def __init__(self, data: Data, rec: Optional[dict], on_done):
        self.data, self.on_done = (data, on_done)
        self.new = rec is None
        self.rec = dict(rec) if rec else {f.key: f.default for f in data.spec.fields}
        self.title = ('New ' if self.new else 'Edit ') + data.spec.item
        self.nav = ListNav(len(data.spec.fields))
        self.inp: Optional[TextInput] = None
        self.err = ''
        self.help = 'up/down field   Enter edit   Ctrl-S save   Esc cancel'

    def render(self, w, h):
        out = []
        for i, f in enumerate(self.data.spec.fields):
            cur = i == self.nav.sel
            val = self.rec.get(f.key, '')
            if cur and self.inp is not None:
                val = self.inp.render()
            hint = f"  ({'/'.join(f.choices)})" if f.kind == 'choice' and cur else ''
            out.append(f"{('>' if cur else ' ')} {f.label + ('*' if f.required else ''):<18} {val}{hint}")
        if self.err:
            out += ['', '  ! ' + self.err]
        return out

    def key(self, k):
        f = self.data.spec.fields[self.nav.sel]
        if self.inp is not None:
            if k == 'escape':
                self.inp = None
                self.err = ''
                return
            if k == 'enter':
                ok, val = validate(f, self.inp.value)
                if ok:
                    self.rec[f.key] = val
                    self.inp = None
                    self.err = ''
                    self.nav.key('down')
                else:
                    self.err = f'{f.label}: {val}'
                return
            self.inp.key(k)
            return
        if self.nav.key(k):
            return
        if k == 'ctrl-s':
            for g in self.data.spec.fields:
                ok, val = validate(g, self.rec.get(g.key, ''))
                if not ok:
                    self.err = f'{g.label}: {val}'
                    self.nav.sel = self.data.spec.fields.index(g)
                    return
            return ('pop', lambda: self.on_done(self.rec))
        if k == 'escape':
            return ('pop', None)
        if f.kind == 'choice' and k in ('left', 'right', ' '):
            cs = list(f.choices)
            cur = self.rec.get(f.key, '')
            i = cs.index(cur) if cur in cs else -1
            self.rec[f.key] = cs[(i + (-1 if k == 'left' else 1)) % len(cs)]
        elif f.kind == 'bool' and k in ('left', 'right', ' '):
            self.rec[f.key] = 'no' if self.rec.get(f.key) == 'yes' else 'yes'
        elif k == 'enter' and f.kind in ('choice', 'bool'):
            self.nav.key('down')
        elif k == 'enter':
            if f.kind == 'long':
                return ('push', Editor(f.label, self.rec.get(f.key, '').replace('\\n', '\n'), on_save=lambda t: self.rec.__setitem__(f.key, t.replace('\n', '\\n'))))
            self.inp = TextInput(self.rec.get(f.key, ''))
