from __future__ import annotations
import qnum
import datetime as dt
import re
from types import SimpleNamespace as NS
from records import Board, Data, RecordList
from specs import R
from ui import Confirm, Editor, ListNav, Menu, Message, Prompt, Screen, SpaceHost, Store, TextView, table, today, wrap
MAX_ITEMS, VAULT_CAP, BIG = (1000, 380000, qnum.Dec(10) ** 12)

def clean(s, n=200) -> str:
    return ''.join((c for c in str(s) if c.isprintable()))[:n]

def dec(v, what='value') -> qnum.Dec:
    try:
        d = qnum.Dec(str(v).replace(',', '').strip())
    except ValueError:
        raise ValueError(f'{what} must be a number')
    if not d.is_finite() or abs(d) > BIG:
        raise ValueError(f'{what} must be a reasonable number')
    return d

def qty_s(d: qnum.Dec) -> str:
    s = format(d.normalize(), 'f')
    return '0' if s in ('-0', '') else s

def day(s, what='date') -> dt.date:
    s = str(s).strip()
    if not re.fullmatch('\\d{4}-\\d{2}-\\d{2}', s):
        raise ValueError(f'{what} must be YYYY-MM-DD')
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        raise ValueError(f'{what} is not a real date')

class GData(Data):
    """Data with a guard (business rules that refuse bad records), caps, optional sequential numbers, and a hook
    that runs after each successful change. A refused change leaves the record exactly as it was."""

    def __init__(self, host, spec, key='records', guard=None, seq=None, after=None):
        super().__init__(host, spec, key)
        self.guard, self.seq, self.after = (guard, seq, after)
        if not isinstance(self.d.get('seq'), int):
            self.d['seq'] = len(self.items) + 1
        self._snap()

    def _snap(self):
        self._orig = {r['_id']: dict(r) for r in self.items}

    def _clean(self, rec):
        kinds = {f.key: f.kind for f in self.spec.fields}
        for k, v in list(rec.items()):
            if isinstance(v, str) and (not k.startswith('_')):
                rec[k] = clean(v, 4000 if kinds.get(k) == 'long' else 200)
        return rec

    def add(self, rec):
        if len(self.items) >= MAX_ITEMS:
            raise ValueError('register is full')
        rec = self._clean(dict(rec))
        n = self.d['seq']
        if self.seq:
            rec[self.seq[0]] = f'{self.seq[1]}{n:04d}'
        if self.guard:
            self.guard('add', rec, self, None)
        if len(qnum.jdumps(self.d, separators=(',', ':'))) + len(qnum.jdumps(rec)) > VAULT_CAP:
            raise ValueError('register is full (storage limit)')
        if self.seq:
            self.d['seq'] = n + 1
        r = super().add(rec)
        self._snap()
        if self.after:
            self.after('add', r, self)
        return r

    def update(self, rec):
        old = self._orig.get(rec['_id'])
        try:
            self._clean(rec)
            if self.guard:
                self.guard('update', rec, self, old)
        except ValueError:
            if old is not None:
                rec.clear()
                rec.update(old)
            raise
        super().update(rec)
        self._snap()
        if self.after:
            self.after('update', rec, self)

    def remove(self, rec):
        if self.guard:
            self.guard('remove', rec, self, rec)
        super().remove(rec)
        self._snap()
        if self.after:
            self.after('remove', rec, self)

class GBoard(Board):

    def key(self, k):
        try:
            return super().key(k)
        except ValueError as e:
            return ('push', Message('Refused', [str(e)]))

class GList(RecordList):
    """RecordList that shows refusals instead of failing, backs out to the menu, and has extra keys."""

    def __init__(self, data, title, host, extra=None):
        super().__init__(data)
        self.title, self.host, self.extra = (title, host, extra or {})
        if self.extra:
            self.help += '  ' + '  '.join((v[0] for v in self.extra.values()))

    def _guarded(self, fn, *a):
        try:
            fn(self, *a)
        except ValueError as e:
            self.msg = 'refused: ' + str(e)

    def _added(self, r):
        self._guarded(RecordList._added, r)

    def _saved(self, r):
        self._guarded(RecordList._saved, r)

    def _deleted(self, r):
        self._guarded(RecordList._deleted, r)

    def _import(self, t):
        self._guarded(RecordList._import, t)

    def key(self, k):
        if k == 'escape' and (not (self.query or self.filt)):
            return ('pop', None)
        if k == 'b' and self.spec.status:
            return ('push', GBoard(self.data))
        if k in self.extra:
            self.msg = ''
            return self.extra[k][1](self)
        if k == 'x':
            csv = self.data.to_csv(self.rows())
            self.host.put(f'export-{self.spec.id}.csv', csv)
            self.msg = f"exported to vault key 'export-{self.spec.id}.csv'"
            return ('push', TextView('Export (CSV)', csv.split('\n')))
        try:
            return super().key(k)
        except ValueError as e:
            self.msg = 'refused: ' + str(e)

def master(key, used=lambda v: False, norm=None):
    """Guard for master data: unique key (case-insensitive); it cannot change or be deleted while `used`."""

    def g(kind, rec, data, old=None):
        if kind == 'remove':
            if used(rec.get(key, '')):
                raise ValueError(f"'{rec.get(key, '')}' is in use and cannot be deleted")
            return
        v = str(rec.get(key, '')).strip()
        if norm:
            v = norm(v)
        if not v:
            raise ValueError(f'{key} is required')
        rec[key] = v
        if old and old.get(key) != v and used(old.get(key, '')):
            raise ValueError(f"'{old.get(key)}' is in use; its {key} cannot change")
        for r in data.items:
            if r['_id'] != rec.get('_id') and str(r.get(key, '')).lower() == v.lower():
                raise ValueError(f"'{v}' already exists")
    return g

def transition(table_, old, new, what):
    if old and new != old.get('status') and (new not in table_.get(old.get('status'), ())):
        raise ValueError(f"{what} cannot go from {old.get('status')} to {new}")

class Act:

    def __init__(self, fn):
        self.fn = fn

def suite(title, intro, items):
    """A menu of registers (Screens), reports (callables returning lines) and actions (Act)."""
    ent = []
    for label, x in items:
        if isinstance(x, Screen):
            ent.append((label, lambda x=x: ('push', x)))
        elif isinstance(x, Act):
            ent.append((label, x.fn))
        else:
            ent.append((label, lambda x=x, l=label: ('push', TextView(l, x()))))
    return Menu(title, ent, wrap(intro, 76))

def months_between(a: dt.date, b: dt.date) -> int:
    return max(0, (b.year - a.year) * 12 + b.month - a.month - (1 if b.day < a.day else 0))
EMP_SPEC = R('employees', 'Employees', 'employee', 'name*; title; department; manager; email: email; hire_date: date; status: choice(active|on leave|left)=active', list_cols=('name', 'title', 'department', 'manager', 'status'), status='status', done=('left',), group='department', blurb='Work contact details only. This app does not collect government ID numbers or bank details.')
LT_SPEC = R('leavetypes', 'Leave types', 'leave type', 'name*; days_per_year: number*', list_cols=('name', 'days_per_year'), seed=({'name': 'Annual', 'days_per_year': '20'}, {'name': 'Sick', 'days_per_year': '10'}))
LR_SPEC = R('leave', 'Leave requests', 'leave request', 'employee*; type*; start: date*; end: date*; days: number; status: choice(requested|approved|rejected|cancelled)=requested; note', list_cols=('employee', 'type', 'start', 'end', 'days', 'status'), status='status', done=('approved', 'rejected', 'cancelled'))
LR_OK = {'requested': {'approved', 'rejected', 'cancelled'}, 'approved': {'cancelled'}, 'rejected': set(), 'cancelled': set()}

def accrued(hire, days_per_year: qnum.Dec, asof: dt.date) -> qnum.Dec:
    """Leave earned this calendar year: days_per_year/12 per full month since max(hire date, 1 Jan). No carry-over."""
    try:
        h = dt.date.fromisoformat(str(hire))
    except ValueError:
        return qnum.Dec(0)
    if h > asof:
        return qnum.Dec(0)
    return qnum.qdiv(days_per_year * min(12, months_between(max(h, dt.date(asof.year, 1, 1)), asof)), 12)

def weekdays(a: dt.date, b: dt.date) -> int:
    if (b - a).days > 365:
        raise ValueError('a leave request covers at most one year')
    return sum((1 for i in range((b - a).days + 1) if (a + dt.timedelta(days=i)).weekday() < 5))

def taken(reqs, emp, typ, year, status='approved', skip=None) -> qnum.Dec:
    t = qnum.Dec(0)
    for r in reqs:
        if r.get('employee') == emp and r.get('type') == typ and (r.get('status') == status) and (r.get('start', '')[:4] == str(year)) and (r.get('_id') != skip):
            try:
                t += dec(r.get('days'))
            except ValueError:
                pass
    return t

def org_chart(emps) -> list:
    by = {str(e.get('name', '')).lower(): e for e in emps if e.get('name')}
    kids: dict = {}
    roots = []
    for e in emps:
        m = str(e.get('manager', '')).strip().lower()
        if m and m in by and (m != str(e.get('name', '')).lower()):
            kids.setdefault(m, []).append(e)
        else:
            roots.append(e)
    label = lambda e: f"{e.get('name')}" + (f" - {e.get('title')}" if e.get('title') else '') + (f" ({e.get('department')})" if e.get('department') else '') + (' [left]' if e.get('status') == 'left' else '')
    out, seen = ([], set())
    stack = [(e, 0) for e in reversed(sorted(roots, key=lambda e: str(e.get('name')).lower()))]
    while stack and len(out) < 500:
        e, d = stack.pop()
        k = str(e.get('name', '')).lower()
        if k in seen:
            continue
        seen.add(k)
        miss = ' (manager not found)' if str(e.get('manager', '')).strip() and str(e.get('manager')).strip().lower() not in by else ''
        out.append('  ' * d + '- ' + label(e) + miss)
        stack += [(c, d + 1) for c in reversed(sorted(kids.get(k, []), key=lambda c: str(c.get('name')).lower()))]
    cyc = [e.get('name') for e in emps if str(e.get('name', '')).lower() not in seen and e.get('name')]
    return out + ([''] + [f"CYCLE in manager links among: {', '.join(map(str, cyc[:20]))}. Fix the manager fields."] if cyc else []) or ['no employees yet']

def headcount(emps) -> list:
    d: dict = {}
    for e in emps:
        c = d.setdefault(clean(e.get('department') or '(none)', 30), [0, 0, 0])
        c[0 if e.get('status', 'active') == 'active' else 1 if e.get('status') == 'on leave' else 2] += 1
    rows = [[k, v[0], v[1], v[2]] for k, v in sorted(d.items())]
    return [f'Headcount: {sum((v[0] + v[1] for v in d.values()))} current ({sum((v[0] for v in d.values()))} active)', ''] + table(rows + [['TOTAL', sum((v[0] for v in d.values())), sum((v[1] for v in d.values())), sum((v[2] for v in d.values()))]], ['Department', 'Active', 'On leave', 'Left'])

def make_hr(host, e=None):
    ns = NS()
    names = lambda: {str(x.get('name', '')).lower(): x for x in ns.emp.items}
    used = lambda n: any((r.get('employee') == n for r in ns.lr.items)) or any((x.get('manager') == n and x.get('name') != n for x in ns.emp.items))
    mg = master('name', used)

    def emp_guard(kind, rec, data, old=None):
        mg(kind, rec, data, old)
        if kind == 'remove':
            return
        if rec.get('hire_date'):
            day(rec['hire_date'], 'hire date')
        m = str(rec.get('manager', '')).strip()
        rec['manager'] = ''
        if m:
            by = names()
            if m.lower() not in by:
                raise ValueError(f"manager '{clean(m, 30)}' is not an employee")
            cur, hops = (m.lower(), 0)
            while cur and hops <= len(by) + 1:
                if cur == rec['name'].lower():
                    raise ValueError('that manager link would make a loop in the org chart')
                cur = str(by.get(cur, {}).get('manager', '')).strip().lower()
                hops += 1
            rec['manager'] = by[m.lower()]['name']

    def lr_guard(kind, rec, data, old=None):
        if kind == 'remove':
            if rec.get('status') == 'approved':
                raise ValueError('an approved request must be cancelled, not deleted')
            return
        emp = names().get(str(rec.get('employee', '')).strip().lower())
        lt = next((t for t in ns.lt.items if t['name'].lower() == str(rec.get('type', '')).strip().lower()), None)
        if not emp:
            raise ValueError('no such employee')
        if not lt:
            raise ValueError('no such leave type')
        rec['employee'], rec['type'] = (emp['name'], lt['name'])
        a, b = (day(rec.get('start'), 'start'), day(rec.get('end'), 'end'))
        if b < a or a.year != b.year:
            raise ValueError('end must not precede start, and a request stays within one calendar year')
        n = weekdays(a, b)
        if n == 0:
            raise ValueError('no working days (Mon-Fri) in that range')
        rec['days'] = str(n)
        if kind == 'add':
            rec['status'] = 'requested'
            return
        if old['status'] != 'requested' and any((rec.get(k) != old.get(k) for k in ('employee', 'type', 'start', 'end', 'note'))):
            raise ValueError('only a requested leave can be edited')
        transition(LR_OK, old, rec['status'], 'leave request')
        if rec['status'] == 'approved' and old['status'] != 'approved':
            have = accrued(emp.get('hire_date'), dec(lt['days_per_year']), a) - taken(ns.lr.items, rec['employee'], rec['type'], a.year, skip=rec['_id'])
            if n > have:
                raise ValueError(f"insufficient balance: {qty_s(have.quantize(qnum.Dec('0.01')))} day(s) accrued by the start date, {n} requested")
            for o in ns.lr.items:
                if o.get('employee') == rec['employee'] and o.get('status') == 'approved' and (o['_id'] != rec['_id']) and (o['start'] <= rec['end']) and (rec['start'] <= o['end']):
                    raise ValueError('overlaps an approved leave of the same employee')
    ns.emp = GData(SpaceHost(host, 'employees'), EMP_SPEC, 'records', emp_guard)
    ns.lt = GData(host, LT_SPEC, 'leavetypes', master('name', lambda n: any((r.get('type') == n for r in ns.lr.items))))
    ns.lr = GData(host, LR_SPEC, 'leave', lr_guard)

    def balances_report(asof=None):
        a = asof or dt.date.today()
        rows = []
        for em in ns.emp.items:
            if em.get('status') == 'left':
                continue
            for t in ns.lt.items:
                try:
                    acc = accrued(em.get('hire_date'), dec(t['days_per_year']), a)
                except ValueError:
                    continue
                tk, pend = (taken(ns.lr.items, em['name'], t['name'], a.year), taken(ns.lr.items, em['name'], t['name'], a.year, 'requested'))
                rows.append([em['name'], t['name'], f'{acc:.2f}', qty_s(tk), qty_s(pend), f'{acc - tk:.2f}'])
        return [f'Leave balances for {a.year} as at {a} (accrues monthly from hire date or 1 Jan; no carry-over; Mon-Fri days)', ''] + table(rows, ['Employee', 'Type', 'Accrued', 'Taken', 'Pending', 'Balance'], maxw=100)
    ns.balances = balances_report
    return (suite('Human Resources', 'Employee records (work details only: no government ID or bank numbers), leave types with accrual, leave requests with approval against the accrued balance, org chart from manager links, headcount by department.', [('Employees', GList(ns.emp, 'Employees', host)), ('Leave types', GList(ns.lt, 'Leave types', host)), ('Leave requests', GList(ns.lr, 'Leave requests', host)), ('Leave balances', balances_report), ('Org chart', lambda: org_chart(ns.emp.items)), ('Headcount by department', lambda: headcount(ns.emp.items))]), ns)

def _first(f):
    return lambda host, e: (lambda r: r[0] if isinstance(r, tuple) else r)(f(host, e))
