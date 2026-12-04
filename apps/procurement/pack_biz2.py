from __future__ import annotations
import qnum
import datetime as dt
import re
from types import SimpleNamespace as NS
from packkit import shared_items
from records import Board, Data, RecordList
from specs import R
from ui import Confirm, Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextView, table, today, wrap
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

def cs(d: qnum.Dec) -> int:
    """currency units (Decimal) -> integer cents, half up."""
    return int((d * 100).quantize(qnum.Dec(1), qnum.ROUND_HALF_UP))

def cents(v, what='amount') -> int:
    return cs(dec(v, what))

def plain(c: int) -> str:
    return f"{('-' if c < 0 else '')}{abs(c) // 100}.{abs(c) % 100:02d}"

def money(c: int) -> str:
    return f"{('-' if c < 0 else '')}{abs(c) // 100:,}.{abs(c) % 100:02d}"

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

def pick(names, v, what):
    """Customer / requester picker: if the shared list is visible the value must be on it, else free text."""
    v = clean(v).strip()
    if not v:
        raise ValueError(f'{what} is required')
    if not names:
        return v
    m = {n.lower(): n for n in names}
    if v.lower() in m:
        return m[v.lower()]
    raise ValueError(f'{what} must be one of: ' + ', '.join(list(m.values())[:5]) + (' ...' if len(m) > 5 else ''))

def nogrant(space, app_name):
    return f"nothing visible in '{space}': it is empty, or not shared with this app (kos grant {app_name} space:{space} --level read)"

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

def _cost(it):
    try:
        return dec(it.get('unit_cost') or 0)
    except ValueError:
        return qnum.Dec(0)
SUP_SPEC = R('suppliers', 'Suppliers', 'supplier', 'name*; contact; email: email; phone: phone; terms', list_cols=('name', 'contact', 'email', 'terms'))
REQ_SPEC = R('requests', 'Purchase requests', 'request', 'number; item*; qty: number*; est_cost: money; requester*; status: choice(requested|approved|rejected|ordered)=requested; reason', list_cols=('number', 'item', 'qty', 'requester', 'status'), status='status', done=('ordered', 'rejected'), amount='est_cost')
PO_SPEC = R('orders', 'Purchase orders', 'purchase order', 'number; supplier*; request; item*; qty: number*; unit_price: money*; date: date*; status: choice(draft|sent|partial|received|closed|cancelled)=draft', list_cols=('number', 'supplier', 'item', 'qty', 'unit_price', 'status'), status='status', done=('closed', 'cancelled', 'received'), blurb='One item per purchase order. Status partial/received follows the receipts automatically.')
REC_SPEC = R('receipts', 'Receipts', 'receipt', 'po*; date: date*; qty: number*; note', list_cols=('po', 'date', 'qty', 'note'))
BILL_SPEC = R('bills', 'Supplier invoices', 'supplier invoice', 'ref*; po*; date: date*; qty: number*; unit_price: money*', list_cols=('ref', 'po', 'qty', 'unit_price'))
REQ_OK = {'requested': {'approved', 'rejected'}, 'approved': {'requested', 'rejected'}, 'rejected': {'requested'}, 'ordered': set()}
PO_OK = {'draft': {'sent', 'cancelled'}, 'sent': {'cancelled'}, 'partial': {'closed'}, 'received': {'closed'}, 'closed': set(), 'cancelled': set()}
LOW = '(low stock)'

def three_way(pos, receipts, bills) -> list:
    """-> [dict(number, supplier, item, ordered, received, invoiced, flags)] ; flags [] means a clean match."""
    out, known = ([], set())
    for p in pos:
        if p.get('status') in ('draft', 'cancelled'):
            continue
        n = p.get('number')
        known.add(n)
        try:
            o, pr = (dec(p.get('qty')), dec(p.get('unit_price')))
            got = sum((dec(r.get('qty')) for r in receipts if r.get('po') == n), qnum.Dec(0))
            bs = [b for b in bills if b.get('po') == n]
            inv = sum((dec(b.get('qty')) for b in bs), qnum.Dec(0))
            fl = []
            if got > o:
                fl.append('OVER-RECEIVED')
            if got < o:
                fl.append(f'SHORT-RECEIVED ({qty_s(got)} of {qty_s(o)})')
            if inv > got:
                fl.append('BILLED BUT NOT RECEIVED')
            if inv > o:
                fl.append('OVER-BILLED vs PO')
            if inv < got and inv > 0 or (inv == 0 and got > 0):
                fl.append('RECEIVED BUT NOT FULLY BILLED')
            if any((dec(b.get('unit_price')) != pr for b in bs)):
                fl.append('PRICE MISMATCH')
        except ValueError:
            o = got = inv = qnum.Dec(0)
            fl = ['UNREADABLE DATA']
        out.append({'number': n, 'supplier': p.get('supplier', ''), 'item': p.get('item', ''), 'ordered': o, 'received': got, 'invoiced': inv, 'flags': fl})
    for b in bills:
        if b.get('po') not in known:
            out.append({'number': b.get('po', '?'), 'supplier': '', 'item': '', 'ordered': qnum.Dec(0), 'received': qnum.Dec(0), 'invoiced': qnum.Dec(0), 'flags': [f"ORPHAN invoice {b.get('ref')}: PO not found or not issued"]})
    return out

def match_report(pos, receipts, bills) -> list:
    rows = three_way(pos, receipts, bills)
    bad = sum((1 for r in rows if r['flags']))
    return [f'Three-way match: {len(rows)} PO(s), {bad} with mismatches', ''] + table([[r['number'], r['supplier'], qty_s(r['ordered']), qty_s(r['received']), qty_s(r['invoiced']), '; '.join(r['flags']) or 'MATCH'] for r in rows], ['PO', 'Supplier', 'Ordered', 'Received', 'Invoiced', 'Result'], maxw=110)

def reorder_suggestions(inv_items, requests) -> list:
    """Items at/below a positive reorder point with no open request: [(sku, name, suggested qty, est cost cents)]. Target stock = 2 x reorder point."""
    open_ = {str(r.get('item', '')).split(' - ')[0].upper() for r in requests if r.get('status') in ('requested', 'approved')}
    out = []
    for it in inv_items:
        try:
            oh, rp = (dec(it.get('on_hand') or 0), dec(it.get('reorder_point') or 0))
        except ValueError:
            continue
        sku = clean(it.get('sku', ''), 32).upper()
        if sku and rp > 0 and (oh <= rp) and (sku not in open_):
            q = 2 * rp - oh
            out.append((sku, clean(it.get('name', ''), 60), q, cs(q * _cost(it))))
    return out

def make_procurement(host, e=None):
    ns = NS()
    people = lambda: [str(r.get('name')) for r in shared_items(host, 'employees') if r.get('name')]
    sup_used = lambda n: any((p.get('supplier') == n for p in ns.po.items))
    po_used = lambda n: any((r.get('po') == n for r in ns.rec.items)) or any((b.get('po') == n for b in ns.bill.items))

    def req_guard(kind, rec, data, old=None):
        if kind == 'remove':
            if rec.get('status') == 'ordered':
                raise ValueError('an ordered request is kept for the record')
            return
        if rec.get('requester') != LOW:
            rec['requester'] = pick(people(), rec.get('requester', ''), 'requester')
        q = dec(rec.get('qty'), 'quantity')
        if q <= 0:
            raise ValueError('quantity must be positive')
        if rec.get('est_cost'):
            rec['est_cost'] = plain(cents(rec['est_cost']))
        if kind == 'add':
            rec['status'] = 'requested'
        else:
            rec['number'] = old['number']
            if rec['status'] == 'ordered' and old['status'] != 'ordered':
                raise ValueError('a request becomes ordered when a purchase order is made from it')
            if old['status'] == 'ordered':
                raise ValueError('this request already has a purchase order')
            transition(REQ_OK, old, rec['status'], 'request')

    def po_guard(kind, rec, data, old=None):
        if kind == 'remove':
            if rec.get('status') != 'draft':
                raise ValueError('only draft orders can be deleted; cancel it instead')
            return
        rec['supplier'] = pick([s['name'] for s in ns.sup.items], rec.get('supplier', ''), 'supplier')
        day(rec.get('date'), 'date')
        q, p = (dec(rec.get('qty'), 'quantity'), cents(rec.get('unit_price'), 'unit price'))
        if q <= 0 or p < 0:
            raise ValueError('quantity must be positive and price not negative')
        rec['unit_price'] = plain(p)
        if kind == 'add':
            rec['status'] = 'draft'
            if rec.get('request'):
                r = next((x for x in ns.req.items if x.get('number') == rec['request'].strip().upper()), None)
                if not r or r.get('status') != 'approved':
                    raise ValueError('the request must exist and be approved')
                rec['request'] = r['number']
        else:
            rec['number'] = old['number']
            if old['status'] != 'draft' and any((rec.get(k) != old.get(k) for k in ('supplier', 'request', 'item', 'qty', 'unit_price', 'date'))):
                raise ValueError('an issued order is locked: cancel it and raise a new one')
            transition(PO_OK, old, rec['status'], 'order')

    def po_after(kind, rec, data):
        r = next((x for x in ns.req.items if x.get('number') == rec.get('request')), None)
        if r and kind == 'add':
            r['status'] = 'ordered'
            ns.req.save()
            ns.req._snap()
        if r and kind == 'remove' and (r.get('status') == 'ordered'):
            r['status'] = 'approved'
            ns.req.save()
            ns.req._snap()

    def sync(*_):
        ch = False
        for p in ns.po.items:
            if p.get('status') in ('sent', 'partial', 'received'):
                try:
                    got, o = (sum((dec(r['qty']) for r in ns.rec.items if r.get('po') == p['number']), qnum.Dec(0)), dec(p['qty']))
                except (ValueError, KeyError):
                    continue
                st = 'received' if got >= o else 'partial' if got > 0 else 'sent'
                if st != p['status']:
                    p['status'] = st
                    ch = True
        if ch:
            ns.po.save()
            ns.po._snap()

    def rec_guard(kind, rec, data, old=None):
        if kind == 'remove':
            return
        if kind == 'update':
            raise ValueError('receipts are not edited: delete and re-enter')
        p = next((x for x in ns.po.items if x.get('number') == str(rec.get('po', '')).strip().upper()), None)
        if not p:
            raise ValueError('no such purchase order')
        if p.get('status') not in ('sent', 'partial', 'received'):
            raise ValueError(f"order is {p.get('status')}: goods can be received only against an issued order")
        day(rec.get('date'), 'date')
        q = dec(rec.get('qty'), 'quantity')
        if q <= 0:
            raise ValueError('quantity must be positive')
        rec['po'], rec['qty'] = (p['number'], qty_s(q))

    def bill_guard(kind, rec, data, old=None):
        if kind == 'remove':
            return
        if not any((x.get('number') == str(rec.get('po', '')).strip().upper() for x in ns.po.items)):
            raise ValueError('no such purchase order')
        rec['po'] = str(rec['po']).strip().upper()
        day(rec.get('date'), 'date')
        q, p = (dec(rec.get('qty'), 'quantity'), cents(rec.get('unit_price'), 'unit price'))
        if q <= 0 or p < 0:
            raise ValueError('quantity must be positive and price not negative')
        rec['qty'], rec['unit_price'] = (qty_s(q), plain(p))
    ns.sup = GData(host, SUP_SPEC, 'suppliers', master('name', sup_used))
    ns.req = GData(host, REQ_SPEC, 'requests', req_guard, seq=('number', 'PR-'))
    ns.po = GData(host, PO_SPEC, 'orders', po_guard, seq=('number', 'PO-'), after=po_after)
    ns.rec = GData(host, REC_SPEC, 'receipts', rec_guard, after=sync)
    ns.bill = GData(host, BILL_SPEC, 'bills', bill_guard)
    ns.sync = sync
    sync()

    def reorder():
        inv = shared_items(host, 'inventory')
        if not inv:
            return [nogrant('inventory', 'procurement'), '', 'Everything else works without it.']
        s = reorder_suggestions(inv, ns.req.items)
        return [f'{len(s)} reorder suggestion(s) (target stock = 2 x reorder point)', ''] + [f'  {a:<14}{b[:28]:<30}order {qty_s(c):>8}  about {money(d)}' for a, b, c, d in s]

    def make_requests():
        s = reorder_suggestions(shared_items(host, 'inventory'), ns.req.items)
        if not s:
            return ('push', Message('Reorder', ['No suggestions (or inventory is not shared with this app).']))

        def go():
            n = 0
            for sku, name, q, c in s:
                try:
                    ns.req.add({'item': f'{sku} - {name}', 'qty': qty_s(q), 'est_cost': plain(c), 'requester': LOW, 'reason': 'below reorder point'})
                    n += 1
                except ValueError:
                    pass
            return ('push', Message('Reorder', [f"created {n} purchase request(s) in 'requested' status"]))
        return ('push', Confirm(f'Create {len(s)} purchase request(s) from low stock?', go))
    return (suite('Procurement', 'Suppliers, purchase requests, purchase orders, receipts and supplier invoices, with a three-way match (PO vs received vs invoiced). Requests and orders follow a status lifecycle; no payments are made here.', [('Suppliers', GList(ns.sup, 'Suppliers', host)), ('Purchase requests', GList(ns.req, 'Purchase requests', host)), ('Purchase orders', GList(ns.po, 'Purchase orders', host)), ('Receipts', GList(ns.rec, 'Receipts', host)), ('Supplier invoices', GList(ns.bill, 'Supplier invoices', host)), ('Three-way match report', lambda: match_report(ns.po.items, ns.rec.items, ns.bill.items)), ('Reorder suggestions (from Inventory)', reorder), ('Create requests from low stock', Act(make_requests))]), ns)

def _first(f):
    return lambda host, e: (lambda r: r[0] if isinstance(r, tuple) else r)(f(host, e))
