from __future__ import annotations
import qnum
import datetime as dt
import re
from dataclasses import replace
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

def regex_norm(pat, label, up=False):

    def f(v):
        v = v.upper() if up else v
        if not re.fullmatch(pat, v):
            raise ValueError(f'{label} is not valid')
        return v
    return f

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
ITEM_SPEC = R('inventory', 'Items', 'item', 'sku*; name*; on_hand: number=0; reorder_point: number=0; unit_cost: money; unit=ea; location', list_cols=('sku', 'name', 'on_hand', 'reorder_point', 'unit_cost'), blurb='on_hand is computed from the stock movements and written back; it cannot be edited.')
MOVE_SPEC = R('movements', 'Stock movements', 'movement', 'sku*; date: date*; kind: choice(receipt|issue|adjust)*; qty: number*; unit_cost: money; note', list_cols=('date', 'sku', 'kind', 'qty', 'unit_cost'), status='kind', group='kind')

def valuate(moves, item_cost=qnum.Dec(0), method='wa'):
    """moves: [(kind, qty Decimal, unit cost Decimal|None)] in order -> (on_hand, value in currency units, Decimal).
    Weighted average ('wa') or FIFO ('fifo'). An adjust is signed (+ gains, - losses)."""
    qty, value, layers = (qnum.Dec(0), qnum.Dec(0), [])
    for kind, q, c in moves:
        if kind == 'adjust':
            kind, q = ('receipt', q) if q > 0 else ('issue', -q)
        if kind == 'receipt':
            unit = c if c is not None else qnum.qdiv(value, qty) if method == 'wa' and qty > 0 else item_cost
            qty += q
            value += q * unit
            layers.append([q, unit])
        else:
            take = min(q, qty)
            if method == 'wa':
                value -= qnum.qdiv(value * take, qty) if qty else qnum.Dec(0)
            else:
                left = take
                while left > 0 and layers:
                    used = min(left, layers[0][0])
                    value -= used * layers[0][1]
                    layers[0][0] -= used
                    left -= used
                    if layers[0][0] <= 0:
                        layers.pop(0)
            qty -= take
    return (qty, value)

def _moves(movs, sku):
    return [(m['kind'], dec(m['qty']), dec(m['unit_cost']) if m.get('unit_cost') not in (None, '') else None) for m in movs if m.get('sku') == sku]

def _cost(it):
    try:
        return dec(it.get('unit_cost') or 0)
    except ValueError:
        return qnum.Dec(0)

def stock_table(items, movs) -> list:
    out = []
    for it in items:
        try:
            ms = _moves(movs, it.get('sku'))
        except ValueError:
            ms = []
        oh, wa = valuate(ms, _cost(it), 'wa')
        _q, ff = valuate(ms, _cost(it), 'fifo')
        try:
            rp = dec(it.get('reorder_point') or 0)
        except ValueError:
            rp = qnum.Dec(0)
        out.append({'sku': it.get('sku', ''), 'name': it.get('name', ''), 'on_hand': oh, 'rp': rp, 'wa': cs(wa), 'fifo': cs(ff)})
    return out

def stock_report(items, movs) -> list:
    st = stock_table(items, movs)
    rows = [[s['sku'], s['name'], qty_s(s['on_hand']), money(cs(qnum.qdiv(qnum.qdiv(qnum.Dec(s['wa']), 100), s['on_hand']))) if s['on_hand'] > 0 else '', money(s['wa']), money(s['fifo']), 'LOW' if s['on_hand'] <= s['rp'] else ''] for s in st]
    return table(rows, ['SKU', 'Name', 'On hand', 'Avg cost', 'Value (avg)', 'Value (FIFO)', ''], maxw=100) + ['', f"Total value (weighted average): {money(sum((s['wa'] for s in st)))}   (FIFO): {money(sum((s['fifo'] for s in st)))}"]

def low_stock(items, movs) -> list:
    low = [s for s in stock_table(items, movs) if s['on_hand'] <= s['rp']]
    return [f'{len(low)} item(s) at or below their reorder point', ''] + [f"  {s['sku']:<14}{s['name'][:28]:<30}on hand {qty_s(s['on_hand']):>8}  reorder at {qty_s(s['rp'])}{('  OUT' if s['on_hand'] <= 0 else '')}" for s in low]

def make_inventory(host, e=None):
    ns = NS()
    used = lambda sku: any((m.get('sku') == sku for m in ns.mov.items))
    mg = master('sku', used, regex_norm('[A-Z0-9][A-Z0-9._-]{0,31}', 'SKU', up=True))

    def on_hand(sku):
        return valuate(_moves(ns.mov.items, sku), qnum.Dec(0))[0]

    def item_guard(kind, rec, data, old=None):
        mg(kind, rec, data, old)
        if kind == 'remove':
            return
        if rec.get('unit_cost'):
            rec['unit_cost'] = plain(cents(rec['unit_cost'])) if dec(rec['unit_cost']) >= 0 else (_ for _ in ()).throw(ValueError('unit cost cannot be negative'))
        rp = dec(rec.get('reorder_point') or 0, 'reorder point')
        if rp < 0:
            raise ValueError('reorder point cannot be negative')
        rec['reorder_point'] = qty_s(rp)
        rec['on_hand'] = qty_s(on_hand(rec['sku']))

    def sync(sku=None):
        ch = False
        for it in ns.items.items:
            if sku and it.get('sku') != sku:
                continue
            try:
                v = qty_s(on_hand(it.get('sku')))
            except ValueError:
                continue
            if it.get('on_hand') != v:
                it['on_hand'] = v
                ch = True
        if ch:
            ns.items.save()
            ns.items._snap()

    def mov_guard(kind, rec, data, old=None):
        if kind == 'update':
            raise ValueError('movements are never edited: post an adjustment instead')
        if kind == 'remove':
            raise ValueError('movements are never deleted: post an adjustment instead')
        it = next((i for i in ns.items.items if str(i.get('sku', '')).lower() == str(rec.get('sku', '')).strip().lower()), None)
        if not it:
            raise ValueError('no such SKU: add the item first')
        rec['sku'] = it['sku']
        day(rec.get('date'), 'date')
        q, k, oh = (dec(rec.get('qty'), 'quantity'), rec.get('kind'), on_hand(it['sku']))
        if q == 0 or (k != 'adjust' and q < 0):
            raise ValueError('quantity must be positive (only adjustments may be negative)')
        if k == 'issue' and q > oh:
            raise ValueError(f'cannot issue {qty_s(q)}: only {qty_s(oh)} on hand')
        if k == 'adjust' and q < 0 and (-q > oh):
            raise ValueError(f'cannot remove {qty_s(-q)}: only {qty_s(oh)} on hand')
        rec['qty'] = qty_s(q)
        if k == 'receipt' or (k == 'adjust' and q > 0):
            c = dec(rec.get('unit_cost') or it.get('unit_cost') or 0, 'unit cost')
            if c < 0:
                raise ValueError('unit cost cannot be negative')
            rec['unit_cost'] = format(c.normalize(), 'f') if c else '0'
        else:
            rec['unit_cost'] = ''
    ns.items = GData(SpaceHost(host, 'inventory'), ITEM_SPEC, 'records', item_guard)
    ns.mov = GData(host, MOVE_SPEC, 'movements', mov_guard, after=lambda kind, rec, d: sync(rec.get('sku')))
    ns.items.spec = replace(ITEM_SPEC, report=lambda its: stock_report(its, ns.mov.items), report_label='Stock valuation')
    ns.sync = sync
    sync()
    return (suite('Inventory Management', "Items with SKU and unit cost. Stock changes only through the movement ledger (receipt, issue, adjust); on-hand is computed from it and written back to the shared 'inventory' items. Valuation: weighted average and FIFO.", [('Items', GList(ns.items, 'Items', host)), ('Stock movements', GList(ns.mov, 'Stock movements', host)), ('Stock levels and valuation', lambda: stock_report(ns.items.items, ns.mov.items)), ('Low-stock report', lambda: low_stock(ns.items.items, ns.mov.items))]), ns)

def _first(f):
    return lambda host, e: (lambda r: r[0] if isinstance(r, tuple) else r)(f(host, e))
