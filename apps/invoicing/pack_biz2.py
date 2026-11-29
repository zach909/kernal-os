from __future__ import annotations
import qnum
import datetime as dt
import html
import re
from types import SimpleNamespace as NS
from packkit import shared_items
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

def view(title, lines):
    return ('push', TextView(title, lines))
INV_SPEC = R('invoices', 'Invoices', 'invoice', 'number; customer*; date: date*; due: date*; lines: long*; discount_pct: percent=0; tax_pct: percent=0; status: choice(draft|sent|paid|void)=draft; subtotal: money; total: money; paid: money; balance: money', list_cols=('number', 'customer', 'due', 'total', 'balance', 'status'), status='status', done=('paid', 'void'), due='due', amount='total', blurb='Lines go one per row as: description | quantity | unit price. Numbers are assigned in sequence. Press a.')
PAY_SPEC = R('payments', 'Payments', 'payment', 'invoice*; date: date*; amount: money*; method; note', list_cols=('invoice', 'date', 'amount', 'method'), amount='amount')
INV_OK = {'draft': {'sent', 'void'}, 'sent': {'paid', 'void'}, 'paid': set(), 'void': set()}

def parse_lines(text: str) -> list:
    """'description | qty | unit price' per line -> [(desc, qty Decimal, price Decimal, amount_cents)]"""
    out = []
    for raw in str(text).replace('\\n', '\n').split('\n'):
        if not raw.strip():
            continue
        p = [x.strip() for x in raw.split('|')]
        if len(p) != 3 or not p[0]:
            raise ValueError(f"bad line '{clean(raw, 30)}': use description | quantity | unit price")
        q, pr = (dec(p[1], 'quantity'), dec(p[2], 'unit price'))
        if q <= 0 or q > 10 ** 6 or pr < 0:
            raise ValueError('quantity must be positive and price not negative')
        out.append((clean(p[0], 80), q, pr, cs(q * pr)))
    if not out or len(out) > 50:
        raise ValueError('an invoice needs 1 to 50 lines')
    return out

def invoice_totals(lines, discount_pct, tax_pct) -> dict:
    sub = sum((l[3] for l in lines))
    dp, tp = (dec(discount_pct or 0, 'discount'), dec(tax_pct or 0, 'tax'))
    if not (0 <= dp <= 100 and 0 <= tp <= 100):
        raise ValueError('discount and tax are percentages 0-100')
    disc = cs(qnum.qdiv(qnum.qdiv(qnum.Dec(sub) * dp, 100), 100))
    tax = cs(qnum.qdiv(qnum.qdiv(qnum.Dec(sub - disc) * tp, 100), 100))
    return {'subtotal': sub, 'discount': disc, 'tax': tax, 'total': sub - disc + tax}

def invoice_breakdown(inv):
    try:
        ls = parse_lines(inv.get('lines', ''))
        return (ls, invoice_totals(ls, inv.get('discount_pct'), inv.get('tax_pct')))
    except ValueError:
        return ([], {'subtotal': 0, 'discount': 0, 'tax': 0, 'total': 0})

def invoice_text(inv, contact=None) -> list:
    ls, t = invoice_breakdown(inv)
    out = [f"INVOICE {inv.get('number', '')}    [{inv.get('status', '')}]", f"Date: {inv.get('date', '')}    Due: {inv.get('due', '')}", '', f"Bill to: {inv.get('customer', '')}"]
    if contact:
        out += [f"         {clean(contact.get(k, ''))}" for k in ('company', 'email', 'phone') if contact.get(k)]
    out += [''] + table([[d, qty_s(q), plain(cs(p)), plain(a)] for d, q, p, a in ls], ['Description', 'Qty', 'Unit', 'Amount'], maxw=76)
    out += ['', f"{'Subtotal':>60}{plain(t['subtotal']):>14}", f"{'Discount ' + str(inv.get('discount_pct') or 0) + '%':>60}{'-' + plain(t['discount']):>14}", f"{'Tax ' + str(inv.get('tax_pct') or 0) + '%':>60}{plain(t['tax']):>14}", f"{'TOTAL':>60}{plain(t['total']):>14}"]
    if inv.get('paid'):
        out += [f"{'Paid':>60}{inv.get('paid'):>14}", f"{'BALANCE DUE':>60}{inv.get('balance', ''):>14}"]
    return out

def invoice_html(inv, contact=None) -> str:
    e = lambda v: html.escape(str(v), quote=True)
    ls, t = invoice_breakdown(inv)
    rows = ''.join((f'<tr><td>{e(d)}</td><td>{e(qty_s(q))}</td><td>{e(plain(cs(p)))}</td><td>{e(plain(a))}</td></tr>' for d, q, p, a in ls))
    who = e(inv.get('customer', '')) + ''.join((f'<br>{e(contact.get(k))}' for k in ('company', 'email', 'phone') if contact and contact.get(k)))
    return '<!doctype html><meta charset=utf-8><title>Invoice ' + e(inv.get('number', '')) + f"</title><style>body{{font-family:sans-serif;max-width:40em;margin:2em auto}}td,th{{padding:.3em .6em;text-align:left}}table{{border-collapse:collapse;width:100%}}</style><h1>Invoice {e(inv.get('number', ''))}</h1><p>Status: {e(inv.get('status', ''))}<br>Date: {e(inv.get('date', ''))} Due: {e(inv.get('due', ''))}</p><p>Bill to: {who}</p><table border=1><tr><th>Description<th>Qty<th>Unit<th>Amount</tr>{rows}</table><p>Subtotal {e(plain(t['subtotal']))}<br>Discount {e(inv.get('discount_pct') or 0)}% -{e(plain(t['discount']))}<br>Tax {e(inv.get('tax_pct') or 0)}% {e(plain(t['tax']))}<br><b>Total {e(plain(t['total']))}</b><br>Paid {e(inv.get('paid') or '0')} / Balance due {e(inv.get('balance') or '')}</p>"
BUCKETS = ('Current', '1-30', '31-60', '61-90', '90+')

def ageing(invs, asof: dt.date) -> list:
    by: dict = {}
    for r in invs:
        if r.get('status') != 'sent':
            continue
        try:
            bal, due = (cents(r.get('balance') or 0), day(r.get('due')))
        except ValueError:
            continue
        if bal <= 0:
            continue
        late = (asof - due).days
        i = 0 if late <= 0 else 1 if late <= 30 else 2 if late <= 60 else 3 if late <= 90 else 4
        by.setdefault(clean(r.get('customer', '?'), 30), [0] * 5)[i] += bal
    rows = [[c, *[money(x) if x else '' for x in v], money(sum(v))] for c, v in sorted(by.items())]
    tot = [sum((v[i] for v in by.values())) for i in range(5)]
    return [f'Receivables ageing as at {asof} (days past due)', ''] + table(rows + [['TOTAL', *[money(x) for x in tot], money(sum(tot))]], ['Customer', *BUCKETS, 'Total'], maxw=100)

def make_invoicing(host, e=None):
    ns = NS()
    ns.contacts = lambda: [str(r.get('name')) for r in shared_items(host, 'contacts') if r.get('name')]
    paid_for = lambda num: sum((cents(p.get('amount')) for p in ns.pay.items if p.get('invoice') == num))

    def sync(*_):
        changed = False
        for r in ns.inv.items:
            if r.get('status') == 'void':
                continue
            try:
                c = cents(r.get('total'))
            except ValueError:
                continue
            p = paid_for(r.get('number'))
            new = {'paid': plain(p), 'balance': plain(c - p)}
            st = 'paid' if r.get('status') == 'sent' and c > 0 and (c - p <= 0) else 'sent' if r.get('status') == 'paid' and c - p > 0 else r.get('status')
            new['status'] = st
            if any((r.get(k) != v for k, v in new.items())):
                r.update(new)
                changed = True
        if changed:
            ns.inv.save()
            ns.inv._snap()

    def inv_guard(kind, rec, data, old=None):
        if kind == 'remove':
            if rec.get('status') != 'draft':
                raise ValueError('only draft invoices can be deleted; void it instead (numbers are never reused)')
            return
        rec['customer'] = pick(ns.contacts(), rec.get('customer', ''), 'customer')
        d, du = (day(rec.get('date'), 'date'), day(rec.get('due'), 'due date'))
        if du < d:
            raise ValueError('due date is before the invoice date')
        t = invoice_totals(parse_lines(rec.get('lines')), rec.get('discount_pct'), rec.get('tax_pct'))
        rec['subtotal'], rec['total'] = (plain(t['subtotal']), plain(t['total']))
        if kind == 'add':
            rec['status'] = 'draft'
        else:
            rec['number'] = old['number']
            if old['status'] != 'draft' and any((rec.get(k) != old.get(k) for k in ('customer', 'date', 'due', 'lines', 'discount_pct', 'tax_pct'))):
                raise ValueError('a sent invoice is locked; void it and issue a new one')
            transition(INV_OK, old, rec['status'], 'invoice')
        p = paid_for(rec.get('number'))
        rec['paid'], rec['balance'] = (plain(p), plain(t['total'] - p))
        if rec['status'] == 'paid' and t['total'] - p > 0:
            raise ValueError('balance is still due: record the payment first')
        if rec['status'] == 'void' and p:
            raise ValueError('the invoice has payments: delete them first')

    def pay_guard(kind, rec, data, old=None):
        if kind == 'remove':
            return
        if kind == 'update':
            raise ValueError('payments are not edited: delete and re-enter')
        inv = next((r for r in ns.inv.items if str(r.get('number', '')).upper() == str(rec.get('invoice', '')).strip().upper()), None)
        if not inv:
            raise ValueError('no such invoice number')
        if inv.get('status') != 'sent':
            raise ValueError(f"invoice is {inv.get('status')}: only sent invoices take payments")
        day(rec.get('date'), 'date')
        a = cents(rec.get('amount'))
        if a <= 0:
            raise ValueError('amount must be positive')
        if a > cents(inv['total']) - paid_for(inv['number']):
            raise ValueError('overpayment refused: more than the balance due')
        rec['invoice'], rec['amount'] = (inv['number'], plain(a))
    ns.inv = GData(SpaceHost(host, 'invoices'), INV_SPEC, 'records', inv_guard, seq=('number', 'INV-'))
    ns.pay = GData(host, PAY_SPEC, 'payments', pay_guard, after=sync)
    ns.sync = sync

    def export(kind):

        def f(lst):
            r = lst.current()
            if not r:
                return None
            c = next((x for x in shared_items(host, 'contacts') if x.get('name') == r.get('customer')), None)
            key = 'invoice-' + re.sub('[^a-z0-9]+', '-', str(r.get('number', 'x')).lower()) + '.' + kind
            if kind == 'txt':
                lines = invoice_text(r, c)
                host.put(key, '\n'.join(lines))
            else:
                host.put(key, invoice_html(r, c))
                lines = [f"HTML saved to vault key '{key}' (all text escaped)."]
            return view(f"Invoice {r.get('number')}", lines + (['', f"saved to vault key '{key}'"] if kind == 'txt' else []))
        return f

    def contacts_view(lst):
        n = ns.contacts()
        return view('Contacts (customer picker)', n or [nogrant('contacts', 'invoicing'), 'Customer names are free text until contacts are shared.'])
    ilist = GList(ns.inv, 'Invoices', host, {'p': ('p print', export('txt')), 'h': ('h html', export('html')), 'c': ('c contacts', contacts_view)})
    ilist.on_enter = lambda: sync()
    sync()
    return (suite('Invoicing', 'Invoices with line items, discount and tax; sequential numbers; payments reduce the balance due. Customers come from the shared Contacts when visible. Space on an invoice cycles its status (sent invoices are locked).', [('Invoices', ilist), ('Payments', GList(ns.pay, 'Payments', host)), ('Ageing report', lambda: ageing(ns.inv.items, dt.date.today()))]), ns)

def _first(f):
    return lambda host, e: (lambda r: r[0] if isinstance(r, tuple) else r)(f(host, e))
