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

def money(c: int) -> str:
    return f"{('-' if c < 0 else '')}{abs(c) // 100:,}.{abs(c) % 100:02d}"

def day(s, what='date') -> dt.date:
    s = str(s).strip()
    if not re.fullmatch('\\d{4}-\\d{2}-\\d{2}', s):
        raise ValueError(f'{what} must be YYYY-MM-DD')
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        raise ValueError(f'{what} is not a real date')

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

def view(title, lines):
    return ('push', TextView(title, lines))

class LedgerError(ValueError):
    pass
NORMAL = {'asset': 1, 'expense': 1, 'liability': -1, 'equity': -1, 'income': -1}
AR, CASH, SALES = ('1100', '1000', '4000')
CHART_SPEC = R('chart', 'Chart of accounts', 'account', 'code*; name*; type: choice(asset|liability|equity|income|expense)*', list_cols=('code', 'name', 'type'), group='type', seed=tuple(({'code': c, 'name': n, 'type': t} for c, n, t in (('1000', 'Cash', 'asset'), ('1100', 'Accounts Receivable', 'asset'), ('1200', 'Inventory', 'asset'), ('2000', 'Accounts Payable', 'liability'), ('3000', "Owner's Equity", 'equity'), ('4000', 'Sales Revenue', 'income'), ('5000', 'Cost of Goods Sold', 'expense'), ('6000', 'Operating Expenses', 'expense')))))

def parse_entry(text: str) -> tuple:
    """'DATE memo' then lines 'ACCOUNT dr|cr AMOUNT' -> (date, memo, [(code, debit_cents, credit_cents)])"""
    rows = [l.strip() for l in text.splitlines() if l.strip()]
    if len(rows) < 3:
        raise LedgerError('first line: DATE memo; then one line per posting: ACCOUNT dr|cr AMOUNT (at least two)')
    head = rows[0].split(None, 1)
    lines = []
    for r in rows[1:]:
        p = r.split()
        if len(p) != 3 or p[1].lower() not in ('dr', 'd', 'debit', 'cr', 'c', 'credit'):
            raise LedgerError(f"bad line '{clean(r, 40)}': use ACCOUNT dr|cr AMOUNT")
        c = cents(p[2])
        lines.append((p[0], c, 0) if p[1].lower() in ('dr', 'd', 'debit') else (p[0], 0, c))
    return (head[0], head[1] if len(head) > 1 else '', lines)

class Ledger:
    """Double-entry journal. Posted entries are never edited or deleted; a reversal entry undoes one."""

    def __init__(self, host, chart):
        self.store, self.chart = (Store(host), chart)
        d = self.store.load('journal') or {}
        es = d.get('entries') if isinstance(d, dict) else None
        self.d = {'next': d['next'] if isinstance(d, dict) and isinstance(d.get('next'), int) else 1, 'entries': [e for e in es if isinstance(e, dict)] if isinstance(es, list) else []}
        if self.d['entries']:
            self.d['next'] = max(self.d['next'], max((e.get('id', 0) for e in self.d['entries'])) + 1)

    @property
    def entries(self):
        return self.d['entries']

    def used(self, code):
        return any((l[0] == code for e in self.entries for l in e.get('lines', ())))

    def post(self, date, memo, lines, ref='', reverses=None) -> dict:
        day(date)
        types = {r['code']: r['type'] for r in self.chart.items}
        if not 2 <= len(lines) <= 40:
            raise LedgerError('an entry needs 2 to 40 lines')
        for code, dr, cr in lines:
            if code not in types:
                raise LedgerError(f'unknown account {clean(code, 20)}')
            if dr < 0 or cr < 0 or (dr and cr) or (not (dr or cr)) or (max(dr, cr) > 10 ** 14):
                raise LedgerError('each line needs one positive debit or credit amount')
        td, tc = (sum((l[1] for l in lines)), sum((l[2] for l in lines)))
        if td != tc:
            raise LedgerError(f'unbalanced: debits {money(td)} != credits {money(tc)}; nothing posted')
        if len(self.entries) >= 3000 or len(qnum.jdumps(self.d)) > VAULT_CAP:
            raise LedgerError('journal is full')
        e = {'id': self.d['next'], 'date': date, 'memo': clean(memo), 'ref': clean(ref, 40), 'lines': [list(l) for l in lines], 'reverses': reverses, 'reversed_by': None}
        orig = next((x for x in self.entries if x['id'] == reverses), None) if reverses else None
        self.entries.append(e)
        self.d['next'] += 1
        if orig:
            orig['reversed_by'] = e['id']
        if not self.store.save('journal', self.d):
            self.entries.pop()
            self.d['next'] -= 1
            if orig:
                orig['reversed_by'] = None
            raise LedgerError('could not save the journal')
        return e

    def reverse(self, eid, date=None) -> dict:
        e = next((x for x in self.entries if x['id'] == eid), None)
        if e is None:
            raise LedgerError('no such entry')
        if e.get('reverses'):
            raise LedgerError('a reversal cannot itself be reversed; post a new entry')
        if e.get('reversed_by'):
            raise LedgerError(f"entry {eid} was already reversed by #{e['reversed_by']}")
        return self.post(date or today(), f"Reversal of #{eid}: {e['memo']}"[:200], [(c, cr, dr) for c, dr, cr in e['lines']], reverses=eid)

def balances(entries, start='', end='') -> dict:
    out: dict = {}
    for e in entries:
        if start and e['date'] < start or (end and e['date'] > end):
            continue
        for c, dr, cr in e['lines']:
            b = out.setdefault(c, [0, 0])
            b[0] += dr
            b[1] += cr
    return out

def _rows(chart, bal):
    names = {r['code']: (r['name'], r['type']) for r in chart}
    codes = sorted(set(bal) | set(), key=lambda c: (c not in names, c))
    return [(c, *names.get(c, ('(not in chart)', '?')), bal[c]) for c in codes]

def trial_balance(chart, entries, end='') -> list:
    out = [f"Trial balance as at {end or 'latest'}", '']
    rows, td, tc = ([], 0, 0)
    for c, n, t, (dr, cr) in _rows(chart, balances(entries, '', end)):
        net = dr - cr
        d_, c_ = (net, 0) if net > 0 else (0, -net)
        td += d_
        tc += c_
        rows.append([c, n, money(d_) if d_ else '', money(c_) if c_ else ''])
    out += table(rows + [['', 'TOTAL', money(td), money(tc)]], ['Code', 'Account', 'Debit', 'Credit'])
    out += ['', 'BALANCED' if td == tc else f'OUT OF BALANCE by {money(td - tc)}']
    return out

def _sum(chart, bal, kind):
    rows = []
    for c, n, t, (dr, cr) in _rows(chart, bal):
        if t == kind:
            rows.append((c, n, (dr - cr) * NORMAL[t]))
    return rows

def sheet_totals(chart, entries, end='') -> dict:
    bal = balances(entries, '', end)
    t = {k: sum((r[2] for r in _sum(chart, bal, k))) for k in NORMAL}
    return {'assets': t['asset'], 'liabilities': t['liability'], 'equity': t['equity'], 'earnings': t['income'] - t['expense']}

def income_statement(chart, entries, start='', end='') -> list:
    bal = balances(entries, start, end)
    inc, exp = (_sum(chart, bal, 'income'), _sum(chart, bal, 'expense'))
    out = [f"Income statement {start or 'start'} to {end or 'latest'}", '', 'Income']
    out += [f'  {c:<8}{n:<30}{money(v):>14}' for c, n, v in inc]
    ti, te = (sum((r[2] for r in inc)), sum((r[2] for r in exp)))
    out += [f"  {'Total income':<38}{money(ti):>14}", '', 'Expenses']
    out += [f'  {c:<8}{n:<30}{money(v):>14}' for c, n, v in exp]
    return out + [f"  {'Total expenses':<38}{money(te):>14}", '', f"  {'NET INCOME':<38}{money(ti - te):>14}"]

def balance_sheet(chart, entries, end='') -> list:
    bal, t = (balances(entries, '', end), sheet_totals(chart, entries, end))
    out = [f"Balance sheet as at {end or 'latest'}", '']
    for title, kind, tot in (('Assets', 'asset', t['assets']), ('Liabilities', 'liability', t['liabilities']), ('Equity', 'equity', t['equity'])):
        out.append(title)
        out += [f'  {c:<8}{n:<30}{money(v):>14}' for c, n, v in _sum(chart, bal, kind)]
        if kind == 'equity':
            out.append(f"  {'':<8}{'Earnings to date (not yet closed)':<30}{money(t['earnings']):>14}")
        out += [f"  {'Total ' + title.lower():<38}{money(tot + (t['earnings'] if kind == 'equity' else 0)):>14}", '']
    le = t['liabilities'] + t['equity'] + t['earnings']
    return out + [f"Assets {money(t['assets'])}  =  Liabilities + Equity {money(le)}", 'BALANCED' if t['assets'] == le else 'OUT OF BALANCE']

def account_ledger(chart, entries, code, start='', end='') -> list:
    acct = next((r for r in chart if r['code'] == code), None)
    if not acct:
        return [f'unknown account {clean(code, 20)}']
    s = NORMAL[acct['type']]
    run = 0
    if start:
        b = balances(entries, '', (dt.date.fromisoformat(start) - dt.timedelta(days=1)).isoformat()).get(code, [0, 0])
        run = (b[0] - b[1]) * s
    out = [f"{code} {acct['name']} ({acct['type']})", '']
    rows = [['', start or '', 'opening balance', '', '', money(run)]]
    for e in entries:
        if start and e['date'] < start or (end and e['date'] > end):
            continue
        for c, dr, cr in e['lines']:
            if c == code:
                run += (dr - cr) * s
                rows.append([e['id'], e['date'], e['memo'], money(dr) if dr else '', money(cr) if cr else '', money(run)])
    return out + table(rows, ['#', 'Date', 'Memo', 'Debit', 'Credit', 'Balance'])

def inv_suggestions(led, invs):
    """Journal entries Invoicing implies and Accounting has not posted yet: [(ref, date, memo, lines)]."""
    posted = {e['ref'] for e in led.entries if e.get('ref')}
    out = []
    for r in invs:
        num, st = (clean(r.get('number', ''), 40).strip(), r.get('status'))
        try:
            c = cents(r.get('total'))
        except ValueError:
            continue
        if st not in ('sent', 'paid') or not num or c <= 0:
            continue
        try:
            d = day(r.get('date', '')).isoformat()
        except ValueError:
            d = today()
        who = clean(r.get('customer', ''), 40)
        if num not in posted:
            out.append((num, d, f'Invoice {num} {who}', [(AR, c, 0), (SALES, 0, c)]))
        if st == 'paid' and num + '/paid' not in posted:
            out.append((num + '/paid', today(), f'Payment of {num} {who}', [(CASH, c, 0), (AR, 0, c)]))
    return out

class Journal(Screen):
    title = 'Journal'

    def __init__(self, led, ctx):
        self.led, self.ctx, self.nav, self.msg, self.draft = (led, ctx, ListNav(0), '', '')
        self.help = 'a post  r reverse  Enter lines  Esc back   (entries are never deleted)'

    def rows(self):
        a, b = (self.ctx['from'], self.ctx['to'])
        return [e for e in self.led.entries if not (a and e['date'] < a) and (not (b and e['date'] > b))]

    def render(self, w, h):
        rows = self.rows()
        self.nav.resize(len(rows))
        top, end = self.nav.window(h - 5)
        t = table([[e['id'], e['date'], e['memo'], money(sum((l[1] for l in e['lines']))), f"reversal of #{e['reverses']}" if e.get('reverses') else f"reversed by #{e['reversed_by']}" if e.get('reversed_by') else ''] for e in rows[top:end]], ['#', 'Date', 'Memo', 'Amount', ''], maxw=w - 4)
        out = [f" period {self.ctx['from'] or 'start'} .. {self.ctx['to'] or 'latest'}   {len(rows)} entr{('y' if len(rows) == 1 else 'ies')}", t[0], t[1]]
        out += [('> ' if top + i == self.nav.sel else '  ') + l for i, l in enumerate(t[2:])]
        return out + (['', ' ' + self.msg] if self.msg else [])

    def _post(self, text):
        self.draft = text
        try:
            d, m, lines = parse_entry(text)
            e = self.led.post(d, m, lines)
            self.draft, self.msg = ('', f"posted entry #{e['id']}")
        except ValueError as ex:
            self.msg = 'REFUSED: ' + str(ex)
            return ('push', Message('Entry refused', [str(ex), '', 'Your text is kept: press a to fix it.']))

    def key(self, k):
        self.msg = ''
        rows = self.rows()
        if self.nav.key(k):
            return
        cur = rows[self.nav.sel] if rows else None
        if k == 'a':
            return ('push', Editor('Post entry', self.draft or f'{today()} ', on_save=self._post, hint='DATE memo / ACCOUNT dr|cr AMOUNT'))
        if k == 'r' and cur:
            return ('push', Confirm(f"Post a reversal of entry #{cur['id']}?", lambda: self._rev(cur['id'])))
        if k == 'enter' and cur:
            names = {r['code']: r['name'] for r in self.led.chart.items}
            return view(f"Entry #{cur['id']}", [f"{cur['date']}  {cur['memo']}", f"ref: {cur.get('ref') or '-'}", ''] + [f"  {c:<8}{names.get(c, '?'):<28}{(money(dr) if dr else ''):>14}{(money(cr) if cr else ''):>14}" for c, dr, cr in cur['lines']])
        if k == 'escape':
            return ('pop', None)

    def _rev(self, eid):
        try:
            self.msg = f"posted reversal #{self.led.reverse(eid)['id']}"
        except ValueError as e:
            self.msg = 'REFUSED: ' + str(e)

def make_accounting(host, e=None):
    ctx = {'from': '', 'to': ''}
    ns = NS()
    ns.chart = GData(host, CHART_SPEC, 'chart', guard=None)
    ns.led = Ledger(host, ns.chart)
    cm = master('code', ns.led.used, regex_norm('[A-Za-z0-9][A-Za-z0-9.-]{0,11}', 'account code'))

    def chart_guard(kind, rec, data, old=None):
        cm(kind, rec, data, old)
        if kind != 'remove' and old and (old.get('type') != rec.get('type')) and ns.led.used(old['code']):
            raise ValueError('the type of an account with postings cannot change')
    ns.chart.guard = chart_guard

    def rep(fn):
        return lambda: fn(ns.chart.items, ns.led.entries)
    ns._open = lambda v: ns._stash.append(account_ledger(ns.chart.items, ns.led.entries, v.strip(), ctx['from'], ctx['to']))
    ns._stash = []

    def prompt_ledger():

        def done(v):
            ns._stash.clear()
            ns._open(v)
            return view('Account ledger', ns._stash[-1])
        return ('push', Prompt('Account ledger', 'Account code:', '', done))

    def prompt_period():

        def done(v):
            a, _s, b = v.partition('..')
            try:
                a, b = (a.strip(), b.strip())
                for x in (a, b):
                    if x:
                        day(x)
                ctx['from'], ctx['to'] = (a, b)
            except ValueError as ex:
                return ('push', Message('Period', [str(ex), 'Use YYYY-MM-DD..YYYY-MM-DD (either side may be empty).']))
        return ('push', Prompt('Period', 'From..To (YYYY-MM-DD..YYYY-MM-DD, empty = all):', f"{ctx['from']}..{ctx['to']}" if ctx['from'] or ctx['to'] else '', done))

    def invoices():
        its = shared_items(host, 'invoices')
        if not its:
            return [nogrant('invoices', 'accounting'), '', 'Accounting works without it: post entries by hand.']
        out = [f'{len(its)} invoice(s) from Invoicing', '']
        out += table([[r.get('number', ''), r.get('customer', ''), r.get('total', ''), r.get('status', ''), r.get('due', ''), ', '.join((f"#{e['id']}" for e in ns.led.entries if e.get('ref', '').split('/')[0] == r.get('number') and e.get('ref')))] for r in its], ['Number', 'Customer', 'Total', 'Status', 'Due', 'Posted'])
        rec = sum((cents(r.get('balance') or r.get('total') or 0) for r in its if r.get('status') == 'sent' and _ok(r.get('balance') or r.get('total') or 0)))
        out += ['', f'Receivables (sent, unpaid): {money(rec)}', f'Books: accounts receivable balance {money(_ar(ns.led))}']
        voids = [r.get('number') for r in its if r.get('status') == 'void' and any((e.get('ref') == r.get('number') and (not e.get('reversed_by')) for e in ns.led.entries))]
        sug = inv_suggestions(ns.led, its)
        out += [f"WARNING: posted but now void, reverse the entry: {', '.join(map(str, voids))}"] if voids else []
        return out + ['', f"{len(sug)} suggested entr{('y' if len(sug) == 1 else 'ies')} not yet posted:"] + [f'  {r}  Dr {(AR if l[0][1] else CASH)} / Cr {(SALES if l[0][1] else AR)}  {money(max(l[0][1], l[0][2]))}' for r, _d, _m, l in sug]

    def post_suggested():
        sug = inv_suggestions(ns.led, shared_items(host, 'invoices'))
        if not sug:
            return ('push', Message('Post from invoices', ['Nothing to post (or invoices are not shared with this app).']))

        def go():
            done, bad = (0, [])
            for ref, d, m, lines in sug:
                try:
                    ns.led.post(d, m, lines, ref=ref)
                    done += 1
                except ValueError as ex:
                    bad.append(f'{ref}: {ex}')
            return ('push', Message('Post from invoices', [f"posted {done} entr{('y' if done == 1 else 'ies')}"] + bad))
        return ('push', Confirm(f"Post {len(sug)} entr{('y' if len(sug) == 1 else 'ies')} (Dr {AR} Receivable / Cr {SALES} Sales; Dr {CASH} / Cr {AR} for paid)?", go))
    m = suite('Accounting', 'Double-entry books. Debits must equal credits or the entry is refused; posted entries are reversed, never deleted. Trial balance and balance sheet are as at the period end; the income statement covers the period (set it with Period).', [('Chart of accounts', GList(ns.chart, 'Chart of accounts', host)), ('Journal (post and reverse entries)', Journal(ns.led, ctx)), ('Trial balance', lambda: trial_balance(ns.chart.items, ns.led.entries, ctx['to'])), ('Income statement', lambda: income_statement(ns.chart.items, ns.led.entries, ctx['from'], ctx['to'])), ('Balance sheet', lambda: balance_sheet(ns.chart.items, ns.led.entries, ctx['to'])), ('Account ledger', Act(prompt_ledger)), ('Period filter', Act(prompt_period)), ('Invoices from Invoicing (receivables)', invoices), ('Post suggested entries from invoices', Act(post_suggested))])
    m.ns = ns
    return m

def _ok(v):
    try:
        cents(v)
        return True
    except ValueError:
        return False

def _ar(led):
    return sum((dr - cr for e in led.entries for c, dr, cr in e['lines'] if c == AR))

def _first(f):
    return lambda host, e: (lambda r: r[0] if isinstance(r, tuple) else r)(f(host, e))
