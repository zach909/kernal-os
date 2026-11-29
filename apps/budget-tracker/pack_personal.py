from __future__ import annotations
import qnum
import re
from records import Data, RecordList
from specs import R
from ui import Menu, Message, Prompt, Screen, TextView, bar, table, today, wrap
MAXN = 5000
ZERO = qnum.Dec(0)

def dec(v) -> qnum.Dec:
    """A finite Decimal from user text, or 0."""
    try:
        d = qnum.Dec(str(v).replace(',', '').strip())
    except (ValueError, ValueError):
        return ZERO
    return d if d.is_finite() and abs(d) < qnum.Dec(10) ** 15 else ZERO

def money(d: qnum.Dec) -> str:
    return f"{d.quantize(qnum.Dec('0.01')):,.2f}"

class SubList(RecordList):
    """A RecordList opened from a menu: Esc goes back instead of quitting the app."""

    def key(self, k):
        act = super().key(k)
        return ('pop', None) if act == ('quit',) else act
BUDGETS = R('budgets', 'Budgets', 'budget', 'category*; limit: money*', list_cols=('category', 'limit'), blurb='One line per category with its monthly limit.')
TXNS = R('transactions', 'Transactions', 'transaction', 'date: date*; kind: choice(expense|income)=expense; category*; amount: money*; note', list_cols=('date', 'kind', 'category', 'amount', 'note'), amount='amount', group='category', blurb='Record income and expenses. Dates are YYYY-MM-DD; amounts are positive.')

def month_summary(budgets: list, txns: list, month: str) -> list:
    if not re.fullmatch('\\d{4}-(0[1-9]|1[0-2])', month or ''):
        return ['month must look like 2026-03']
    limits, spent, income, skipped = ({}, {}, ZERO, 0)
    names = {}
    for b in budgets[:MAXN]:
        c = str(b.get('category', '')).strip()
        if c:
            names.setdefault(c.lower(), c[:20])
            limits[c.lower()] = limits.get(c.lower(), ZERO) + dec(b.get('limit'))
    for t in txns[:MAXN]:
        if not str(t.get('date', '')).startswith(month):
            continue
        amt = dec(t.get('amount'))
        if amt <= 0:
            skipped += 1
            continue
        if t.get('kind') == 'income':
            income += amt
            continue
        c = str(t.get('category', '')).strip()
        names.setdefault(c.lower(), c[:20])
        spent[c.lower()] = spent.get(c.lower(), ZERO) + amt
    out, tot_spent, tot_limit = ([f'Month {month}', ''], sum(spent.values(), ZERO), sum(limits.values(), ZERO))
    rows, top = ([], max([qnum.Q(max(limits.get(k, ZERO), spent.get(k, ZERO))) for k in names] or [0]))
    for k in sorted(names):
        lim, sp = (limits.get(k), spent.get(k, ZERO))
        flag = 'no budget' if lim is None else 'OVER by ' + money(sp - lim) if sp > lim else ''
        rows.append([names[k], money(lim) if lim is not None else '-', money(sp), money(lim - sp) if lim is not None else '-', flag])
    out += table(rows, ['Category', 'Budget', 'Spent', 'Left', 'Flag']) if rows else ['no categories yet']
    out += ['', 'Spent (#) against budget (.):']
    for k in sorted(names):
        sp, lim = (qnum.Q(spent.get(k, ZERO)), qnum.Q(limits.get(k, ZERO)))
        out.append(f"  {names[k]:<20} {bar(sp, top, 30, '#'):<30}")
        out.append(f"  {'':<20} {bar(lim, top, 30, '.'):<30}")
    out += ['', f'Income {money(income)}   Expenses {money(tot_spent)}   Net {money(income - tot_spent)}', f'Budgeted {money(tot_limit)}   Left of budget {money(tot_limit - tot_spent)}']
    if skipped:
        out.append(f'{skipped} transaction(s) with zero or negative amounts were ignored.')
    return out

class BudgetMenu(Menu):

    def __init__(self, host, title):
        self.host = host
        super().__init__(title, [('Transactions', lambda: ('push', SubList(Data(host, TXNS, 'txns')))), ('Budgets by category', lambda: ('push', SubList(Data(host, BUDGETS, 'budgets')))), ('Month summary (this month)', lambda: self.show(today()[:7])), ('Month summary (choose month)', lambda: ('push', Prompt('Month', 'Month (YYYY-MM):', today()[:7], lambda v: self.show(v.strip()))))], ['Monthly budget, income and expenses. Amounts are typed in; nothing is linked to a bank.'])

    def show(self, month):
        lines = month_summary(Data(self.host, BUDGETS, 'budgets').items, Data(self.host, TXNS, 'txns').items, month)
        return ('push', TextView('Summary ' + month, lines))

def make_budget(host, entry):
    return BudgetMenu(host, entry.title)
