from __future__ import annotations
import qnum
from collections import defaultdict
from packkit import shared_items
from records import Data, RecordList, RecordForm
from specs import R
from ui import ListNav, Menu, Screen

def _n(v) -> qnum.Q:
    try:
        return qnum.Q(v)
    except (TypeError, ValueError):
        return qnum.Q(0, 1)

def _money(x) -> str:
    return f'{x:,.2f}'

def _list(host, spec, key, title):
    r = RecordList(Data(host, spec, key))
    r.title = title
    return r

def _menu(host, title, parts, intro):
    """parts: (label, vault key, spec) registers."""
    ents = []
    for label, key, spec in parts:
        ents.append((label, lambda k=key, s=spec, l=label: ('push', _list(host, s, k, l))))
    return Menu(title, ents, intro)
STAGES = ('lead', 'qualified', 'proposal', 'negotiation', 'won', 'lost')
SALES_TARGETS = R('sales_targets', 'Targets', 'target', 'rep*; month*; target: money*', amount='target', group='rep', list_cols=('rep', 'month', 'target'), scope='month is YYYY-MM')

def sales_report(quotes, targets, deals=None, invoices=None) -> list:
    won = [q for q in quotes if q.get('status') == 'won']
    lost = [q for q in quotes if q.get('status') == 'lost']
    open_ = [q for q in quotes if q.get('status') in ('draft', 'sent')]
    out = [f"Open pipeline (draft + sent): {_money(sum((_n(q.get('total')) for q in open_)))} in {len(open_)} quote(s)"]
    out.append(f'Won: {len(won)}  Lost: {len(lost)}  Win rate: ' + (f'{qnum.qdiv(100 * len(won), len(won) + len(lost)):.1f}%' if won or lost else 'n/a'))
    out.append('Average won deal size: ' + (_money(qnum.qdiv(sum((_n(q.get('total')) for q in won)), len(won))) if won else 'n/a'))
    act, tgt = (defaultdict(qnum.Q), defaultdict(qnum.Q))
    for q in won:
        act[str(q.get('rep', '?')), str(q.get('date', ''))[:7]] += _n(q.get('total'))
    for t in targets:
        tgt[str(t.get('rep', '?')), str(t.get('month', ''))[:7]] += _n(t.get('target'))
    out += ['', 'TARGET VS ACTUAL (won totals)', f"  {'rep':<14} {'month':<8} {'target':>12} {'actual':>12}  attainment"]
    for k in sorted(set(act) | set(tgt)):
        t, a = (tgt.get(k, qnum.Q(0, 1)), act.get(k, qnum.Q(0, 1)))
        out.append(f'  {str(k[0])[:14]:<14} {k[1]:<8} {_money(t):>12} {_money(a):>12}  ' + (f'{qnum.qdiv(100 * a, t):.0f}%' if t else 'no target'))
    out += ['', "CRM DEALS (shared 'deals' folder)"]
    od = [d for d in deals or [] if d.get('stage') not in ('won', 'lost')]
    if not deals:
        out.append("  none: empty, or this app has not been granted 'deals'")
    for st in STAGES[:4]:
        ds = [d for d in od if d.get('stage') == st]
        if ds:
            out.append(f"  {st:<12} {len(ds):>3} deal(s) {_money(sum((_n(d.get('value')) for d in ds))):>14}")
    out += ['', "BILLED VS TARGET (shared 'invoices' folder; paid + sent, by due month)"]
    if not invoices:
        return out + ["  none: empty, or this app has not been granted 'invoices'"]
    billed, mt = (defaultdict(qnum.Q), defaultdict(qnum.Q))
    for i in invoices:
        if i.get('status') in ('paid', 'sent'):
            billed[str(i.get('due', ''))[:7]] += _n(i.get('total'))
    for (_r, m), v in tgt.items():
        mt[m] += v
    for m in sorted(set(billed) | set(mt)):
        out.append(f'  {m:<8} target {_money(mt.get(m, 0)):>12}  billed {_money(billed.get(m, 0)):>12}')
    return out

def _sales(host, e):
    tg = Data(host, SALES_TARGETS, 'targets')
    q = R('sales_quotes', 'Quotes and orders', 'quote', 'number*; customer*; rep*; date: date*; kind: choice(quote|order)=quote; status: choice(draft|sent|won|lost)=draft; qty: number*=1; unit_price: money*=0; discount_pct: percent*=0; tax_pct: percent*=0; subtotal: money; total: money', calc=('subtotal=qty*unit_price', 'total=ROUND(qty*unit_price*(1-discount_pct/100)*(1+tax_pct/100),2)'), status='status', done=('won', 'lost'), amount='total', group='rep', list_cols=('number', 'customer', 'rep', 'status', 'total'), report=lambda items: sales_report(items, tg.items, shared_items(host, 'deals'), shared_items(host, 'invoices')), report_label='Pipeline, win rate, targets')
    return _menu(host, 'Sales Management', [('Quotes and orders (R = report)', 'quotes', q), ('Targets per rep and month', 'targets', SALES_TARGETS)], [])
