from __future__ import annotations
import qnum
from records import Data, RecordList
from specs import R
from ui import Message, Prompt, Screen, TextView, bar, table, today, wrap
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

def pct(d: qnum.Dec) -> str:
    return f"{d.quantize(qnum.Dec('0.01')):+.2f}%"
WATCH = R('watchlist', 'Market Watchlist', 'symbol', 'symbol*; name; price: number*; prev_close: number; shares: number; cost_per_share: number; alert_above: number; alert_below: number; updated: date', list_cols=('symbol', 'price', 'shares', 'alert_above', 'alert_below'), blurb='Prices are typed by you (there is no live market data). Add a symbol, its price, and optionally shares and cost per share; press R for profit/loss, flags and allocation.', report_label='Portfolio', scope='Prices are typed in by hand; no live data.')

def analyse(items: list) -> dict:
    rows, tv, tc = ([], ZERO, ZERO)
    for r in items[:MAXN]:
        price, sh, cps, prev = (dec(r.get('price')), dec(r.get('shares')), dec(r.get('cost_per_share')), dec(r.get('prev_close')))
        value, cost = (price * sh, cps * sh)
        row = {'symbol': str(r.get('symbol', ''))[:12], 'price': price, 'shares': sh, 'value': value, 'cost': cost, 'pl': value - cost if cost else None, 'pl_pct': qnum.qdiv(price - cps, cps) * 100 if cps > 0 else None, 'day_pct': qnum.qdiv(price - prev, prev) * 100 if prev > 0 else None, 'flags': []}
        up, lo = (dec(r.get('alert_above')), dec(r.get('alert_below')))
        if up and price >= up:
            row['flags'].append(f'ABOVE {up.normalize():f}')
        if lo and price <= lo:
            row['flags'].append(f'BELOW {lo.normalize():f}')
        tv += value
        tc += cost
        rows.append(row)
    return {'rows': rows, 'value': tv, 'cost': tc, 'pl': tv - tc, 'pl_pct': qnum.qdiv(tv - tc, tc) * 100 if tc > 0 else None}

def watch_report(items: list) -> list:
    a = analyse(items)
    if not a['rows']:
        return ['no symbols yet']
    fmt = lambda x, f: '-' if x is None else f(x)
    out = table([[r['symbol'], money(r['price']), f"{r['shares'].normalize():f}", money(r['value']), fmt(r['pl'], money), fmt(r['pl_pct'], pct), fmt(r['day_pct'], pct), ' '.join(r['flags'])] for r in a['rows']], ['Symbol', 'Price', 'Shares', 'Value', 'P/L', 'P/L %', 'Day %', 'Flag'])
    out += ['', f"Total value {money(a['value'])}   cost {money(a['cost'])}   P/L {money(a['pl'])}" + (f" ({pct(a['pl_pct'])})" if a['pl_pct'] is not None else ''), '', 'Allocation by value (prices as you last typed them):']
    held = sorted((r for r in a['rows'] if r['value'] > 0), key=lambda r: -r['value'])
    for r in held:
        out.append(f"  {r['symbol']:<12} {bar(qnum.Q(r['value']), qnum.Q(a['value']), 24):<24} {qnum.qdiv(r['value'], a['value']) * 100:5.1f}%")
    return out + ([] if held else ['  (no holdings: add shares to see allocation)'])
WATCH.report = watch_report

def _records(host, entry, spec, key='records'):
    r = RecordList(Data(host, spec, key))
    r.title = entry.title
    return r

def make_watch(host, entry):
    return _records(host, entry, WATCH)
