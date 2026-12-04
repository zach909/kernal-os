from __future__ import annotations
import qnum
import datetime as dt
from records import Data, RecordList
from specs import R
from ui import Message, Prompt, Screen, TextView, bar, table, today, wrap
MAXN = 5000

def valid_date(s: str):
    try:
        return dt.date.fromisoformat(str(s))
    except ValueError:
        return None

def _records(host, entry, spec, key='records'):
    r = RecordList(Data(host, spec, key))
    r.title = entry.title
    return r

def expiring(items: list, on: str, days: int=30) -> list:
    d0 = valid_date(on)
    rows = []
    for r in items[:MAXN]:
        for label, key in (('event/travel', 'date'), ('expires', 'expiry')):
            d = valid_date(r.get(key, ''))
            if d and d0 and ((d - d0).days <= days):
                rows.append(((d - d0).days, str(r.get('title', ''))[:30], str(r.get('kind', '')), label, d.isoformat()))
    rows.sort()
    if not rows:
        return [f'nothing in the next {days} days']
    return table([['PAST' if n < 0 else 'today' if n == 0 else f'in {n}d', t, k, lab, d] for n, t, k, lab, d in rows], ['When', 'Title', 'Kind', 'What', 'Date'])

def _tickets_spec():
    s = R('tickets', 'Tickets and Passes', 'ticket', 'title*; kind: choice(train|flight|bus|event|id-card|other)=event; date: date; seat; reference; expiry: date; notes: long', due='expiry', list_cols=('title', 'kind', 'date', 'seat', 'expiry'), blurb='Keep ticket, boarding pass, event pass and ID-card details as plain text. Press R for what is coming up or expired.', report_label='Expiring soon (30 days) and past', scope='Text records only; no payments, scanning or digital identity.')
    s.report = lambda items: expiring(items, today())
    return s

def make_tickets(host, entry):
    return _records(host, entry, _tickets_spec())
