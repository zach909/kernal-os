from __future__ import annotations
import qnum
import datetime as dt
from collections import defaultdict
from packkit import shared_items
from records import Data, RecordList, RecordForm
from specs import R
from ui import ListNav, Menu, Screen

def _time(s):
    """'YYYY-MM-DD HH:MM' or 'YYYY-MM-DD' -> datetime, or None."""
    s = str(s or '').strip()
    for fmt in ('%Y-%m-%d %H:%M', '%Y-%m-%d'):
        try:
            return dt.datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None

class Pick(Screen):
    """Choose a record from a shared folder; Enter opens a new-record form prefilled from it."""

    def __init__(self, title, rows, labels, make_form):
        self.title, self.rows, self.labels, self.make_form = (title, rows, labels, make_form)
        self.nav = ListNav(len(rows))
        self.help = 'up/down   Enter pick   Esc back'

    def render(self, w, h):
        if not self.rows:
            return ['', '  Nothing to pick: the shared folder is empty, or this app has not been granted it.', '  (kos grant APP space:NAME --level read). The app works without it.']
        top, end = self.nav.window(h - 1)
        return [('> ' if i == self.nav.sel else '  ') + self.labels[i][:w - 4] for i in range(top, end)]

    def key(self, k):
        if self.nav.key(k):
            return None
        if k == 'escape':
            return ('pop', None)
        if k == 'enter' and self.rows:
            return ('replace', self.make_form(self.rows[self.nav.sel]))

def _picker(host, data, space, label, fill):
    """Menu entry: pick from shared `space`; fill(rec) -> {field: value} prefilled into a new record of `data`."""
    rows = shared_items(host, space)
    labels = [str(r.get('name', '?')) + (f"  ({r.get('company') or r.get('department')})" if r.get('company') or r.get('department') else '') for r in rows]

    def form(r):
        rec = {f.key: f.default for f in data.spec.fields}
        rec.update({k: str(v)[:200] for k, v in fill(r).items() if k in rec})
        f = RecordForm(data, rec, lambda x: data.add(x) and None)
        f.title = 'New ' + data.spec.item
        return f
    n = f'{len(rows)} available' if rows else 'none: empty or not granted'
    return (f'{label} ({n})', lambda: ('push', Pick(label, rows, labels, form)))
SLA = {'urgent': (1, 4), 'high': (4, 24), 'normal': (8, 72), 'low': (24, 120)}

def support_report(tickets, now=None) -> list:
    now = now or dt.datetime.now()
    out, breaches, bad = ([], [], [])
    frs, ress, age_b, load = ([], [], defaultdict(int), defaultdict(int))
    for t in tickets:
        op = _time(t.get('opened'))
        if op is None:
            bad.append(t.get('subject', '?'))
            continue
        t1, t2 = SLA.get(t.get('priority'), SLA['normal'])
        fr, rs = (_time(t.get('first_response')), _time(t.get('resolved')))
        unresolved = t.get('status') in ('open', 'pending')
        age = qnum.qdiv((now - op).total_seconds(), 3600)
        if fr:
            frs.append(qnum.qdiv((fr - op).total_seconds(), 3600))
            if frs[-1] > t1:
                breaches.append(f"{t.get('subject', '')[:28]}: first response {frs[-1]:.1f}h > {t1}h ({t.get('priority')})")
        elif unresolved and age > t1:
            breaches.append(f"{t.get('subject', '')[:28]}: no first response after {age:.1f}h > {t1}h ({t.get('priority')})")
        if rs:
            ress.append(qnum.qdiv((rs - op).total_seconds(), 3600))
            if ress[-1] > t2:
                breaches.append(f"{t.get('subject', '')[:28]}: resolved in {ress[-1]:.1f}h > {t2}h ({t.get('priority')})")
        elif unresolved and age > t2:
            breaches.append(f"{t.get('subject', '')[:28]}: unresolved after {age:.1f}h > {t2}h ({t.get('priority')})")
        if unresolved:
            load[str(t.get('agent') or '(unassigned)')] += 1
            age_b['under 1 day' if age < 24 else '1-3 days' if age < 72 else '3-7 days' if age < 168 else 'over 7 days'] += 1
    out.append('SLA TARGETS (hours first response / resolution): ' + ', '.join((f'{p} {a}/{b}' for p, (a, b) in SLA.items())))
    out += ['', f'SLA BREACHES: {len(breaches)}'] + ['  ' + b for b in breaches]
    out += ['', 'Average first response: ' + (f'{qnum.qdiv(sum(frs), len(frs)):.1f} h' if frs else 'n/a'), 'Average resolution: ' + (f'{qnum.qdiv(sum(ress), len(ress)):.1f} h' if ress else 'n/a'), '', 'AGING OF OPEN TICKETS']
    out += [f'  {b:<14} {age_b.get(b, 0)}' for b in ('under 1 day', '1-3 days', '3-7 days', 'over 7 days')]
    out += ['', 'OPEN LOAD PER AGENT'] + [f'  {a:<20} {n}' for a, n in sorted(load.items(), key=lambda x: (-x[1], x[0]))]
    if bad:
        out += ['', "UNREADABLE 'opened' time (use YYYY-MM-DD HH:MM): " + ', '.join((str(b)[:20] for b in bad[:10]))]
    return out
SUPPORT = R('support', 'Support Desk', 'ticket', 'subject*; customer; agent; priority: choice(low|normal|high|urgent)=normal; status: choice(open|pending|resolved|closed)=open; opened*; first_response; resolved; channel: choice(email|phone|chat|web|other)=web; notes: long', status='status', done=('resolved', 'closed'), group='agent', list_cols=('subject', 'priority', 'agent', 'status', 'opened'), report=support_report, report_label='SLA breaches, aging, agent load', scope="times are typed as YYYY-MM-DD HH:MM; the SLA clock does not pause on 'pending'")

def _support(host, e):
    d = Data(host, SUPPORT)
    m = Menu('Support Desk', [('Tickets (R = SLA report)', lambda: ('push', _titled(RecordList(d), 'Tickets')))], [])
    m.entries.append(_picker(host, d, 'contacts', 'New ticket from a shared contact', lambda r: {'customer': r.get('name')}))
    m.entries.append(_picker(host, d, 'employees', 'New ticket assigned to an employee', lambda r: {'agent': r.get('name')}))
    m.nav.resize(len(m.entries))
    return m

def _titled(r, title):
    r.title = title
    return r
