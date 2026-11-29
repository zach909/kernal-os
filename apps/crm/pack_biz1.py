from __future__ import annotations
import qnum
import datetime as dt
import time
from packkit import shared_items
from records import Data, RecordList, RecordForm
from specs import R
from ui import ListNav, Menu, Screen, SpaceHost

def _n(v) -> qnum.Q:
    try:
        return qnum.Q(v)
    except (TypeError, ValueError):
        return qnum.Q(0, 1)

def _date(s):
    s = str(s or '')
    if len(s) < 10:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None

def _money(x) -> str:
    return f'{x:,.2f}'

def _today() -> dt.date:
    return dt.date.fromisoformat(time.strftime('%Y-%m-%d'))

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
STAGES = ('lead', 'qualified', 'proposal', 'negotiation', 'won', 'lost')
PROB = {'lead': 10, 'qualified': 25, 'proposal': 50, 'negotiation': 75, 'won': 100, 'lost': 0}
_W = 'weighted=value*IF(stage="lead",10,IF(stage="qualified",25,IF(stage="proposal",50,IF(stage="negotiation",75,IF(stage="won",100,0)))))/100'

def crm_report(deals, acts, on=None, stale_days=30) -> list:
    on = on or _today()
    open_ = [d for d in deals if d.get('stage') not in ('won', 'lost')]
    out = ['PIPELINE VALUE BY STAGE', '']
    for st in STAGES:
        ds = [d for d in deals if d.get('stage') == st]
        out.append(f"  {st:<12} {len(ds):>3} deal(s) {_money(sum((_n(d.get('value')) for d in ds))):>14}  ({PROB[st]}%)")
    fc = sum((qnum.qdiv(_n(d.get('value')) * PROB.get(d.get('stage'), 0), 100) for d in open_))
    out += ['', f'FORECAST (open deals x stage probability): {_money(fc)}', f"Won to date: {_money(sum((_n(d.get('value')) for d in deals if d.get('stage') == 'won')))}", '']
    last = {}
    for a in acts:
        d = _date(a.get('date'))
        k = str(a.get('deal', '')).strip().lower()
        if d and k and (k not in last or d > last[k]):
            last[k] = d
    out.append(f'STALE DEALS (no activity for {stale_days}+ days, as of {on})')
    stale = []
    for d in open_:
        seen = last.get(str(d.get('name', '')).strip().lower())
        opened = _date(d.get('opened'))
        ref = max([x for x in (seen, opened) if x], default=None)
        if ref is None:
            stale.append((10 ** 6, d, 'no date at all'))
            continue
        age = (on - ref).days
        if age >= stale_days:
            stale.append((age, d, f'last activity {ref}'))
    for age, d, why in sorted(stale, key=lambda x: -x[0]):
        out.append(f"  {str(d.get('name', ''))[:26]:<26} {str(d.get('stage')):<12} {_money(_n(d.get('value'))):>12}  {why}" + (f' ({age} days)' if age < 10 ** 6 else ''))
    return out + ([] if stale else ['  none'])

def overdue_followups(acts, on=None) -> list:
    on = (on or _today()).isoformat()
    od = [a for a in acts if a.get('follow_up') and _date(a['follow_up']) and (a['follow_up'] < on) and (a.get('done') != 'yes')]
    return [f'OVERDUE FOLLOW-UPS as of {on}: {len(od)}', ''] + [f"  {a['follow_up']}  {str(a.get('deal') or a.get('contact') or '?')[:24]:<24} {a.get('kind', '')}: {str(a.get('note', ''))[:30]}" for a in sorted(od, key=lambda a: a['follow_up'])]
CRM_CONTACTS = R('crm_contacts', 'CRM contacts', 'contact', 'name*; account; role; email: email; phone: phone; notes: long', list_cols=('name', 'account', 'email'))
CRM_ACCOUNTS = R('crm_accounts', 'Accounts', 'account', 'name*; industry; owner; website: url; notes: long', list_cols=('name', 'industry', 'owner'))
CRM_ACTS = R('crm_acts', 'Activities', 'activity', 'deal*; contact; kind: choice(call|email|meeting|note|task)=note; date: date*; follow_up: date; done: bool=no; note', due='follow_up', report=overdue_followups, report_label='Overdue follow-ups', list_cols=('deal', 'kind', 'date', 'follow_up', 'done'))

def _crm(host, e):
    acts = Data(host, CRM_ACTS, 'acts')
    deals = R('crm_deals', 'Deals', 'deal', 'name*; account; contact; stage: choice(' + '|'.join(STAGES) + ')=lead; value: money; opened: date; close_date: date; owner; weighted: money', calc=(_W,), status='stage', done=('won', 'lost'), amount='value', due='close_date', list_cols=('name', 'account', 'stage', 'value', 'weighted'), report=lambda items: crm_report(items, acts.items), report_label='Pipeline, forecast, stale deals')
    dd = Data(SpaceHost(host, 'deals'), deals)
    parts = [('Deals', 'deals', deals), ('Accounts', 'accounts', CRM_ACCOUNTS), ('Contacts', 'contacts', CRM_CONTACTS), ('Activities and follow-ups', 'acts', CRM_ACTS)]
    m = _menu(host, 'CRM', parts, ['Press R inside Deals for pipeline, forecast and stale deals; R inside Activities for overdue follow-ups.', ''])
    m.entries[0] = ('Deals', lambda: ('push', _titled(RecordList(dd), 'Deals')))
    m.entries.append(_picker(host, dd, 'contacts', 'New deal for a shared contact', lambda r: {'contact': r.get('name'), 'account': r.get('company')}))
    m.entries.append(_picker(host, dd, 'employees', 'New deal owned by an employee', lambda r: {'owner': r.get('name')}))
    m.nav.resize(len(m.entries))
    return m

def _titled(r, title):
    r.title = title
    return r
