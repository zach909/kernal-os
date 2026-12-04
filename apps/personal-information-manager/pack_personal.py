from __future__ import annotations
import qnum
import datetime as dt
from records import Data, RecordList
from specs import R
from ui import Menu, Message, Prompt, Screen, SpaceHost, TextView, bar, table, today, wrap
MAXN = 5000

def valid_date(s: str):
    try:
        return dt.date.fromisoformat(str(s))
    except ValueError:
        return None

class SubList(RecordList):
    """A RecordList opened from a menu: Esc goes back instead of quitting the app."""

    def key(self, k):
        act = super().key(k)
        return ('pop', None) if act == ('quit',) else act

def read_shared(host, space: str, uses) -> tuple:
    """-> (items, why_empty). Only reads; empty with a reason when the folder is not granted or empty."""
    if space not in uses:
        return ([], f"this app does not declare '{space}'")
    sh = SpaceHost(host, space)
    ks = sh.keys()
    if getattr(sh, 'error', ''):
        return ([], f'not granted: {sh.error}')
    if 'records' not in ks:
        return ([], f"'{space}' is empty or not shared with this app (kos grant APP space:{space} --level read)")
    try:
        items = qnum.jloads(sh.get('records') or '{}').get('items', [])
    except (ValueError, AttributeError):
        return ([], f"'{space}' could not be read")
    return ([i for i in items[:MAXN] if isinstance(i, dict)], '')

def occurs(ev: dict, day: dt.date) -> bool:
    d0 = valid_date(ev.get('date', ''))
    if not d0 or day < d0:
        return False
    u = valid_date(ev.get('until', '')) if ev.get('until') else None
    if u and day > u:
        return False
    r = ev.get('repeat', 'none')
    return day == d0 if r in ('none', '', None) else True if r == 'daily' else (day - d0).days % 7 == 0 if r == 'weekly' else day.day == d0.day if r == 'monthly' else (day.month, day.day) == (d0.month, d0.day) if r == 'yearly' else False

def agenda(events: list, tasks: list, start: dt.date, days: int=14) -> list:
    out = []
    for i in range(max(1, min(days, 60))):
        d = start + dt.timedelta(days=i)
        todays = sorted((e for e in events if occurs(e, d)), key=lambda e: str(e.get('start', '')))
        due = [t for t in tasks if t.get('status') != 'done' and t.get('due') == d.isoformat()]
        if not todays and (not due):
            continue
        out.append(f"{d.isoformat()} {d.strftime('%a')}")
        out += [f"   {str(e.get('start', '')):<6}{str(e.get('title', ''))[:60]}" for e in todays]
        out += [f"   task  {str(t.get('title', ''))[:60]} ({t.get('priority', '')})" for t in due]
    od = [t for t in tasks if t.get('status') != 'done' and valid_date(t.get('due', '')) and (t['due'] < start.isoformat())]
    if od:
        out += ['', 'Overdue tasks:'] + [f"   {t['due']}  {str(t.get('title', ''))[:60]}" for t in od[:50]]
    open_nodue = [t for t in tasks if t.get('status') != 'done' and (not t.get('due'))]
    if open_nodue:
        out += ['', 'Open tasks without a date:'] + [f"   {str(t.get('title', ''))[:60]}" for t in open_nodue[:30]]
    return out or ['nothing scheduled']
NOTES = R('quick_notes', 'Quick notes', 'note', 'title*; text: long', list_cols=('title', 'text'), blurb='Your own quick notes, kept only in this app.')

class PIM(Menu):

    def __init__(self, host, entry):
        self.host, self.uses = (host, list(entry.uses))
        super().__init__(entry.title, [('Agenda: next 14 days', lambda: ('push', TextView('Agenda', self.agenda()))), ('Contacts', lambda: ('push', TextView('Contacts', self.contacts()))), ('Quick notes', lambda: ('push', SubList(Data(host, NOTES, 'notes'))))], ['One agenda over the Calendar, Task and Contact folders you have granted this app (read only).', "Edit them in their own apps; notes here are this app's own."])

    def agenda(self):
        ev, why1 = read_shared(self.host, 'calendar', self.uses)
        tk, why2 = read_shared(self.host, 'tasks', self.uses)
        lines = agenda(ev, tk, dt.date.today())
        notes = [w for w in (why1, why2) if w]
        return lines + ([''] + [f'! {w}' for w in notes] if notes else [])

    def contacts(self):
        cs, why = read_shared(self.host, 'contacts', self.uses)
        if not cs:
            return [why or 'no contacts']
        return table([[c.get('name', ''), c.get('email', ''), c.get('phone', '')] for c in sorted(cs, key=lambda c: str(c.get('name', '')).lower())[:300]], ['Name', 'Email', 'Phone'])

def make_pim(host, entry):
    return PIM(host, entry)
