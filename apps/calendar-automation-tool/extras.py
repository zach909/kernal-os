from __future__ import annotations
import qnum
import datetime as dt
import re
from workbench import Tool, TOOLS
_DAYS = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']

def recur(text: str, days: int=30, start: dt.date | None=None) -> list:
    """Rules: 'every weekday 09:00 Standup' | 'every monday 14:00 Review' |
    'every 2 weeks tuesday 10:00 Sync' | 'daily 08:00 Pills' | 'monthly on 15 09:00 Payroll'"""
    start = start or dt.date.today()
    out, bad = ([], [])
    for raw in text.split('\n'):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        m = re.match('^every\\s+(weekday|day|' + '|'.join(_DAYS) + ')\\s+(\\d{1,2}:\\d{2})\\s+(.+)$', line, re.I) or re.match('^(daily)\\s+(\\d{1,2}:\\d{2})\\s+(.+)$', line, re.I)
        m2 = re.match('^every\\s+(\\d+)\\s+weeks?\\s+(' + '|'.join(_DAYS) + ')\\s+(\\d{1,2}:\\d{2})\\s+(.+)$', line, re.I)
        m3 = re.match('^monthly\\s+on\\s+(\\d{1,2})\\s+(\\d{1,2}:\\d{2})\\s+(.+)$', line, re.I)
        for i in range(days):
            d = start + dt.timedelta(days=i)
            hit = None
            if m:
                w = m.group(1).lower()
                if w in ('day', 'daily') or (w == 'weekday' and d.weekday() < 5) or w == _DAYS[d.weekday()]:
                    hit = (m.group(2), m.group(3))
            elif m2:
                if _DAYS[d.weekday()] == m2.group(2).lower() and (d - start).days // 7 % int(m2.group(1)) == 0:
                    hit = (m2.group(3), m2.group(4))
            elif m3 and d.day == int(m3.group(1)):
                hit = (m3.group(2), m3.group(3))
            if hit:
                out.append((d.isoformat(), hit[0].zfill(5), hit[1]))
        if not (m or m2 or m3):
            bad.append(line)
    return [f'{d} {t}  {title}' for d, t, title in sorted(out)] + ([''] + [f'? could not read: {b}' for b in bad] if bad else []) or ['no rules']
TOOLS.update({'recur': Tool('recur', 'Expand recurring-event rules', lambda t, p: recur(t, int(p or 30)), 'How many days ahead? (30)', 'every weekday 09:00 Standup\nevery 2 weeks tuesday 10:00 Sync\nmonthly on 15 09:00 Payroll\n')})
