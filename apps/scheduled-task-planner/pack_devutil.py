from __future__ import annotations
import qnum
import re
import time
from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import datetime, timedelta
from packkit import shared_add, shared_items
from records import Data, RecordList
from specs import R
from ui import Editor, Menu, Message, SpaceHost, Store, TextView, bar, table, wrap
CAP = 100000
MAXLINES = 5000

def clean(s: str) -> str:
    """Pasted text may hold control / escape characters: never put them on the screen."""
    return ''.join((c if c.isprintable() else ' ' * 4 if c == '\t' else '?' for c in s))

def lines_of(text: str, n: int=MAXLINES) -> list:
    return [l[:2000] for l in text.replace('\r\n', '\n').replace('\r', '\n').split('\n')][:n]

def _render(fn, text: str) -> list:
    try:
        out = fn(text[:CAP])
    except ValueError as e:
        out = [f'error: {e}']
    except RecursionError:
        out = ['error: input is nested too deeply']
    except Exception as e:
        out = [f'error: could not process this input ({type(e).__name__})']
    res = []
    for l in out[:2000]:
        res += wrap(clean(str(l)), 78)
    return res[:2000] or ['(nothing to show)']
LOGS = R('logs', 'Saved logs', 'log', 'name*; text: long*')
NO_LOGS = ['No saved logs to show. Either none are saved yet, or this app has not been granted read access to the', "shared folder 'logs' (the owner of the machine can run: kos grant APP space:logs --level read).", 'Nothing is lost: paste the text into any tool instead.']

def _suite(title: str, key: str, tools: list, intro: list, role: str=''):
    """tools: (label, fn(text) -> lines, sample, hint[, prefix]). One Menu; each tool is an Editor and Ctrl-R shows the result.
    role 'owner': Log Viewer keeps saved logs in the shared space `logs`; role 'user': reads them (read-only)."""

    def make(host, entry):
        store = Store(host)

        def opener(i):
            label, fn, sample, hint = tools[i][:4]

            def go():
                saved = store.load(f'{key}.{i}', None)
                text = saved if isinstance(saved, str) else sample

                def save(t):
                    store.save(f'{key}.{i}', t[:CAP])

                def run(ed):
                    return ('push', TextView(label, _render(fn, ed.area.text)))
                extra = {'ctrl-r': run}
                if role == 'owner':

                    def keep(ed):
                        ok = shared_add(SpaceHost(host, 'logs'), 'logs', {'name': f"{label[:20]} {time.strftime('%Y-%m-%d %H:%M')}", 'text': ed.area.text[:CAP]})
                        ed.flash = 'saved to the logs folder' if ok else 'could not save (folder full or refused)'
                    extra['ctrl-g'] = keep
                return ('push', Editor(label, text, on_save=save, extra_keys=extra, hint='Ctrl-R run   ' + ('Ctrl-G keep as a saved log   ' if role == 'owner' else '') + hint))
            return go

        def pick_log():
            items = [r for r in shared_items(SpaceHost(host, 'logs'), 'logs') if isinstance(r.get('text'), str)][:200]
            if not items:
                return ('push', Message('Saved logs', NO_LOGS))

            def with_tool(text):
                return ('push', Menu('Run on this log', [(t[0], lambda t=t: ('push', TextView(t[0], _render(t[1], (t[4] if len(t) > 4 else '') + text[:CAP])))) for t in tools]))
            return ('push', Menu('Saved logs', [(str(r.get('name', '?'))[:60], lambda r=r: with_tool(r['text'])) for r in items]))
        entries = [(t[0], opener(i)) for i, t in enumerate(tools)]
        if role == 'owner':
            entries.append(('Saved logs (shared folder: add, edit, delete)', lambda: ('push', RecordList(Data(SpaceHost(host, 'logs'), LOGS)))))
            entries.append(('Run a tool on a saved log', pick_log))
        elif role == 'user':
            entries.append(('Run a tool on a saved log (read-only)', pick_log))
        return Menu(title, entries, intro)
    return make

def _iso(s: str):
    """'2024-03-05', '2024-03-05T10:20[:30][.5][Z|+01:00]' -> naive UTC datetime, or None."""
    m = re.match('^(\\d{4})-(\\d\\d)-(\\d\\d)(?:[T ](\\d\\d):(\\d\\d)(?::(\\d\\d))?)?(?:[.,]\\d+)?\\s*(Z|[+-]\\d\\d:?\\d\\d)?', s.strip())
    if not m:
        return None
    y, mo, d, h, mi, sec, tz = m.groups()
    try:
        t = datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(sec or 0))
    except ValueError:
        return None
    return t - timedelta(minutes=_off(tz))

def _off(tz) -> int:
    if not tz or tz == 'Z':
        return 0
    sign = -1 if tz[0] == '-' else 1
    d = tz[1:].replace(':', '')
    return sign * (int(d[:2]) * 60 + int(d[2:4]))
_HINTS = [('KeyError', '', 'The dict has no such key. Check the spelling, print d.keys(), or use d.get(key, default).'), ('IndexError', '', 'An index is past the end of the list/string. Check len(...) first; an empty list is a common cause.'), ('AttributeError', 'NoneType', 'Something you expected to be an object is None: a function returned nothing, or a lookup found nothing. Check what was assigned just before this line.'), ('AttributeError', '', "That object has no such attribute. Check the spelling and the object's real type (print(type(x)))."), ('TypeError', 'not subscriptable', 'You indexed something that is not a list/dict (often None or a function you forgot to call).'), ('TypeError', 'NoneType', 'A value is None where a real value was needed.'), ('TypeError', 'argument', "Wrong number or kind of arguments in a call. Compare the call with the function's definition."), ('TypeError', 'unsupported operand|can only concatenate', 'Mixed types in an operator, such as str + int. Convert one side (int(), str()).'), ('ValueError', 'invalid literal', 'A string could not be turned into a number. Strip spaces and check the input.'), ('ValueError', '', 'The right kind of value but not an acceptable one. Print the value just before this line.'), ('NameError', '', 'A name is used before it is defined or is misspelled (or an import is missing).'), ('UnboundLocalError', '', 'A local variable is read before it is assigned on that path.'), ('(ModuleNotFound|Import)Error', '', 'The module is not installed or the name is wrong. Check the spelling and that the package is available.'), ('ZeroDivisionError', '', 'Dividing by zero: guard the divisor, or check why it is 0.'), ('FileNotFoundError', '', 'The path does not exist from where the program runs. Check the working directory and spelling.'), ('PermissionError', '', 'The program is not allowed to use that file or port.'), ('RecursionError', '', 'A function keeps calling itself. Look for a missing or unreachable base case.'), ('UnicodeDecodeError', '', 'Bytes are not in the encoding assumed. Open the file with the right encoding= or in binary mode.'), ('JSONDecodeError', '', 'The text is not valid JSON (empty response, trailing comma or single quotes are common).'), ('(Connection|Timeout)\\w*Error', '', 'The other side refused or did not answer. Check the address, port and that the service is up.'), ('MemoryError', '', 'Out of memory: process in chunks or avoid building the whole thing in memory.'), ('AssertionError', '', 'An assert failed: the condition on that line was false.'), ('StopIteration', '', 'An iterator ran out. Check for next() on an empty iterator.'), ('(Syntax|Indentation|Tab)Error', '', 'The code is malformed at or just before the line shown: look for a missing colon, bracket or quote, or mixed tabs and spaces.'), ('ReferenceError', '', 'A JavaScript name is not defined in this scope (typo, missing import, or used before let/const).'), ('TypeError', 'Cannot read propert', 'A value is undefined or null where you read a property. Check what produced it, or use optional chaining (a?.b).'), ('TypeError', 'is not a function', 'The thing called is not a function: wrong name, missing import, or it is undefined.'), ('RangeError', '', 'A value is out of its allowed range, or recursion is too deep.')]

def hint(etype: str, msg: str) -> str:
    base = etype.rsplit('.', 1)[-1]
    for t, m, h in _HINTS:
        if re.fullmatch(t, base) and (not m or re.search(m, msg, re.I)):
            return h
    return 'No stock hint. Read the message, then look at the failing line and the values it uses.'
_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
_DOWS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']
_MACROS = {'@yearly': '0 0 1 1 *', '@annually': '0 0 1 1 *', '@monthly': '0 0 1 * *', '@weekly': '0 0 * * 0', '@daily': '0 0 * * *', '@midnight': '0 0 * * *', '@hourly': '0 * * * *'}
_SPEC = [('minute', 0, 59, 59, None), ('hour', 0, 23, 23, None), ('day-of-month', 1, 31, 31, None), ('month', 1, 12, 12, {m.lower(): i + 1 for i, m in enumerate(_MONTHS)}), ('day-of-week', 0, 7, 6, {d.lower(): i for i, d in enumerate(_DOWS)})]

def _field(txt: str, name: str, lo: int, hi: int, star_hi: int, names) -> list:
    if not txt or len(txt) > 80:
        raise ValueError(f'empty or too long {name} field')

    def val(x: str) -> int:
        v = names[x.lower()] if names and x.lower() in names else int(x) if x.isdigit() else None
        if v is None or not lo <= v <= hi:
            raise ValueError(f'{name}: {x!r} is not {lo}-{hi}' + (' or a name' if names else ''))
        return v
    out = set()
    for part in txt.split(','):
        rng, slash, step = part.partition('/')
        if slash and (not (step.isdigit() and int(step) > 0)):
            raise ValueError(f'{name}: bad step in {part!r}')
        st = int(step) if slash else 1
        if rng == '*':
            a, b = (lo, star_hi)
        elif '-' in rng:
            x, y = rng.split('-', 1)
            a, b = (val(x), val(y))
            if a > b:
                raise ValueError(f'{name}: range {rng!r} runs backwards')
        else:
            a = val(rng)
            b = star_hi if slash else a
        out.update(range(a, b + 1, st))
    return sorted({v % 7 if name == 'day-of-week' else v for v in out})

def parse_cron(expr: str) -> dict:
    """5 fields (lists, ranges, steps, names) or @daily-style -> dict with the allowed values and the original text."""
    e = ' '.join(expr.split())
    e = _MACROS.get(e.lower(), e)
    if e.startswith('@'):
        raise ValueError(f'{e.split()[0]} is not supported (use @yearly @monthly @weekly @daily @hourly or 5 fields)')
    f = e.split(' ')
    if len(f) != 5:
        raise ValueError('a cron schedule has 5 fields: minute hour day-of-month month day-of-week')
    v = [_field(t, *s) for t, s in zip(f, _SPEC)]
    return dict(f=f, minute=v[0], hour=v[1], dom=v[2], month=v[3], dow=v[4], dom_star=f[2].startswith('*'), dow_star=f[4].startswith('*'))

def _day_ok(j: dict, day) -> bool:
    d_ok, w_ok = (day.day in j['dom'], (day.weekday() + 1) % 7 in j['dow'])
    return d_ok and w_ok if j['dom_star'] or j['dow_star'] else d_ok or w_ok

def next_runs(j: dict, after: datetime, n: int, until: datetime | None=None) -> list:
    """The next `n` run times strictly after `after` (naive UTC). Looks at most ~9 years ahead (enough for 29 Feb)."""
    out, d0 = ([], after.date())
    for i in range(3300):
        try:
            day = d0 + timedelta(days=i)
        except OverflowError:
            break
        if until and day > until.date():
            break
        if day.month in j['month'] and _day_ok(j, day):
            for h in j['hour']:
                for m in j['minute']:
                    t = datetime(day.year, day.month, day.day, h, m)
                    if t > after and (not until or t < until):
                        out.append(t)
                        if len(out) >= n:
                            return out
    return out

def explain_cron(j: dict) -> str:
    f, mins, hrs = (j['f'], j['minute'], j['hour'])
    if f[0] == '*' and f[1] == '*':
        t = 'every minute'
    elif f[0].startswith('*/') and f[1] == '*':
        t = f'every {f[0][2:]} minutes'
    elif f[1] == '*':
        t = f"at minute {', '.join(map(str, mins))} of every hour"
    elif len(mins) * len(hrs) <= 8:
        t = 'at ' + ', '.join((f'{h:02d}:{m:02d}' for h in hrs for m in mins))
    elif f[0] == '*':
        t = f"every minute during hour(s) {', '.join(map(str, hrs))}"
    else:
        t = f"at minute {', '.join(map(str, mins))} past hour(s) {', '.join(map(str, hrs))}"
    dom = 'on day ' + ', '.join(map(str, j['dom'])) + ' of the month'
    dow = 'on ' + ', '.join((_DOWS[d] for d in j['dow']))
    if f[2] == '*' and f[4] == '*':
        day = 'every day'
    elif f[4] == '*':
        day = dom
    elif f[2] == '*':
        day = dow
    elif j['dom_star'] or j['dow_star']:
        day = dom + ' and ' + dow
    else:
        day = dom + ' or ' + dow
    mo = '' if f[3] == '*' else ' in ' + ', '.join((_MONTHS[m - 1] for m in j['month']))
    return f'{t} {day}{mo}'
_DUR = re.compile('~\\s*(\\d+)\\s*([smh])\\b')

def parse_jobs(text: str) -> tuple:
    """-> (options, jobs). Optional lines `start: 2026-01-05` and `count: 5`; job lines: `<schedule> <name> [~10m]`."""
    opts, jobs = ({}, [])
    for n, l in enumerate(lines_of(text, 400), 1):
        s = l.strip()
        if not s or s.startswith('#'):
            continue
        m = re.match('^(start|count):\\s*(.+)$', s, re.I)
        if m:
            opts[m.group(1).lower()] = m.group(2).strip()
            continue
        parts = s.split()
        k = 1 if parts[0].startswith('@') else 5
        d = _DUR.search(s)
        dur = int(d.group(1)) * {'s': 1, 'm': 60, 'h': 3600}[d.group(2)] if d else 60
        name = _DUR.sub('', ' '.join(parts[k:])).strip() or f'job{len(jobs) + 1}'
        if len(jobs) >= 30:
            raise ValueError('at most 30 jobs')
        try:
            j = parse_cron(' '.join(parts[:k]))
        except ValueError as e:
            raise ValueError(f'line {n}: {e}')
        j.update(name=name[:60], dur=min(max(dur, 1), 7200), line=n)
        jobs.append(j)
    return (opts, jobs)

def _start(opts) -> datetime:
    if 'start' in opts:
        t = _iso(opts['start'])
        if t is None:
            raise ValueError('start: must look like 2026-01-05 or 2026-01-05T08:30')
        return t
    g = time.gmtime()
    return datetime(g.tm_year, g.tm_mon, g.tm_mday)

def _f(t):
    return f"{t.strftime('%Y-%m-%d %H:%M')} {_DOWS[(t.weekday() + 1) % 7]}"

def t_cron_explain(text):
    opts, jobs = parse_jobs(text)
    if not jobs:
        raise ValueError('one job per line: minute hour day month weekday name   (or @daily name)')
    n, start, out = (max(1, min(int(opts.get('count', '5')) if opts.get('count', '5').isdigit() else 5, 20)), _start(opts), [])
    out.append('This PLANS schedules only: KOS has no background services, so nothing here ever runs.')
    for j in jobs:
        runs = next_runs(j, start - timedelta(minutes=1), n)
        out += ['', f"{j['name']}:  {' '.join(j['f'])}", f'  {explain_cron(j)}', f'  next {len(runs)} from {_f(start)}:']
        out += [f'    {_f(t)}' for t in runs] or ['    never within 9 years']
    return out

def _day_runs(jobs, start):
    end = start + timedelta(days=1)
    return ({id(j): next_runs(j, start - timedelta(minutes=1), 1500, end) for j in jobs}, end)

def find_overlaps(jobs, start) -> list:
    """(job a, job b, count, first time) for every pair whose runs [t, t+duration) overlap during the 24 hours from `start`;
    a == b means a job still running when its next run begins."""
    runs, _ = _day_runs(jobs, start)
    out = []
    for i, a in enumerate(jobs):
        A = runs[id(a)]
        if any((A[k + 1] < A[k] + timedelta(seconds=a['dur']) for k in range(len(A) - 1))):
            cnt = sum((A[k + 1] < A[k] + timedelta(seconds=a['dur']) for k in range(len(A) - 1)))
            first = next((A[k + 1] for k in range(len(A) - 1) if A[k + 1] < A[k] + timedelta(seconds=a['dur'])))
            out.append((a['name'], a['name'], cnt, first))
        for b in jobs[i + 1:]:
            B, cnt, first = (runs[id(b)], 0, None)
            for t in A:
                lo = bisect_right(B, t - timedelta(seconds=b['dur']))
                hi = bisect_left(B, t + timedelta(seconds=a['dur']))
                if hi > lo:
                    cnt += hi - lo
                    first = first or max(t, B[lo])
            if cnt:
                out.append((a['name'], b['name'], cnt, first))
    return out

def t_cron_conflicts(text):
    opts, jobs = parse_jobs(text)
    if len(jobs) < 1:
        raise ValueError('no jobs; add ~10m after a name to give its duration (default 1m)')
    start = _start(opts)
    ov = find_overlaps(jobs, start)
    out = [f'Checked the 24 hours from {_f(start)} (runs counted up to 1500 per job).', '']
    for a, b, n, t in ov[:60]:
        out.append(f'{a} still running at its own next start: {n} time(s), first {_f(t)}' if a == b else f'{a} overlaps {b}: {n} time(s), first {_f(t)}')
    return out + ([] if ov else ['no overlaps'])

def t_cron_day(text):
    opts, jobs = parse_jobs(text)
    if not jobs:
        raise ValueError('no jobs')
    start = _start(opts)
    runs, _ = _day_runs(jobs, start)
    per = [Counter() for _ in range(24)]
    for j in jobs:
        for t in runs[id(j)]:
            per[t.hour][j['name']] += 1
    mx = max([sum(c.values()) for c in per] + [1])
    out = [f"Runs per hour, {start.strftime('%Y-%m-%d')} {_DOWS[(start.weekday() + 1) % 7]} (UTC)", '']
    for h, c in enumerate(per):
        names = ', '.join(sorted(c)[:3]) + ('...' if len(c) > 3 else '')
        out.append(f'{h:02d} {sum(c.values()):>5} {bar(sum(c.values()), mx, 24):<24} {names}')
    return out

def t_cron_export(text):
    opts, jobs = parse_jobs(text)
    return ['# Planned with KOS Scheduled Task Planner. KOS does not run these: install them yourself with your own cron.'] + [f"{' '.join(j['f'])} {j['name']}" for j in jobs]
CRON_SAMPLE = 'start: 2026-11-09\ncount: 5\n30 9 * * 1-5 report ~20m\n*/15 9-10 * * * sync ~10m\n@daily backup ~2h\n0 12 13 * 5 monthly-check'
CRON_TOOLS = [('Explain and next run times', t_cron_explain, CRON_SAMPLE, 'one job per line'), ('Overlaps and conflicts (24 hours)', t_cron_conflicts, CRON_SAMPLE, '~10m = duration'), ('Day timeline', t_cron_day, CRON_SAMPLE, ''), ('Export crontab text', t_cron_export, CRON_SAMPLE, '')]
