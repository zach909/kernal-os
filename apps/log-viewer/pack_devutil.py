from __future__ import annotations
import qnum
import re
import time
from collections import Counter
from datetime import datetime, timedelta
from packkit import shared_add, shared_items
from records import Data, RecordList
from specs import R
from ui import Editor, Menu, Message, SpaceHost, Store, TextView, bar, table, wrap
CAP = 100000
MAXLINES = 5000
EPOCH = datetime(1970, 1, 1)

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

def _stamp(t) -> str:
    return t.strftime('%Y-%m-%d %H:%M:%S') if t else '-'
_MON = {m: i + 1 for i, m in enumerate('jan feb mar apr may jun jul aug sep oct nov dec'.split())}
_LV = {'TRACE': 0, 'DEBUG': 1, 'INFO': 2, 'NOTICE': 2, 'WARN': 3, 'WARNING': 3, 'ERR': 4, 'ERROR': 4, 'CRIT': 5, 'CRITICAL': 5, 'FATAL': 5, 'ALERT': 5, 'EMERG': 5, 'PANIC': 5}
LEVELS = ['TRACE', 'DEBUG', 'INFO', 'WARN', 'ERROR', 'FATAL']
_LVRX = re.compile('\\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|CRIT(?:ICAL)?|FATAL|ALERT|EMERG|PANIC)\\b', re.I)
_BADRX = re.compile('\\b(fail(?:ed|ure)?|denied|exception|traceback|refused)\\b', re.I)
_ACC = re.compile('^(\\S+) \\S+ \\S+ \\[(\\d{1,2})/(\\w{3})/(\\d{4}):(\\d\\d):(\\d\\d):(\\d\\d) ([+-]\\d{4})\\] "([^"]*)" (\\d{3}) (\\d+|-)(?: "([^"]*)" "([^"]*)")?')
_ISOL = re.compile('^(\\d{4}-\\d\\d-\\d\\d[T ]\\d\\d:\\d\\d:\\d\\d(?:[.,]\\d+)?(?:Z|[+-]\\d\\d:?\\d\\d)?)\\s*(.*)$')
_SYS = re.compile('^([A-Z][a-z]{2})\\s+(\\d{1,2}) (\\d\\d):(\\d\\d):(\\d\\d) (\\S+) ([^:\\[\\s]+)(?:\\[\\d+\\])?: ?(.*)$')

def _level(text: str) -> int:
    m = _LVRX.search(text)
    if m:
        return _LV[m.group(1).upper()]
    return 4 if _BADRX.search(text) else 2

def _jlevel(v, fallback: str) -> int:
    if isinstance(v, bool):
        return _level(fallback)
    if isinstance(v, (int, qnum.Q)):
        return 0 if v <= 10 else 1 if v <= 20 else 2 if v <= 30 else 3 if v <= 40 else 4 if v <= 50 else 5
    return _LV.get(str(v).upper(), _level(fallback))

def parse_line(line: str, n: int=0, year: int=1970) -> dict | None:
    s = line.strip()
    if not s:
        return None
    r = dict(n=n, ts=None, level=2, msg=s, fmt='text', raw=s, ip='', ua='', status=0, bytes=0, path='', ref='', method='')
    if s.startswith('{'):
        try:
            o = qnum.jloads(s)
        except ValueError:
            o = None
        if isinstance(o, dict):
            g = lambda *ks: next((o[k] for k in ks if k in o), None)
            msg = g('message', 'msg', 'event', 'text')
            msg = str(msg) if msg is not None else s
            tv = g('time', 'timestamp', 'ts', '@timestamp', 'datetime')
            ts = None
            if isinstance(tv, str):
                ts = _iso(tv)
            elif isinstance(tv, (int, qnum.Q)) and (not isinstance(tv, bool)):
                try:
                    ts = EPOCH + timedelta(seconds=qnum.qdiv(tv, 1000) if abs(tv) >= qnum.Q(100000000000, 1) else tv)
                except OverflowError:
                    ts = None
            r.update(fmt='json', ts=ts, msg=msg[:500], level=_jlevel(g('level', 'severity', 'lvl', 'levelname'), msg))
            return r
    m = _ACC.match(s)
    if m:
        ip, d, mon, y, h, mi, sec, tz, req, st, by, ref, ua = m.groups()
        try:
            ts = datetime(int(y), _MON.get(mon.lower(), 0) or 99, int(d), int(h), int(mi), int(sec)) - timedelta(minutes=_off(tz))
        except ValueError:
            ts = None
        parts = req.split()
        status = int(st)
        r.update(fmt='access', ts=ts, ip=ip, status=status, bytes=0 if by == '-' else int(by), ref=ref or '', ua=ua or '', method=parts[0] if len(parts) > 1 else '', path=parts[1] if len(parts) > 1 else req, level=4 if status >= 500 else 3 if status >= 400 else 2, msg=f'{req} -> {status}')
        return r
    m = _ISOL.match(s)
    if m:
        r.update(fmt='iso', ts=_iso(m.group(1)), msg=m.group(2) or s, level=_level(m.group(2)))
        return r
    m = _SYS.match(s)
    if m and m.group(1).lower() in _MON:
        mon, d, h, mi, sec, host, prog, msg = m.groups()
        try:
            ts = datetime(year, _MON[mon.lower()], int(d), int(h), int(mi), int(sec))
        except ValueError:
            ts = None
        r.update(fmt='syslog', ts=ts, msg=f'{prog}: {msg}', level=_level(msg))
        return r
    r['level'] = _level(s)
    return r

def parse_log(text: str, year: int | None=None) -> tuple:
    """-> (records, count of lines that matched no known format). Syslog lines carry no year: `year` (default: this one)."""
    year = year or time.gmtime().tm_year
    recs = [r for n, l in enumerate(lines_of(text), 1) if (r := parse_line(l, n, year))]
    return (recs, sum((1 for r in recs if r['fmt'] == 'text')))
_SIG = [(re.compile(p, re.I), s) for p, s in (('\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b', '<uuid>'), ('\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b', '<ip>'), ('\\b0x[0-9a-f]+\\b', '<hex>'), ('\\b(?=[0-9a-f]*\\d)[0-9a-f]{8,}\\b', '<hex>'), ('\\d+', '<n>'))]

def signature(msg: str) -> str:
    for rx, s in _SIG:
        msg = rx.sub(s, msg)
    return ' '.join(msg.split())[:120]
NOTE_LOG = 'KOS cannot read /var/log or the console itself: paste the lines here (or save them in this tool).'

def _span(recs):
    ts = [r['ts'] for r in recs if r['ts']]
    return (min(ts), max(ts)) if ts else (None, None)

def _lvl_table(recs):
    c = Counter((r['level'] for r in recs))
    return [f'  {LEVELS[k]:<6}{c[k]:>6}  {bar(c[k], max(c.values()), 24)}' for k in sorted(c)]

def top_messages(recs, n=15):
    return Counter((r['msg'][:100] for r in recs)).most_common(n)

def error_groups(recs):
    g: dict = {}
    for r in recs:
        if r['level'] >= 4:
            e = g.setdefault(signature(r['msg']), dict(count=0, first=None, last=None, line=r['n']))
            e['count'] += 1
            if r['ts']:
                e['first'] = min(e['first'] or r['ts'], r['ts'])
                e['last'] = max(e['last'] or r['ts'], r['ts'])
    return sorted(g.items(), key=lambda kv: -kv[1]['count'])

def timeline(recs):
    ts = [r['ts'] for r in recs if r['ts']]
    if not ts:
        raise ValueError('no timestamps found in these lines')
    lo, hi = (min(ts), max(ts))
    span = (hi - lo).total_seconds()
    step = next((s for s in (60, 300, 900, 3600, 21600, 86400, 604800) if qnum.qdiv(span, s) < 30), 604800)
    key = lambda t: int((t - EPOCH).total_seconds()) // step * step
    tot, err = (Counter(), Counter())
    for r in recs:
        if r['ts']:
            tot[key(r['ts'])] += 1
            err[key(r['ts'])] += r['level'] >= 4
    out, b, mx = ([f"bucket = {step // 60} minute(s)   '!' = errors", ''], key(lo), max(tot.values()))
    while b <= key(hi) and len(out) < 130:
        out.append(f'{_stamp(EPOCH + timedelta(seconds=b))[:16]} {tot[b]:>5} {err[b]:>4}! {bar(tot[b], mx, 30)}')
        b += step
    return out

def t_log_summary(text):
    recs, bad = parse_log(text)
    if not recs:
        raise ValueError('no lines found')
    lo, hi = _span(recs)
    fm = Counter((r['fmt'] for r in recs))
    out = [NOTE_LOG, '', f'{len(recs)} line(s): ' + ', '.join((f'{k} {v}' for k, v in fm.most_common())) + (f'   ({bad} unrecognised; treated as plain text)' if bad else ''), f'time range: {_stamp(lo)} to {_stamp(hi)} (UTC)' if lo else 'time range: no timestamps', '', 'LEVELS'] + _lvl_table(recs) + ['', 'TOP MESSAGES']
    return out + [f'  {n:>5}  {m}' for m, n in top_messages(recs, 10)]

def parse_filter(spec: str) -> dict:
    spec = spec.strip()
    if spec.lower().startswith('filter:'):
        spec = spec[7:]
    f = {}
    m = re.search('\\btext=(.*)$', spec)
    if m:
        f['text'] = m.group(1).strip().lower()
        spec = spec[:m.start()]
    for tok in spec.split():
        k, _, v = tok.partition('=')
        if k in ('level>', 'level'):
            pass
        if tok.lower().startswith('level>='):
            f['min'] = _lv(tok[7:])
        elif tok.lower().startswith('level='):
            f['eq'] = _lv(tok[6:])
        elif k in ('from', 'to'):
            t = _iso(v)
            if t is None:
                raise ValueError(f'cannot read {k}= date (use 2024-03-05 or 2024-03-05T10:00)')
            f[k] = t
        else:
            raise ValueError(f'unknown filter word {tok[:20]!r}: use level>=WARN level=ERROR from= to= text=...')
    return f

def _lv(s: str) -> int:
    if s.upper() not in _LV:
        raise ValueError(f'unknown level {s[:12]!r}')
    return _LV[s.upper()]

def apply_filter(recs, f):
    out = []
    for r in recs:
        if 'min' in f and r['level'] < f['min']:
            continue
        if 'eq' in f and r['level'] != f['eq']:
            continue
        if ('from' in f or 'to' in f) and (not r['ts']):
            continue
        if 'from' in f and r['ts'] < f['from']:
            continue
        if 'to' in f and r['ts'] > f['to']:
            continue
        if 'text' in f and f['text'] not in r['raw'].lower():
            continue
        out.append(r)
    return out

def t_log_filter(text):
    spec, _, body = text.partition('\n')
    f = parse_filter(spec)
    recs, _bad = parse_log(body)
    hit = apply_filter(recs, f)
    return [f'{len(hit)} of {len(recs)} line(s) match' + (' (first 200 shown)' if len(hit) > 200 else ''), ''] + [f"{r['n']:>5} {_stamp(r['ts'])[5:]:<14} {LEVELS[r['level']]:<5} {r['msg'][:90]}" for r in hit[:200]]

def t_log_top(text):
    recs, _bad = parse_log(text)
    return [f'{n:>6}  {m}' for m, n in top_messages(recs, 25)] or ['no lines']

def t_log_time(text):
    return timeline(parse_log(text)[0])

def t_log_errors(text):
    g = error_groups(parse_log(text)[0])
    out = ['Errors grouped by signature: numbers, ids, IPs and hex are replaced so repeats fall together.', '']
    for sig, e in g[:30]:
        out.append(f"{e['count']:>5}x  {sig}")
        out.append(f"        first {_stamp(e['first'])}  last {_stamp(e['last'])}  first at line {e['line']}")
    return out + ([] if g else ['no ERROR/FATAL lines'])
LOG_SAMPLE = '2024-03-05T10:00:01Z INFO server started\n2024-03-05T10:00:09Z ERROR db timeout after 30s for user 1042\nMar  5 10:01:00 host sshd[811]: Failed password for root from 10.0.0.9\n{"time":"2024-03-05T10:02:00Z","level":"error","msg":"db timeout after 45s for user 77"}\n203.0.113.9 - - [05/Mar/2024:10:03:00 +0000] "GET /missing HTTP/1.1" 404 153 "-" "curl/8.0"'
LOG_TOOLS = [('Summary (formats, levels, top messages)', t_log_summary, LOG_SAMPLE, 'paste log lines'), ('Filter by level / time / text', t_log_filter, 'level>=WARN from=2024-03-05T10:00 text=timeout\n' + LOG_SAMPLE, 'line 1 = filter', '\n'), ('Top messages', t_log_top, LOG_SAMPLE, ''), ('Timeline', t_log_time, LOG_SAMPLE, ''), ('Errors grouped by signature', t_log_errors, LOG_SAMPLE, '')]
_HINTS = [('KeyError', '', 'The dict has no such key. Check the spelling, print d.keys(), or use d.get(key, default).'), ('IndexError', '', 'An index is past the end of the list/string. Check len(...) first; an empty list is a common cause.'), ('AttributeError', 'NoneType', 'Something you expected to be an object is None: a function returned nothing, or a lookup found nothing. Check what was assigned just before this line.'), ('AttributeError', '', "That object has no such attribute. Check the spelling and the object's real type (print(type(x)))."), ('TypeError', 'not subscriptable', 'You indexed something that is not a list/dict (often None or a function you forgot to call).'), ('TypeError', 'NoneType', 'A value is None where a real value was needed.'), ('TypeError', 'argument', "Wrong number or kind of arguments in a call. Compare the call with the function's definition."), ('TypeError', 'unsupported operand|can only concatenate', 'Mixed types in an operator, such as str + int. Convert one side (int(), str()).'), ('ValueError', 'invalid literal', 'A string could not be turned into a number. Strip spaces and check the input.'), ('ValueError', '', 'The right kind of value but not an acceptable one. Print the value just before this line.'), ('NameError', '', 'A name is used before it is defined or is misspelled (or an import is missing).'), ('UnboundLocalError', '', 'A local variable is read before it is assigned on that path.'), ('(ModuleNotFound|Import)Error', '', 'The module is not installed or the name is wrong. Check the spelling and that the package is available.'), ('ZeroDivisionError', '', 'Dividing by zero: guard the divisor, or check why it is 0.'), ('FileNotFoundError', '', 'The path does not exist from where the program runs. Check the working directory and spelling.'), ('PermissionError', '', 'The program is not allowed to use that file or port.'), ('RecursionError', '', 'A function keeps calling itself. Look for a missing or unreachable base case.'), ('UnicodeDecodeError', '', 'Bytes are not in the encoding assumed. Open the file with the right encoding= or in binary mode.'), ('JSONDecodeError', '', 'The text is not valid JSON (empty response, trailing comma or single quotes are common).'), ('(Connection|Timeout)\\w*Error', '', 'The other side refused or did not answer. Check the address, port and that the service is up.'), ('MemoryError', '', 'Out of memory: process in chunks or avoid building the whole thing in memory.'), ('AssertionError', '', 'An assert failed: the condition on that line was false.'), ('StopIteration', '', 'An iterator ran out. Check for next() on an empty iterator.'), ('(Syntax|Indentation|Tab)Error', '', 'The code is malformed at or just before the line shown: look for a missing colon, bracket or quote, or mixed tabs and spaces.'), ('ReferenceError', '', 'A JavaScript name is not defined in this scope (typo, missing import, or used before let/const).'), ('TypeError', 'Cannot read propert', 'A value is undefined or null where you read a property. Check what produced it, or use optional chaining (a?.b).'), ('TypeError', 'is not a function', 'The thing called is not a function: wrong name, missing import, or it is undefined.'), ('RangeError', '', 'A value is out of its allowed range, or recursion is too deep.')]

def hint(etype: str, msg: str) -> str:
    base = etype.rsplit('.', 1)[-1]
    for t, m, h in _HINTS:
        if re.fullmatch(t, base) and (not m or re.search(m, msg, re.I)):
            return h
    return 'No stock hint. Read the message, then look at the failing line and the values it uses.'
