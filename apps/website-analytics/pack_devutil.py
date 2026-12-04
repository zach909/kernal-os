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
_MON = {m: i + 1 for i, m in enumerate('jan feb mar apr may jun jul aug sep oct nov dec'.split())}
_LV = {'TRACE': 0, 'DEBUG': 1, 'INFO': 2, 'NOTICE': 2, 'WARN': 3, 'WARNING': 3, 'ERR': 4, 'ERROR': 4, 'CRIT': 5, 'CRITICAL': 5, 'FATAL': 5, 'ALERT': 5, 'EMERG': 5, 'PANIC': 5}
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
_HINTS = [('KeyError', '', 'The dict has no such key. Check the spelling, print d.keys(), or use d.get(key, default).'), ('IndexError', '', 'An index is past the end of the list/string. Check len(...) first; an empty list is a common cause.'), ('AttributeError', 'NoneType', 'Something you expected to be an object is None: a function returned nothing, or a lookup found nothing. Check what was assigned just before this line.'), ('AttributeError', '', "That object has no such attribute. Check the spelling and the object's real type (print(type(x)))."), ('TypeError', 'not subscriptable', 'You indexed something that is not a list/dict (often None or a function you forgot to call).'), ('TypeError', 'NoneType', 'A value is None where a real value was needed.'), ('TypeError', 'argument', "Wrong number or kind of arguments in a call. Compare the call with the function's definition."), ('TypeError', 'unsupported operand|can only concatenate', 'Mixed types in an operator, such as str + int. Convert one side (int(), str()).'), ('ValueError', 'invalid literal', 'A string could not be turned into a number. Strip spaces and check the input.'), ('ValueError', '', 'The right kind of value but not an acceptable one. Print the value just before this line.'), ('NameError', '', 'A name is used before it is defined or is misspelled (or an import is missing).'), ('UnboundLocalError', '', 'A local variable is read before it is assigned on that path.'), ('(ModuleNotFound|Import)Error', '', 'The module is not installed or the name is wrong. Check the spelling and that the package is available.'), ('ZeroDivisionError', '', 'Dividing by zero: guard the divisor, or check why it is 0.'), ('FileNotFoundError', '', 'The path does not exist from where the program runs. Check the working directory and spelling.'), ('PermissionError', '', 'The program is not allowed to use that file or port.'), ('RecursionError', '', 'A function keeps calling itself. Look for a missing or unreachable base case.'), ('UnicodeDecodeError', '', 'Bytes are not in the encoding assumed. Open the file with the right encoding= or in binary mode.'), ('JSONDecodeError', '', 'The text is not valid JSON (empty response, trailing comma or single quotes are common).'), ('(Connection|Timeout)\\w*Error', '', 'The other side refused or did not answer. Check the address, port and that the service is up.'), ('MemoryError', '', 'Out of memory: process in chunks or avoid building the whole thing in memory.'), ('AssertionError', '', 'An assert failed: the condition on that line was false.'), ('StopIteration', '', 'An iterator ran out. Check for next() on an empty iterator.'), ('(Syntax|Indentation|Tab)Error', '', 'The code is malformed at or just before the line shown: look for a missing colon, bracket or quote, or mixed tabs and spaces.'), ('ReferenceError', '', 'A JavaScript name is not defined in this scope (typo, missing import, or used before let/const).'), ('TypeError', 'Cannot read propert', 'A value is undefined or null where you read a property. Check what produced it, or use optional chaining (a?.b).'), ('TypeError', 'is not a function', 'The thing called is not a function: wrong name, missing import, or it is undefined.'), ('RangeError', '', 'A value is out of its allowed range, or recursion is too deep.')]

def hint(etype: str, msg: str) -> str:
    base = etype.rsplit('.', 1)[-1]
    for t, m, h in _HINTS:
        if re.fullmatch(t, base) and (not m or re.search(m, msg, re.I)):
            return h
    return 'No stock hint. Read the message, then look at the failing line and the values it uses.'
_BOT = re.compile('bot|crawl|spider|slurp|bing|google|yandex|baidu|duckduck|curl|wget|python-requests|httpclient|monitor|headless|scrapy|facebookexternalhit', re.I)
_ASSET = re.compile('\\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp[34]|webm)$', re.I)

def web_stats(text: str) -> dict:
    recs = [r for r in parse_log(text)[0] if r['fmt'] == 'access']
    if not recs:
        raise ValueError('no access-log lines found (common or combined log format)')
    s = dict(hits=len(recs), visitors=len({(r['ip'], r['ua']) for r in recs}), human_visitors=len({(r['ip'], r['ua']) for r in recs if not _BOT.search(r['ua'])}), bots=sum((1 for r in recs if _BOT.search(r['ua']))), bytes=sum((r['bytes'] for r in recs)))
    page = lambda r: r['path'].split('?')[0].split('#')[0]
    s['pages'] = Counter((page(r) for r in recs if r['status'] < 400 and r['method'] == 'GET' and (not _ASSET.search(page(r)))))
    s['assets'] = sum((1 for r in recs if _ASSET.search(page(r))))
    refs = Counter()
    for r in recs:
        m = re.match('^[a-z]+://([^/:?#]+)', r['ref'], re.I)
        refs[m.group(1).lower() if m else '(direct / none)'] += 1
    s['refs'] = refs
    s['status'] = Counter((r['status'] for r in recs))
    s['classes'] = Counter((f"{r['status'] // 100}xx" for r in recs))
    s['notfound'] = Counter((page(r) for r in recs if r['status'] == 404))
    s['agents'] = Counter((r['ua'][:60] or '(none: common log format)' for r in recs))
    s['days'], s['day_bytes'], s['path_bytes'] = (Counter(), Counter(), Counter())
    for r in recs:
        if r['ts']:
            s['days'][r['ts'].strftime('%Y-%m-%d')] += 1
            s['day_bytes'][r['ts'].strftime('%Y-%m-%d')] += r['bytes']
        s['path_bytes'][page(r)] += r['bytes']
    return s

def _pct(a, b):
    return f'{qnum.qdiv(100 * a, b):.1f}%' if b else '0%'

def _mb(n):
    return f'{qnum.qdiv(n, 1048576):.2f} MB' if n >= 1048576 else f'{qnum.qdiv(n, 1024):.1f} KB'

def t_web_summary(text):
    s = web_stats(text)
    return ['From the pasted log only: no tracking script, no live data.', '', f"hits {s['hits']}   unique visitors (IP+user-agent) {s['visitors']}   of which not-bot {s['human_visitors']}", f"bot hits {s['bots']} ({_pct(s['bots'], s['hits'])})   static asset hits {s['assets']}   bandwidth {_mb(s['bytes'])}", '', 'TOP PAGES (GET, status < 400, assets excluded)'] + [f'  {n:>6}  {p}' for p, n in s['pages'].most_common(10)]

def t_web_refs(text):
    s = web_stats(text)
    return [f'{n:>6}  {h}' for h, n in s['refs'].most_common(20)]

def t_web_status(text):
    s = web_stats(text)
    out = ['STATUS CLASSES'] + [f"  {k}  {n:>6}  {_pct(n, s['hits'])}" for k, n in sorted(s['classes'].items())]
    out += ['', 'STATUS CODES'] + [f'  {k}  {n:>6}' for k, n in sorted(s['status'].items())] + ['', '404 NOT FOUND (path, hits)']
    return out + [f'  {n:>6}  {p}' for p, n in s['notfound'].most_common(25)] + ([] if s['notfound'] else ['  none'])

def t_web_bots(text):
    s = web_stats(text)
    out = [f"bot hits {s['bots']} of {s['hits']} ({_pct(s['bots'], s['hits'])}); visitors {s['visitors']}, not-bot {s['human_visitors']}", 'Bots are guessed from words in the user-agent (bot, crawler, curl, ...); a faked user-agent is not detected.', '', 'TOP USER-AGENTS']
    return out + [f"  {n:>6}  {('BOT ' if _BOT.search(a) else '    ')}{a}" for a, n in s['agents'].most_common(15)]

def t_web_time(text):
    s = web_stats(text)
    mx = max(s['days'].values(), default=1)
    out = [f"{'day':<11}{'hits':>6} {'bandwidth':>10}", ''] + [f"{d:<11}{n:>6} {_mb(s['day_bytes'][d]):>10} {bar(n, mx, 30)}" for d, n in sorted(s['days'].items())[:120]]
    return out + ['', f"total bandwidth {_mb(s['bytes'])}", 'TOP PATHS BY BYTES'] + [f'  {_mb(b):>10}  {p}' for p, b in s['path_bytes'].most_common(8)]
WEB_SAMPLE = '203.0.113.9 - - [05/Mar/2024:10:03:00 +0000] "GET /index.html HTTP/1.1" 200 1500 "https://example.org/x" "Mozilla/5.0"\n198.51.100.2 - - [05/Mar/2024:11:00:00 +0000] "GET /missing HTTP/1.1" 404 153 "-" "Googlebot/2.1"\n203.0.113.9 - - [06/Mar/2024:09:00:00 +0000] "GET /about?x=1 HTTP/1.1" 200 800 "-" "Mozilla/5.0"'
WEB_TOOLS = [('Summary (hits, visitors, top pages)', t_web_summary, WEB_SAMPLE, 'paste access-log lines'), ('Referrers', t_web_refs, WEB_SAMPLE, ''), ('Status mix and 404 list', t_web_status, WEB_SAMPLE, ''), ('Bot share and user-agents', t_web_bots, WEB_SAMPLE, ''), ('Per-day timeline and bandwidth', t_web_time, WEB_SAMPLE, '')]
