from __future__ import annotations
import qnum
import re
import time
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
_FRAME = re.compile('^\\s*File "(.*)", line (\\d+)(?:, in (.*))?$')
_CHAIN = {'During handling of the above exception, another exception occurred:': 'raised while handling the one above', 'The above exception was the direct cause of the following exception:': 'caused by the one above'}

def _is_lib(path: str) -> bool:
    return any((k in path for k in ('site-packages', 'dist-packages', '/lib/python', '<frozen', 'node_modules', 'node:', 'internal/')))

def parse_py(text: str) -> list:
    """Python tracebacks (also chained) -> [{type, msg, link, frames:[{file,line,func,code}]}] in the order printed (root cause first)."""
    exs, cur, link = ([], None, '')
    for raw in lines_of(text):
        s = raw.rstrip()
        if s.strip() in _CHAIN:
            link = _CHAIN[s.strip()]
            continue
        if s.startswith('Traceback (most recent call last):'):
            cur = dict(frames=[], type='', msg='', link=link)
            link = ''
            exs.append(cur)
            continue
        m = _FRAME.match(s)
        if m:
            if cur is None or cur['type']:
                cur = dict(frames=[], type='', msg='', link=link)
                link = ''
                exs.append(cur)
            cur['frames'].append(dict(file=m.group(1), line=int(m.group(2)), func=m.group(3) or '', code=''))
            continue
        if cur is None or not s.strip():
            continue
        if s[0] in ' \t':
            t = s.strip()
            if cur['frames'] and (not cur['frames'][-1]['code']) and set(t) - set('^~ '):
                cur['frames'][-1]['code'] = t
        elif not cur['type']:
            m = re.match('^([A-Za-z_][\\w.]*)(?::\\s?(.*))?$', s)
            if m:
                cur['type'], cur['msg'] = (m.group(1), m.group(2) or '')
    return [e for e in exs if e['type'] or e['frames']]
_JSF = re.compile('^\\s*at (?:async )?(?:(.+?) \\()?(.+?):(\\d+):(\\d+)\\)?\\s*$')
_FFF = re.compile('^\\s*(.*?)@(.+?):(\\d+):(\\d+)\\s*$')

def parse_js(text: str) -> dict:
    ex = dict(type='', msg='', frames=[])
    for raw in lines_of(text, 500):
        m = _JSF.match(raw) or _FFF.match(raw)
        if m:
            ex['frames'].append(dict(file=m.group(2), line=int(m.group(3)), col=int(m.group(4)), func=m.group(1) or '(anonymous)'))
            continue
        h = re.match('^\\s*(?:Uncaught )?([A-Za-z_$][\\w$]*(?:Error|Exception))\\b:?\\s*(.*)$', raw)
        if h and (not ex['type']):
            ex['type'], ex['msg'] = (h.group(1), h.group(2))
    return ex
_HINTS = [('KeyError', '', 'The dict has no such key. Check the spelling, print d.keys(), or use d.get(key, default).'), ('IndexError', '', 'An index is past the end of the list/string. Check len(...) first; an empty list is a common cause.'), ('AttributeError', 'NoneType', 'Something you expected to be an object is None: a function returned nothing, or a lookup found nothing. Check what was assigned just before this line.'), ('AttributeError', '', "That object has no such attribute. Check the spelling and the object's real type (print(type(x)))."), ('TypeError', 'not subscriptable', 'You indexed something that is not a list/dict (often None or a function you forgot to call).'), ('TypeError', 'NoneType', 'A value is None where a real value was needed.'), ('TypeError', 'argument', "Wrong number or kind of arguments in a call. Compare the call with the function's definition."), ('TypeError', 'unsupported operand|can only concatenate', 'Mixed types in an operator, such as str + int. Convert one side (int(), str()).'), ('ValueError', 'invalid literal', 'A string could not be turned into a number. Strip spaces and check the input.'), ('ValueError', '', 'The right kind of value but not an acceptable one. Print the value just before this line.'), ('NameError', '', 'A name is used before it is defined or is misspelled (or an import is missing).'), ('UnboundLocalError', '', 'A local variable is read before it is assigned on that path.'), ('(ModuleNotFound|Import)Error', '', 'The module is not installed or the name is wrong. Check the spelling and that the package is available.'), ('ZeroDivisionError', '', 'Dividing by zero: guard the divisor, or check why it is 0.'), ('FileNotFoundError', '', 'The path does not exist from where the program runs. Check the working directory and spelling.'), ('PermissionError', '', 'The program is not allowed to use that file or port.'), ('RecursionError', '', 'A function keeps calling itself. Look for a missing or unreachable base case.'), ('UnicodeDecodeError', '', 'Bytes are not in the encoding assumed. Open the file with the right encoding= or in binary mode.'), ('JSONDecodeError', '', 'The text is not valid JSON (empty response, trailing comma or single quotes are common).'), ('(Connection|Timeout)\\w*Error', '', 'The other side refused or did not answer. Check the address, port and that the service is up.'), ('MemoryError', '', 'Out of memory: process in chunks or avoid building the whole thing in memory.'), ('AssertionError', '', 'An assert failed: the condition on that line was false.'), ('StopIteration', '', 'An iterator ran out. Check for next() on an empty iterator.'), ('(Syntax|Indentation|Tab)Error', '', 'The code is malformed at or just before the line shown: look for a missing colon, bracket or quote, or mixed tabs and spaces.'), ('ReferenceError', '', 'A JavaScript name is not defined in this scope (typo, missing import, or used before let/const).'), ('TypeError', 'Cannot read propert', 'A value is undefined or null where you read a property. Check what produced it, or use optional chaining (a?.b).'), ('TypeError', 'is not a function', 'The thing called is not a function: wrong name, missing import, or it is undefined.'), ('RangeError', '', 'A value is out of its allowed range, or recursion is too deep.')]

def hint(etype: str, msg: str) -> str:
    base = etype.rsplit('.', 1)[-1]
    for t, m, h in _HINTS:
        if re.fullmatch(t, base) and (not m or re.search(m, msg, re.I)):
            return h
    return 'No stock hint. Read the message, then look at the failing line and the values it uses.'

def explain_error(text: str) -> list:
    if 'Traceback (most recent call last)' in text or re.search('^\\s*File ".*", line \\d+', text, re.M):
        exs = parse_py(text)
        if not exs:
            raise ValueError('no Python traceback found')
        last, out = (exs[-1], ['PYTHON TRACEBACK', ''])
        out.append(f"Failed with: {last['type']}: {last['msg']}".rstrip(': '))
        fr = last['frames']
        if fr:
            f = fr[-1]
            out.append(f"Raised at:   {f['file']}:{f['line']} in {f['func'] or '?'}")
            if f['code']:
                out.append(f"Failing line: {f['code']}")
            mine = [x for x in fr if not _is_lib(x['file'])]
            if mine and mine[-1] is not f:
                g = mine[-1]
                out += [f"Last of YOUR code: {g['file']}:{g['line']} in {g['func'] or '?'}"] + ([f"  {g['code']}"] if g['code'] else [])
        out += ['', 'HINT: ' + hint(last['type'], last['msg'])]
        if len(exs) > 1:
            out += ['', f'CHAIN ({len(exs)} exceptions, root cause first):']
            for i, e in enumerate(exs, 1):
                out.append(f"  {i}. {e['type']}: {e['msg']}" + (f"   [{e['link']}]" if e['link'] else ''))
            out.append(f"Root cause: {exs[0]['type']} - " + hint(exs[0]['type'], exs[0]['msg']))
        out += ['', 'FRAMES (oldest call first)']
        for f in fr[:60]:
            out.append(f"  {('lib ' if _is_lib(f['file']) else 'code')} {f['file']}:{f['line']} {f['func']}" + (f"  | {f['code']}" if f['code'] else ''))
        return out
    ex = parse_js(text)
    if not ex['frames'] and (not ex['type']):
        raise ValueError('no Python traceback or JavaScript stack found')
    out = ['JAVASCRIPT STACK', '', f"Failed with: {ex['type']}: {ex['msg']}".rstrip(': ')]
    if ex['frames']:
        f = ex['frames'][0]
        out.append(f"Thrown at:   {f['file']}:{f['line']}:{f['col']} in {f['func']}")
        mine = [x for x in ex['frames'] if not _is_lib(x['file'])]
        if mine and mine[0] is not f:
            out.append(f"First of YOUR code: {mine[0]['file']}:{mine[0]['line']}:{mine[0]['col']} in {mine[0]['func']}")
    out += ['', 'HINT: ' + hint(ex['type'], ex['msg']), '', 'FRAMES (newest call first)']
    return out + [f"  {('lib ' if _is_lib(f['file']) else 'code')} {f['file']}:{f['line']}:{f['col']} {f['func']}" for f in ex['frames'][:60]]
_PROW = re.compile('^\\s*(\\d+(?:/\\d+)?)\\s+(\\d+\\.\\d+)\\s+(\\d+\\.\\d+)\\s+(\\d+\\.\\d+)\\s+(\\d+\\.\\d+)\\s+(.+?)\\s*$')
_PHEAD = re.compile('(\\d+) function calls(?: \\((\\d+) primitive calls\\))? in ([\\d.]+) seconds')

def parse_pstats(text: str) -> dict:
    rows = []
    for l in lines_of(text, 3000):
        m = _PROW.match(l)
        if m:
            rows.append(dict(calls=m.group(1), tot=qnum.Q(m.group(2)), cum=qnum.Q(m.group(4)), fn=m.group(6)))
    if not rows:
        raise ValueError('no pstats rows found; paste the output of pstats.Stats(...).print_stats()')
    h = _PHEAD.search(text)
    return dict(rows=rows, total=qnum.Q(h.group(3)) if h else sum((r['tot'] for r in rows)), calls=int(h.group(1)) if h else None)

def profile_summary(text: str) -> list:
    p = parse_pstats(text)
    tot = p['total'] or qnum.Q(1, 1)
    by_tot = sorted(p['rows'], key=lambda r: -r['tot'])[:12]
    by_cum = sorted(p['rows'], key=lambda r: -r['cum'])[:6]
    out = [f"{len(p['rows'])} functions, total {p['total']:.3f}s" + (f", {p['calls']} calls" if p['calls'] else ''), '', 'HOT SPOTS by own time (tottime)']
    out += table([[r['calls'], f"{r['tot']:.3f}", f"{qnum.qdiv(100 * r['tot'], tot):.1f}%", f"{r['cum']:.3f}", r['fn']] for r in by_tot], ['calls', 'own s', 'own %', 'cum s', 'function'])
    out += ['', 'TOP by cumulative time (includes callees)']
    out += table([[r['calls'], f"{r['cum']:.3f}", f"{qnum.qdiv(100 * r['cum'], tot):.1f}%", r['fn']] for r in by_cum], ['calls', 'cum s', 'cum %', 'function'])
    return out
DEBUG_TOOLS = [('Explain an error (Python traceback / JavaScript stack)', explain_error, 'Traceback (most recent call last):\n  File "app.py", line 9, in <module>\n    run()\n  File "app.py", line 5, in run\n    return d["x"]\nKeyError: \'x\'', 'paste the traceback'), ('Profile summary (cProfile / pstats text)', profile_summary, '         1200 function calls in 2.500 seconds\n\n   ncalls  tottime  percall  cumtime  percall filename:lineno(function)\n        1    0.010    0.010    2.500    2.500 main.py:1(<module>)\n      100    1.500    0.015    2.000    0.020 work.py:10(crunch)', 'paste print_stats() output')]
