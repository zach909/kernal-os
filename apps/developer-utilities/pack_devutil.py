from __future__ import annotations
import qnum
import base64
import binascii
import calendar
import difflib
import hashlib
import re
import secrets
import time
import uuid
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
_Q = re.compile('\\{(\\d*)(,?)(\\d*)\\}')

def regex_risk(p: str) -> str:
    """'' if the pattern looks safe to run, else why not. `re` cannot be interrupted, so this is deliberately
    conservative: it refuses a repeated group that itself repeats or alternates (the classic (a+)+$ shape),
    backreferences, more than two unbounded repeats and patterns over 200 characters."""
    if len(p) > 200:
        return 'pattern is longer than 200 characters'
    st, prev, unb_total, i, n = ([[0, 0, 0]], None, 0, 0, len(p))
    while i < n:
        c = p[i]
        if c == '\\':
            if i + 1 < n and p[i + 1] in '123456789':
                return 'backreferences are refused'
            i += 2
            prev = None
            continue
        if c == '[':
            j = i + 1
            if p[j:j + 1] == '^':
                j += 1
            if p[j:j + 1] == ']':
                j += 1
            while j < n and p[j] != ']':
                j += 2 if p[j] == '\\' else 1
            i = j + 1
            prev = None
            continue
        if c == '(':
            st.append([0, 0, 0])
            i += 1
            if p[i:i + 1] == '?':
                i += 2
            prev = None
            continue
        if c == ')':
            if len(st) > 1:
                prev = st.pop()
                st[-1] = [st[-1][0] | prev[0], st[-1][1] | prev[1], st[-1][2] | prev[2]]
            i += 1
            continue
        if c == '|':
            st[-1][2] = 1
            prev = None
            i += 1
            continue
        m = _Q.match(p, i) if c == '{' else None
        if c in '*+?' or (m and (m.group(1) or m.group(3))):
            if m:
                lo, comma, hi = (m.group(1), m.group(2), m.group(3))
                unb = bool(comma and (not hi or int(hi) > 50)) or (not comma and int(lo or 0) > 50)
                width = m.end() - i
            else:
                unb, width = (c in '*+', 1)
            if prev is not None:
                if unb and (prev[0] or prev[2]):
                    return 'a repeated group that itself repeats or alternates (catastrophic backtracking risk)'
                if c != '?' and prev[1]:
                    return 'a repeated group that contains an unbounded repeat (catastrophic backtracking risk)'
            st[-1][0] = 1
            if unb:
                st[-1][1] = 1
                unb_total += 1
            i += width
            if p[i:i + 1] in ('?', '+'):
                i += 1
            prev = None
            continue
        prev = None
        i += 1
    if unb_total > 2:
        return 'more than 2 unbounded repeats (*, +, {n,}); be more specific'
    return ''

def t_regex(text: str) -> list:
    ls = lines_of(text, 21)
    pat, body = (ls[0], ls[1:21])
    if not pat:
        raise ValueError('first line is the pattern; the lines below are the text to test')
    why = regex_risk(pat)
    if why:
        raise ValueError('pattern refused: ' + why)
    try:
        rx = re.compile(pat)
    except re.error as e:
        raise ValueError(f'invalid pattern: {e}')
    out, total = ([f'pattern: {pat}  ({len(body)} line(s) tested, each cut to 200 characters)'], 0)
    for n, line in enumerate(body, 1):
        for m in rx.finditer(line[:200]):
            total += 1
            if total > 100:
                break
            g = f'  groups={list(m.groups())}' if m.groups() else ''
            out.append(f'line {n} at {m.start()}-{m.end()}: {m.group(0)!r}{g}')
    return out + [f'{min(total, 100)} match(es)' + (' (stopped at 100)' if total > 100 else '')]

def _bytes_text(b: bytes) -> list:
    try:
        s = b.decode('utf-8')
        if all((c.isprintable() or c in '\n\t' for c in s)):
            return s.split('\n')
    except UnicodeDecodeError:
        pass
    return [f'(binary, {len(b)} bytes) hex: {b[:200].hex()}']

def t_b64e(text):
    return [base64.b64encode(text.encode()).decode()]

def t_b64d(text):
    s = ''.join(text.split()).replace('-', '+').replace('_', '/')
    s += '=' * (-len(s) % 4)
    try:
        return _bytes_text(base64.b64decode(s, validate=True))
    except (binascii.Error, ValueError):
        raise ValueError('not valid base64')

def t_hexe(text):
    return [text.encode().hex()]

def t_hexd(text):
    s = re.sub('0x|[\\s:,-]', '', text)
    try:
        return _bytes_text(bytes.fromhex(s))
    except ValueError:
        raise ValueError('not valid hex (an even number of 0-9 a-f digits)')
_UNRES = frozenset(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~')

def t_urle(text):
    return [''.join((chr(b) if b in _UNRES else qnum.percent('%%%02X', b) for b in text.encode()))]

def t_urld(text):
    b = re.sub(b'%([0-9A-Fa-f]{2})', lambda m: bytes([int(m.group(1), 16)]), text.encode())
    return [b.decode('utf-8', 'replace'), '', "(only %XX is decoded; '+' is left as it is)"]

def t_hash(text):
    b = text.encode()
    return [f'input: {len(b)} byte(s), exactly as typed (no trailing newline)', ''] + [f'{n:<7}{hashlib.new(n, b).hexdigest()}' + ('   NOT for security (broken)' if n in ('md5', 'sha1') else '') for n in ('md5', 'sha1', 'sha256', 'sha512')]

def t_uuid(text):
    return [str(uuid.UUID(bytes=secrets.token_bytes(16), version=4)) for _ in range(5)] + ['', 'random version-4 UUIDs (secrets)']
_DAY = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']

def epoch_of(t) -> int:
    return calendar.timegm(t.timetuple())

def t_time(text):
    out = []
    for line in lines_of(text, 50):
        s = line.strip()
        if not s:
            continue
        if s.lower() == 'now':
            s = str(int(qnum.now()))
        if re.fullmatch('-?\\d+(\\.\\d+)?', s):
            v = qnum.Q(s)
            secs = qnum.qdiv(v, 1000) if abs(v) >= qnum.Q(100000000000, 1) else v
            try:
                t = EPOCH + timedelta(seconds=secs)
            except OverflowError:
                out.append(f'{s} -> out of range')
                continue
            out.append(f"{s} -> {t.strftime('%Y-%m-%dT%H:%M:%S')}Z ({_DAY[t.weekday()]})" + ('  [read as milliseconds]' if abs(v) >= qnum.Q(100000000000, 1) else ''))
        else:
            t = _iso(s)
            out.append(f'{s} -> {epoch_of(t)}  (UTC, {_DAY[t.weekday()]})' if t else f'{s} -> not a number or YYYY-MM-DD[THH:MM[:SS]][Z|+HH:MM]')
    return out or ["type epoch seconds/milliseconds, a date, or 'now', one per line"]

def _json(text):
    try:
        return qnum.jloads(text)
    except ValueError as e:
        raise ValueError(f'invalid JSON: {e}')

def t_jpretty(text):
    return qnum.jdumps(_json(text), indent=2, ensure_ascii=False).split('\n')

def t_jmin(text):
    return [qnum.jdumps(_json(text), separators=(',', ':'), ensure_ascii=False)]
_PATH = re.compile('(?:\\.[\\w-]+|\\[(?:\\d+|\\*|"[^"]*")\\])*')

def json_query(obj, path: str) -> list:
    p = path.strip()
    p = p[1:] if p.startswith('$') else p
    if p and (not p.startswith(('.', '['))):
        p = '.' + p
    if not _PATH.fullmatch(p):
        raise ValueError('path syntax: $.key[0].other  or  $.list[*].name  or  $["odd key"]')
    nodes = [obj]
    for m in re.finditer('\\.([\\w-]+)|\\[(\\d+|\\*|"[^"]*")\\]', p):
        key, nxt = (m.group(1) or m.group(2), [])
        for n in nodes:
            if key == '*':
                nxt += n if isinstance(n, list) else list(n.values()) if isinstance(n, dict) else []
            elif m.group(1) is None and key.startswith('"'):
                if isinstance(n, dict) and key[1:-1] in n:
                    nxt.append(n[key[1:-1]])
            elif key.isdigit() and m.group(1) is None:
                if isinstance(n, list) and int(key) < len(n):
                    nxt.append(n[int(key)])
            elif isinstance(n, dict) and key in n:
                nxt.append(n[key])
        nodes = nxt
    return nodes

def t_jpath(text):
    path, _, body = text.partition('\n')
    found = json_query(_json(body), path)
    return [qnum.jdumps(f, ensure_ascii=False) for f in found[:200]] + [f'{len(found)} match(es)']

def t_diff(text):
    ls = lines_of(text, 1001)
    if '---' not in ls:
        raise ValueError('put the old text, a line containing only ---, then the new text')
    i = ls.index('---')
    a, b = (ls[:i][:500], ls[i + 1:][:500])
    d = list(difflib.unified_diff(a, b, 'old', 'new', lineterm='', n=2))
    return d + ([] if d else ['identical'])

def t_base(text):
    out = []
    for line in lines_of(text, 50):
        parts = line.split()
        if not parts:
            continue
        s, base = (parts[0].lower(), None)
        try:
            if len(parts) > 1:
                base = int(parts[1])
            elif s.lstrip('-').startswith(('0x', '0b', '0o')):
                base = 0
            else:
                base = 10
            if len(s) > 200 or not 0 <= base <= 36 or base == 1:
                raise ValueError
            v = int(s, base)
        except ValueError:
            out.append(f"{line[:40]}: not a number (use 255, 0xff, 0b1010, 0o17, or 'zz 36')")
            continue
        out.append(f'{s} = dec {v} | hex {v:#x} | oct {v:#o} | bin {v:#b} | base36 ' + _b36(v))
    return out or ['one number per line; optional base after it']

def _b36(v: int) -> str:
    if v == 0:
        return '0'
    d, s, n = ('0123456789abcdefghijklmnopqrstuvwxyz', '', abs(v))
    while n:
        n, r = divmod(n, 36)
        s = d[r] + s
    return ('-' if v < 0 else '') + s

def _b64url_json(part: str):
    raw = base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))
    return qnum.jloads(raw.decode('utf-8'))

def t_jwt(text):
    parts = text.strip().split('.')
    if len(parts) not in (2, 3) or len(text) > 8000:
        raise ValueError('a JWT is header.payload.signature (three dot-separated parts)')
    try:
        head, pay = (_b64url_json(parts[0]), _b64url_json(parts[1]))
    except (ValueError, binascii.Error):
        raise ValueError('header or payload is not base64url JSON')
    out = ['SIGNATURE NOT VERIFIED - this only decodes. Never trust a token because it decodes.', '', 'HEADER']
    out += qnum.jdumps(head, indent=2).split('\n') + ['', 'PAYLOAD'] + qnum.jdumps(pay, indent=2).split('\n') + ['']
    if isinstance(pay, dict):
        for k in ('iat', 'nbf', 'exp'):
            if isinstance(pay.get(k), (int, qnum.Q)) and (not isinstance(pay[k], bool)):
                try:
                    out.append(f"{k}: {(EPOCH + timedelta(seconds=pay[k])).strftime('%Y-%m-%dT%H:%M:%S')}Z")
                except (OverflowError, ValueError):
                    out.append(f'{k}: out of range')
    if isinstance(head, dict) and str(head.get('alg', '')).lower() == 'none':
        out.append("WARNING: alg is 'none' - an unsigned token.")
    if len(parts) == 2 or not parts[2]:
        out.append('WARNING: no signature part.')
    return out

def t_sort(text):
    return sorted(lines_of(text), key=lambda s: (s.casefold(), s))

def t_dedupe(text):
    seen, out = (set(), [])
    for l in lines_of(text):
        if l not in seen:
            seen.add(l)
            out.append(l)
    return out + ['', f'{len(out)} unique line(s) kept (first occurrence, original order)']

def t_count(text):
    ls = lines_of(text)
    c = Counter((l for l in ls if l.strip()))
    out = [f'lines {len(ls)}   non-empty {sum(c.values())}   unique {len(c)}   words {sum((len(l.split()) for l in ls))}   characters {len(text)}', '']
    return out + [f'{n:>6}  {l}' for l, n in c.most_common(10)]
DEV_TOOLS = [('Regex tester', t_regex, '(\\w+)@(\\w+)\\.com\nwrite to ann@example.com or bob@test.com', 'line 1 = pattern, below = text'), ('Base64 encode', t_b64e, 'hello', ''), ('Base64 decode', t_b64d, 'aGVsbG8=', ''), ('Hex encode', t_hexe, 'hello', ''), ('Hex decode', t_hexd, '68 65 6c 6c 6f', ''), ('URL encode', t_urle, 'a b&c=d/é', ''), ('URL decode', t_urld, 'a%20b%26c', ''), ('Hashes (md5 sha1 sha256 sha512)', t_hash, 'abc', 'md5/sha1 are broken'), ('UUID v4 generator', t_uuid, '(press Ctrl-R)', ''), ('Timestamp <-> date', t_time, '1700000000\n2024-03-05T10:20:00Z\nnow', 'one per line'), ('JSON pretty-print', t_jpretty, '{"a":[1,2,{"b":null}]}', ''), ('JSON minify', t_jmin, '{ "a": [1, 2],\n "b": true }', ''), ('JSON path query', t_jpath, '$.users[*].name\n{"users":[{"name":"ann"},{"name":"bob"}]}', 'line 1 = path'), ('Text diff', t_diff, 'one\ntwo\nthree\n---\none\n2\nthree', 'old --- new'), ('Number base conversion', t_base, '255\n0xff\n0b1010\nzz 36', ''), ('JWT decode (not verified)', t_jwt, 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.sig', 'decode only'), ('Sort lines', t_sort, 'pear\nApple\nfig', ''), ('Remove duplicate lines', t_dedupe, 'a\nb\na', ''), ('Count lines / words / frequency', t_count, 'a\nb\na', '')]
_HINTS = [('KeyError', '', 'The dict has no such key. Check the spelling, print d.keys(), or use d.get(key, default).'), ('IndexError', '', 'An index is past the end of the list/string. Check len(...) first; an empty list is a common cause.'), ('AttributeError', 'NoneType', 'Something you expected to be an object is None: a function returned nothing, or a lookup found nothing. Check what was assigned just before this line.'), ('AttributeError', '', "That object has no such attribute. Check the spelling and the object's real type (print(type(x)))."), ('TypeError', 'not subscriptable', 'You indexed something that is not a list/dict (often None or a function you forgot to call).'), ('TypeError', 'NoneType', 'A value is None where a real value was needed.'), ('TypeError', 'argument', "Wrong number or kind of arguments in a call. Compare the call with the function's definition."), ('TypeError', 'unsupported operand|can only concatenate', 'Mixed types in an operator, such as str + int. Convert one side (int(), str()).'), ('ValueError', 'invalid literal', 'A string could not be turned into a number. Strip spaces and check the input.'), ('ValueError', '', 'The right kind of value but not an acceptable one. Print the value just before this line.'), ('NameError', '', 'A name is used before it is defined or is misspelled (or an import is missing).'), ('UnboundLocalError', '', 'A local variable is read before it is assigned on that path.'), ('(ModuleNotFound|Import)Error', '', 'The module is not installed or the name is wrong. Check the spelling and that the package is available.'), ('ZeroDivisionError', '', 'Dividing by zero: guard the divisor, or check why it is 0.'), ('FileNotFoundError', '', 'The path does not exist from where the program runs. Check the working directory and spelling.'), ('PermissionError', '', 'The program is not allowed to use that file or port.'), ('RecursionError', '', 'A function keeps calling itself. Look for a missing or unreachable base case.'), ('UnicodeDecodeError', '', 'Bytes are not in the encoding assumed. Open the file with the right encoding= or in binary mode.'), ('JSONDecodeError', '', 'The text is not valid JSON (empty response, trailing comma or single quotes are common).'), ('(Connection|Timeout)\\w*Error', '', 'The other side refused or did not answer. Check the address, port and that the service is up.'), ('MemoryError', '', 'Out of memory: process in chunks or avoid building the whole thing in memory.'), ('AssertionError', '', 'An assert failed: the condition on that line was false.'), ('StopIteration', '', 'An iterator ran out. Check for next() on an empty iterator.'), ('(Syntax|Indentation|Tab)Error', '', 'The code is malformed at or just before the line shown: look for a missing colon, bracket or quote, or mixed tabs and spaces.'), ('ReferenceError', '', 'A JavaScript name is not defined in this scope (typo, missing import, or used before let/const).'), ('TypeError', 'Cannot read propert', 'A value is undefined or null where you read a property. Check what produced it, or use optional chaining (a?.b).'), ('TypeError', 'is not a function', 'The thing called is not a function: wrong name, missing import, or it is undefined.'), ('RangeError', '', 'A value is out of its allowed range, or recursion is too deep.')]

def hint(etype: str, msg: str) -> str:
    base = etype.rsplit('.', 1)[-1]
    for t, m, h in _HINTS:
        if re.fullmatch(t, base) and (not m or re.search(m, msg, re.I)):
            return h
    return 'No stock hint. Read the message, then look at the failing line and the values it uses.'
