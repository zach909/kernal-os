from __future__ import annotations
import qnum
import csv
import io
import re
from collections import Counter, defaultdict
from search import STOP, tokens
from sheet import Sheet, SheetError, col_name, to_str

def parse_table(text: str) -> tuple[list, list]:
    """CSV / TSV / semicolon / JSON array / JSON lines -> (columns, rows of dict)."""
    t = text.strip()
    if not t:
        return ([], [])
    if t[0] in '[{':
        try:
            data = qnum.jloads(t)
            data = data if isinstance(data, list) else [data]
        except ValueError:
            data = [qnum.jloads(l) for l in t.split('\n') if l.strip()]
        cols: list = []
        for d in data:
            for k in d:
                if k not in cols:
                    cols.append(k)
        return (cols, [{k: '' if d.get(k) is None else d.get(k) for k in cols} for d in data])
    first = t.split('\n', 1)[0]
    delim = max(',\t;|', key=first.count)
    rows = list(csv.reader(io.StringIO(t), delimiter=delim))
    cols = [c.strip() or f'col{i + 1}' for i, c in enumerate(rows[0])]
    return (cols, [dict(zip(cols, r + [''] * (len(cols) - len(r)))) for r in rows[1:]])

def to_csv(cols: list, rows: list) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator='\n')
    w.writerow(cols)
    for r in rows:
        w.writerow([r.get(c, '') for c in cols])
    return out.getvalue()

def num(v):
    try:
        return qnum.Q(str(v).replace(',', '').strip())
    except ValueError:
        return None

def _row_eval(expr: str, row: dict):
    s = Sheet()
    s.names = {k: num(v) if num(v) is not None else v for k, v in row.items()}
    s.cells['A1'] = '=' + expr
    v = s.value('A1')
    if isinstance(v, SheetError):
        raise v
    return v

def transform(cols: list, rows: list, script: str) -> tuple[list, list, list]:
    """Pipeline DSL, one step per line or separated by '|':
    filter EXPR | select a,b | sort col [desc] | limit N | dedupe [col] | rename a=b
    addcol name = EXPR | group col [sum:other|avg:other|count] | template "text {col}"
    Expressions use the spreadsheet formula language with column names as variables.
    -> (cols, rows, log)"""
    log = []
    rows = [dict(r) for r in rows]
    steps = [s.strip() for line in script.split('\n') for s in re.split('\\s\\|\\s', line) if s.strip() and (not s.strip().startswith('#'))]
    for st in steps:
        op, _, arg = st.partition(' ')
        op, arg = (op.lower(), arg.strip())
        try:
            if op == 'filter':
                before = len(rows)
                rows = [r for r in rows if _truthy(_row_eval(arg, r))]
                log.append(f'filter: {before} -> {len(rows)}')
            elif op == 'select':
                keep = [c.strip() for c in arg.split(',')]
                missing = [c for c in keep if c not in cols]
                if missing:
                    raise ValueError('no column ' + ', '.join(missing))
                cols = keep
                log.append('select ' + ','.join(keep))
            elif op == 'sort':
                p = arg.split()
                c = p[0]
                if c not in cols:
                    raise ValueError('no column ' + c)
                rows.sort(key=lambda r: (0, num(r[c])) if num(r[c]) is not None else (1, str(r[c]).lower()), reverse=len(p) > 1 and p[1].lower().startswith('d'))
                log.append(f'sort {arg}')
            elif op == 'limit':
                rows = rows[:int(arg)]
                log.append(f'limit {arg}')
            elif op == 'dedupe':
                seen, out = (set(), [])
                for r in rows:
                    k = tuple((r.get(c) for c in ([arg] if arg else cols)))
                    if k not in seen:
                        seen.add(k)
                        out.append(r)
                log.append(f'dedupe: {len(rows)} -> {len(out)}')
                rows = out
            elif op == 'rename':
                a, b = [x.strip() for x in arg.split('=', 1)]
                cols = [b if c == a else c for c in cols]
                for r in rows:
                    r[b] = r.pop(a, '')
                log.append(f'rename {a}->{b}')
            elif op == 'addcol':
                name, expr = [x.strip() for x in arg.split('=', 1)]
                for r in rows:
                    try:
                        r[name] = to_str(_row_eval(expr, r))
                    except SheetError as e:
                        r[name] = e.code
                if name not in cols:
                    cols = cols + [name]
                log.append(f'addcol {name}')
            elif op == 'group':
                p = arg.split()
                key = p[0]
                agg = p[1] if len(p) > 1 else 'count'
                g: dict = defaultdict(list)
                for r in rows:
                    g[r.get(key, '')].append(r)
                kind, _, tgt = agg.partition(':')
                out = []
                for k, rs in g.items():
                    row = {key: k, 'count': len(rs)}
                    if tgt:
                        vals = [num(r.get(tgt)) for r in rs if num(r.get(tgt)) is not None]
                        row[f'{kind}_{tgt}'] = to_str({'sum': sum(vals), 'avg': qnum.qdiv(sum(vals), len(vals)) if vals else 0, 'min': min(vals, default=0), 'max': max(vals, default=0)}[kind])
                    out.append(row)
                cols = [key, 'count'] + ([f'{kind}_{tgt}'] if tgt else [])
                rows = out
                log.append(f'group by {key}')
            elif op == 'template':
                tpl = arg.strip('"')
                rows = [{'text': re.sub('\\{(\\w+)\\}', lambda m: str(r.get(m.group(1), m.group(0))), tpl)} for r in rows]
                cols = ['text']
                log.append('template')
            else:
                log.append(f"? unknown step '{op}'")
        except (ValueError, KeyError, IndexError, SheetError) as e:
            log.append(f'! {op}: {e}')
            break
    return (cols, rows, log)

def _truthy(v) -> bool:
    return bool(v) if not isinstance(v, str) else v.upper() == 'TRUE'

def sentences(text: str) -> list:
    return [s.strip() for s in re.split('(?<=[.!?])\\s+|\\n{2,}', text) if s.strip()]

def summarize(text: str, n: int=3) -> list:
    """Extractive: score sentences by the frequency of their content words."""
    ss = sentences(text)
    if len(ss) <= n:
        return ss
    freq = Counter(tokens(text))
    top = max(freq.values(), default=1)
    scored = []
    for i, s in enumerate(ss):
        ts = tokens(s)
        if not ts:
            continue
        sc = qnum.qdiv(sum((qnum.qdiv(freq[t], top) for t in ts)), qnum.power(len(ts), qnum.Q(3, 5))) + (qnum.Q(3, 10) if i == 0 else 0)
        scored.append((sc, i))
    keep = sorted((i for _s, i in sorted(scored, reverse=True)[:n]))
    return [ss[i] for i in keep]

def keywords(text: str, n: int=10) -> list:
    ts = tokens(text)
    c = Counter(ts)
    bi = Counter((f'{a} {b}' for a, b in zip(ts, ts[1:])))
    out = [(k, v * qnum.Q(3, 2)) for k, v in bi.items() if v > 1] + list(c.items())
    return [k for k, _v in sorted(out, key=lambda kv: -kv[1])[:n]]
_PATTERNS = [('email', '[\\w.+-]+@[\\w-]+(?:\\.[\\w-]+)+'), ('url', 'https?://[^\\s<>\\"\')]+'), ('phone', '(?<!\\d)(?:\\+?\\d{1,3}[ .-]?)?\\(?\\d{3}\\)?[ .-]?\\d{3}[ .-]?\\d{4}(?!\\d)'), ('date', '\\b\\d{4}-\\d{2}-\\d{2}\\b|\\b\\d{1,2}/\\d{1,2}/\\d{2,4}\\b'), ('money', '[$€£]\\s?\\d[\\d,]*(?:\\.\\d{1,2})?'), ('ipv4', '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b'), ('hashtag', '(?<!\\w)#[A-Za-z]\\w+'), ('mention', '(?<!\\w)@[A-Za-z]\\w+')]

def extract(text: str) -> list:
    out = []
    for name, rx in _PATTERNS:
        found = sorted(set((m.group(0).strip() for m in re.finditer(rx, text))))
        if found:
            out.append(f'{name} ({len(found)}): ' + '; '.join(found[:15]))
    return out or ['nothing recognised']

def luhn(digits: str) -> bool:
    d = [int(c) for c in digits][::-1]
    return len(d) >= 13 and (sum(d[0::2]) + sum((sum(divmod(x * 2, 10)) for x in d[1::2]))) % 10 == 0

def iban_ok(s: str) -> bool:
    s = s.replace(' ', '').upper()
    if not re.match('^[A-Z]{2}\\d{2}[A-Z0-9]{11,30}$', s):
        return False
    n = ''.join((str(int(c, 36)) for c in s[4:] + s[:4]))
    return int(n) % 97 == 1

def dlp(text: str) -> tuple[list, str]:
    """-> (findings, redacted text). Validates (Luhn, IBAN) to cut false positives."""
    finds, red = ([], text)

    def sub(kind, rx, check=None, mask='█'):
        nonlocal red

        def f(m):
            raw = m.group(0)
            if check and (not check(re.sub('[ -]', '', raw))):
                return raw
            finds.append((kind, raw[:4] + '…'))
            return f'[{kind.upper()} REDACTED]'
        red = re.sub(rx, f, red)
    sub('private-key', '-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)')
    sub('aws-key', '\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b')
    sub('github-token', '\\bgh[pousr]_[A-Za-z0-9]{30,}\\b')
    sub('api-key', '\\bsk-[A-Za-z0-9_-]{20,}\\b')
    sub('slack-token', '\\bxox[abprs]-[A-Za-z0-9-]{10,}\\b')
    sub('card', '\\b\\d(?:[ -]?\\d){12,18}\\b', check=luhn)
    sub('iban', '\\b[A-Z]{2}\\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\\b', check=iban_ok)
    sub('ssn', '\\b(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}\\b')
    sub('password', '(?i)\\b(?:password|passwd|pwd|secret)\\s*[:=]\\s*\\S+')
    return ([f'{k}: {v}' for k, v in finds], red)

def threats(log: str) -> list:
    lines = log.split('\n')
    out = []
    fails = Counter((m.group(1) for l in lines if (m := re.search('(?i)failed (?:password|login|auth)\\w*.*?(\\d+\\.\\d+\\.\\d+\\.\\d+)', l))))
    for ip, n in fails.items():
        if n >= 5:
            out.append(('HIGH', f'brute force: {n} failed logins from {ip}'))
    ports: dict = defaultdict(set)
    for l in lines:
        m = re.search('SRC=(\\d+\\.\\d+\\.\\d+\\.\\d+).*?DPT=(\\d+)', l) or re.search('(\\d+\\.\\d+\\.\\d+\\.\\d+).*?(?:port|dpt)[= ](\\d+)', l, re.I)
        if m:
            ports[m.group(1)].add(m.group(2))
    for ip, ps in ports.items():
        if len(ps) >= 10:
            out.append(('HIGH', f'port scan: {ip} touched {len(ps)} ports'))
    web = [("(?i)(union\\s+select|or\\s+1=1|'--|sleep\\(\\d+\\))", 'SQL injection attempt'), ('(?i)<script|javascript:|onerror=', 'XSS attempt'), ('\\.\\./\\.\\./|%2e%2e%2f', 'path traversal'), ('(?i)(;|\\|)\\s*(cat|wget|curl|nc|bash)\\s', 'command injection'), ('(?i)sqlmap|nikto|nmap|masscan', 'scanner user-agent')]
    for rx, label in web:
        hits = [i + 1 for i, l in enumerate(lines) if re.search(rx, l)]
        if hits:
            out.append(('MEDIUM' if label == 'scanner user-agent' else 'HIGH', f'{label}: {len(hits)} line(s), first at line {hits[0]}'))
    su = [i + 1 for i, l in enumerate(lines) if re.search('(?i)sudo:.*COMMAND=|session opened for user root', l)]
    if su:
        out.append(('LOW', f'privileged commands: {len(su)} line(s), first at line {su[0]}'))
    order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
    return [f'[{s}] {m}' for s, m in sorted(out, key=lambda x: order[x[0]])] or ['no rule matched']
_WEASEL = 'very really quite basically actually just maybe perhaps somewhat fairly literally simply'.split()

def writing_check(text: str) -> list:
    out = []
    for i, s in enumerate(sentences(text), 1):
        n = len(s.split())
        if n > 30:
            out.append(f'sentence {i}: long ({n} words) - consider splitting')
        if re.search('(?i)\\b(?:is|are|was|were|been|being|be)\\s+\\w+ed\\b(?:\\s+by\\b)?', s):
            out.append(f'sentence {i}: possible passive voice')
    ws = re.findall("[A-Za-z']+", text.lower())
    for a, b in zip(ws, ws[1:]):
        if a == b and a not in ('that', 'had'):
            out.append(f"repeated word: '{a} {b}'")
    weasel = Counter((w for w in ws if w in _WEASEL))
    if weasel:
        out.append('filler words: ' + ', '.join((f'{k}×{v}' for k, v in weasel.most_common())))
    adv = [w for w in ws if w.endswith('ly') and len(w) > 5 and (w not in _WEASEL)]
    if len(adv) > max(3, len(ws) // 40):
        out.append(f'many adverbs ({len(adv)}): ' + ', '.join(sorted(set(adv))[:6]))
    return out or ['no issues found by these (simple) checks']
