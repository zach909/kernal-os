from __future__ import annotations
import qnum
import csv
import io
import re
from collections import Counter, defaultdict
from search import STOP, tokens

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

def num(v):
    try:
        return qnum.Q(str(v).replace(',', '').strip())
    except ValueError:
        return None

def infer_types(cols, rows) -> dict:
    out = {}
    for c in cols:
        vals = [r.get(c, '') for r in rows if str(r.get(c, '')).strip() != '']
        if not vals:
            out[c] = 'empty'
        elif all((num(v) is not None for v in vals)):
            out[c] = 'integer' if all((qnum.Q(num(v)).is_integer() for v in vals)) else 'number'
        elif all((re.match('^\\d{4}-\\d{2}-\\d{2}', str(v)) for v in vals)):
            out[c] = 'date'
        elif all((str(v).lower() in ('true', 'false', 'yes', 'no') for v in vals)):
            out[c] = 'boolean'
        else:
            out[c] = 'text'
    return out

def analyze(cols: list, rows: list) -> list:
    types = infer_types(cols, rows)
    out = [f'{len(rows)} rows x {len(cols)} columns', '']
    numeric = []
    for c in cols:
        vals = [r.get(c, '') for r in rows]
        filled = [v for v in vals if str(v).strip() != '']
        line = f'{c} [{types[c]}]  filled {len(filled)}/{len(vals)}  unique {len(set(map(str, filled)))}'
        if types[c] in ('integer', 'number') and filled:
            ns = sorted((num(v) for v in filled))
            numeric.append((c, [num(v) for v in vals]))
            q1, q3 = (_q(ns, qnum.Q(1, 4)), _q(ns, qnum.Q(3, 4)))
            iqr = q3 - q1
            outl = [x for x in ns if x < q1 - qnum.Q(3, 2) * iqr or x > q3 + qnum.Q(3, 2) * iqr]
            line += f'\n    min {ns[0]:g}  q1 {q1:g}  median {qnum.median(ns):g}  q3 {q3:g}  max {ns[-1]:g}\n    mean {qnum.fmean(ns):.4g}  stdev {(qnum.stdev(ns) if len(ns) > 1 else 0):.4g}  outliers {len(outl)}'
        elif filled:
            top = Counter(map(str, filled)).most_common(3)
            line += '\n    top: ' + ', '.join((f'{k} ({n})' for k, n in top))
        out.append(line)
    if len(numeric) > 1:
        out += ['', 'Correlations (|r| >= 0.5):']
        found = False
        for i in range(len(numeric)):
            for j in range(i + 1, len(numeric)):
                pairs = [(a, b) for a, b in zip(numeric[i][1], numeric[j][1]) if a is not None and b is not None]
                r = pearson(pairs)
                if r is not None and abs(r) >= qnum.Q(1, 2):
                    out.append(f'  {numeric[i][0]} ~ {numeric[j][0]}: {r:+.2f}')
                    found = True
        if not found:
            out.append('  none')
    return out

def _q(sorted_vals, p):
    k = (len(sorted_vals) - 1) * p
    f = qnum.floor(k)
    c = qnum.ceil(k)
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)

def pearson(pairs):
    if len(pairs) < 3:
        return None
    xs, ys = zip(*pairs)
    mx, my = (qnum.qdiv(sum(xs), len(xs)), qnum.qdiv(sum(ys), len(ys)))
    sx = qnum.sqrt(sum(((x - mx) ** 2 for x in xs)))
    sy = qnum.sqrt(sum(((y - my) ** 2 for y in ys)))
    return None if sx == 0 or sy == 0 else qnum.qdiv(sum(((x - mx) * (y - my) for x, y in pairs)), sx * sy)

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
