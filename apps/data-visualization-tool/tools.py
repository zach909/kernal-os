from __future__ import annotations
import qnum
import csv
import io
import re
from collections import Counter, defaultdict
from ui import bar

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

def chart(cols: list, rows: list, spec: str) -> list:
    """spec: 'COL' (histogram/frequency) or 'LABELCOL VALUECOL' (bars) or 'line VALUECOL'."""
    p = spec.split()
    if not p:
        return ['usage: COL | LABELCOL VALUECOL | line VALUECOL']
    if p[0] == 'line' and len(p) > 1 and (p[1] in cols):
        vs = [num(r[p[1]]) for r in rows if num(r[p[1]]) is not None]
        if not vs:
            return ['no numbers']
        lo, hi = (min(vs), max(vs))
        ticks = '▁▂▃▄▅▆▇█'
        spark = ''.join((ticks[0 if hi == lo else int(qnum.qdiv(v - lo, hi - lo) * 7)] for v in vs[:78]))
        return [p[1], spark, f'min {lo:g}  max {hi:g}  n {len(vs)}']
    if len(p) == 2 and p[0] in cols and (p[1] in cols):
        agg: dict = defaultdict(qnum.Q)
        for r in rows:
            v = num(r[p[1]])
            if v is not None:
                agg[str(r[p[0]])] += v
        mx = max(agg.values(), default=0)
        return [f'{k[:18]:<18} {bar(v, mx, 36)} {v:g}' for k, v in sorted(agg.items(), key=lambda kv: -kv[1])[:30]] or ['no data']
    if p[0] in cols:
        vals = [num(r[p[0]]) for r in rows]
        if rows and all((v is not None for v in vals if v is not None)) and any((v is not None for v in vals)):
            ns = [v for v in vals if v is not None]
            lo, hi = (min(ns), max(ns))
            k = 10
            w = qnum.qdiv(hi - lo, k) or 1
            bins = Counter((min(k - 1, int(qnum.qdiv(v - lo, w))) for v in ns))
            mx = max(bins.values())
            return [f'{lo + i * w:>10.4g} {bar(bins.get(i, 0), mx, 36)} {bins.get(i, 0)}' for i in range(k)]
        c = Counter((str(r[p[0]]) for r in rows))
        mx = max(c.values(), default=1)
        return [f'{k[:18]:<18} {bar(v, mx, 36)} {v}' for k, v in c.most_common(30)]
    return ['unknown column; columns: ' + ', '.join(cols)]
