from __future__ import annotations
import qnum
import csv
import io
from collections import Counter, defaultdict
from ui import bar, table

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
