from __future__ import annotations
import qnum
import csv
import io
import re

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
