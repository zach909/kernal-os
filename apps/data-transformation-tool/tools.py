from __future__ import annotations
import qnum
import csv
import io
import re
from collections import Counter, defaultdict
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
