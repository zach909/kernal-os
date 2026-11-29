from __future__ import annotations
import qnum
from workbench import Tool, TOOLS

def to_model(text: str) -> tuple[list, list]:
    """Tiny ER DSL -> (SQL DDL lines, problems)."""
    tables, cur, problems = ({}, None, [])
    for raw in text.split('\n'):
        line = raw.split('#')[0].rstrip()
        if not line.strip():
            continue
        if line.startswith('table '):
            cur = tables.setdefault(line[6:].strip(), {'cols': [], 'fks': []})
            continue
        if cur is None:
            problems.append("columns must come after a 'table NAME' line")
            continue
        p = line.split()
        if len(p) >= 3 and p[1] == '->':
            ref = p[2]
            cur['cols'].append((p[0], 'INTEGER', 'FK'))
            cur['fks'].append((p[0], ref))
        elif len(p) >= 2:
            cur['cols'].append((p[0], {'pk': 'INTEGER', 'text': 'TEXT', 'number': 'REAL', 'int': 'INTEGER', 'date': 'TEXT', 'bool': 'INTEGER'}.get(p[1], p[1].upper()), 'PK' if p[1] == 'pk' else ''))
    out = []
    for name, t in tables.items():
        if not any((c[2] == 'PK' for c in t['cols'])):
            problems.append(f'table {name} has no primary key (column with type pk)')
        cols = [f'  {c} {ty}' + (' PRIMARY KEY' if k == 'PK' else '') for c, ty, k in t['cols']]
        for c, ref in t['fks']:
            rt, _, rc = ref.partition('.')
            if rt not in tables:
                problems.append(f'{name}.{c} references unknown table {rt}')
            elif rc and (not any((x[0] == rc for x in tables[rt]['cols']))):
                problems.append(f'{name}.{c} references unknown column {ref}')
            cols.append(f"  FOREIGN KEY ({c}) REFERENCES {rt}({rc or 'id'})")
        out += [f'CREATE TABLE {name} (', ',\n'.join(cols), ');', '']
    rel = [f'{n}.{c} --> {r}' for n, t in tables.items() for c, r in t['fks']]
    return (out + (['-- relations', *('-- ' + r for r in rel)] if rel else []), problems)
TOOLS.update({'model': Tool('model', 'Data model → SQL DDL', lambda t, p: (lambda ddl, pr: ddl + ([''] + ['! ' + x for x in pr] if pr else []))(*to_model(t)), sample='table customer\n  id pk\n  name text\ntable orders\n  id pk\n  customer_id -> customer.id\n  total number\n')})
