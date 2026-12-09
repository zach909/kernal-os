from __future__ import annotations
from ui import Message, Prompt, Screen, Store
PIPE_KEY = 'pipelines'
MAX_ROWS, MAX_COLS, MAX_TABLES = (5000, 30, 50)
SAMPLE = {'files': [{'name': 'notes.txt', 'kind': 'text', 'size': 1200, 'folder': 'docs'}, {'name': 'budget.csv', 'kind': 'table', 'size': 5400, 'folder': 'docs'}, {'name': 'photo1.png', 'kind': 'image', 'size': 240000, 'folder': 'pictures'}, {'name': 'photo2.png', 'kind': 'image', 'size': 198000, 'folder': 'pictures'}, {'name': 'song.flac', 'kind': 'audio', 'size': 31000000, 'folder': 'music'}, {'name': 'todo.md', 'kind': 'text', 'size': 300, 'folder': 'docs'}]}
STAGES = 'from TABLE | where COL =|!=|>|<|>=|<=|has VALUE | sort COL [desc] | select A,B | head N | count | sum COL | group COL'

class PipeError(ValueError):
    pass

def _num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().lstrip('-').isdigit():
        return int(v.strip())
    return None

def _cmp(a, op, b):
    na, nb = (_num(a), _num(b))
    if na is not None and nb is not None:
        a, b = (na, nb)
    else:
        a, b = (str(a), str(b))
    if op == 'has':
        return str(b).lower() in str(a).lower()
    return {'=': a == b, '!=': a != b, '>': a > b, '<': a < b, '>=': a >= b, '<=': a <= b}[op]

def parse_table(text: str) -> list:
    """Comma-separated text, first line the column names. Whole numbers become numbers."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise PipeError('the table is empty')
    cols = [c.strip() for c in lines[0].split(',')]
    if len(cols) > MAX_COLS or len(set(cols)) != len(cols) or any((not c for c in cols)):
        raise PipeError('the first line must be distinct column names, separated by commas')
    rows = []
    for ln in lines[1:MAX_ROWS + 1]:
        vals = [v.strip() for v in ln.split(',')]
        rows.append({c: _num(v) if _num(v) is not None else v for c, v in zip(cols, vals + [''] * len(cols))})
    return rows

def run_pipeline(text: str, tables: dict) -> list:
    """Rows out of a pipeline like `from files | where size > 1000 | sort size desc | select name,size`."""
    stages = [s.strip() for s in text.split('|')]
    if not stages or not stages[0]:
        raise PipeError('start with: from TABLE')
    rows = None
    for st in stages:
        words = st.split()
        if not words:
            raise PipeError('an empty stage between two |')
        op, rest = (words[0].lower(), words[1:])
        if op == 'from':
            if len(rest) != 1 or rest[0] not in tables:
                raise PipeError(f"no table {' '.join(rest)!r}; tables: {', '.join(sorted(tables)) or 'none'}")
            rows = [dict(r) for r in tables[rest[0]]]
            continue
        if rows is None:
            raise PipeError('the first stage must be: from TABLE')
        if op == 'where':
            if len(rest) < 3 or rest[1] not in ('=', '!=', '>', '<', '>=', '<=', 'has'):
                raise PipeError('where COL OP VALUE   (OP: = != > < >= <= has)')
            col, cop, val = (rest[0], rest[1], ' '.join(rest[2:]))
            rows = [r for r in rows if col in r and _cmp(r[col], cop, val)]
        elif op == 'sort':
            if not rest or len(rest) > 2 or (len(rest) == 2 and rest[1].lower() != 'desc'):
                raise PipeError('sort COL [desc]')
            col = rest[0]
            nums = all((_num(r.get(col)) is not None for r in rows))
            rows = sorted(rows, key=(lambda r: _num(r.get(col))) if nums else lambda r: str(r.get(col, '')), reverse=len(rest) == 2)
        elif op == 'select':
            cols = [c.strip() for c in ' '.join(rest).split(',') if c.strip()]
            if not cols:
                raise PipeError('select COL,COL,...')
            rows = [{c: r.get(c, '') for c in cols} for r in rows]
        elif op == 'head':
            if len(rest) != 1 or _num(rest[0]) is None or _num(rest[0]) < 0:
                raise PipeError('head N')
            rows = rows[:_num(rest[0])]
        elif op == 'count':
            rows = [{'count': len(rows)}]
        elif op == 'sum':
            if len(rest) != 1:
                raise PipeError('sum COL')
            vals = [_num(r.get(rest[0])) for r in rows]
            if any((v is None for v in vals)):
                raise PipeError(f'sum needs whole numbers in {rest[0]!r}')
            rows = [{'sum': sum(vals)}]
        elif op == 'group':
            if len(rest) != 1:
                raise PipeError('group COL')
            counts = {}
            for r in rows:
                k = str(r.get(rest[0], ''))
                counts[k] = counts.get(k, 0) + 1
            rows = [{rest[0]: k, 'count': n} for k, n in sorted(counts.items())]
        else:
            raise PipeError(f'unknown stage {op!r}. Stages: {STAGES}')
    return rows

def show_rows(rows: list, width: int=76) -> list:
    if not rows:
        return ['(no rows)']
    cols = []
    for r in rows:
        for c in r:
            if c not in cols:
                cols.append(c)
    widths = {c: min(24, max(len(c), *(len(str(r.get(c, ''))) for r in rows))) for c in cols}
    line = '  '.join((c.ljust(widths[c]) for c in cols))
    out = [line[:width], '-' * min(width, len(line))]
    for r in rows:
        out.append('  '.join((str(r.get(c, ''))[:widths[c]].ljust(widths[c]) for c in cols))[:width])
    return out

class PipelineScreen(Screen):
    title = 'Structured Terminal Pipelines'
    help = 'Enter type a pipeline   t add a table   l list tables   s save pipeline   o open saved   up/down scroll   Esc leave'

    def __init__(self, host):
        self.store = Store(host)
        d = self.store.load(PIPE_KEY, {}) or {}
        if not isinstance(d, dict):
            d = {}
        tables = d.get('tables') if isinstance(d.get('tables'), dict) else dict(SAMPLE)
        self.tables = {k: [r for r in v if isinstance(r, dict)][:MAX_ROWS] for k, v in tables.items() if isinstance(k, str) and isinstance(v, list)}
        saved = d.get('saved') if isinstance(d.get('saved'), dict) else {}
        self.saved = {k: v for k, v in saved.items() if isinstance(k, str) and isinstance(v, str)}
        self.last, self.out, self.top = ('from files | where kind = image | select name,size', [], 0)
        self.out = ['Type a pipeline (Enter). Example:', '  ' + self.last, '', 'Stages: ' + STAGES]

    def save(self):
        self.store.save(PIPE_KEY, {'tables': self.tables, 'saved': self.saved})

    def run(self, text):
        self.last, self.top = (text, 0)
        try:
            rows = run_pipeline(text, self.tables)
            self.out = [f'> {text}', f'{len(rows)} row(s)', ''] + show_rows(rows)
        except PipeError as e:
            self.out = [f'> {text}', '', f'error: {e}']
        return None

    def render(self, w, h):
        body = self.out[self.top:self.top + max(1, h - 2)]
        return [''] + ['  ' + ln[:max(10, w - 4)] for ln in body]

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'enter':
            return ('push', Prompt('Pipeline', 'Pipeline (stages joined by |):', self.last, lambda t: self.run(t)))
        if k == 'down':
            self.top = min(max(0, len(self.out) - 1), self.top + 1)
        elif k == 'up':
            self.top = max(0, self.top - 1)
        elif k == 'l':
            self.top = 0
            self.out = ['tables:'] + [f"  {n:20} {len(r):>5} rows   columns: {(', '.join(list(r[0])[:8]) if r else '-')}" for n, r in sorted(self.tables.items())] + ['', 'saved pipelines:'] + [f'  {n}: {p}' for n, p in sorted(self.saved.items())]
        elif k == 't':

            def got_name(name):
                name = name.strip()
                if not name or not name.replace('-', '').replace('_', '').isalnum() or len(name) > 30:
                    return ('push', Message('Table', ['A table name is letters, digits, - and _ (up to 30).']))
                if name not in self.tables and len(self.tables) >= MAX_TABLES:
                    return ('push', Message('Table', [f'At most {MAX_TABLES} tables.']))

                def got_rows(text):
                    try:
                        self.tables[name] = parse_table(text.replace(';', '\n'))
                    except PipeError as e:
                        return ('push', Message('Table', [str(e)]))
                    self.save()
                    self.out = [f'table {name}: {len(self.tables[name])} rows']
                    return None
                return ('push', Prompt('Table', 'Rows as CSV, lines separated by ;  e.g. name,qty;pen,4;ink,2', '', got_rows))
            return ('push', Prompt('Table', 'Table name:', '', got_name))
        elif k == 's':

            def got(name):
                name = name.strip()[:30]
                if name:
                    self.saved[name] = self.last
                    self.save()
                    self.out = [f'saved {name!r}: {self.last}']
                return None
            return ('push', Prompt('Save', 'Name for this pipeline:', '', got))
        elif k == 'o':

            def opened(name):
                p = self.saved.get(name.strip())
                return self.run(p) if p else ('push', Message('Open', [f'No saved pipeline {name.strip()!r}.']))
            return ('push', Prompt('Open', 'Saved pipeline name:', '', opened, suggest=lambda s: [n for n in self.saved if n.startswith(s)]))
        return None

def make_pipelines(host, e=None):
    return PipelineScreen(host)
