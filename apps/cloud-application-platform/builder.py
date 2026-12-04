from __future__ import annotations
import qnum
import re
from records import Data, Field, KINDS, RecordList, Spec
from ui import Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextInput, TextView, slug, wrap
SCHEMA_HELP = 'table Orders "order"            <- table NAME "singular noun"\ncustomer: text*                  <- field: kind  (* = required)\nqty: number\nprice: money\nstatus: choice(new|paid|shipped) = new\ndue: date\ntotal = qty * price              <- calculated field (spreadsheet formulas,\n                                    other fields are variables)\nkinds: ' + ', '.join(KINDS)
SCHEMA_SAMPLE = 'table Orders "order"\ncustomer: text*\nqty: number\nprice: money\nstatus: choice(new|paid|shipped) = new\ndue: date\ntotal = qty * price\n'

class SchemaError(Exception):
    pass

def parse_schema(text: str) -> list:
    specs, cur = ([], None)
    for n, raw in enumerate(text.split('\n'), 1):
        line = raw.split('#')[0].strip() if not raw.strip().startswith('table') else raw.strip()
        if not line:
            continue
        m = re.match('^table\\s+([A-Za-z][\\w ]*?)(?:\\s+"([^"]+)")?$', line)
        if m:
            name = m.group(1).strip()
            cur = {'id': slug(name), 'title': name, 'item': m.group(2) or 'record', 'fields': [], 'calc': []}
            specs.append(cur)
            continue
        if cur is None:
            raise SchemaError(f'line {n}: start with: table NAME "noun"')
        m = re.match('^([a-z][a-z0-9_]*)\\s*=\\s*(.+)$', line)
        if m:
            cur['calc'].append((m.group(1), m.group(2).strip()))
            if not any((f.key == m.group(1) for f in cur['fields'])):
                cur['fields'].append(Field(m.group(1), m.group(1).replace('_', ' ').title(), 'text'))
            continue
        m = re.match('^([a-z][a-z0-9_]*)\\s*:\\s*([a-z]+)(?:\\(([^)]*)\\))?(\\*)?(?:\\s*=\\s*(.*))?$', line)
        if not m:
            raise SchemaError(f"line {n}: cannot read '{line}'")
        key, kind, ch, req, default = m.groups()
        if kind not in KINDS:
            raise SchemaError(f"line {n}: unknown kind '{kind}'")
        if kind == 'choice' and (not ch):
            raise SchemaError(f'line {n}: choice needs options, e.g. choice(a|b)')
        cur['fields'].append(Field(key, key.replace('_', ' ').title(), kind, tuple((c.strip() for c in (ch or '').split('|') if c.strip())), (default or '').strip(), bool(req)))
    out = []
    for c in specs:
        if not c['fields']:
            raise SchemaError(f"table {c['title']} has no fields")
        status = next((f.key for f in c['fields'] if f.kind == 'choice'), '')
        out.append(Spec(c['id'], c['title'], c['item'], c['fields'], status=status, amount=next((f.key for f in c['fields'] if f.kind == 'money'), ''), due=next((f.key for f in c['fields'] if f.kind == 'date'), ''), calc=tuple(c['calc'])))
    if not out:
        raise SchemaError('no tables defined')
    return out

class AppBuilder(Screen):
    """Define tables in the schema language, then use them as real apps."""

    def __init__(self, host, title: str, noun: str='record', guided: bool=False):
        self.host, self.title, self.st, self.guided = (host, title, Store(host), guided)
        self.schema = self.st.load('schema', SCHEMA_SAMPLE)
        self.msg = ''
        self.nav = ListNav(0)
        self.help = 'up/down   Enter open   d design (edit schema)   Esc quit'

    def specs(self):
        try:
            return (parse_schema(self.schema), '')
        except SchemaError as e:
            return ([], str(e))

    def render(self, w, h):
        specs, err = self.specs()
        self.nav.resize(len(specs))
        out = [' Your tables (press d to design, Enter to use):', '']
        for i, s in enumerate(specs):
            n = len((self.st.load('data-' + s.id) or {}).get('items', []))
            out.append(f"{('>' if i == self.nav.sel else ' ')} {s.title}  ({len(s.fields)} fields, {n} {s.item}s)")
        if err:
            out += ['', '  ! schema problem: ' + err]
        if self.msg:
            out += ['', ' ' + self.msg]
        return out

    def key(self, k):
        self.msg = ''
        if self.nav.key(k):
            return
        specs, _ = self.specs()
        if k == 'enter' and specs:
            s = specs[self.nav.sel]
            return ('push', RecordList(Data(self.host, s, 'data-' + s.id)))
        if k == 'd':
            if self.guided:
                return ('push', Prompt('Add field', 'Add a field as  name: kind  (e.g. email: email*)  or  table Name "noun":', '', self.add_line))
            return ('push', Editor('Design - schema', self.schema, on_save=self.save_schema, hint='? see Ctrl-H', extra_keys={'ctrl-h': lambda s: ('push', TextView('Schema language', SCHEMA_HELP.split('\n')))}))
        if k == 'escape':
            return ('quit',)

    def save_schema(self, text):
        self.schema = text
        self.st.save('schema', text)

    def add_line(self, v):
        if not v.strip():
            return
        trial = self.schema.rstrip('\n') + '\n' + v.strip() + '\n'
        try:
            parse_schema(trial)
        except SchemaError as e:
            self.msg = str(e)
            return
        self.save_schema(trial)
        self.msg = 'added'
