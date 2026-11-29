from __future__ import annotations
import qnum
import configparser
import json
import re
import tomllib
from packkit import shared_items
from ui import Editor, ListNav, Menu, Message, Confirm, Prompt, Screen, Store, TextView
SHARED_TEXT = 50000

def _tv(title, lines):
    return ('push', TextView(title, list(lines)[:5000]))

def _ask(title, label, done, initial=''):
    return ('push', Prompt(title, label, initial, done))

def _edit(title, text, save, numbers=True):
    return ('push', Editor(title, text, save, numbers=numbers))

class Lister(Screen):
    """A cursor list; `keys` maps a key to fn(selected_index) -> Action."""

    def __init__(self, title, rows, keys, help, empty='(nothing here)'):
        self.title, self.rows, self.keys_, self.help, self.empty = (title, rows, keys, help, empty)
        self.nav, self.msg = (ListNav(0), '')

    def render(self, w, h):
        rows = self.rows()
        self.nav.resize(len(rows))
        top, end = self.nav.window(h - 1)
        return [('> ' if i == self.nav.sel else '  ') + rows[i][:w - 4] for i in range(top, end)] or ['  ' + self.empty]

    def status(self):
        return self.msg or self.help

    def key(self, k):
        if self.nav.key(k):
            return None
        if k == 'escape':
            return ('pop', None)
        fn = self.keys_.get(k)
        if fn:
            self.msg = ''
            return fn(self.nav.sel)

def _shared_files(host):
    """Records of the shared 'repos' folder as {label: text}; (files, granted-or-empty flag)."""
    out = {}
    for r in shared_items(host, 'repos'):
        p, t = (r.get('path'), r.get('text'))
        if isinstance(p, str) and isinstance(t, str):
            out[f"{r.get('branch', '')}:{p}"[:80]] = t[:SHARED_TEXT]
    return out

def _pick_shared(host, what, on_text):
    files = _shared_files(host)
    if not files:
        return ('push', Message('Shared files', ['No files from Version Control are readable here.', 'Either Version Control has not committed anything yet, or access was not granted (kos grant APP repos --level read). You can still paste text into ' + what + '.']))
    names = sorted(files)
    return ('push', Lister('Files from Version Control', lambda: names, {'enter': lambda i: ('pop', lambda: on_text(names[i], files[names[i]]))}, 'Enter pick   Esc back'))
FORMATS = ('json', 'toml', 'ini', 'env', 'properties')
STRINGLY = ('ini', 'env', 'properties')
MAX_CFG = 200000
_SECRETY = re.compile('(?i)pass|secret|token|key|credential')

def _unesc_props(s, errs, n):
    out, i = ([], 0)
    while i < len(s):
        c = s[i]
        if c == '\\' and i + 1 < len(s):
            d = s[i + 1]
            i += 2
            if d == 'u':
                h = s[i:i + 4]
                if re.fullmatch('[0-9a-fA-F]{4}', h):
                    out.append(chr(int(h, 16)))
                    i += 4
                else:
                    errs.append((n, 'bad \\u escape'))
            else:
                out.append({'n': '\n', 't': '\t', 'r': '\r', 'f': '\x0c'}.get(d, d))
        else:
            out.append(c)
            i += 1
    return ''.join(out)

def _props(text):
    out, errs, L, i = ({}, [], text.split('\n'), 0)
    while i < len(L):
        raw, start = (L[i].lstrip(' \t\x0c'), i + 1)
        i += 1
        if not raw or raw[0] in '#!':
            continue
        while len(raw) - len(raw.rstrip('\\')) & 1:
            raw = raw[:-1] + (L[i].lstrip(' \t\x0c') if i < len(L) else '')
            i += 1 if i < len(L) else 0
            if i >= len(L):
                break
        j = 0
        while j < len(raw) and raw[j] not in '=: \t\x0c':
            j += 2 if raw[j] == '\\' else 1
        key, rest = (raw[:j], raw[j:].lstrip(' \t\x0c'))
        if rest[:1] in ('=', ':') and rest:
            rest = rest[1:].lstrip(' \t\x0c')
        key = _unesc_props(key, errs, start)
        if not key:
            errs.append((start, 'empty key'))
            continue
        if key in out:
            errs.append((start, f'duplicate key {key}'))
            continue
        out[key] = _unesc_props(rest, errs, start)
    return (out, errs)

def _env(text):
    out, errs = ({}, [])
    for n, raw in enumerate(text.split('\n'), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('export '):
            line = line[7:].lstrip()
        m = re.match('([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*(.*)$', line)
        if not m:
            errs.append((n, 'expected KEY=VALUE'))
            continue
        k, v = m.groups()
        if v[:1] == '"':
            q = re.match('"((?:\\\\.|[^"\\\\])*)"\\s*(?:#.*)?$', v)
            if not q:
                errs.append((n, 'unterminated quote or text after the closing quote (multi-line values are not supported)'))
                continue
            v = re.sub('\\\\(.)', lambda x: {'n': '\n', 't': '\t', 'r': '\r'}.get(x[1], x[1]), q[1])
        elif v[:1] == "'":
            q = re.match("'([^']*)'\\s*(?:#.*)?$", v)
            if not q:
                errs.append((n, 'unterminated quote or text after the closing quote'))
                continue
            v = q[1]
        else:
            v = re.split('\\s+#', v, 1)[0].strip()
        if k in out:
            errs.append((n, f'duplicate key {k}'))
            continue
        out[k] = v
    return (out, errs)

def _ini(text):
    cp = configparser.ConfigParser(interpolation=None, strict=True, default_section='\x00')
    cp.optionxform = str
    try:
        cp.read_string(text)
    except configparser.ParsingError as e:
        errs = [(a, f'cannot parse: {b.strip()[:60]!r}') for a, b in getattr(e, 'errors', None) or [] if isinstance(a, int)]
        return (None, errs or [(None, str(e).splitlines()[0])])
    except configparser.Error as e:
        return (None, [(getattr(e, 'lineno', None), str(e).splitlines()[0])])
    return ({s: dict(cp.items(s)) for s in cp.sections()}, [])

def parse(fmt, text):
    """-> (data, [(line or None, message)]). data is None when there are errors."""
    if not isinstance(text, str) or len(text) > MAX_CFG:
        return (None, [(None, f'input must be text of at most {MAX_CFG} characters')])
    if '\x00' in text:
        return (None, [(None, 'NUL character: not a text config')])
    text = text.replace('\r\n', '\n')
    try:
        if fmt == 'json':

            def bad(c):
                raise ValueError(f'{c} is not valid JSON')
            return (qnum.jloads(text, parse_constant=bad), [])
        if fmt == 'toml':
            return (tomllib.loads(text), [])
        if fmt == 'ini':
            return _ini(text)
        if fmt in ('env', 'properties'):
            d, e = _env(text) if fmt == 'env' else _props(text)
            return (None, e) if e else (d, [])
    except json.JSONDecodeError as e:
        return (None, [(e.lineno, e.msg)])
    except tomllib.TOMLDecodeError as e:
        m = re.search('\\(at line (\\d+)', str(e))
        return (None, [(int(m[1]) if m else None, re.sub('\\s*\\(at .*', '', str(e)))])
    except RecursionError:
        return (None, [(None, 'nested too deeply')])
    except ValueError as e:
        return (None, [(None, str(e))])
    return (None, [(None, f'unknown format {fmt!r}')])

def err_lines(errs):
    return [(f'line {n}: ' if n else '') + m for n, m in errs]

def flatten(d, sep='.', brackets=True, limit=20000):
    out = {}
    st = [('', d, 0)]
    while st:
        p, v, depth = st.pop()
        if depth > 40:
            raise ValueError('nested too deeply')
        if isinstance(v, dict) and v:
            for k, x in v.items():
                st.append((f'{p}{sep}{k}' if p else str(k), x, depth + 1))
        elif isinstance(v, list) and v:
            for i, x in enumerate(v):
                st.append((f'{p}[{i}]' if brackets else f'{p}{sep}{i}', x, depth + 1))
        else:
            out[p] = '{}' if v == {} else '[]' if v == [] else v
        if len(out) > limit:
            raise ValueError('too many keys')
    return dict(sorted(out.items()))

def infer(d):

    def one(v):
        if isinstance(v, dict):
            return {k: one(x) for k, x in v.items()}
        if isinstance(v, list):
            return [one(x) for x in v]
        if isinstance(v, str):
            if v in ('true', 'false'):
                return v == 'true'
            if re.fullmatch('-?(0|[1-9]\\d{0,17})', v):
                return int(v)
            if re.fullmatch('-?(0|[1-9]\\d{0,17})\\.\\d{1,17}', v):
                return qnum.Q(v)
        return v
    return one(d)
_BARE = re.compile('[A-Za-z0-9_-]+$')

def _tk(k):
    return k if _BARE.match(k) else qnum.jdumps(k, ensure_ascii=False)

def _tval(v, depth=0):
    if depth > 40:
        raise ValueError('nested too deeply')
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, int):
        return str(v)
    if isinstance(v, qnum.Q):
        return 'nan' if v != v else 'inf' if v == qnum.Q('inf') else '-inf' if v == qnum.Q('-inf') else repr(v)
    if isinstance(v, str):
        return qnum.jdumps(v, ensure_ascii=False).replace('\x7f', '\\u007f')
    if hasattr(v, 'isoformat'):
        return v.isoformat()
    if isinstance(v, list):
        return '[' + ', '.join((_tval(x, depth + 1) for x in v)) + ']'
    if isinstance(v, dict):
        return '{' + ', '.join((f'{_tk(k)} = {_tval(x, depth + 1)}' for k, x in v.items())) + '}'
    raise ValueError('TOML has no null (or this value type)')

def dump_toml(d):
    lines = []

    def table(path, t, depth):
        if depth > 40:
            raise ValueError('nested too deeply')
        for k, v in t.items():
            if not isinstance(v, dict):
                lines.append(f'{_tk(k)} = {_tval(v)}')
        for k, v in t.items():
            if isinstance(v, dict):
                lines.extend(['', '[' + '.'.join((_tk(p) for p in path + [k])) + ']'])
                table(path + [k], v, depth + 1)
    table([], d, 0)
    return '\n'.join(lines).lstrip('\n') + '\n'

def _scalar(v):
    return '' if v is None else 'true' if v is True else 'false' if v is False else str(v)

def dump(fmt, data):
    """-> (text, errors)."""
    try:
        if fmt == 'json':
            return (qnum.jdumps(data, indent=2, ensure_ascii=False, default=str) + '\n', [])
        if not isinstance(data, dict):
            return ('', [f'{fmt} needs an object at the top level'])
        if fmt == 'toml':
            return (dump_toml(data), [])
        if fmt == 'ini':
            secs, top = ({}, {})
            for k, v in data.items():
                if isinstance(v, dict):
                    secs[k] = flatten(v)
                else:
                    top[k] = v
            if top:
                secs = {'main': {**flatten(top), **secs.get('main', {})}, **{k: v for k, v in secs.items() if k != 'main'}}
            out = []
            for s, kv in secs.items():
                if not re.fullmatch('[^\\[\\]\\n]+', str(s)):
                    return ('', [f'section name {str(s)[:30]!r} cannot be written to INI'])
                out.append(f'[{s}]')
                for k, v in kv.items():
                    t = _scalar(v)
                    if '\n' in t or not k or re.search('[=:\\n]|^[\\[#;]', k):
                        return ('', [f'key/value {k[:30]!r} cannot be written to INI'])
                    out.append(f'{k} = {t}')
                out.append('')
            return ('\n'.join(out), [] if not top else ['note: top-level keys were placed in section [main]'])
        if fmt == 'env':
            out, errs = ([], [])
            for k, v in flatten(data, '_', False).items():
                key = re.sub('[^A-Za-z0-9_]', '_', k).upper()
                if not re.fullmatch('[A-Za-z_]\\w*', key):
                    errs.append(f'key {k[:30]!r} cannot be an environment variable')
                    continue
                s = _scalar(v)
                if re.search('[\\s#\\"\'\\\\$=]', s) or s != s.strip():
                    s = '"' + s.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\t', '\\t').replace('\r', '\\r') + '"'
                out.append(f'{key}={s}')
            return ('\n'.join(out) + '\n', errs)
        if fmt == 'properties':

            def esc(s, key=False):
                s = s.replace('\\', '\\\\').replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
                if key:
                    s = re.sub('([ =:#!])', '\\\\\\1', s)
                return re.sub('^ ', '\\\\ ', s)
            return ('\n'.join((f'{esc(k, True)}={esc(_scalar(v))}' for k, v in flatten(data, '.', False).items())) + '\n', [])
    except (ValueError, TypeError, RecursionError) as e:
        return ('', [str(e)])
    return ('', [f'unknown format {fmt!r}'])

def convert(src, text, dst):
    data, errs = parse(src, text)
    if errs:
        return ('', err_lines(errs))
    if src in STRINGLY and dst in ('json', 'toml'):
        data = infer(data)
    return dump(dst, data)

def diff_config(fa, ta, fb, tb):
    a, ea = parse(fa, ta)
    b, eb = parse(fb, tb)
    if ea or eb:
        return ['first: ' + x for x in err_lines(ea)] + ['second: ' + x for x in err_lines(eb)]
    try:
        x, y = (flatten(a), flatten(b))
    except ValueError as e:
        return [str(e)]
    show = lambda k, v: '<hidden>' if _SECRETY.search(k) else (repr(v) if not isinstance(v, str) else v)[:60]
    out = [f'- {k} = {show(k, x[k])}' for k in x if k not in y] + [f'+ {k} = {show(k, y[k])}' for k in y if k not in x]
    out += [f'~ {k}: {show(k, x[k])} -> {show(k, y[k])}' for k in x if k in y and x[k] != y[k]]
    return out or ['no differences in keys or values']
_TYPES = {'str': lambda v, s: isinstance(v, str), 'int': lambda v, s: isinstance(v, int) and (not isinstance(v, bool)) or (s and isinstance(v, str) and (re.fullmatch('[+-]?\\d+', v) is not None)), 'float': lambda v, s: isinstance(v, (int, qnum.Q)) and (not isinstance(v, bool)) or (s and isinstance(v, str) and (re.fullmatch('[+-]?\\d+(\\.\\d+)?([eE][+-]?\\d+)?', v) is not None)), 'bool': lambda v, s: isinstance(v, bool) or (s and isinstance(v, str) and (v.lower() in ('true', 'false', 'yes', 'no', 'on', 'off', '1', '0'))), 'list': lambda v, s: isinstance(v, list), 'dict': lambda v, s: isinstance(v, dict)}
_TYPES['number'] = _TYPES['float']

def parse_schema(text):
    rules, errs = ([], [])
    for n, raw in enumerate(text.split('\n')[:500], 1):
        p = raw.split('#')[0].split()
        if not p:
            continue
        if p[0] == 'required' and len(p) == 2:
            rules.append(('required', p[1], None))
        elif p[0] == 'type' and len(p) == 3 and (p[2] in _TYPES):
            rules.append(('type', p[1], p[2]))
        elif p[0] == 'enum' and len(p) == 3:
            rules.append(('enum', p[1], p[2].split('|')))
        else:
            errs.append((n, 'expected: required PATH | type PATH (str|int|float|number|bool|list|dict) | enum PATH a|b|c'))
    return (rules, errs)

def _lookup(d, path):
    parts, cur, i = (path.split('.'), d, 0)
    while i < len(parts):
        for j in range(len(parts), i, -1):
            k = '.'.join(parts[i:j])
            if isinstance(cur, dict) and k in cur:
                cur, i = (cur[k], j)
                break
            if isinstance(cur, list) and j == i + 1 and k.isdigit() and (int(k) < len(cur)):
                cur, i = (cur[int(k)], j)
                break
        else:
            return (False, None)
    return (True, cur)

def check_schema(data, rules, stringly=False):
    out = []
    for kind, path, arg in rules:
        ok, v = _lookup(data, path)
        if not ok:
            if kind == 'required':
                out.append(f'missing required key {path}')
            continue
        if kind == 'type' and (not _TYPES[arg](v, stringly)):
            out.append(f'{path}: expected {arg}, found {type(v).__name__}')
        if kind == 'enum' and _scalar(v) not in arg:
            out.append(f"{path}: {_scalar(v)[:30]!r} is not one of {', '.join(arg)}")
    return out

def validate(fmt, text, schema=''):
    data, errs = parse(fmt, text)
    if errs:
        return ['SYNTAX ERRORS:', *err_lines(errs)]
    rules, serrs = parse_schema(schema)
    out = [f'syntax OK ({fmt}, {(len(flatten(data)) if isinstance(data, (dict, list)) else 1)} value(s))']
    if serrs:
        out += ['schema problems:', *err_lines(serrs)]
    probs = check_schema(data, rules, fmt in STRINGLY)
    return out + (['SCHEMA PROBLEMS:', *probs] if probs else ['schema OK' if rules else '(no schema rules set)'])

def _cfg_app(host, entry):
    st = Store(host)
    s = st.load('cfg', {})
    s = s if isinstance(s, dict) else {}
    s.setdefault('text', '{\n  "server": {"host": "localhost", "port": 8080},\n  "debug": false\n}\n')
    s.setdefault('fmt', 'json')
    s.setdefault('schema', 'required server.host\ntype server.port int\n')
    if s['fmt'] not in FORMATS:
        s['fmt'] = 'json'

    def save():
        st.save('cfg', s)

    def setter(k, cap=MAX_CFG):
        return lambda t: (s.__setitem__(k, t[:cap]), save())
    menu = Menu('Config Editor', [])

    def fmt_set(f):
        f = f.strip().lower()
        if f in FORMATS:
            s['fmt'] = f
            save()
        else:
            return ('push', Message('Unknown format', ['Choose one of: ' + ', '.join(FORMATS)]))

    def conv(dst):
        dst = dst.strip().lower()
        if dst not in FORMATS:
            return ('push', Message('Unknown format', ['Choose one of: ' + ', '.join(FORMATS)]))
        out, errs = convert(s['fmt'], s['text'], dst)
        if not out:
            return _tv('Convert', errs or ['nothing to convert'])

        def use(t):
            s['text'], s['fmt'] = (t[:MAX_CFG], dst)
            save()
        return _edit(f'as {dst}' + (f"  ({'; '.join(errs)})" if errs else ''), out, use, False)

    def keys():
        d, errs = parse(s['fmt'], s['text'])
        if errs:
            return _tv('Keys', err_lines(errs))
        try:
            return _tv('Keys', [f"{k} = {(v if not _SECRETY.search(k) else '<hidden>')}" for k, v in flatten(d).items()] or ['(empty)'])
        except ValueError as e:
            return _tv('Keys', [str(e)])

    def diff():
        return ('push', Editor('Paste the other version, then Esc', '', None, hint='(format: current)', extra_keys={'escape': lambda ed: ('pop', lambda: _tv('Diff', diff_config(s['fmt'], s['text'], s['fmt'], ed.area.text)))}))

    def pick(lab, t):
        ext = lab.rsplit('.', 1)[-1]
        s['text'] = t[:MAX_CFG]
        if ext in FORMATS:
            s['fmt'] = ext
        save()

    def intro():
        menu.intro = [f"  format: {s['fmt']}   {len(s['text'])} characters"]
    entries = [('Edit text', lambda: _edit('Config ' + s['fmt'], s['text'], setter('text'), True)), ('Pick text from a Version Control file', lambda: _pick_shared(host, 'the editor', pick)), ('Set format (json toml ini env properties)', lambda: _ask('Format', 'Format:', fmt_set, s['fmt'])), ('Validate: syntax and schema', lambda: _tv('Validate', validate(s['fmt'], s['text'], s['schema']))), ('Convert to another format', lambda: _ask('Convert', 'Convert to (json toml ini env properties):', conv)), ('Show every key and value', keys), ('Diff against another version', diff), ('Edit schema rules', lambda: _edit('Schema', s['schema'], setter('schema', 20000), False)), ('About and limits', lambda: ('push', Message('Config Editor', ['Parses, validates, converts and compares JSON, TOML (read with tomllib, written by a small tested writer), INI (configparser), .env and Java .properties. Errors carry line numbers.', 'No YAML: it is not in the Python standard library. INI, .env and .properties hold only strings; converting to JSON/TOML guesses numbers and true/false. TOML null, INI nesting beyond flat keys and multi-line .env values are not supported.', "Schema rules: 'required PATH', 'type PATH int', 'enum PATH a|b|c'. Secret-looking values are hidden in diffs and key lists."])))]
    menu.entries = entries
    menu.nav = ListNav(len(entries))
    orig = menu.render
    menu.render = lambda w, h: (intro(), orig(w, h))[1]
    return menu
