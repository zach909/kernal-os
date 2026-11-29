from __future__ import annotations
import qnum
import ast
import re
from packkit import shared_items
from ui import Editor, ListNav, Menu, Message, Confirm, Prompt, Screen, Store, slug
SHARED_TEXT = 50000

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
MAX_SRC = 200000
_BUILTINS = set(['abs', 'aiter', 'all', 'anext', 'any', 'ascii', 'bin', 'bool', 'breakpoint', 'bytearray', 'bytes', 'callable', 'chr', 'classmethod', 'compile', 'complex', 'copyright', 'credits', 'delattr', 'dict', 'dir', 'divmod', 'enumerate', 'eval', 'exec', 'exit', 'filter', 'float', 'format', 'frozenset', 'getattr', 'globals', 'hasattr', 'hash', 'help', 'hex', 'id', 'input', 'int', 'isinstance', 'issubclass', 'iter', 'len', 'license', 'list', 'locals', 'map', 'max', 'memoryview', 'min', 'next', 'object', 'oct', 'open', 'ord', 'pow', 'print', 'property', 'quit', 'range', 'repr', 'reversed', 'round', 'set', 'setattr', 'slice', 'sorted', 'staticmethod', 'str', 'sum', 'super', 'tuple', 'type', 'vars', 'zip'])
_SECRET_KV = re.compile('(?i)\\b([\\w.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)[\\w.-]*)[\'"]?\\s*[:=]\\s*([\'"])([^\'"\\s]{6,})\\2')
_PLACEHOLDER = re.compile('(?i)^(changeme|change-me|xxx+|\\*+|<.*>|\\$\\{.*\\}|\\{\\{.*\\}\\}|your[-_ ].*|example.*|none|null|placeholder|todo)$')
_SECRET_TOKENS = [(re.compile(p), n) for p, n in (('AKIA[0-9A-Z]{16}', 'AWS access key id'), ('ghp_[A-Za-z0-9]{36}', 'GitHub token'), ('-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----', 'private key block'), ('xox[baprs]-[A-Za-z0-9-]{10,}', 'Slack token'))]
_DANGER = {'eval': ('error', 'eval() runs arbitrary code'), 'exec': ('error', 'exec() runs arbitrary code'), 'os.system': ('warn', 'os.system runs a shell command'), 'os.popen': ('warn', 'os.popen runs a shell command'), 'pickle.load': ('warn', 'pickle can run code while loading'), 'pickle.loads': ('warn', 'pickle can run code while loading'), 'marshal.loads': ('warn', 'marshal loading is unsafe on untrusted data'), '__import__': ('warn', 'dynamic import'), 'shelve.open': ('warn', 'shelve uses pickle')}

def _f(line, sev, rule, msg):
    return {'line': int(line or 1), 'sev': sev, 'rule': rule, 'msg': msg}

def _dotted(n):
    parts = []
    while isinstance(n, ast.Attribute):
        parts.append(n.attr)
        n = n.value
    if isinstance(n, ast.Name):
        parts.append(n.id)
    else:
        return ''
    return '.'.join(reversed(parts))

def _scope(fn):
    """Nodes of one function body, not descending into nested functions, lambdas or classes."""
    st, out = (list(fn.body), [])
    while st:
        n = st.pop()
        out.append(n)
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            st += list(ast.iter_child_nodes(n))
    return out

def _complexity(fn):
    c = 1
    for n in _scope(fn):
        if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            c += 1
        elif isinstance(n, ast.BoolOp):
            c += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            c += 1 + len(n.ifs)
        elif isinstance(n, ast.match_case):
            c += 1
    return c

def _py(text, docstrings):
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        return [_f(e.lineno, 'error', 'syntax', e.msg)]
    except (RecursionError, MemoryError, ValueError, OverflowError):
        return [_f(1, 'error', 'too-deep', 'cannot analyse: nesting too deep or invalid characters')]
    out, nodes = ([], list(ast.walk(tree)))
    loaded = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    for n in nodes:
        if isinstance(n, ast.Assign) and any((isinstance(t, ast.Name) and t.id == '__all__' for t in n.targets)):
            loaded |= {c.value for c in ast.walk(n.value) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
    for n in nodes:
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            if isinstance(n, ast.ImportFrom) and n.module == '__future__':
                continue
            for a in n.names:
                nm = (a.asname or a.name).split('.')[0]
                if nm != '*' and nm not in loaded:
                    out.append(_f(n.lineno, 'warn', 'unused-import', f"'{nm}' is imported but never used"))
                if nm in _BUILTINS:
                    out.append(_f(n.lineno, 'info', 'shadow-builtin', f"import shadows builtin '{nm}'"))
        elif isinstance(n, ast.ExceptHandler):
            if n.type is None:
                out.append(_f(n.lineno, 'warn', 'bare-except', "bare 'except:' also catches KeyboardInterrupt and SystemExit"))
            elif _dotted(n.type) in ('Exception', 'BaseException') and all((isinstance(b, ast.Pass) for b in n.body)):
                out.append(_f(n.lineno, 'warn', 'swallowed-error', 'broad exception silently ignored'))
        elif isinstance(n, ast.Call):
            d = _dotted(n.func)
            if d in _DANGER:
                out.append(_f(n.lineno, _DANGER[d][0], 'dangerous-call', f'{d}: {_DANGER[d][1]}'))
            if '.' in d and any((k.arg == 'shell' and isinstance(k.value, ast.Constant) and (k.value.value is True) for k in n.keywords)):
                out.append(_f(n.lineno, 'error', 'shell-true', f'{d} with shell=True allows command injection'))
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and (n.id in _BUILTINS):
            out.append(_f(n.lineno, 'info', 'shadow-builtin', f"assignment shadows builtin '{n.id}'"))
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name in _BUILTINS:
            out.append(_f(n.lineno, 'info', 'shadow-builtin', f"definition shadows builtin '{n.name}'"))
        elif isinstance(n, ast.arg) and n.arg in _BUILTINS:
            out.append(_f(n.lineno, 'info', 'shadow-builtin', f"argument shadows builtin '{n.arg}'"))
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = n.args
            for d in a.defaults + [x for x in a.kw_defaults if x is not None]:
                if isinstance(d, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)) or (isinstance(d, ast.Call) and _dotted(d.func) in ('list', 'dict', 'set', 'defaultdict', 'deque')):
                    out.append(_f(d.lineno, 'warn', 'mutable-default', f"mutable default argument in '{n.name}' is shared between calls"))
            cx, ln = (_complexity(n), (n.end_lineno or n.lineno) - n.lineno + 1)
            if cx > 10:
                out.append(_f(n.lineno, 'warn' if cx <= 20 else 'error', 'complexity', f"'{n.name}' has cyclomatic complexity {cx} (over 10)"))
            if ln > 60:
                out.append(_f(n.lineno, 'warn', 'long-function', f"'{n.name}' is {ln} lines long (over 60)"))
            if docstrings and (not ast.get_docstring(n)):
                out.append(_f(n.lineno, 'info', 'no-docstring', f"'{n.name}' has no docstring"))
            sc = _scope(n)
            if not any((isinstance(x, ast.Call) and _dotted(x.func) in ('locals', 'vars') for x in sc)):
                declared = {x for g in sc if isinstance(g, (ast.Global, ast.Nonlocal)) for x in g.names}
                used = {x.id for x in ast.walk(n) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load)}
                seen = set()
                for x in sorted((x for x in sc if isinstance(x, (ast.Assign, ast.AnnAssign))), key=lambda x: x.lineno):
                    for t in x.targets if isinstance(x, ast.Assign) else [x.target]:
                        if isinstance(t, ast.Name) and t.id not in used and (t.id not in declared) and (not t.id.startswith('_')) and (t.id not in seen):
                            seen.add(t.id)
                            out.append(_f(x.lineno, 'info', 'unused-variable', f"local '{t.id}' is assigned but never used"))
        elif isinstance(n, ast.ClassDef) and docstrings and (not ast.get_docstring(n)):
            out.append(_f(n.lineno, 'info', 'no-docstring', f"class '{n.name}' has no docstring"))
    return out

def _lines_rules(text, lang):
    out, L = ([], text.split('\n'))
    if lang == 'shell':
        if L and (not L[0].startswith('#!')):
            out.append(_f(1, 'info', 'no-shebang', 'no #! line: which shell runs this?'))
        if not re.search('^\\s*set\\s+-\\w*[eu]', text, re.M):
            out.append(_f(1, 'info', 'no-set-e', "no 'set -e' / 'set -u': errors are ignored silently"))
    for i, raw in enumerate(L, 1):
        s = raw.strip()
        if lang == 'js' and (not s.startswith('//')):
            c = re.sub('([\'"`])(?:\\\\.|(?!\\1).)*\\1', '""', raw)
            for pat, sev, rule, msg in (('\\beval\\s*\\(', 'error', 'eval', 'eval() runs arbitrary code'), ('\\bnew\\s+Function\\s*\\(', 'error', 'eval', 'new Function() runs arbitrary code'), ('\\.innerHTML\\s*=', 'warn', 'innerhtml', 'innerHTML assignment can inject script (XSS)'), ('\\bdocument\\.write\\s*\\(', 'warn', 'document-write', 'document.write is unsafe'), ('[^=!<>]==[^=]|!=[^=]', 'info', 'loose-equality', 'use === / !== instead of == / !='), ('\\bvar\\s+\\w', 'info', 'var', 'prefer let/const over var'), ('\\bconsole\\.log\\b', 'info', 'console-log', 'leftover console.log'), ('\\bdebugger\\b', 'warn', 'debugger', 'debugger statement')):
                if re.search(pat, c):
                    out.append(_f(i, sev, rule, msg))
        elif lang == 'shell' and (not s.startswith('#')):
            for pat, sev, rule, msg in (('\\b(?:curl|wget)\\b[^|#]*\\|\\s*(?:sudo\\s+)?(?:ba|z)?sh\\b', 'error', 'pipe-to-shell', 'downloads and runs code without looking at it'), ('\\brm\\s+-\\w+\\s+(?:\\S+\\s+)*[^\\"\'\\s]*\\$[{\\w]', 'warn', 'rm-variable', 'rm with an unquoted variable can delete the wrong thing'), ('\\bchmod\\s+(?:-\\w+\\s+)?0?777\\b', 'warn', 'chmod-777', 'world-writable permissions'), ('\\beval\\s', 'warn', 'eval', 'eval in shell')):
                if re.search(pat, raw):
                    out.append(_f(i, sev, rule, msg))
        if re.search('\\b(TODO|FIXME|HACK|XXX)\\b', raw):
            out.append(_f(i, 'info', 'todo', 'unfinished-work marker'))
        for m in _SECRET_KV.finditer(raw):
            if not _PLACEHOLDER.match(m.group(3)):
                out.append(_f(i, 'error', 'secret', f"possible hard-coded secret in '{m.group(1)[:30]}'"))
        for rx, nm in _SECRET_TOKENS:
            if rx.search(raw):
                out.append(_f(i, 'error', 'secret', f'looks like a {nm}'))
    return out

def detect_lang(text):
    if re.match('#!.*\\b(ba|z|da)?sh\\b', text):
        return 'shell'
    if re.search('^\\s*(def |import |from \\w+ import|class )', text, re.M):
        return 'python'
    if re.search('\\b(function|const|let|=>)\\b', text):
        return 'js'
    return 'python'

def review(text, lang='', docstrings=False):
    """Static review of pasted code; never runs it. Returns findings sorted by line."""
    if not isinstance(text, str):
        return [_f(1, 'error', 'input', 'text expected')]
    if len(text) > MAX_SRC:
        return [_f(1, 'error', 'too-large', f'input over {MAX_SRC} characters: split it')]
    if '\x00' in text:
        return [_f(1, 'error', 'input', 'NUL characters: not text')]
    lang = (lang or detect_lang(text)).lower()
    out = (_py(text, docstrings) if lang == 'python' else []) + _lines_rules(text, lang)
    seen, res = (set(), [])
    for f in sorted(out, key=lambda f: (f['line'], f['rule'], f['msg'])):
        k = (f['line'], f['rule'], f['msg'])
        if k not in seen:
            seen.add(k)
            res.append(f)
    return res[:500]

def merge_items(old, findings):
    """Carry comments and resolved flags over to a fresh run (matched by rule, message and occurrence)."""
    prev, count, out = ({}, {}, [])
    for it in old:
        prev[it.get('rule'), it.get('msg'), it.get('n', 0)] = it
    for f in findings:
        k0 = (f['rule'], f['msg'])
        n = count[k0] = count.get(k0, -1) + 1
        o = prev.get((f['rule'], f['msg'], n), {})
        out.append({**f, 'n': n, 'comments': o.get('comments', []), 'resolved': bool(o.get('resolved'))})
    return out

def _review_app(host, entry):
    st = Store(host)
    me = [host.get('reviewer') or 'reviewer']

    def names():
        return sorted((k[4:] for k in host.keys() if k.startswith('rev-')))

    def save(rec):
        return st.save('rev-' + rec['name'], rec)

    def rerun(rec):
        rec['items'] = merge_items(rec.get('items', []), review(rec['code'], rec['lang']))
        save(rec)

    def new(i):

        def got(n):
            n = slug(n, 'review')
            if n not in names() and len(names()) >= 50:
                return ('push', Message('Full', ['At most 50 reviews: delete one first.']))
            rec = st.load('rev-' + n) or {'name': n, 'lang': '', 'code': '', 'items': []}

            def saved(t):
                rec['code'] = t[:MAX_SRC]
                rec['lang'] = rec['lang'] or detect_lang(t)
                rerun(rec)

            def from_repo(label, t):
                return _edit(n, t, saved)
            return ('push', Menu('New review: ' + n, [('Paste or type code', lambda: _edit(n, rec['code'], saved)), ('Pick a file from Version Control', lambda: _pick_shared(host, 'the editor', lambda lab, t: _edit(n, t, saved)))]))
        return _ask('New review', 'Name:', got)

    def open_(i):
        ns = names()
        if not ns:
            return None
        rec = st.load('rev-' + ns[i])
        if not isinstance(rec, dict) or not isinstance(rec.get('code'), str):
            return ('push', Message('Refused', ['that review is damaged']))
        rec.setdefault('items', [])
        rec.setdefault('lang', 'python')
        flt = {'open': False}

        def shown():
            return [x for x in rec['items'] if not (flt['open'] and x['resolved'])]

        def rows():
            return [f"[{('x' if x['resolved'] else ' ')}] {x['line']:>4} {x['sev']:<5} {x['rule']}: {x['msg']}" + (f" ({len(x['comments'])}c)" if x['comments'] else '') for x in shown()]

        def cur(i):
            s = shown()
            return s[i] if s else None

        def toggle(i):
            x = cur(i)
            if x:
                x['resolved'] = not x['resolved']
                save(rec)

        def comment(i):
            x = cur(i)
            if not x:
                return None

            def who(n):
                me[0] = (n.strip() or 'reviewer')[:40]
                host.put('reviewer', me[0])

                def txt(t):
                    if t.strip() and len(x['comments']) < 20:
                        x['comments'].append({'by': me[0], 'text': t.strip()[:300]})
                        save(rec)
                return _ask('Comment', 'Comment:', txt)
            return _ask('Comment', 'Your name:', who, me[0])

        def detail(i):
            x = cur(i)
            if not x:
                return None
            src = rec['code'].split('\n')
            ctx = [f"{n:>4} {('>' if n == x['line'] else ' ')} {src[n - 1]}" for n in range(max(1, x['line'] - 2), min(len(src), x['line'] + 2) + 1)]
            return ('push', Message(x['rule'], [f"{x['sev']}: {x['msg']}", '', *ctx, '', *(f"{c['by']}: {c['text']}" for c in x['comments']), 'resolved' if x['resolved'] else 'open']))

        def edit(i):
            return _edit(rec['name'], rec['code'], lambda t: (rec.__setitem__('code', t[:MAX_SRC]), rerun(rec)))

        def lang(i):
            rec['lang'] = {'python': 'js', 'js': 'shell'}.get(rec['lang'], 'python')
            rerun(rec)
            lv.msg = 'language: ' + rec['lang']

        def filt(i):
            flt['open'] = not flt['open']
            lv.msg = 'showing open only' if flt['open'] else 'showing all'

        def summary(i):
            n = len(rec['items'])
            r = sum((x['resolved'] for x in rec['items']))
            by = {}
            for x in rec['items']:
                by[x['sev']] = by.get(x['sev'], 0) + 1
            return ('push', Message('Summary', [f"{rec['name']} ({rec['lang']}): {n} findings, {r} resolved, {n - r} open", ', '.join((f'{k} {v}' for k, v in sorted(by.items()))) or 'clean']))
        lv = Lister('Review ' + rec['name'], rows, {'enter': detail, 'c': comment, 'r': toggle, 'e': edit, 'l': lang, 'f': filt, 's': summary}, 'Enter detail  c comment  r resolve  e edit code  l language  f open only  s summary', '(no findings)')
        return ('push', lv)

    def rm(i):
        ns = names()
        if ns:
            return ('push', Confirm(f'Delete review {ns[i]}?', lambda: host.delete('rev-' + ns[i]) and None))
    return Lister('Code Review', names, {'enter': open_, 'n': new, 'd': rm}, 'n new review  Enter open  d delete', '(no reviews: press n)')
