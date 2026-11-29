from __future__ import annotations
import qnum
import ast
import re
import llm, tools
from docs import Library
from search import Index
from ui import Confirm, Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextInput, TextView, bar, now_stamp, slug, wrap
from workbench import Tool, TOOLS

def code_check(text: str, lang: str='') -> list:
    out = []
    lang = (lang or ('python' if re.search('^\\s*(def |import |class |from \\w+ import)', text, re.M) else '')).lower()
    todo = [f'line {i}: {l.strip()}' for i, l in enumerate(text.split('\n'), 1) if re.search('\\b(TODO|FIXME|HACK|XXX)\\b', l)]
    if lang in ('python', 'py'):
        try:
            tree = ast.parse(text)
        except SyntaxError as e:
            return [f'syntax error line {e.lineno}, col {e.offset}: {e.msg}']
        out.append('syntax OK')
        funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for f in funcs:
            cx = 1 + sum((isinstance(n, (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.With, ast.BoolOp, ast.IfExp, ast.comprehension)) for n in ast.walk(f)))
            ln = (f.end_lineno or f.lineno) - f.lineno + 1
            out.append(f'  def {f.name}: {ln} lines, complexity {cx}' + ('  <- consider splitting' if cx > 10 or ln > 50 else ''))
        imported = {(a.asname or a.name).split('.')[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.value.id for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)}
        if imported - used - {'*'}:
            out.append('  unused imports: ' + ', '.join(sorted(imported - used - {'*'})))
        if any((isinstance(n, ast.ExceptHandler) and n.type is None for n in ast.walk(tree))):
            out.append("  bare 'except:' found")
        if any((isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and (n.func.id in ('eval', 'exec')) for n in ast.walk(tree))):
            out.append('  eval/exec used - review')
    else:
        pairs = {'(': ')', '[': ']', '{': '}'}
        st = []
        for i, l in enumerate(text.split('\n'), 1):
            for ch in re.sub('"(?:\\\\.|[^"\\\\])*"|\\\'(?:\\\\.|[^\\\'\\\\])*\\\'', '', l):
                if ch in pairs:
                    st.append((ch, i))
                elif ch in pairs.values():
                    if not st or pairs[st[-1][0]] != ch:
                        return [f"unbalanced '{ch}' on line {i}"]
                    st.pop()
        out.append('brackets balanced' if not st else f"unclosed '{st[-1][0]}' from line {st[-1][1]}")
    long_ = [i for i, l in enumerate(text.split('\n'), 1) if len(l) > 100]
    if long_:
        out.append(f'  {len(long_)} line(s) over 100 chars (first: {long_[0]})')
    out += ['', 'TODO/FIXME:'] + ['  ' + t for t in todo] if todo else []
    return out + [f'', f'{len(text.splitlines())} lines']
TOOLS.update({'code': Tool('code', 'Code check (syntax, complexity, TODOs)', lambda t, p: code_check(t, p), 'Language (blank = detect)', 'import os\n\ndef f(x):\n    if x > 1:\n        return x\n    # TODO handle small x\n    return 0\n')})

class PrefixHost:
    """Gives each component of a hub its own slice of the vault."""

    def __init__(self, host, prefix):
        self.h, self.p = (host, prefix)

    def __getattr__(self, n):
        return getattr(self.h, n)

    def get(self, k):
        return self.h.get(self.p + k)

    def put(self, k, v):
        return self.h.put(self.p + k, v)

    def delete(self, k):
        return self.h.delete(self.p + k)

    def keys(self):
        return [k[len(self.p):] for k in self.h.keys() if k.startswith(self.p)]

class Hub(Menu):

    def __init__(self, host, title, parts: list, intro: str='', prefixed: bool=True):
        entries = []
        for i, (label, make) in enumerate(parts):
            entries.append((label, lambda mk=make, pre=f'c{i}-': ('push', mk(PrefixHost(host, pre) if prefixed else host))))
        super().__init__(title, entries, wrap(intro, 76) if intro else [])

class SearchLibrary(Library):
    """Documents you add, ranked search across them, optional legal hold and model answers."""

    def __init__(self, host, title, noun='document', ask=False, hold=False):
        super().__init__(host, title, noun, lambda n, t, s: Editor(n, t, s, hint='Ctrl-S save'), '', 'doc-')
        self.ask, self.hold = (ask, hold)
        self.holds = set(Store(host).load('holds', []))
        self.help += '  h legal hold  x hold report' if hold else ''

    def render(self, w, h):
        out = super().render(w, h)
        if self.hold:
            out = [l + ('  [HOLD]' if any((l.strip(' >').startswith(n) for n in self.holds)) else '') for l in out]
        return out

    def key(self, k):
        ns = self.names()
        cur = ns[self.nav.sel] if ns else None
        if self.hold and k == 'h' and cur:
            self.holds ^= {cur}
            self.st.save('holds', sorted(self.holds))
            self.msg = f"legal hold {('ON' if cur in self.holds else 'off')} for {cur}"
            return
        if self.hold and k == 'x':
            return ('push', TextView('Legal hold report', [f'{len(self.holds)} document(s) on hold:', *sorted(self.holds)]))
        if self.hold and k == 'd' and (cur in self.holds):
            self.msg = 'cannot delete: legal hold'
            return
        return super().key(k)

    def _find(self, q):
        ix = Index({n: self.load(n) for n in self.idx})
        res = ix.search(q)
        lines = [l for n, s, sn in res for l in (f'{n}  ({s:.1f})', f'   {sn}')] or ['no matches']
        cfg = self.st.load('llm', {})
        if self.ask and res:
            if llm.configured(cfg):
                ctx = '\n\n'.join((f'[{n}]\n{self.load(n)[:3000]}' for n, _s, _x in res[:3]))
                try:
                    lines = ['ANSWER:', *wrap(llm.ask(cfg, 'Answer the question using only the context. Cite document names in [brackets]. Say so if the answer is not in the context.', [{'role': 'user', 'content': f'Question: {q}\n\nContext:\n{ctx}'}]), 74), '', 'SOURCES:'] + lines
                except llm.LLMError as e:
                    lines = [f'(model error: {e})', ''] + lines
            else:
                lines = ['(no model configured - showing ranked passages; connect one in the model settings of an assistant app)', ''] + lines
        return ('push', TextView(f'Search: {q}', lines))
