from __future__ import annotations
import qnum
import llm, tools
from docs import Library
from search import Index
from ui import Confirm, Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextInput, TextView, bar, now_stamp, slug, wrap
from workbench import Tool, TOOLS

def outline_to_slides(text: str) -> list:
    lines = [l.rstrip() for l in text.split('\n') if l.strip()]
    if not lines:
        return ['write an outline: first line is the deck title; unindented lines are slides; indented lines are bullets']
    out = [f'# {lines[0].strip()}', '', '> opening slide', '---']
    cur = None
    for l in lines[1:]:
        if not l.startswith((' ', '\t')):
            if cur is not None:
                out.append('---')
            out += [f'## {l.strip()}', '']
            cur = l
        else:
            out.append(('  ' if len(l) - len(l.lstrip()) > 4 else '') + '- ' + l.strip().lstrip('-* '))
    return out
TOOLS.update({'outline': Tool('outline', 'Outline → slide deck text', lambda t, p: outline_to_slides(t), sample='Quarterly review\nResults\n  Revenue up 12%\n  Costs down 3%\nPlans\n  Hire two engineers\n  Ship v2\n')})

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
