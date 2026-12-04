from __future__ import annotations
import qnum
import re
import llm, tools
from docs import Library
from search import Index
from ui import Confirm, Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextInput, TextView, bar, now_stamp, slug, wrap
from workbench import Tool, TOOLS, table_tool

def nl_formula(text: str, rows: int=100) -> list:
    out = []
    for raw in text.split('\n'):
        s = raw.strip().lower()
        if not s:
            continue
        col = lambda m: m.group(1).upper()
        f = None
        if (m := re.search('(sum|total|average|mean|max|maximum|min|minimum|count)\\b.*?\\b(?:of |in |for )?(?:column )?([a-z])\\b(?!\\d)', s)):
            fn = {'sum': 'SUM', 'total': 'SUM', 'average': 'AVERAGE', 'mean': 'AVERAGE', 'max': 'MAX', 'maximum': 'MAX', 'min': 'MIN', 'minimum': 'MIN', 'count': 'COUNT'}[m.group(1)]
            f = f'={fn}({m.group(2).upper()}1:{m.group(2).upper()}{rows})'
        if (m := re.search('(sum|total|average|max|min|count)\\b.*?\\b([a-z]\\d+)\\s*(?:to|through|-|:)\\s*([a-z]\\d+)', s)):
            f = f"={ {'total': 'SUM'}.get(m.group(1), m.group(1).upper())}({m.group(2).upper()}:{m.group(3).upper()})"
        if (m := re.search('percent(?:age)? (?:change|growth|increase) (?:between|from) ([a-z]\\d+) (?:and|to) ([a-z]\\d+)', s)):
            f = f'=({m.group(2).upper()}-{m.group(1).upper()})/{m.group(1).upper()}'
        if (m := re.search('if ([a-z]\\d+) is (greater than|less than|equal to|at least|at most) (\\S+) then [\'\\"]?(.+?)[\'\\"]? else [\'\\"]?(.+?)[\'\\"]?$', s)):
            op = {'greater than': '>', 'less than': '<', 'equal to': '=', 'at least': '>=', 'at most': '<='}[m.group(2)]
            q = lambda v: v if re.match('^-?\\d+(\\.\\d+)?$', v) or re.match('^[a-z]\\d+$', v) else f'"{v}"'
            f = f'=IF({m.group(1).upper()}{op}{m.group(3)},{q(m.group(4))},{q(m.group(5))})'
        if (m := re.search('(?:sum|total) (?:of )?(?:column )?([a-z]) where (?:column )?([a-z]) (?:is|equals|=) [\'\\"]?([^\'\\"]+?)[\'\\"]?$', s)):
            f = f'=SUMIF({m.group(2).upper()}1:{m.group(2).upper()}{rows},"{m.group(3)}",{m.group(1).upper()}1:{m.group(1).upper()}{rows})'
        if (m := re.search('round ([a-z]\\d+) to (\\d+) decimal', s)):
            f = f'=ROUND({m.group(1).upper()},{m.group(2)})'
        out.append(f"{raw.strip()}\n    {f or '? not understood - try: sum of column B / average of B2 to B9 / percent change between A1 and A2 / if A1 is greater than 10 then high else low'}")
    return out or ['describe a calculation, one per line']
TOOLS.update({'formula': Tool('formula', 'Describe a calculation → formula', lambda t, p: nl_formula(t), sample='sum of column B\npercent change between A1 and A2\nif A1 is greater than 10 then high else low\ntotal of column C where column A is east\n')})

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
