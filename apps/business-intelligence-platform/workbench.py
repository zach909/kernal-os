from __future__ import annotations
from dataclasses import dataclass
from typing import Callable
import llm, tools
from ui import Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextInput, TextView, wrap

@dataclass
class Tool:
    key: str
    label: str
    fn: Callable
    param: str = ''
    sample: str = ''
    help: str = ''

def table_tool(key, label, fn, param='', sample='', help=''):

    def run(text, p):
        cols, rows = tools.parse_table(text)
        if not cols:
            return ['paste a table first (CSV, TSV or JSON)']
        return fn(cols, rows, p)
    return Tool(key, label, run, param, sample, help)
CSV_SAMPLE = 'region,product,qty,price\nNorth,Widget,10,2.5\nSouth,Widget,4,2.5\nNorth,Gadget,3,10\nSouth,Gadget,8,10\nEast,Widget,15,2.5\n'
TOOLS = {'analyze': table_tool('analyze', 'Analyze a table (stats, outliers, correlations)', lambda c, r, p: tools.analyze(c, r), sample=CSV_SAMPLE), 'chart': table_tool('chart', 'Chart a column', lambda c, r, p: tools.chart(c, r, p), "Column, 'LABEL VALUE', or 'line VALUE'", CSV_SAMPLE), 'transform': table_tool('transform', 'Transform a table (pipeline)', lambda c, r, p: (lambda cc, rr, lg: tools.to_csv(cc, rr).split('\n') + ['', *lg])(*tools.transform(c, r, p)), 'Pipeline, e.g. filter qty>3 | addcol total = qty*price | sort total desc', CSV_SAMPLE), 'import': table_tool('import', 'Import & profile a dataset', lambda c, r, p: [f'{len(r)} rows, {len(c)} columns', *(f'  {k}: {v}' for k, v in tools.infer_types(c, r).items()), '', *tools.to_csv(c, r[:8]).split('\n')], sample=CSV_SAMPLE)}

class Workbench(Screen):

    def __init__(self, host, title: str, keys: list, intro: str=''):
        self.host, self.title, self.st = (host, title, Store(host))
        self.tools = [TOOLS[k] if isinstance(k, str) else k for k in keys]
        self.intro = intro
        self.nav = ListNav(len(self.tools))
        self.help = 'up/down   Enter open tool   Esc quit'

    def render(self, w, h):
        out = wrap(self.intro, w - 4) + [''] if self.intro else []
        for i, t in enumerate(self.tools):
            out.append(f"{('>' if i == self.nav.sel else ' ')} {i + 1}. {t.label}")
        return out

    def key(self, k):
        if self.nav.key(k):
            return
        if k == 'escape':
            return ('quit',)
        if k == 'enter' or (len(k) == 1 and k.isdigit() and (0 < int(k) <= len(self.tools))):
            t = self.tools[self.nav.sel if k == 'enter' else int(k) - 1]
            return ('push', self.open_tool(t))

    def open_tool(self, t: Tool) -> Screen:
        draft = self.st.load('in-' + t.key, t.sample)

        def run(ed):
            ed.on_save(ed.area.text)
            if t.param:
                last = self.st.load('param-' + t.key, '')
                return ('push', Prompt(t.label, t.param, last, lambda v: self.finish(t, ed.area.text, v)))
            return self.finish(t, ed.area.text, '')
        return Editor(t.label, draft, lambda text: self.st.save('in-' + t.key, text), extra_keys={'ctrl-r': run}, hint='Ctrl-R run' + (f'   ({t.help})' if t.help else ''))

    def finish(self, t: Tool, text: str, param: str):
        self.st.save('param-' + t.key, param)
        try:
            out = t.fn(text, param)
        except Exception as e:
            out = [f'error: {type(e).__name__}: {e}']
        self.host.put('export-' + t.key + '.txt', '\n'.join(out))
        return ('push', TextView(t.label + ' - result', out + ['', '(saved to vault key export-' + t.key + '.txt)']))
