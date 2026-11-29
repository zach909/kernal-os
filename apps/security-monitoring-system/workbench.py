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
TOOLS = {'dlp': Tool('dlp', 'Sensitive-data scan + redact', lambda t, p: (lambda f, r: (f or ['nothing sensitive found']) + ['', '--- redacted ---', *r.split('\n')])(*tools.dlp(t))), 'threats': Tool('threats', 'Log threat rules', lambda t, p: tools.threats(t), sample='Failed password for root from 10.1.1.9 port 22\n' * 5 + 'GET /index.php?id=1 UNION SELECT user FROM users\n')}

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
