from __future__ import annotations
from typing import Callable
import llm, tools
from search import Index
from ui import Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextInput, TextView, wrap

class ModelSettings(Screen):
    title = 'Model'

    def __init__(self, host):
        self.st = Store(host)
        self.cfg = self.st.load('llm', {})
        self.nav = ListNav(4)
        self.help = 'up/down   Enter change   Esc back'

    def render(self, w, h):
        c = self.cfg
        key = '*' * 6 + c['key'][-4:] if c.get('key') else '(not set)'
        rows = [f"provider : {c.get('provider', '(none) - local tools only')}", f"model    : {c.get('model', '')}", f"endpoint : {c.get('endpoint') or '(default for provider)'}", f'api key  : {key}']
        return ['  Without a model every assistant still works with its local tools.', '  A model needs network permission (asked at launch).', ''] + [f"{('>' if i == self.nav.sel else ' ')} {r}" for i, r in enumerate(rows)] + ['', "  Key is stored in this app's vault in clear text; use a revocable key."]

    def key(self, k):
        if self.nav.key(k):
            return
        if k == 'escape':
            return ('pop', None)
        if k == 'enter':
            f = ['provider', 'model', 'endpoint', 'key'][self.nav.sel]
            hint = {'provider': 'anthropic or openai (openai = any OpenAI-compatible endpoint)', 'model': 'Model id', 'endpoint': 'Endpoint URL (blank = default)', 'key': 'API key'}[f]
            return ('push', Prompt('Model', hint, '' if f == 'key' else self.cfg.get(f, ''), lambda v: self.set(f, v), secret=f == 'key'))

    def set(self, f, v):
        v = v.strip()
        if f == 'provider' and v not in llm.DEFAULTS and v:
            return
        if v:
            self.cfg[f] = v
        else:
            self.cfg.pop(f, None)
        if f == 'provider' and v and (not self.cfg.get('model')):
            self.cfg['model'] = llm.DEFAULTS[v]['model']
        self.st.save('llm', self.cfg)

class Chat(Screen):
    """Chat assistant. A model if configured, otherwise honest local tools:
    /summarize /keywords /extract /check /calc /remember /recall /forget /clear"""

    def __init__(self, host, title: str, system: str, extra_local: Callable=None):
        self.host, self.title, self.system, self.extra = (host, title, system, extra_local)
        self.st = Store(host)
        self.hist = self.st.load('chat', [])
        self.mem: dict = self.st.load('memory', {})
        self.inp = TextInput()
        self.top = -1
        self.help = 'Enter send   ^L model settings   PgUp/PgDn scroll   /help'

    def render(self, w, h):
        lines = []
        for who, text in self.hist[-60:]:
            ls = wrap(text, w - 6)
            lines += [f'{who:>4}: {ls[0]}'] + ['      ' + x for x in ls[1:]] + ['']
        body = max(3, h - 3)
        mx = max(0, len(lines) - body)
        top = mx if self.top < 0 else min(self.top, mx)
        mode = 'model' if llm.configured(self.st.load('llm', {})) else 'local tools (no model)'
        return lines[top:top + body] + [f'[{mode}]', 'you> ' + self.inp.render()]

    def say(self, who, text):
        self.hist.append([who, text])
        self.hist[:] = self.hist[-200:]
        self.st.save('chat', self.hist)

    def local(self, text: str) -> str:
        cmd, _, rest = text.partition(' ')
        if cmd == '/help':
            return '/summarize TEXT  /keywords TEXT  /extract TEXT  /check TEXT  /calc EXPR  /remember TEXT  /recall QUERY  /forget  /clear'
        if cmd == '/summarize':
            return ' '.join(tools.summarize(rest, 2)) or 'give me some text'
        if cmd == '/keywords':
            return ', '.join(tools.keywords(rest)) or 'give me some text'
        if cmd == '/extract':
            return '\n'.join(tools.extract(rest))
        if cmd == '/check':
            return '\n'.join(tools.writing_check(rest))
        if cmd == '/calc':
            from sheet import Sheet, to_str
            s = Sheet({'A1': '=' + rest})
            return to_str(s.value('A1')) if s.display('A1') else ''
        if cmd == '/remember':
            self.mem[f'm{len(self.mem) + 1}'] = rest
            self.st.save('memory', self.mem)
            return f'remembered ({len(self.mem)} notes)'
        if cmd == '/forget':
            self.mem.clear()
            self.st.save('memory', self.mem)
            return 'forgot everything'
        if cmd == '/clear':
            self.hist.clear()
            self.st.save('chat', self.hist)
            return ''
        hits = Index(self.mem).search(rest if cmd == '/recall' else text, 3)
        if self.extra:
            r = self.extra(text, hits)
            if r:
                return r
        if hits:
            return 'From what you told me:\n' + '\n'.join(('- ' + self.mem[k] for k, _s, _n in hits))
        return 'No model is configured, so I can only use my local tools (try /help) or search what you /remember. Press Ctrl-L to connect a model.'

    def submit(self, text: str) -> None:
        """Say ``text`` to the assistant and record its reply (also how the Ctrl-N search box hands over a question)."""
        self.say('you', text)
        cfg = self.st.load('llm', {})
        if llm.configured(cfg) and (not text.startswith('/')):
            msgs = [{'role': 'user' if w == 'you' else 'assistant', 'content': t} for w, t in self.hist[-20:] if w in ('you', 'ai')]
            ctx = self.system + ('\nNotes the user asked you to remember:\n' + '\n'.join(self.mem.values()) if self.mem else '')
            try:
                reply = llm.ask(cfg, ctx, msgs)
            except llm.LLMError as e:
                reply = f'(model error: {e}) ' + self.local(text)
        else:
            reply = self.local(text)
        if reply:
            self.say('ai', reply)

    def key(self, k):
        if k == 'enter' and self.inp.value.strip():
            text = self.inp.value.strip()
            self.inp = TextInput()
            self.top = -1
            self.submit(text)
        elif k == 'ctrl-l':
            return ('push', ModelSettings(self.host))
        elif k == 'pageup':
            self.top = max(0, (len(self.hist) * 3 if self.top < 0 else self.top) - 8)
        elif k == 'pagedown':
            self.top = -1
        elif k == 'escape':
            return ('quit',)
        else:
            self.inp.key(k)
