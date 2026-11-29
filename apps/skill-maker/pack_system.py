from __future__ import annotations
import qnum
from ui import ListNav, Message, Screen, wrap

class Refused(Exception):
    """The OS said no (wrong password, no such file, not allowed): the reason is the message."""

def ask(_host, _service, /, **args) -> dict:
    """Call a service. The parameters are positional-only because services have arguments of their own
    called 'host' and 'name'."""
    r = _host.call(_service, **args)
    if not r.get('ok'):
        raise Refused(r.get('detail') or 'the OS did not say why')
    return r.get('data') or {}

def _s(v, n=200) -> str:
    return str(v)[:n]

class Report(Screen):
    """A read-only report the OS fills in when you press r (and asks your password for, each time)."""

    def __init__(self, host, title, intro, fetch, keys=None, hint='', root=True):
        self.host, self.title, self.fetch, self.intro, self.root = (host, title, fetch, list(intro), root)
        self.lines, self.top, self.msg, self.extra = (list(intro), 0, '', dict(keys or {}))
        self.help = hint or 'r read (asks your password)   up/down scroll   Esc back'

    def load(self):
        try:
            self.lines, self.msg = ([str(l) for l in self.fetch(self.host)], '')
        except Refused as e:
            self.msg = 'refused: ' + _s(e, 160)
        self.top = 0

    def render(self, w, h):
        self.top = max(0, min(self.top, max(0, len(self.lines) - h)))
        return [('  ' + l)[:w] for l in self.lines[self.top:self.top + h]]

    def status(self):
        return self.msg or self.help

    def key(self, k):
        if k == 'r':
            self.load()
        elif k == 'up':
            self.top -= 1
        elif k == 'down':
            self.top += 1
        elif k == 'pageup':
            self.top -= 15
        elif k == 'pagedown':
            self.top += 15
        elif k == 'home':
            self.top = 0
        elif k == 'end':
            self.top = 10 ** 6
        elif k == 'escape':
            return None if self.root else ('pop', None)
        elif k in self.extra:
            return self.extra[k](self)

def make_skills(host, entry=None):

    def fetch(h):
        d = ask(h, 'skills.make')
        lines = []
        for rel, txt in d['files'].items():
            lines += [f'=== {rel}', *txt.splitlines(), '']
        return lines + [f'(left out: {s})' for s in d['skipped']] or ['(nothing to show)']
    return Report(host, 'Skill Maker', ['', 'Agent skills made from the installed apps and the commands, shown here.', '', "r  make them (one password verifies every app's seal)", '', 'Writing them to disk is still `kos skills --out DIR`: it needs the administrator keyboard.'], fetch)
