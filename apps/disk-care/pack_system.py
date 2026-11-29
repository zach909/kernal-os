from __future__ import annotations
import qnum
from ui import Confirm, ListNav, Message, Screen, wrap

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

def message(title, lines):
    return ('push', Message(title, [str(l) for l in lines]))

def run_service(host, title, name, args, show):
    """Call a service now (the OS asks for the password first); show the outcome in a Message."""
    try:
        data = ask(host, name, **args)
    except Refused as e:
        return message(title, [f'Refused: {e}', '', 'Nothing was changed.'])
    return message(title, show(data))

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

def make_disk(host, entry=None):

    def fetch(h):
        owed = ask(h, 'maintenance.owed')['owed']
        return ['nothing is owed'] if not owed else [f"{e['target']}  ({e['trigger']}) still owes: {', '.join(e['pending'])}" for e in owed]

    def act(name, what):

        def go(screen):
            return ('push', Confirm(f'{what}? The OS asks for your password.', lambda: run_service(screen.host, what.capitalize(), name, {}, lambda d: d.get('lines') or [d.get('summary', 'done')]), title=what.capitalize()))
        return go
    return Report(host, 'Storage and Disk Management', ['', 'What earlier writes still owe (a security scan, a disk optimize).', '', 'r  see what is owed   s  settle it   o  optimize: recompress apps, prune dead state, trim the log'], fetch, {'s': act('maintenance.settle', 'settle what is owed'), 'o': act('maintenance.optimize', 'optimize the disk')}, 'r owed   s settle   o optimize   Esc quit')
