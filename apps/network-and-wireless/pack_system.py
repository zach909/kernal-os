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

def _facts(h, topic):
    return ask(h, 'system.facts', topic=topic)['facts']

def make_network(host, entry=None):

    def report(h):
        f = _facts(h, 'network')
        apps = f.get('apps_with_network') or []
        state = {'ok': '', 'empty': '', 'tampered': ' (THE RULE FILE FAILED ITS SEAL: its rules are ignored)'}.get(f.get('firewall_state'), '')
        return ['Apps run with no network unless their manifest asks for it AND a firewall rule lets one', 'connection through. Everything else is blocked.', '', f"Apps that ask for the network : {(', '.join(apps) if apps else '(none)')}", f"Firewall rules you typed      : {f.get('firewall_rules', 0)}{state}", f"Kernel enforcing them         : {('yes' if f.get('kernel_enforcing') else 'NO (stock kernel)')}", f"AI endpoint                   : {f.get('ai_endpoint') or '(none set up)'}", '', 'Rules are changed in Firewall Management. Wi-Fi and network setup are not managed by KOS.']
    return Report(host, 'Network and Wireless', ['', 'Who may connect, and through which rules.', '', 'r  read'], report, hint='r read (asks your password)   Esc quit')
