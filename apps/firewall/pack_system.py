from __future__ import annotations
import qnum
from ui import Confirm, ListNav, Message, Prompt, Screen, TextInput, TextView, wrap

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

def ask_chain(title, questions, done, values=()):
    """Prompts one after another; ``done(values)`` runs after the last answer and returns an Action."""
    label, initial = questions[0]

    def got(text):
        vals = (*values, text.strip())
        return done(vals) if len(questions) == 1 else ask_chain(title, questions[1:], done, vals)
    return ('push', Prompt(title, label, initial, got))

def run_service(host, title, name, args, show):
    """Call a service now (the OS asks for the password first); show the outcome in a Message."""
    try:
        data = ask(host, name, **args)
    except Refused as e:
        return message(title, [f'Refused: {e}', '', 'Nothing was changed.'])
    return message(title, show(data))

class Manager(Screen):
    """A cursor list of things the OS holds (rules, apps, cells ...), with one-key actions on the selected one."""

    def __init__(self, host, title, intro, fetch, keys, hint, empty='(nothing - press r to read)'):
        self.host, self.title, self.intro, self.fetch, self.extra = (host, title, list(intro), fetch, dict(keys))
        self.rows, self.items, self.nav, self.msg, self.empty = ([], [], ListNav(0), '', empty)
        self.help = hint

    def load(self):
        try:
            self.rows, self.items = self.fetch(self.host)
            self.msg = ''
        except Refused as e:
            self.msg = 'refused: ' + _s(e, 160)
        self.nav.resize(len(self.rows))

    def current(self):
        return self.items[self.nav.sel] if self.items and 0 <= self.nav.sel < len(self.items) else None

    def render(self, w, h):
        out = [('  ' + l)[:w] for l in self.intro] + ([''] if self.intro else [])
        top, end = self.nav.window(max(1, h - len(out)))
        if not self.rows:
            return out + ['  ' + self.empty]
        return out + [(('> ' if i == self.nav.sel else '  ') + self.rows[i])[:w - 2] for i in range(top, end)]

    def status(self):
        return self.msg or self.help

    def key(self, k):
        if self.nav.key(k):
            return None
        if k == 'r':
            self.load()
        elif k == 'escape':
            return None
        elif k in self.extra:
            return self.extra[k](self)

def make_firewall(host, entry=None):

    def fetch(h):
        d = ask(h, 'firewall.list')
        k = d['kernel']
        state = {'ok': '', 'empty': '', 'tampered': 'THE RULE FILE FAILED ITS SEAL: its rules are ignored. '}[d['state']]
        mgr.intro[:] = ['Everything is blocked unless a rule below allows it. One app, one protocol, one address, one port.', state + (qnum.percent('KOS kernel: enforcing (%s live rule(s))', k.get('rules', '?')) if k['present'] else 'KOS kernel: NOT PRESENT - rules are kept but nothing enforces them yet.'), '']
        rows = [f"{r['app']:16} {r['proto']} {r['direction']:7} {r['host']}:{r['port']}" for r in d['rules']]
        log = [f"{e['t']}  {e['outcome']:8} {e['target']}" for e in d['log']]
        mgr.log = log
        return (rows, d['rules'])

    def add(screen):

        def done(v):
            if not v[4].isdigit():
                return message('Add a rule', ['The port must be a number from 1 to 65535.'])
            return run_service(screen.host, 'Add a rule', 'firewall.allow', {'app': v[0], 'proto': v[1], 'direction': v[2], 'host': v[3], 'port': int(v[4])}, lambda d: ['Rule added.' if d['added'] else 'That rule already exists.', d['note']])
        return ask_chain('Add a rule', [('App name:', ''), ('Protocol (tcp or udp):', 'tcp'), ('Direction (connect or listen):', 'connect'), ('IP address, typed out (no names, no ranges):', ''), ('Port:', '')], done)

    def remove(screen):
        r = screen.current()
        if r is None:
            return None
        return ('push', Confirm(f"Remove {r['app']} {r['proto']} {r['direction']} {r['host']}:{r['port']}?", lambda: run_service(screen.host, 'Remove a rule', 'firewall.remove', dict(r), lambda d: ['Rule removed.' if d['removed'] else 'No such rule.', d['note']])))

    def show_log(screen):
        return ('push', TextView('Connection log', mgr.log or ['(nothing logged yet - press r first)']))
    mgr = Manager(host, 'Firewall Management', [], fetch, {'a': add, 'd': remove, 'l': show_log}, 'r read   a add   d remove   l connection log   Esc quit', '(no rules: everything is blocked)')
    mgr.log = []
    return mgr
