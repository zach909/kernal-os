from __future__ import annotations
import qnum
from ui import Confirm, ListNav, Message, Prompt, Screen, TextInput, wrap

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

def make_permissions(host, entry=None):

    def fetch(h):
        g = ask(h, 'permissions.list')['grants']
        return ([f"{x['space']:20} {x['app']:20} {x['level']}" for x in g], g)

    def grant(screen):
        return ask_chain('Grant', [('App:', ''), ('Shared folder:', ''), ('Level (read or write):', 'read')], lambda v: run_service(screen.host, 'Grant', 'permissions.grant', {'app': v[0], 'space': v[1], 'level': v[2]}, lambda d: [f"{d['app']} may now {d['level']} {d['space']}"]))

    def revoke(screen):
        g = screen.current()
        return None if g is None or g['level'] == 'own' else ('push', Confirm(f"Take {g['app']} out of {g['space']}?", lambda: run_service(screen.host, 'Revoke', 'permissions.grant', {'app': g['app'], 'space': g['space'], 'revoke': True}, lambda d: ['revoked' if d['revoked'] else 'nothing to revoke'])))
    return Manager(host, 'Shared Folders', ['Who may use which shared folder. Only the app that creates a folder owns it.'], fetch, {'g': grant, 'x': revoke}, 'r read   g grant   x revoke   Esc quit', '(none yet - press r)')
