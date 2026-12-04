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

def make_packages(host, entry=None):

    def fetch(h):
        apps = ask(h, 'packages.list')['apps']
        return ([f"{a['name']:20} {a['version']:8} {('permitted' if a['permitted'] else 'NOT permitted'):14} {a['kind']}" for a in apps], apps)

    def path_action(title, name, what):

        def go(screen):
            return ask_chain(title, [(f'Path of the .kapp to {what}:', '')], lambda v: run_service(screen.host, title, name, {'path': v[0]}, lambda d: [f"{d['name']} {d.get('version', d.get('to', ''))}: done"]) if v[0] else None)
        return go

    def permit(screen):
        a = screen.current()
        if a is None:
            return None
        rev = bool(a['permitted'])
        return run_service(screen.host, 'Permit', 'packages.permit', {'name': a['name'], 'revoke': rev}, lambda d: [f"{d['name']} may {('now' if d['permitted'] else 'no longer')} run", 'It still asks for your password every time.'])

    def remove(screen):
        a = screen.current()
        return None if a is None else ('push', Confirm(f"Remove {a['name']}?", lambda: run_service(screen.host, 'Remove', 'packages.remove', {'name': a['name']}, lambda d: [f"removed {d['removed']}"])))
    return Manager(host, 'Software Updates', ['Installed apps. Install and update scan the file first, then ask your password.'], fetch, {'i': path_action('Install', 'packages.install', 'install'), 'u': path_action('Update', 'packages.update', 'update to (must be newer)'), 'p': permit, 'd': remove}, 'r read   i install   u update   p permit/revoke   d remove   Esc quit', '(press r)')
