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

def make_credentials(host, entry=None):
    """The Credential Manager. The secrets live in the OS, sealed at rest (kos/credentials.py); this app holds none
    of them between screens. The list shows names, user names and addresses only. Showing, adding or deleting one
    asks the password in the OS's own prompt, which names the credential, every time."""

    def fetch(h):
        rows = ask(h, 'credentials.list')['entries']
        return ([f"{_s(r['label'], 30):30} {_s(r['username'], 24):24} {_s(r['url'], 40)}" for r in rows], rows)

    def reveal(screen):
        r = screen.current()
        if r is None:
            return None
        try:
            e = ask(screen.host, 'credentials.get', label=r['label'])['entry']
        except Refused as err:
            return message('Show a credential', [f'Refused: {err}'])
        return message(e['label'], [f"User name: {e['username']}", f"Address:   {e['url']}", f"Secret:    {e['secret']}", '', *(wrap(f"Notes: {e['notes']}", 70) if e['notes'] else []), '', 'Esc hides it again. Nothing on this screen is kept.'])

    def add(screen):

        def got_secret(label, username, url):

            def done(secret):
                return run_service(screen.host, 'Store a credential', 'credentials.add', {'label': label, 'username': username, 'secret': secret, 'url': url, 'notes': ''}, lambda d: ['Stored, sealed on disk. It is shown again only after your password.'])
            return ('push', Prompt('Store a credential', 'Secret (hidden while you type):', '', done, secret=True))

        def first(vals):
            if not vals[0]:
                return message('Store a credential', ['A credential needs a name.'])
            return got_secret(*vals)
        return ask_chain('Store a credential', [('Name (shown in the list):', ''), ('User name (optional):', ''), ('Address (optional):', '')], first)

    def remove(screen):
        r = screen.current()
        if r is None:
            return None
        return ('push', Confirm(f"Delete the credential {_s(r['label'], 60)}?", lambda: run_service(screen.host, 'Delete a credential', 'credentials.delete', {'label': r['label']}, lambda d: ['Deleted.'])))
    return Manager(host, 'Credential Manager', ['Secrets are sealed on disk under a key from your password. The list never shows one.', 'Showing, storing or deleting a credential asks your password every time.', ''], fetch, {'enter': reveal, 's': reveal, 'a': add, 'd': remove}, 'r read   Enter show   a add   d delete   Esc quit', '(nothing stored - press r to read, a to add)')
