from __future__ import annotations
import qnum
from ui import ListNav, Message, Prompt, Screen, TextInput, wrap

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

def make_search_folders(host, entry=None):
    """Which folders the system search reads (kos/recall.py). Nothing is searched until a folder is added here."""

    def fetch(h):
        d = ask(h, 'search.status')
        roots = [str(r) for r in d.get('roots', [])]
        return (roots + [f"({d.get('files', 0)} files, {d.get('words', 0)} different words indexed)"], roots + [None])

    def counts(d):
        return [f"{d.get('added', 0)} new, {d.get('changed', 0)} changed, {d.get('removed', 0)} gone, {d.get('skipped', 0)} skipped (over the limit)", f"{d.get('files', 0)} files indexed"]

    def add(screen):

        def done(vals):
            out = run_service(screen.host, 'Add a folder', 'search.add', {'path': vals[0]}, counts)
            screen.load()
            return out
        return ask_chain('Add a folder', [('full path of the folder: ', '')], done)

    def forget(screen):
        r = screen.current()
        if not r:
            return None
        out = run_service(screen.host, 'Forget', 'search.forget', {'path': r}, lambda d: [f"{d.get('removed', 0)} files left the index"])
        screen.load()
        return out

    def refresh(screen):
        out = run_service(screen.host, 'Update the index', 'search.refresh', {}, counts)
        screen.load()
        return out
    return Manager(host, 'Search Folders', ['The folders the Search popup and the assistant may search, on this computer.', 'Hidden folders, symlinks, secret-looking files and binary content are never read.', 'r read   a add a folder   f forget it   i update the index'], fetch, {'a': add, 'f': forget, 'i': refresh}, 'r read   a add   f forget   i update   Esc quit', empty='(press r to read; nothing is searched until you add a folder)')
