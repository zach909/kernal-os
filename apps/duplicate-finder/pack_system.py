from __future__ import annotations
import qnum
from ui import ListNav, Message, Prompt, Screen, TextInput, TextView, wrap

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

def size_text(n) -> str:
    """Bytes for a person to read, cut and never rounded up: 1,536 is '1.5 KB'."""
    for unit, name in ((1 << 40, 'TB'), (1 << 30, 'GB'), (1 << 20, 'MB'), (1 << 10, 'KB')):
        if n >= unit:
            return f'{n // unit}.{n % unit * 10 // unit} {name}'
    return f'{n} bytes'

def make_duplicates(host, entry=None):
    """Files that are the same, byte for byte (kos/filebytes.py). Shows them; deletes nothing."""
    state = {'path': ''}

    def fetch(h):
        if not state['path']:
            raise Refused('press g and choose a folder first')
        d = ask(h, 'files.same', path=state['path'])
        home.intro = [d['path'], f"{d['found']:,} files are there more than once, among {d['files']:,}. The copies take {size_text(d['wasted'])}."]
        if d['cut']:
            home.intro.append('NOT ALL COMPARED: this folder is too large for one go. Look at a folder inside it.')
        if d['closed'] or d['unread']:
            home.intro.append(f"Not looked at, because they could not be opened: {d['closed']:,} folders, {d['unread']:,} files.")
        home.empty = '(no two files here are the same)'
        return ([f"{size_text(g['size']):>11}  x {g['count']:<4} {_s(g['paths'][0].rsplit('/', 1)[-1], 80)}" for g in d['groups']], d['groups'])

    def choose(screen):

        def got(text):
            if text.strip():
                old, state['path'] = (state['path'], text.strip())
                screen.nav.sel = 0
                screen.load()
                if screen.msg:
                    state['path'] = old
        return ('push', Prompt('Look in', 'Folder (the whole path, or ~/ for your home folder):', state['path'] or '~/', got))

    def where(screen):
        g = screen.current()
        if g is None:
            return None
        left = g['count'] - len(g['paths'])
        return ('push', TextView('The same file', [f"{g['count']} files with the same {g['size']:,} bytes:", ''] + g['paths'] + ([f'(and {left} more)'] if left else [])))
    home = Manager(host, 'Duplicate Finder', ['Finds files that are the same, byte for byte, whatever they are called. Deletes nothing.'], fetch, {'g': choose, 'enter': where}, 'g choose a folder   Enter where they are   r look again   Esc quit', '(press g and choose a folder)')
    return home
