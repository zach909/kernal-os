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

def share_bar(part, whole, width=20) -> str:
    n = min(width, part * width // whole) if whole > 0 else 0
    return '#' * n + '.' * (width - n)

class FolderSizes(Screen):
    """What is in one folder, the largest first. Going into a folder needs no new password: the whole tree was counted."""

    def __init__(self, host, data):
        self.host, self.nav, self.msg = (host, ListNav(0), '')
        self.take(data)

    def take(self, data):
        self.data, self.title = (data, 'Disk Usage')
        self.nav.sel = self.nav.top = 0
        self.nav.resize(len(data['rows']))

    def go(self, path, again=False, back_to=''):
        try:
            self.take(ask(self.host, 'disks.usage', path=path, again=again))
            self.msg = ''
        except Refused as e:
            self.msg = 'refused: ' + _s(e, 160)
        for i, r in enumerate(self.data['rows']):
            if back_to and r['folder'] and (r['name'] == back_to):
                self.nav.sel = i

    def render(self, w, h):
        d = self.data
        head = [f"  {d['path']}", f"  {size_text(d['size'])} in {d['count']:,} things"]
        if d['cut']:
            head.append('  NOT ALL COUNTED: this folder is too large to count in one go. Look at a folder inside it.')
        if d['closed']:
            head.append(f"  {d['closed']:,} folders could not be opened, so the sizes may be too small.")
        head.append('')
        if not d['rows']:
            return head + ['  (nothing in here)']
        top, end = self.nav.window(max(1, h - len(head)))
        return [l[:w] for l in head] + [(('>' if i == self.nav.sel else ' ') + f" {(size_text(r['size']) if r['counted'] else 'not counted'):>11}  {share_bar(r['size'], d['size'])}  {r['name']}" + ('/' if r['folder'] else ''))[:w] for i, r in ((i, d['rows'][i]) for i in range(top, end))]

    def status(self):
        left = self.data['count'] - len(self.data['rows'])
        return self.msg or (f'({left:,} smaller ones not shown)  ' if left else '') + 'Enter open  left go up  r count again  Esc back'

    def key(self, k):
        if self.nav.key(k):
            return None
        d = self.data
        if k == 'escape':
            return ('pop', None)
        if k == 'r':
            self.go(d['path'], again=True)
        elif k in ('left', 'backspace'):
            if d['path'] == d['top']:
                return ('pop', None)
            up, _, name = d['path'].rpartition('/')
            self.go(up or '/', back_to=name)
        elif k in ('enter', 'right') and d['rows']:
            r = d['rows'][self.nav.sel]
            if not r['folder']:
                self.msg = f"{_s(r['name'], 60)} is a file: {r['size']:,} bytes on the disk"
            elif not r['counted']:
                self.msg = 'that folder was not counted: g on the first screen counts it alone'
            else:
                self.go(d['path'].rstrip('/') + '/' + r['name'])

def make_disk_usage(host, entry=None):
    """How full the disks are, and what fills them (kos/diskuse.py). Looks only: it deletes nothing."""

    def fetch(h):
        disks = ask(h, 'disks.list')['disks']
        return ([f"{_s(d['at'], 24):24} {share_bar(d['used'], d['size'])} " + (f"read only, {size_text(d['size'])}" if d['read_only'] else f"{size_text(d['free'])} free of {size_text(d['size'])}") for d in disks], disks)

    def count(path):
        path = path.strip()
        if not path:
            return None
        try:
            return ('push', FolderSizes(host, ask(host, 'disks.usage', path=path, again=True)))
        except Refused as e:
            return message('Not counted', [path, '', f'Refused: {e}'])

    def ask_folder(screen):
        return ('push', Prompt('Count a folder', 'Folder (the whole path, or ~/ for your home folder):', '~/', count))
    return Manager(host, 'Disk Usage', ['How full each disk is, and which folders fill it. Deletes nothing.'], fetch, {'enter': lambda s: count(s.current()['at']) if s.current() else None, 'g': ask_folder}, 'r read the disks   Enter count this disk   g count a folder   Esc quit', '(press r to see the disks, or g to count one folder)')
