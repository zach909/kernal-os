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
SUM_NAMES = (('sha256', 'SHA-256'), ('sha512', 'SHA-512'), ('sha1', 'SHA-1'), ('md5', 'MD5'))

def compare_sum(sums, given) -> list:
    """Is the checksum someone gave you the one of this file? ``given`` may be the whole line of a checksum file."""
    words = [w.strip('*:=()').lower() for w in given.split()]
    found = [w for w in words if len(w) in (32, 40, 64, 128) and all((c in '0123456789abcdef' for c in w))]
    if len(found) != 1:
        return ['That is not one whole checksum.' if not found else 'That is more than one checksum: paste only the one of this file.', '', 'A checksum is 32, 40, 64 or 128 of the characters 0 to 9 and a to f.']
    kind, name = next(((k, n) for k, n in SUM_NAMES if len(sums[k]) == len(found[0])))
    if sums[kind] != found[0]:
        return [f'NOT THE SAME ({name})', '', f'You were given   {found[0]}', f'This file has    {sums[kind]}', '', 'The file is damaged, or it is another file. Do not use it.']
    return [f'THE SAME ({name})', '', 'This is exactly the file that checksum was made from.'] + (['', f'But {name} is old: someone who wants to can make a different file with the same one.', 'It shows a download is not damaged. Ask for a SHA-256 to know it is the right file.'] if kind in ('md5', 'sha1') else [])

def make_checksum(host, entry=None):
    """The checksum of a file, and whether it is the one you were given (kos/filebytes.py)."""
    state = {'file': None}

    def got(path):
        path = path.strip()
        if not path:
            return None
        try:
            d = state['file'] = ask(host, 'files.hash', path=path)
        except Refused as e:
            return message('No checksum', [path, '', f'Refused: {e}'])
        home.lines, home.top, home.msg = ([d['path'], f"{d['size']:,} bytes", ''], 0, 'c compare with the checksum you were given   o another file   Esc quit')
        for kind, name in SUM_NAMES:
            s = d['sums'][kind]
            home.lines += [name + ('  (old: shows damage, not who made it)' if kind in ('md5', 'sha1') else '')]
            home.lines += ['  ' + s[i:i + 64] for i in range(0, len(s), 64)]

    def ask_path(screen):
        return ('push', Prompt('Checksum', 'File (the whole path, or ~/ for your home folder):', '', got))

    def compare(screen):
        if state['file'] is None:
            return ask_path(screen)
        return ('push', Prompt('Compare', 'Paste the checksum you were given:', '', lambda t: message('Compare', compare_sum(state['file']['sums'], t)) if t.strip() else None))
    home = Report(host, 'Checksum', ['A checksum is a short number made from every byte of a file. If yours is the one on the', 'download page, the file arrived whole.', '', 'Press o and type the path of a file.'], None, {'o': ask_path, 'c': compare, 'enter': ask_path}, 'o choose a file   c compare   Esc quit')
    home.load = lambda: None
    return home
