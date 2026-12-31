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

class HexView(Screen):
    """One file as bytes, 16 to a row, a part at a time."""
    PART = 65536

    def __init__(self, host, path, data):
        self.host, self.path, self.find, self.page, self.msg = (host, path, b'', 20, '')
        self.take(data, data['at'])

    def take(self, d, at):
        self.data, self.bytes = (d, bytes.fromhex(d['hex']))
        self.title = _s(d['path'].rsplit('/', 1)[-1], 40)
        self.show(at)

    def show(self, at):
        self.at = at
        self.top = (at - self.data['at']) // 16

    def fetch(self, start, at=None):
        start = max(0, start - start % 16)
        try:
            d = ask(self.host, 'files.bytes', path=self.path, at=start, n=self.PART)
        except Refused as e:
            self.msg = 'refused: ' + _s(e, 160)
            return
        self.take(d, start if at is None else at)

    def end(self):
        return self.data['at'] + len(self.bytes)

    def render(self, w, h):
        d = self.data
        self.page = max(1, h - 2)
        self.top = max(0, min(self.top, (len(self.bytes) + 15) // 16 - self.page))
        out = [f"  {d['path']}   {d['size']:,} bytes" + (f", {d['looks']}" if d['looks'] else ''), '']
        for i in range(self.top * 16, min(len(self.bytes), (self.top + self.page) * 16), 16):
            row, at = (self.bytes[i:i + 16], d['at'] + i)
            mark = '>' if self.find and at <= self.at < at + 16 else ' '
            text = ''.join((chr(b) if 32 <= b < 127 else '.' for b in row))
            out.append(f"{mark}{at:08x}  {row[:8].hex(' '):23}  {row[8:].hex(' '):23}  {text}")
        return [l[:w] for l in out] if self.bytes else out[:1] + ['', '  (nothing here: this is past the end)' if d['size'] else '  (this file is empty)']

    def status(self):
        more = '' if not self.data['at'] and self.end() >= self.data['size'] else '] [ parts  '
        return self.msg or f"byte {self.data['at'] + self.top * 16:,}  {more}g go to a byte  / find  n next  Esc back"

    def search(self, start):
        i = self.bytes.find(self.find, max(0, start - self.data['at']))
        if i >= 0:
            self.show(self.data['at'] + i)
        else:
            self.msg = 'not found in this part' + (': ] reads the next one' if self.end() < self.data['size'] else '')

    def ask_find(self):

        def got(text):
            if not text:
                return
            want = text.encode('utf-8')
            if text.lower().startswith('0x'):
                try:
                    want = bytes.fromhex(text[2:])
                except ValueError:
                    self.msg = 'after 0x type pairs of 0 to 9 and a to f, such as 0x7f 45 4c 46'
                    return
            if want:
                self.find = want
                self.search(self.data['at'] + self.top * 16)
        return ('push', Prompt('Find', 'Text, or bytes after 0x (0x7f 45):', '', got))

    def ask_byte(self):

        def got(text):
            try:
                at = int(text.strip().replace(',', ''), 16 if text.strip().lower().startswith('0x') else 10)
            except ValueError:
                at = -1
            if not 0 <= at < max(1, self.data['size']):
                self.msg = f"type a byte from 0 to {max(0, self.data['size'] - 1):,}, or 0x and hex"
            elif self.data['at'] <= at < self.end():
                self.show(at)
            else:
                self.fetch(at, at)
        return ('push', Prompt('Go to', 'Byte (a number, or 0x and hex):', '', got))

    def key(self, k):
        self.msg = ''
        moves = {'up': -1, 'down': 1, 'enter': 1, 'pageup': -self.page, 'pagedown': self.page, ' ': self.page}
        if k in moves:
            self.top += moves[k]
        elif k == 'home':
            self.top = 0
        elif k == 'end':
            self.top = len(self.bytes)
        elif k in ('escape', 'q'):
            return ('pop', None)
        elif k == 'g':
            return self.ask_byte()
        elif k == '/':
            return self.ask_find()
        elif k == 'n':
            if self.find:
                self.search(self.at + 1)
            else:
                self.msg = 'nothing to find yet: press /'
        elif k == ']':
            if self.end() < self.data['size']:
                self.fetch(self.end())
            else:
                self.msg = 'this is the end of the file'
        elif k == '[':
            if self.data['at']:
                self.fetch(self.data['at'] - self.PART)
            else:
                self.msg = 'this is the start of the file'

def make_hex_viewer(host, entry=None):
    """Any file as raw bytes (kos/filebytes.py). Reads only."""

    def got(path):
        path = path.strip()
        if not path:
            return None
        try:
            return ('push', HexView(host, path, ask(host, 'files.bytes', path=path)))
        except Refused as e:
            return message('Not opened', [path, '', f'Refused: {e}'])

    def ask_path(screen):
        return ('push', Prompt('Open', 'File (the whole path, or ~/ for your home folder):', '', got))
    home = Report(host, 'Hex Viewer', ['Shows any file as the bytes it is made of: programs, pictures, damaged files.', 'It reads only.', '', 'Press o and type the path of a file.'], None, {'o': ask_path, 'enter': ask_path}, 'o open a file   Esc quit')
    home.load = lambda: None
    return home
