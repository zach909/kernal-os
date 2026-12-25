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
_NAMES = {'fstab': 'disks to mount at start', 'passwd': 'user accounts', 'group': 'user groups', 'shadow': 'password hashes', 'hosts': 'names of computers', 'hostname': "this computer's name", 'resolv.conf': 'name servers', 'sudoers': 'who may be administrator', 'crontab': 'timed jobs', 'makefile': 'build steps (make)', 'dockerfile': 'container build steps', 'readme': 'read me first', 'license': 'licence', 'copying': 'licence', 'motd': 'message at login', 'syslog': 'system log', 'os-release': 'which system this is', 'authorized_keys': 'SSH keys that may log in', 'known_hosts': 'SSH computers seen before', '.bashrc': 'Bash settings', '.profile': 'login settings', '.zshrc': 'Zsh settings', '.vimrc': 'Vim settings', '.gitconfig': 'Git settings', '.gitignore': 'files Git leaves out'}
_ENDINGS = {'sh': 'shell script', 'bash': 'Bash script', 'py': 'Python program', 'pl': 'Perl program', 'rb': 'Ruby program', 'c': 'C program', 'h': 'C header', 'log': 'log', 'conf': 'settings', 'cfg': 'settings', 'ini': 'settings', 'cnf': 'settings', 'rc': 'settings', 'service': 'systemd service', 'timer': 'systemd timer', 'socket': 'systemd socket', 'md': 'Markdown', 'txt': 'text', 'csv': 'table (CSV)', 'tsv': 'table (TSV)', 'json': 'JSON', 'yaml': 'YAML', 'yml': 'YAML', 'toml': 'TOML', 'xml': 'XML', 'html': 'web page', 'patch': 'patch', 'diff': 'patch', 'sql': 'SQL', 'tex': 'LaTeX', 'desktop': 'desktop launcher', 'rules': 'rules', 'list': 'list', 'mk': 'build steps (make)', 'pem': 'key or certificate', 'pub': 'public key', 's': 'assembly'}
_PROGRAMS = {'sh': 'shell script', 'dash': 'shell script', 'bash': 'Bash script', 'zsh': 'Zsh script', 'ksh': 'Korn shell script', 'fish': 'Fish script', 'python': 'Python program', 'perl': 'Perl program', 'ruby': 'Ruby program', 'awk': 'awk program', 'gawk': 'awk program', 'sed': 'sed script', 'node': 'JavaScript program', 'lua': 'Lua program', 'make': 'build steps (make)', 'tclsh': 'Tcl program', 'php': 'PHP program'}

def text_kind(path, first=''):
    """What a Unix text file is. The name often does not say, so the first line (#!/bin/sh) is asked first."""
    if first.startswith('#!'):
        words = [w for w in first[2:].split() if not w.startswith('-') and '=' not in w]
        program = words[0].rsplit('/', 1)[-1] if words else ''
        if program == 'env' and len(words) > 1:
            program = words[1].rsplit('/', 1)[-1]
        return _PROGRAMS.get(program.rstrip('0123456789.'), f'script for {program[:20]}' if program else 'script')
    name = path.rsplit('/', 1)[-1].lower()
    if name in _NAMES:
        return _NAMES[name]
    parts = name.split('.')
    while len(parts) > 1 and (parts[-1].isdigit() or parts[-1] in ('old', 'bak', 'orig', 'dist')):
        parts.pop()
    if parts[0] in _NAMES:
        return _NAMES[parts[0]]
    return _ENDINGS.get(parts[-1], 'text') if len(parts) > 1 else 'text'

class TextReader(Screen):
    """One text file, a part at a time. The keys are the ones ``less`` has."""
    KEYS = ['up, down               one line            Space, b, PgUp, PgDn    one page', 'g, Home                start of the file   G                       end of the file', '] [                    next, last part (a big file comes in parts)', '/                      find                n N                     next, last match', ':                      go to a line        w                       wrap long lines', 'left, right            move sideways when long lines are not wrapped', '#                      line numbers        i                       about this file', 'c                      show or hide colour codes                   r read it again', 'q, Esc                 back']

    def __init__(self, host, path, data):
        self.host, self.path, self.codes = (host, path, False)
        self.wrap, self.numbers, self.left, self.find, self.msg = (True, True, 0, '', '')
        self.page, self.cache, self.hit = (20, None, -1)
        self.take(data, 1 if data['start'] == 0 else None)

    def take(self, data, first, bottom=False):
        """Show a part. ``first`` is the number of its first line in the whole file, None when nobody counted."""
        self.data, self.lines, self.first = (data, data['lines'], first)
        self.top, self.cache, self.hit = (0, None, -1)
        self.bottom = bottom
        self.title = _s(data['path'].rsplit('/', 1)[-1], 40)

    def fetch(self, **where):
        try:
            d = ask(self.host, 'files.text', path=self.path, codes=self.codes, **where)
        except Refused as e:
            self.msg = 'refused: ' + _s(e, 160)
            return None
        if d['binary']:
            self.msg = 'that part is not text'
            return None
        self.msg = ''
        return d

    def next_part(self):
        old = self.data
        if old['end'] >= old['size']:
            self.msg = 'this is the end of the file (r reads it again, to see what was added)'
            return
        d = self.fetch(at=old['end'])
        if d:
            known = self.first is not None
            self.take(d, self.first + len(self.lines) - (0 if old['ends_line'] else 1) if known else None)

    def last_part(self):
        old = self.data
        if not old['start']:
            self.msg = 'this is the start of the file'
            return
        d = self.fetch(at=old['start'], back=True)
        if d:
            known = self.first is not None
            first = self.first - len(d['lines']) + (0 if d['ends_line'] else 1) if known else None
            self.take(d, 1 if not d['start'] else first, bottom=True)

    def go_start(self):
        if self.data['start']:
            d = self.fetch(at=0)
            if d:
                self.take(d, 1)
        self.top, self.bottom = (0, False)

    def go_end(self):
        if self.data['end'] < self.data['size']:
            d = self.fetch(at=-1, back=True)
            if d:
                self.take(d, 1 if not d['start'] else None)
        self.bottom = True

    def again(self):
        """Read the same part again: a file being written to may have grown."""
        old, line = (self.data, self.at_line())
        d = self.fetch(at=old['start'])
        if d:
            self.take(d, self.first)
            self.show_line(line)

    def margin(self):
        return len(str(self.first + len(self.lines))) + 2 if self.numbers and self.first is not None else 0

    def rows(self, w):
        """[(line, column where the row starts)]: one row a line, or several when long lines are wrapped."""
        room = max(8, w - self.margin())
        if self.cache is None or self.cache[0] != (room, self.wrap):
            rows = [(i, c) for i, l in enumerate(self.lines) for c in range(0, max(1, len(l)), room)] if self.wrap else [(i, 0) for i in range(len(self.lines))]
            line = self.at_line() if self.cache else None
            self.cache = ((room, self.wrap), rows)
            if line is not None:
                self.show_line(line)
        return (self.cache[1], room)

    def at_line(self):
        rows = self.cache[1] if self.cache else []
        return rows[min(self.top, len(rows) - 1)][0] if rows else 0

    def show_line(self, line, column=0):
        """Put a line at the top, by the row it (or the wrapped piece of it with ``column``) is on."""
        if self.cache is None:
            self.rows(self.host.width)
        rows = self.cache[1]
        self.top = max((r for r, (i, c) in enumerate(rows) if i < line or (i == line and c <= column)), default=0)
        self.bottom = False

    def render(self, w, h):
        d = self.data
        kind = text_kind(d['path'], self.lines[0] if self.lines and (not d['start']) else '')
        head = f"  {d['path']}   {kind}, {d['size']:,} bytes"
        if d['hidden']:
            head += '   (colour codes hidden: c shows them)'
        self.page = max(1, h - 2)
        rows, room = self.rows(w)
        last = max(0, len(rows) - self.page)
        self.top = last if self.bottom else max(0, min(self.top, last))
        self.bottom = False
        out, m = ([head[:w], ''], self.margin())
        for i, c in rows[self.top:self.top + self.page]:
            number = str(self.first + i).rjust(m - 2) if m and (not c) else ''
            at = c if self.wrap else self.left
            row = number.ljust(m) + self.lines[i][at:at + room]
            out.append(row.rstrip() if i != self.hit or c else '>' + row[1:] if m and row[0] == ' ' else row)
        return out if self.lines else out + ['  (this file is empty)']

    def status(self):
        if self.msg:
            return self.msg
        d = self.data
        done = 100 * d['end'] // d['size'] if d['size'] else 100
        part = '' if not d['start'] and d['end'] >= d['size'] else f'({done}% in)  ] [ parts   '
        i = self.at_line()
        where = f'line {self.first + i:,}' if self.first is not None else f'line {i + 1:,} of this part'
        return f'{where}  {part} / find  : line  G end  i about  h keys  q back'

    def search(self, step, start=None):
        want = self.find
        if not want:
            self.msg = 'nothing to find yet: press /'
            return
        exact = want != want.lower()
        i = start if start is not None else (self.hit if self.hit >= 0 else self.at_line()) + step
        while 0 <= i < len(self.lines):
            c = (self.lines[i] if exact else self.lines[i].lower()).find(want)
            if c >= 0:
                self.hit, self.msg = (i, '')
                self.show_line(i, c)
                if not self.wrap:
                    self.left = 0 if c < 60 else c - 20
                return
            i += step
        more = self.data['end'] < self.data['size'] if step > 0 else self.data['start'] > 0
        self.msg = f"no {('more ' if self.hit >= 0 else '')}'{_s(want, 40)}' " + (f"in this part: {(']' if step > 0 else '[')} reads the {('next' if step > 0 else 'last')} one" if more else 'after this' if step > 0 else 'before this')

    def ask_find(self):

        def got(text):
            if text:
                self.find, self.hit = (text, -1)
                self.search(1, self.at_line())
        return ('push', Prompt('Find', 'Find (a capital letter makes capitals count):', self.find, got))

    def ask_line(self):

        def got(text):
            if not text.strip().isdigit():
                self.msg = 'a line number is a whole number'
                return
            i = int(text) - (self.first or 1)
            if 0 <= i < len(self.lines):
                self.show_line(i)
            else:
                f = self.first or 1
                self.msg = f'this part has lines {f:,} to {f + max(0, len(self.lines) - 1):,}'
        return ('push', Prompt('Go to a line', 'Line number:', '', got))

    def about(self):
        d = self.data
        lines = [d['path'], '', f"What it is      {text_kind(d['path'], self.lines[0] if self.lines and (not d['start']) else '')}", f"Size            {d['size']:,} bytes", f"Characters      {d['encoding']}", f"Line endings    {d['endings']}", f"Permissions     {d['mode']}   owner {d['owner']}, group {d['group']}", f"Changed         {d['changed']}"]
        if d['hidden']:
            lines.append(f"Left out        {d['hidden']:,} colour codes and typed-over letters (c shows them)")
        if d['path'] != self.path:
            lines.append(f'Opened as       {self.path}')
        return message('About this file', lines)

    def show_codes(self):
        self.codes = not self.codes
        old = self.data
        d = self.fetch(at=old['start'])
        if d:
            line, first = (self.at_line(), self.first)
            self.take(d, first)
            self.show_line(line)
        else:
            self.codes = not self.codes

    def key(self, k):
        self.msg = ''
        moves = {'up': -1, 'down': 1, 'enter': 1, 'pageup': -self.page, 'b': -self.page, 'pagedown': self.page, ' ': self.page}
        if k in moves:
            rows = len(self.cache[1]) if self.cache else 0
            if moves[k] > 0 and self.top >= rows - self.page and (self.data['end'] < self.data['size']):
                self.msg = 'the end of this part: ] reads the next one'
            self.top += moves[k]
        elif k in ('q', 'escape'):
            return ('pop', None)
        elif k in ('g', 'home'):
            self.go_start()
        elif k in ('G', 'end'):
            self.go_end()
        elif k == ']':
            self.next_part()
        elif k == '[':
            self.last_part()
        elif k == 'left':
            self.left = max(0, self.left - 20)
        elif k == 'right':
            self.left = 0 if self.wrap else self.left + 20
        elif k == 'w':
            self.wrap, self.left = (not self.wrap, 0)
        elif k == '#':
            self.numbers = not self.numbers
        elif k == '/':
            return self.ask_find()
        elif k == ':':
            return self.ask_line()
        elif k == 'n':
            self.search(1)
        elif k == 'N':
            self.search(-1)
        elif k == 'c':
            self.show_codes()
        elif k == 'r':
            self.again()
        elif k == 'i':
            return self.about()
        elif k in ('h', '?'):
            return message('Keys', self.KEYS)
RECENT_MAX = 20

def make_text_opener(host, entry=None):
    """Open any Unix text file: scripts, logs, settings, files with no ending. Reads only; the OS does the reading
    (kos/textfile.py) and asks for the password. The app keeps the paths of the last files, never what is in them."""

    def recent():
        try:
            kept = qnum.jloads(host.get('recent') or '[]')
        except ValueError:
            kept = []
        return [p for p in kept if isinstance(p, str)][:RECENT_MAX] if isinstance(kept, list) else []

    def keep(paths):
        host.put('recent', qnum.jdumps(paths[:RECENT_MAX]))
        home.items = home.rows = paths[:RECENT_MAX]
        home.nav.resize(len(home.items))

    def open_path(path):
        path = path.strip()
        if not path:
            return None
        try:
            d = ask(host, 'files.text', path=path)
        except Refused as e:
            return message('Not opened', [path, '', f'Refused: {e}'])
        if d['binary']:
            return message('Not a text file', [d['path'], '', f"This is {d['looks']}, {d['size']:,} bytes.", 'There is no text to show, so nothing in it was sent to this app.'])
        keep([path] + [p for p in recent() if p != path])
        home.nav.sel = 0
        return ('push', TextReader(host, path, d))

    def ask_path(screen):
        return ('push', Prompt('Open', 'File to open (the whole path, or ~/ for your home folder):', '', open_path))

    def forget(screen):
        gone = screen.current()
        if gone is not None:
            keep([p for p in recent() if p != gone])

    def browse(screen):
        state = {'path': '/'}

        def fetch(h):
            d = ask(h, 'files.list', path=state['path'])
            state['path'] = '/' + d['path'].strip('/')
            folder.title = _s(state['path'], 60)
            folder.nav.sel = 0
            return (['../'] + [e['name'] + ('/' if e['dir'] else '') for e in d['entries']], [None] + d['entries'])

        def into(s):
            if not s.items:
                return None
            it, was = (s.current(), state['path'])
            if it is not None and (not it['dir']):
                return open_path(was.rstrip('/') + '/' + it['name'])
            state['path'] = was.rstrip('/') + '/' + it['name'] if it else was.rstrip('/').rsplit('/', 1)[0] or '/'
            s.load()
            if s.msg:
                state['path'] = was
            return None
        folder = Manager(host, '/', [], fetch, {'enter': into}, 'Enter open   r list again   Esc back', '(press r to list)')
        folder.key = lambda k: ('pop', None) if k == 'escape' else Manager.key(folder, k)
        folder.load()
        return ('push', folder)
    home = Manager(host, 'Text Opener', ['Opens any Unix text file: scripts, logs, settings, files with no ending.', 'It only reads. The OS asks for your password for each file.'], None, {'o': ask_path, 'f': browse, 'x': forget, 'enter': lambda s: open_path(s.current() or '') if s.items else ask_path(s)}, 'o open a path  f look in folders  Enter open again  x take off list  Esc quit', '(no files opened yet: press o and type a path, such as /etc/fstab)')
    home.load = lambda: None
    home.items = home.rows = recent()
    home.nav.resize(len(home.items))
    return home
