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

def make_programs(host, entry=None):
    """The programs running now (kos/programs.py). The list is asked for once; sorting and finding need no password."""
    orders = {'m': ('memory', lambda p: (-p['memory'], p['pid'])), 'c': ('processor', lambda p: (-p['cpu'], -p['memory'], p['pid'])), 'n': ('name', lambda p: (p['name'].lower(), p['pid']))}
    state = {'all': [], 'by': 'm', 'find': '', 'count': 0, 'kernel': 0, 'processors': 1}

    def show(screen):
        want = state['find'].lower()
        items = sorted((p for p in state['all'] if want in p['name'].lower() or want == p['user'].lower()), key=orders[state['by']][1])
        screen.items = items
        screen.rows = [f"{_s(p['name'], 20):20} {_s(p['user'], 12):12} {size_text(p['memory']):>10} {p['cpu'] // 10:>6}.{p['cpu'] % 10}%" for p in items]
        screen.nav.resize(len(items))
        screen.intro = [f"{state['count']} programs, by {orders[state['by']][0]}" + (f", only '{_s(state['find'], 30)}'" if want else ''), '  ' + f"{'NAME':20} {'USER':12} {'MEMORY':>10} {'PROCESSOR':>9}"]

    def load():
        try:
            d = ask(host, 'programs.list')
        except Refused as e:
            home.msg = 'refused: ' + _s(e, 160)
            return
        state.update(all=d['programs'], count=d['count'], kernel=d['kernel'], processors=d['processors'])
        home.msg = ''
        show(home)

    def sort(by):

        def go(screen):
            if state['all']:
                state['by'], screen.nav.sel = (by, 0)
                show(screen)
        return go

    def find(screen):

        def got(text):
            state['find'], screen.nav.sel = (text.strip(), 0)
            show(screen)
        return ('push', Prompt('Find', "Part of a program's name, or a user (empty: all):", state['find'], got))

    def about(screen):
        p = screen.current()
        if p is None:
            return None
        states = {'R': 'running', 'S': 'waiting for something to do', 'D': 'waiting for a disk', 'I': 'idle', 'T': 'paused', 't': 'paused by a debugger', 'Z': 'ended, not cleared away yet'}
        return message(p['name'], [f"Number      {p['pid']}", f"User        {p['user']}", f"Doing       {states.get(p['state'], p['state'])}", f"Memory      {p['memory']:,} bytes", f"Processor   {p['cpu'] // 10}.{p['cpu'] % 10}% of one processor in the second before the list (this computer has {state['processors']})", '', 'Memory that programs share is counted in each of them.', 'What a program was started with is never shown: passwords end up there.'])

    def stop(force):

        def go(screen):
            p = screen.current()
            if p is None:
                return None

            def yes():
                try:
                    d = ask(screen.host, 'programs.stop', pid=p['pid'], started=p['started'], force=force)
                except Refused as e:
                    return message('Stop', [f'Refused: {e}', '', 'Nothing was stopped.'])
                if not d['ended']:
                    return message('Stop', [f"{p['name']} was asked to stop and is still running.", 'It may be saving its work. K ends it without letting it save.'])
                state['all'] = [q for q in state['all'] if q is not p]
                state['count'] -= 1
                show(screen)
                return message('Stop', [f"{p['name']} has stopped."])
            how = 'End it now? What it has not saved is lost' if force else 'Ask it to stop'
            return ('push', Confirm(f"{how}: {p['name']} ({p['pid']})?", yes, 'Stop'))
        return go
    home = Manager(host, 'Running Programs', ['Every program that is running, whoever started it.'], None, {'enter': about, '/': find, 's': stop(False), 'K': stop(True), **{k: sort(k) for k in orders}}, 'r read  m memory  c processor  n name  / find  Enter about  s stop  K end now', '(press r to look: it takes a second, to see who is busy)')
    home.load = load
    return home
