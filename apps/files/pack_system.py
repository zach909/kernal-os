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

def make_files(host, entry=None):
    state = {'path': '/'}

    def fetch(h):
        d = ask(h, 'files.list', path=state['path'])
        state['path'] = d['path']
        rows = ['..' + '/'] + [e['name'] + ('/' if e['dir'] else ' (zip)' if e['zip'] else '') for e in d['entries']]
        return (rows, [{'up': True}] + d['entries'])

    def title():
        return f"Files  {state['path']}"

    def open_it(screen):
        it = screen.current()
        if it is None:
            return None
        if it.get('up'):
            state['path'] = state['path'].rsplit('/', 1)[0] or '/'
            screen.load()
            screen.title = title()
            return None
        target = state['path'].rstrip('/') + '/' + it['name']
        if it['dir'] or it['zip']:
            state['path'] = target
            screen.load()
            screen.title = title()
            return None
        try:
            d = ask(screen.host, 'files.read', path=target)
        except Refused as e:
            return message('Open', [f'Refused: {e}'])
        head = [f"{it['name']}  ({d['size']} bytes" + (', binary' if d['binary'] else '') + (f", first {d['shown']} shown" if d['shown'] < d['size'] else '') + ')', '']
        body = ['(binary data: not shown)'] if d['binary'] else d['text'].splitlines()
        return ('push', TextView(it['name'], head + body))

    def go_to(screen):

        def got(vals):
            state['path'] = vals[0] or '/'
            screen.load()
            screen.title = title()
        return ask_chain('Go to', [('Directory, file or zip to list:', state['path'])], lambda v: (got(v), None)[1])

    def scan_it(screen):
        it = screen.current()
        if it is None or it.get('up'):
            return None
        target = state['path'].rstrip('/') + '/' + it['name']
        return run_service(screen.host, 'Scan', 'scan.file', {'path': target}, _scan_lines)
    m = Manager(host, title(), ['Browse folders and zip files as one tree. A zip is never extracted.'], fetch, {'enter': open_it, 'g': go_to, 's': scan_it}, 'r list   Enter open   g go to a path   s scan this   Esc quit', '(press r to list; the OS asks your password)')
    return m

def _scan_lines(d):
    out = [d['summary'], f"sha256 {d['sha256']}", '']
    out += [f"[{f['severity']}] {f['rule']} in {f['path']}: {f['note']}" for f in d['findings']]
    return out
