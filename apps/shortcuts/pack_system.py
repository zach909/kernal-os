from __future__ import annotations
import qnum
import re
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

class Pick(Screen):
    """Choose one of many: type to narrow the list, Enter takes the selected one. ``choices`` is [(text, value)]."""

    def __init__(self, title, choices, done):
        self.title, self.choices, self.done = (title, list(choices), done)
        self.inp, self.nav = (TextInput(''), ListNav(len(self.choices)))
        self.help = 'type to find   up/down   Enter choose   Esc cancel'

    def shown(self):
        words = self.inp.value.lower().split()
        return [c for c in self.choices if all((w in c[0].lower() for w in words))]

    def render(self, w, h):
        rows = self.shown()
        self.nav.resize(len(rows))
        top, end = self.nav.window(max(1, h - 3))
        return ['', '  Find: ' + self.inp.render(), ''] + ([(('> ' if i == self.nav.sel else '  ') + rows[i][0])[:w - 2] for i in range(top, end)] or ['  (nothing like that)'])

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'enter':
            rows = self.shown()
            self.nav.resize(len(rows))
            if not rows:
                return None
            value = rows[self.nav.sel][1]
            return ('pop', lambda: self.done(value))
        if k not in ('left', 'right', 'home', 'end') and self.nav.key(k):
            return None
        if self.inp.key(k):
            self.nav.sel = 0
        return None

class PressKey(Screen):
    """Which key? Hold the keys, or type their names (a key the desktop already takes never gets here, and a
    terminal cannot send Win or Alt, so typing always works)."""
    title = 'Which key'
    help = 'Enter accept   Backspace erase   Esc cancel'

    def __init__(self, done):
        self.inp, self.done = (TextInput(''), done)

    def render(self, w, h):
        return ['', '  Hold the keys together, or type them:  Win + B   Ctrl + Alt + N   F5', '', '  > ' + self.inp.render(), '', "  It needs Ctrl, Alt or Win (or an F key). Ctrl+C is always the OS's.", '  Type a key that already does something, and Ctrl+Q (it closes this app).']

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'enter':
            v = self.inp.value.strip()
            return ('pop', lambda: self.done(v)) if v else None
        if re.match('(ctrl|alt|shift|super)-.|f[0-9]|print', k):
            self.inp = TextInput(re.sub('(?<=[a-z])-(?=.)', ' + ', k.replace('- ', '-space').replace('super', 'win')))
        else:
            self.inp.key(k)
        return None

def make_shortcuts(host, entry=None):
    """Keyboard shortcuts (kos/shortcuts.py): see them, choose the system whose keys you know, and give any key
    something else to do. The OS keeps the list and takes the keys; this app only asks it to."""
    state = {'data': {}, 'find': ''}
    mark = {'own': 'yours', 'off': 'off', 'missing': 'not in KOS yet', 'fixed': 'always'}

    def profile_now():
        d = state['data']
        return next((p for p in d.get('profiles', []) if p.get('name') == d.get('profile')), {})

    def fetch(h):
        if not state['fresh']:
            state['data'] = ask(h, 'shortcuts.view')
        state['fresh'] = False
        return table_rows()

    def table_rows():
        d, p = (state['data'], profile_now())
        rows = [r for r in p.get('rows', []) if state['find'].lower() in f"{r['written']} {r['title']}".lower()]
        screen.intro = [f"Keys from: {p.get('title', '?')}" + (f"      showing only: {state['find']}" if state['find'] else ''), *([f"PROBLEM: {_s(d['problem'])}"] if d.get('problem') else [])]
        return ([f"{_s(r['written'], 22):<23}{mark.get(r['state'], ''):<16}{_s(r['title'], 80)}" for r in rows], rows)

    def change(name, title='Not changed', **args):
        """One change: the OS asks for the password and answers with the whole list again."""
        try:
            state['data'] = ask(host, name, **args)
        except Refused as e:
            return message(title, [f'Refused: {e}', '', 'Nothing was changed.'])
        state['fresh'] = True
        screen.load()
        for i, r in enumerate(screen.items):
            if r['key'] == state['data'].get('changed'):
                screen.nav.sel = i
        return None

    def loaded(fn):

        def go(s):
            if not state['data']:
                return message('Shortcuts', ['Press r first: the OS has to show this app your shortcuts.'])
            return fn(s)
        return go

    def on_row(fn):

        def go(s):
            r = s.current()
            if not r:
                return None
            if r['state'] == 'fixed':
                return message(r['written'], ['This key on its own always opens search. It can not be changed.'])
            return fn(r)
        return loaded(go)

    def pick_job(key, shown):
        d = state['data']
        jobs = [(a['title'], a['id']) for a in d.get('actions', [])] + [(f'Open the app {a}', 'open:' + a) for a in d.get('apps', [])] + [('Nothing: leave the key to the app', 'off')]
        return ('push', Pick(f'{shown} does', jobs, lambda job: change('shortcuts.set', key=key, does=job)))

    def off(r):
        if r['state'] in ('off', 'missing'):
            return message(r['written'], ['This key already does nothing in KOS: the app you are in gets it.'])
        return change('shortcuts.set', key=r['key'], does='off')

    def back(r):
        if r['state'] not in ('own', 'off'):
            return message(r['written'], ['This key is already as the profile has it.'])
        return change('shortcuts.clear', key=r['key'])

    def profiles(s):
        ps = state['data'].get('profiles', [])
        return ('push', Pick('Keys from which system', [(p['title'], p['name']) for p in ps], lambda n: change('shortcuts.use', profile=n)))

    def find(s):

        def got(text):
            state['find'], state['fresh'] = (text.strip(), True)
            screen.load()
        return ('push', Prompt('Find', 'Show only keys or actions with (empty shows all):', state['find'], got))

    def notes(s):
        p = profile_now()
        lines = [*map(str, p.get('notes', []))]
        if p.get('gestures'):
            lines += ['', 'Touch gestures there, and what does the same here:', *(f'{g}: {t}' for g, t in p['gestures'])]
        return message(f"About {p.get('title', '')}", lines or ['Nothing special about these keys.'])

    def reset(s):
        return ('push', Confirm('Put every key back to what the profile says?', lambda: change('shortcuts.clear', key='')))
    state['fresh'] = False
    screen = Manager(host, 'Shortcuts', ['The keys that work everywhere in the KOS desktop. A key listed here goes', 'to the desktop, never to the app you are in. Every change asks for your', 'password and works as soon as you leave this app.'], fetch, {'enter': on_row(lambda r: pick_job(r['key'], r['written'])), 'x': on_row(off), 'u': on_row(back), 'n': loaded(lambda s: ('push', PressKey(lambda key: pick_job(key, key)))), 'p': loaded(profiles), '/': loaded(find), 'i': loaded(notes), 'z': loaded(reset)}, 'r read  Enter change  n new  x off  u undo  z all back  p system  / find  i info', empty='(press r to read; nothing is changed until you choose)')
    return screen
