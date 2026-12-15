from __future__ import annotations
import qnum
from ui import ListNav, Message, Screen, wrap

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

def make_ai_audit(host, entry=None):
    """Everything the local assistant did (kos/aijournal.py): Enter shows why and what allowed it; u undoes one action,
    U its whole run. Each is an aiaudit.* service, so each asks the password in the OS's own prompt."""

    def row(e):
        head = {'run': 'TASK', 'end': 'END', 'undo': 'UNDO'}.get(e.get('kind'), _s(e.get('tool'), 14))
        mark = '  [undone]' if e.get('undone') else '  [can undo]' if e.get('reversible') else ''
        out = '' if e.get('outcome') in ('done', 'started') or e.get('kind') == 'end' else f" ({_s(e.get('outcome'), 10)})"
        return f"#{e.get('id', 0):<5} {head:<14} {_s(e.get('what'), 70)}{out}{mark}"

    def fetch(h):
        d = ask(h, 'aiaudit.list', n=200)
        rows = [e for e in d.get('entries', []) if isinstance(e, dict)]
        return ([row(e) for e in rows], rows)

    def why(screen):
        e = screen.current()
        if not e:
            return None
        try:
            d = ask(screen.host, 'aiaudit.show', id=e['id'])
        except Refused as err:
            return message('Why', [f'Refused: {err}'])
        perm = d.get('permission') or {}
        lines = [*map(str, d.get('explain') or []), '']
        if perm:
            lines.append(f"Permission: {_s(perm.get('action'), 40)}, rule: {_s(perm.get('rule'), 10)}")
        lines += ['', 'Back in the list: u undoes this action, U its whole run (each asks your password).']
        return ('push', Message(f"Why: #{d.get('id', 0)}", lines))

    def undo(whole):

        def go(screen):
            e = screen.current()
            if not e:
                return None
            try:
                d = ask(screen.host, 'aiaudit.undo', id=e['id'], run=whole)
            except Refused as err:
                return message('Undo', [f'Not undone: {err}', '', 'Nothing was changed.'])
            screen.load()
            return message('Undo', ['Put back: ' + ', '.join((f'#{i}' for i in d.get('undone', []))), '', 'The undo is in the journal too.'])
        return go
    return Manager(host, 'AI Audit', ['What the assistant did, newest first. Enter shows why and what allowed it.', 'r read   Enter why   u undo   U undo the whole run'], fetch, {'enter': why, 'u': undo(False), 'U': undo(True)}, 'r read   Enter why   u undo   U undo run   Esc quit', empty='(press r to read; nothing yet if the assistant has not run)')
