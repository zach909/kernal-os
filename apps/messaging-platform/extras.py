from __future__ import annotations
import qnum
import re
from ui import ListNav, Menu, Message, Prompt, Screen, Store, TextInput, now_stamp, slug, wrap

class Channels(Menu):
    """Local channels with @mentions, search and pins. Single device."""

    def __init__(self, host, title='Messages'):
        self.host, self.st = (host, Store(host))
        self.chans: dict = self.st.load('channels', {'general': []})
        self.me = self.st.load('me', 'me')
        super().__init__(title, [], [])
        self.rebuild()
        self.help = 'Enter open  n new channel  u set my name  Esc quit'

    def rebuild(self):
        self.entries = [(f'#{c}  ({len(m)} msgs)', lambda c=c: ('push', ChannelView(self, c))) for c, m in sorted(self.chans.items())]
        self.nav.resize(len(self.entries))

    def on_enter(self):
        self.rebuild()

    def key(self, k):
        if k == 'n':
            return ('push', Prompt('New channel', 'Channel name:', '', self._new))
        if k == 'u':
            return ('push', Prompt('Name', 'Your display name:', self.me, self._me))
        if k == 'escape':
            return ('quit',)
        return super().key(k)

    def _new(self, v):
        v = slug(v)
        if v:
            self.chans.setdefault(v, [])
            self.save()
            self.rebuild()

    def _me(self, v):
        if v.strip():
            self.me = v.strip()[:20]
            self.st.save('me', self.me)

    def save(self):
        self.st.save('channels', self.chans)

class ChannelView(Screen):

    def __init__(self, hub: Channels, name):
        self.hub, self.name, self.title = (hub, name, '#' + name)
        self.inp = TextInput()
        self.q = ''
        self.help = 'Enter send  /find TEXT  /pin N  /del N  PgUp scroll  Esc back'

    def msgs(self):
        return self.hub.chans[self.name]

    def render(self, w, h):
        ms = [m for m in self.msgs() if self.q.lower() in m['t'].lower()] if self.q else self.msgs()
        lines = []
        for i, m in enumerate(ms, 1):
            body = wrap(m['t'], w - 24)
            tag = '📌' if m.get('pin') else '  '
            mention = f' (@{self.hub.me})' if f'@{self.hub.me}'.lower() in m['t'].lower() else ''
            lines += [f"{tag}{i:>3} {m['at'][11:]} {m['who'][:8]:<8} {body[0]}{mention}"] + ['      ' + ' ' * 15 + b for b in body[1:]]
        return lines[-(h - 3):] + ['', f'{self.hub.me}> ' + self.inp.render()]

    def key(self, k):
        if k == 'escape':
            return ('pop', None)
        if k == 'enter' and self.inp.value.strip():
            t = self.inp.value.strip()
            self.inp = TextInput()
            m = re.match('^/(find|pin|del)\\s*(.*)$', t)
            if m:
                a, arg = m.groups()
                if a == 'find':
                    self.q = arg
                elif arg.isdigit() and 0 < int(arg) <= len(self.msgs()):
                    if a == 'pin':
                        self.msgs()[int(arg) - 1]['pin'] = not self.msgs()[int(arg) - 1].get('pin')
                    else:
                        self.msgs().pop(int(arg) - 1)
                self.hub.save()
                return
            self.q = ''
            self.msgs().append({'who': self.hub.me, 'at': now_stamp(), 't': t})
            self.hub.save()
        else:
            self.inp.key(k)
