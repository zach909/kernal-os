from __future__ import annotations
import qnum
import re
import urllib.error
import urllib.request
from records import Data, Field, RecordList, Spec
from ui import Confirm, Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextInput, TextView, bar, now_stamp, slug, table, wrap

class PrefixHost:
    """Gives each component of a hub its own slice of the vault."""

    def __init__(self, host, prefix):
        self.h, self.p = (host, prefix)

    def __getattr__(self, n):
        return getattr(self.h, n)

    def get(self, k):
        return self.h.get(self.p + k)

    def put(self, k, v):
        return self.h.put(self.p + k, v)

    def delete(self, k):
        return self.h.delete(self.p + k)

    def keys(self):
        return [k[len(self.p):] for k in self.h.keys() if k.startswith(self.p)]

class Hub(Menu):

    def __init__(self, host, title, parts: list, intro: str='', prefixed: bool=True):
        entries = []
        for i, (label, make) in enumerate(parts):
            entries.append((label, lambda mk=make, pre=f'c{i}-': ('push', mk(PrefixHost(host, pre) if prefixed else host))))
        super().__init__(title, entries, wrap(intro, 76) if intro else [])
API_SPEC = Spec('requests', 'API requests', 'request', [Field('name', 'Name', required=True), Field('method', 'Method', 'choice', ('GET', 'POST', 'PUT', 'PATCH', 'DELETE'), 'GET'), Field('url', 'URL', 'url', required=True), Field('headers', 'Headers (K: V per line)', 'long'), Field('body', 'Body', 'long'), Field('pick', 'Pick JSON path (a.b.0.c)')], list_cols=('name', 'method', 'url'), scope='Needs network permission. Sends exactly the request you wrote.')

def json_pick(obj, path: str):
    for part in [p for p in path.split('.') if p]:
        obj = obj[int(part)] if isinstance(obj, list) else obj[part]
    return obj

def snippets(r: dict) -> list:
    hs = [h.split(':', 1) for h in r.get('headers', '').replace('\\n', '\n').split('\n') if ':' in h]
    body = r.get('body', '').replace('\\n', '\n')
    curl = f"curl -X {r['method']} '{r['url']}'" + ''.join((f" -H '{k.strip()}: {v.strip()}'" for k, v in hs)) + (f" --data '{body}'" if body else '')
    py = ['import urllib.request', f"req = urllib.request.Request({r['url']!r}, method={r['method']!r}" + (f', data={body.encode()!r}' if body else '') + (f', headers={ {k.strip(): v.strip() for k, v in hs}!r}' if hs else '') + ')', 'print(urllib.request.urlopen(req).read().decode())']
    return ['curl:', '  ' + curl, '', 'python:'] + ['  ' + l for l in py]

class ApiTool(RecordList):

    def __init__(self, host, title='API'):
        super().__init__(Data(host, API_SPEC))
        self.title = title
        self.host = host
        self.help += '  S send  C code snippets'

    def key(self, k):
        cur = self.current()
        if k == 'S' and cur:
            return ('push', TextView('Response', self.send(cur)))
        if k == 'C' and cur:
            return ('push', TextView('Snippets', snippets(cur)))
        return super().key(k)

    def send(self, r: dict) -> list:
        hs = {k.strip(): v.strip() for k, v in (h.split(':', 1) for h in r.get('headers', '').replace('\\n', '\n').split('\n') if ':' in h)}
        body = r.get('body', '').replace('\\n', '\n').encode() or None
        req = urllib.request.Request(r['url'], data=body, headers=hs, method=r['method'])
        t = qnum.now()
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                status, hdrs, raw = (resp.status, dict(resp.headers), resp.read(100000))
        except urllib.error.HTTPError as e:
            status, hdrs, raw = (e.code, dict(e.headers), e.read(100000))
        except (urllib.error.URLError, OSError, ValueError) as e:
            return [f'request failed: {type(e).__name__} - does this app have network access?']
        text = raw.decode('utf-8', 'replace')
        out = [f'HTTP {status}   {int((qnum.now() - t) * 1000)} ms   {len(raw)} bytes', ''] + [f'{k}: {v}' for k, v in list(hdrs.items())[:12]] + ['']
        try:
            data = qnum.jloads(text)
            if r.get('pick'):
                try:
                    out += ['picked ' + r['pick'] + ':', qnum.jdumps(json_pick(data, r['pick']), indent=2)]
                except (KeyError, IndexError, ValueError, TypeError):
                    out.append(f"path {r['pick']} not found")
            else:
                out += qnum.jdumps(data, indent=2).split('\n')
        except ValueError:
            out += text.split('\n')
        return out[:400]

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
