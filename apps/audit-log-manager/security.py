from __future__ import annotations
import qnum
import hashlib
from ui import ListNav, Message, Prompt, Screen, Store, TextInput, TextView, now_stamp

def entry_hash(prev: str, e: dict) -> str:
    body = qnum.jdumps({k: e[k] for k in ('seq', 'at', 'actor', 'action', 'target', 'detail')}, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256((prev + body).encode()).hexdigest()

def verify_chain(entries: list) -> int:
    """-> index of the first broken entry, or -1 if the chain is intact."""
    prev = '0' * 64
    for i, e in enumerate(entries):
        if e.get('seq') != i + 1 or e.get('prev') != prev or entry_hash(prev, e) != e.get('hash'):
            return i
        prev = e['hash']
    return -1

class AuditLog(Screen):

    def __init__(self, host, title='Audit log'):
        self.host, self.title, self.st = (host, title, Store(host))
        self.entries: list = self.st.load('chain', [])
        self.nav = ListNav(0)
        self.q = ''
        self.msg = ''
        self.help = 'a append  / search  v verify chain  x export JSON lines  (append-only: no edit, no delete)'

    def append(self, actor, action, target='', detail=''):
        prev = self.entries[-1]['hash'] if self.entries else '0' * 64
        e = {'seq': len(self.entries) + 1, 'at': now_stamp(), 'actor': actor, 'action': action, 'target': target, 'detail': detail, 'prev': prev}
        e['hash'] = entry_hash(prev, e)
        self.entries.append(e)
        self.st.save('chain', self.entries)

    def shown(self):
        es = self.entries
        if self.q:
            es = [e for e in es if self.q.lower() in qnum.jdumps(e).lower()]
        return es

    def render(self, w, h):
        es = self.shown()
        self.nav.resize(len(es))
        bad = verify_chain(self.entries)
        out = [f' {len(self.entries)} entries   chain: ' + ('INTACT' if bad < 0 else f'BROKEN at entry {bad + 1}') + (f"   filter='{self.q}'" if self.q else ''), '']
        top, end = self.nav.window(h - 5)
        for i in range(top, end):
            e = es[i]
            out.append(f"{('>' if i == self.nav.sel else ' ')} {e['seq']:>4} {e['at']}  {e['actor'][:12]:<12} {e['action'][:16]:<16} {e['target'][:20]}")
        if self.msg:
            out += ['', ' ' + self.msg]
        return out

    def key(self, k):
        self.msg = ''
        if self.nav.key(k):
            return
        if k == 'a':
            return ('push', Prompt('Append', 'actor | action | target | detail:', '', self._add))
        if k == '/':
            return ('push', Prompt('Search', 'Search:', self.q, lambda v: setattr(self, 'q', v.strip())))
        if k == 'v':
            bad = verify_chain(self.entries)
            self.msg = 'chain intact' if bad < 0 else f'TAMPERING DETECTED at entry {bad + 1}'
        if k == 'x':
            self.host.put('export.jsonl', '\n'.join((qnum.jdumps(e) for e in self.entries)))
            self.msg = 'wrote vault key export.jsonl'
        if k == 'enter' and self.shown():
            return ('push', TextView('Entry', [f'{k}: {v}' for k, v in self.shown()[self.nav.sel].items()]))
        if k == 'escape':
            return ('quit',)

    def _add(self, v):
        p = [x.strip() for x in v.split('|')] + ['', '', '', '']
        if p[0] and p[1]:
            self.append(p[0], p[1], p[2], p[3])
