from __future__ import annotations
import qnum
import re
from search import Index
from ui import Confirm, Editor, ListNav, Message, Prompt, Screen, Store, TextView, now_stamp, slug, wrap

class Library(Screen):
    """Named documents for an app. ``opener(name, text, save)`` -> Screen."""

    def __init__(self, host, title: str, noun: str, opener, template: str='', prefix: str='doc-'):
        self.host, self.title, self.noun, self.opener = (host, title, noun, opener)
        self.template, self.prefix = (template, prefix)
        self.st = Store(host)
        self.idx: dict = self.st.load('index', {})
        self.nav = ListNav(len(self.idx))
        self.msg = ''
        self.help = f'n new  Enter open  r rename  d delete  c copy  / find in all'

    def names(self):
        return sorted(self.idx, key=lambda n: self.idx[n]['at'], reverse=True)

    def render(self, w, h):
        ns = self.names()
        self.nav.resize(len(ns))
        out = [f' {len(ns)} {self.noun}(s)', '']
        if not ns:
            out += [f'  No {self.noun}s yet. Press n to create one.']
        top, end = self.nav.window(h - 4)
        for i in range(top, end):
            n = ns[i]
            out.append(f"{('>' if i == self.nav.sel else ' ')} {n[:40]:<40} {self.idx[n]['at']}")
        if self.msg:
            out += ['', ' ' + self.msg]
        return out

    def _save_index(self):
        self.st.save('index', self.idx)

    def load(self, name):
        return self.host.get(self.idx[name]['key']) or ''

    def store(self, name, text):
        if name not in self.idx:
            base, k, i = (self.prefix + slug(name), None, 1)
            k = base
            used = {v['key'] for v in self.idx.values()}
            while k in used:
                i += 1
                k = f'{base}-{i}'
            self.idx[name] = {'key': k, 'at': now_stamp()}
        self.idx[name]['at'] = now_stamp()
        self.host.put(self.idx[name]['key'], text)
        self._save_index()

    def create(self, name, text=None):
        name = name.strip()
        if not name:
            return
        if name in self.idx:
            self.msg = 'that name exists'
            return
        self.store(name, self.template if text is None else text)
        return ('push', self.opener(name, self.load(name), lambda t, n=name: self.store(n, t)))

    def key(self, k):
        self.msg = ''
        ns = self.names()
        if self.nav.key(k):
            return
        cur = ns[self.nav.sel] if ns else None
        if k == 'n':
            return ('push', Prompt('New', f'Name of the new {self.noun}:', '', self.create))
        if k == 'enter' and cur:
            return ('push', self.opener(cur, self.load(cur), lambda t, n=cur: self.store(n, t)))
        if k == 'd' and cur:
            return ('push', Confirm(f"Delete '{cur}'?", lambda: self._delete(cur)))
        if k == 'r' and cur:
            return ('push', Prompt('Rename', 'New name:', cur, lambda v: self._rename(cur, v)))
        if k == 'c' and cur:
            return ('push', Prompt('Copy', 'Name of the copy:', cur + ' copy', lambda v: self.create(v, self.load(cur)) if v.strip() and v not in self.idx else None))
        if k == '/':
            return ('push', Prompt('Find', 'Find in all ' + self.noun + 's:', '', self._find))
        if k == 'escape':
            return ('quit',)

    def _delete(self, n):
        self.host.delete(self.idx[n]['key'])
        del self.idx[n]
        self._save_index()
        self.msg = 'deleted'

    def _rename(self, old, new):
        new = new.strip()
        if new and new not in self.idx:
            self.idx[new] = self.idx.pop(old)
            self._save_index()

    def _find(self, q):
        ix = Index({n: self.load(n) for n in self.idx})
        res = ix.search(q)
        lines = [f'{n}  ({s:.1f})\n   {sn}' for n, s, sn in res] or ['no matches']
        return ('push', TextView(f'Find: {q}', [l for x in lines for l in x.split('\n')]))

class NoteBook(Screen):
    """Notes with #tags, [[links]], backlinks and ranked search."""

    def __init__(self, host, title='Notes', noun='note'):
        self.lib = Library(host, title, noun, self.open_note, template='# \n\n')
        self.host, self.title = (host, title)
        self.nav = self.lib.nav

    def open_note(self, name, text, save):
        lib = self.lib

        def backlinks(s):
            hits = [n for n in lib.idx if n != name and f'[[{name}]]'.lower() in lib.load(n).lower()]
            links = re.findall('\\[\\[(.+?)\\]\\]', s.area.text)
            return ('push', TextView('Links', ['Linked from:', *([f'  {h}' for h in hits] or ['  (none)']), '', 'Links to:', *([f"  {l}{('' if l in lib.idx else '  (missing)')}" for l in links] or ['  (none)'])]))

        def tags(s):
            return ('push', TextView('Tags', sorted({t for t in re.findall('(?<!\\w)#([A-Za-z][\\w-]*)', s.area.text)}) or ['(no tags)']))
        return Editor(name, text, save, extra_keys={'ctrl-b': backlinks, 'ctrl-t': tags}, hint='^B links  ^T tags')

    def render(self, w, h):
        return self.lib.render(w, h)

    def status(self):
        return self.lib.help + '  t tags'

    def on_enter(self):
        self.lib.idx = Store(self.host).load('index', {})
        self.lib.nav.resize(len(self.lib.idx))

    def key(self, k):
        if k == 't':
            tags: dict = {}
            for n in self.lib.idx:
                for t in set(re.findall('(?<!\\w)#([A-Za-z][\\w-]*)', self.lib.load(n))):
                    tags.setdefault(t, []).append(n)
            return ('push', TextView('All tags', [f"#{t}: {', '.join(sorted(v))}" for t, v in sorted(tags.items())] or ['no tags yet']))
        return self.lib.key(k)
