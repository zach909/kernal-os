from __future__ import annotations
import qnum
import html
import re
from search import Index
from ui import Confirm, Editor, ListNav, Message, Prompt, Screen, Store, TextView, now_stamp, slug, wrap

def md_html(md: str, title: str='') -> str:
    out, para, in_list = ([], [], False)

    def inline(s):
        s = html.escape(s)
        s = re.sub('\\*\\*(.+?)\\*\\*', '<b>\\1</b>', s)
        s = re.sub('(?<!\\*)\\*(?!\\s)(.+?)(?<!\\s)\\*(?!\\*)', '<i>\\1</i>', s)
        s = re.sub('`(.+?)`', '<code>\\1</code>', s)
        return re.sub('\\[(.+?)\\]\\((https?://[^\\s)]+)\\)', '<a href="\\2">\\1</a>', s)

    def flush():
        nonlocal para
        if para:
            out.append('<p>' + inline(' '.join(para)) + '</p>')
            para = []

    def close_list():
        nonlocal in_list
        if in_list:
            out.append('</ul>')
            in_list = False
    for line in md.split('\n'):
        m = re.match('^(#{1,6})\\s+(.*)$', line)
        b = re.match('^\\s*[-*]\\s+(.*)$', line)
        if m:
            flush()
            close_list()
            n = len(m.group(1))
            out.append(f'<h{n}>{inline(m.group(2))}</h{n}>')
        elif b:
            flush()
            if not in_list:
                out.append('<ul>')
                in_list = True
            out.append(f'<li>{inline(b.group(1))}</li>')
        elif not line.strip():
            flush()
            close_list()
        else:
            close_list()
            para.append(line.strip())
    flush()
    close_list()
    return '<!doctype html><meta charset=utf-8><title>' + html.escape(title) + '</title><body>\n' + '\n'.join(out) + '\n</body>\n'

def preview(md: str, width: int) -> list:
    out = []
    for line in md.split('\n'):
        m = re.match('^(#{1,6})\\s+(.*)$', line)
        b = re.match('^\\s*[-*]\\s+(.*)$', line)
        if m:
            t = m.group(2).upper() if len(m.group(1)) == 1 else m.group(2)
            out += ['', t, ('=' if len(m.group(1)) == 1 else '-') * min(len(t), width)]
        elif b:
            w = wrap(b.group(1), width - 4)
            out += ['  • ' + w[0]] + ['    ' + x for x in w[1:]]
        else:
            out += wrap(re.sub('\\*\\*?|`', '', line), width)
    return out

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
