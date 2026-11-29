from __future__ import annotations
import qnum
import re
import xml.etree.ElementTree as ET
from html import unescape
from ui import Confirm, Editor, ListNav, Message, Prompt, Screen, Store, TextView, table, wrap
MAXFEED = 200000
_BAD = re.compile('[^\\t\\n\\x20-\ud7ff\ue000-�\\U00010000-\\U0010ffff]')
_TAG = re.compile('<[^>]*>')
_DOCTYPE = re.compile('<!\\s*(doctype|entity)', re.I)

def clean(s, n=2000) -> str:
    return _BAD.sub('', s or '')[:n]

def local(tag) -> str:
    return tag.rsplit('}', 1)[-1].lower() if isinstance(tag, str) else ''

def parse_feed(text: str) -> dict:
    """RSS 2.0 / RSS 1.0 / Atom text -> {"title","link","description","items":[...]}. Never fetches anything."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError('empty feed')
    if len(text) > MAXFEED:
        raise ValueError(f'feed too large (limit {MAXFEED} characters)')
    if _DOCTYPE.search(text):
        raise ValueError('refused: a DOCTYPE or ENTITY declaration is not allowed (entity-expansion attacks)')
    try:
        root = ET.fromstring(text.strip().encode('utf-8'))
    except ET.ParseError as e:
        raise ValueError(f'not well-formed XML: {e}')
    except (ValueError, RecursionError):
        raise ValueError('cannot read this XML')
    if local(root.tag) not in ('rss', 'feed', 'rdf'):
        raise ValueError('not an RSS or Atom feed')

    def kid(el, *names):
        for c in el:
            if local(c.tag) in names:
                return c

    def txt(el, *names):
        c = kid(el, *names)
        return clean(unescape(_TAG.sub('', ''.join(c.itertext())))).strip() if c is not None else ''

    def link(el):
        for c in el:
            if local(c.tag) == 'link':
                if c.get('href') and c.get('rel', 'alternate') == 'alternate':
                    return clean(c.get('href'), 500)
                if c.text and c.text.strip():
                    return clean(c.text.strip(), 500)
        return ''
    head = kid(root, 'channel') if local(root.tag) in ('rss',) else root
    head = head if head is not None else root
    out = {'title': txt(head, 'title')[:200], 'link': link(head), 'description': txt(head, 'description', 'subtitle')[:500], 'items': []}
    for el in root.iter():
        if local(el.tag) not in ('item', 'entry'):
            continue
        if len(out['items']) >= 200:
            break
        enc = ''
        for c in el:
            if local(c.tag) == 'enclosure' and c.get('url'):
                enc = clean(c.get('url'), 500)
            if local(c.tag) == 'link' and c.get('rel') == 'enclosure' and c.get('href'):
                enc = clean(c.get('href'), 500)
        out['items'].append({'title': txt(el, 'title')[:300] or '(no title)', 'link': link(el), 'guid': txt(el, 'guid', 'id')[:500], 'date': txt(el, 'pubdate', 'published', 'updated', 'date')[:40], 'summary': txt(el, 'description', 'summary', 'encoded', 'content')[:2000], 'enclosure': enc})
    return out

def paste_editor(title: str, handler):
    """Editor for pasted text; Ctrl-G runs handler(text) -> action, or raises ValueError (shown, editor stays)."""

    def go(ed):
        try:
            return handler(ed.area.text)
        except ValueError as e:
            return ('push', Message('Cannot read this', [str(e)]))
    return Editor(title, '', extra_keys={'ctrl-g': go}, hint='paste text, then Ctrl-G')

class News:
    MAXITEMS, MAXFEEDS = (2000, 50)

    def __init__(self, host):
        self.st = Store(host)
        d = self.st.load('news')
        d = d if isinstance(d, dict) else {}
        self.d = {'next': d.get('next', 1), 'feeds': list(d.get('feeds', [])), 'items': list(d.get('items', []))}
        self.error = ''

    def save(self):
        self.error = '' if self.st.save('news', self.d) else getattr(self.st.host, 'error', '') or 'could not save'

    def add(self, text: str) -> tuple:
        f = parse_feed(text)
        name = f['title'] or '(untitled feed)'
        if name not in self.d['feeds']:
            if len(self.d['feeds']) >= self.MAXFEEDS:
                raise ValueError(f'at most {self.MAXFEEDS} feeds')
            self.d['feeds'].append(name)
        have = {(i['feed'], i['key']) for i in self.d['items']}
        new = 0
        for it in reversed(f['items']):
            key = it['guid'] or it['link'] or it['title']
            if (name, key) in have:
                continue
            self.d['items'].append({'id': self.d['next'], 'feed': name, 'key': key, 'title': it['title'], 'link': it['link'], 'date': it['date'], 'summary': it['summary'], 'read': False, 'star': False})
            self.d['next'] += 1
            new += 1
        its = self.d['items']
        while len(its) > self.MAXITEMS:
            its.remove(next((i for i in its if i['read'] and (not i['star'])), None) or next((i for i in its if not i['star']), its[0]))
        self.save()
        return (name, new)

    def rows(self, view='all', feed=None, query='') -> list:
        q = query.lower()
        return [i for i in sorted(self.d['items'], key=lambda i: -i['id']) if (view == 'all' or (view == 'unread' and (not i['read'])) or (view == 'starred' and i['star'])) and (feed is None or i['feed'] == feed) and (not q or q in (i['title'] + ' ' + i['summary'] + ' ' + i['feed']).lower())]

class Reader(Screen):
    title = 'News Reader'

    def __init__(self, host):
        self.n, self.view, self.feed, self.query, self.msg = (News(host), 'all', None, '', '')
        self.nav = ListNav(0)
        self.help = 'Enter read  m read/unread  s star  v view  f feed  / search  a add feed  r mark all read  D drop feed'

    def render(self, w, h):
        rows = self.n.rows(self.view, self.feed, self.query)
        self.nav.resize(len(rows))
        unread = sum((1 for i in self.n.d['items'] if not i['read']))
        out = [f" view={self.view}  feed={self.feed or 'all'}" + (f"  search='{self.query}'" if self.query else '') + f"   {len(rows)} shown, {unread} unread of {len(self.n.d['items'])}"]
        if not self.n.d['items']:
            out += ['', '  Press a, paste an RSS or Atom feed, then Ctrl-G. Nothing is fetched: this app has no network.']
        top, end = self.nav.window(h - 5)
        t = table([[('*' if i['star'] else ' ') + ('' if i['read'] else 'N'), i['feed'], i['title']] for i in rows[top:end]], ['', 'Feed', 'Title'], maxw=w - 4)
        out += [t[0], t[1]] + [('> ' if top + j == self.nav.sel else '  ') + l for j, l in enumerate(t[2:])]
        if self.n.error:
            out += ['', ' ! NOT SAVED: ' + self.n.error]
        return out + (['', ' ' + self.msg] if self.msg else [])

    def cur(self):
        rows = self.n.rows(self.view, self.feed, self.query)
        return rows[self.nav.sel] if rows else None

    def key(self, k):
        self.msg = ''
        if self.nav.key(k):
            return
        c = self.cur()
        if k == 'enter' and c:
            c['read'] = True
            self.n.save()
            return ('push', TextView(c['title'][:40], [c['title'], f"{c['feed']}   {c['date']}", c['link'], '', *wrap(c['summary'], 76)]))
        if k == 'm' and c:
            c['read'] = not c['read']
            self.n.save()
        elif k == 's' and c:
            c['star'] = not c['star']
            self.n.save()
        elif k == 'v':
            self.view = {'all': 'unread', 'unread': 'starred', 'starred': 'all'}[self.view]
        elif k == 'f':
            fs = [None, *self.n.d['feeds']]
            self.feed = fs[(fs.index(self.feed) + 1) % len(fs)] if self.feed in fs else None
        elif k == '/':
            return ('push', Prompt('Search', 'Search for (empty clears):', self.query, lambda v: setattr(self, 'query', v.strip())))
        elif k == 'a':
            return ('push', paste_editor('Paste an RSS or Atom feed', self._add))
        elif k == 'r':
            for i in self.n.rows(self.view, self.feed, self.query):
                i['read'] = True
            self.n.save()
            self.msg = 'marked read'
        elif k == 'D' and c:
            return ('push', Confirm(f"Remove feed '{c['feed']}' and its articles?", lambda: self._drop(c['feed'])))
        elif k == 'escape':
            if self.query or self.feed or self.view != 'all':
                self.query, self.feed, self.view = ('', None, 'all')
            else:
                return ('quit',)

    def _add(self, text):
        name, new = self.n.add(text)
        self.msg = f'{name}: {new} new article(s)'
        return ('pop', None)

    def _drop(self, feed):
        self.n.d['feeds'] = [f for f in self.n.d['feeds'] if f != feed]
        self.n.d['items'] = [i for i in self.n.d['items'] if i['feed'] != feed]
        self.feed = None
        self.n.save()
        self.msg = 'feed removed'
