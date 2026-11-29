from __future__ import annotations
import qnum
import re
import xml.etree.ElementTree as ET
from html import unescape
from xml.sax.saxutils import escape, quoteattr
from records import Data, RecordList
from specs import R
from ui import Confirm, Editor, ListNav, Menu, Message, Prompt, Screen, Store, TextView, table, wrap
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
EPISODES = R('podcast-episodes', 'Episodes', 'episode', 'title*; date: date; audio_url: url; bytes: number; seconds: number; mime=audio/mpeg; summary', list_cols=('title', 'date', 'seconds'), blurb='Episodes of your show. Each needs an audio_url (where the file is hosted) to enter the feed.')
SUBS = R('podcast-subs', 'Subscriptions', 'subscription', 'title*; feed_url: url; category; status: choice(active|paused)=active; notes', status='status', list_cols=('title', 'category', 'status'), blurb='A register of podcasts you follow. It does not download or play anything.')
SHOW_KEYS = ('title', 'link', 'description', 'language', 'author')
_DAYS, _MONS = ('Mon Tue Wed Thu Fri Sat Sun'.split(), 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split())

def rfc822(d: str) -> str:
    import datetime
    x = datetime.date.fromisoformat(d)
    return f'{_DAYS[x.weekday()]}, {x.day:02d} {_MONS[x.month - 1]} {x.year} 00:00:00 GMT'

def make_rss(show: dict, episodes: list) -> tuple:
    """-> (xml text, number of episodes left out for lacking an audio_url)."""
    miss = [k for k in ('title', 'link', 'description') if not str(show.get(k, '')).strip()]
    if miss:
        raise ValueError('show details missing: ' + ', '.join(miss))
    if not re.match('^https?://\\S+$', show['link'].strip()):
        raise ValueError('show link must start with http:// or https://')

    def e(s, n=4000):
        return escape(clean(str(s), n))
    ep = [x for x in episodes if re.match('^https?://\\S+$', str(x.get('audio_url', '')))]
    ep = sorted(ep, key=lambda x: x.get('date', ''), reverse=True)[:200]
    out = ['<?xml version="1.0" encoding="UTF-8"?>', '<rss version="2.0" xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd">', '<channel>', f"<title>{e(show['title'], 200)}</title>", f"<link>{e(show['link'], 500)}</link>", f"<description>{e(show['description'])}</description>", f"<language>{e(show.get('language') or 'en', 20)}</language>"]
    if show.get('author'):
        out.append(f"<itunes:author>{e(show['author'], 200)}</itunes:author>")
    for x in ep:
        it = ['<item>', f"<title>{e(x.get('title', ''), 300)}</title>"]
        if x.get('summary'):
            it.append(f"<description>{e(x['summary'])}</description>")
        if x.get('date'):
            it.append(f"<pubDate>{rfc822(x['date'])}</pubDate>")
        it.append(f"<enclosure url={quoteattr(clean(x['audio_url'], 500))} length={quoteattr(str(int(qnum.Q(x.get('bytes') or 0))))} type={quoteattr(clean(x.get('mime') or 'audio/mpeg', 60))}/>")
        it.append(f"""<guid isPermaLink="false">{e(x['audio_url'], 500)}</guid>""")
        if x.get('seconds'):
            it.append(f"<itunes:duration>{int(qnum.Q(x['seconds']))}</itunes:duration>")
        out += it + ['</item>']
    out += ['</channel>', '</rss>']
    xml = '\n'.join(out) + '\n'
    if len(xml) > 390000:
        raise ValueError('feed too large for the vault; shorten the summaries')
    return (xml, len(episodes) - len(ep))

def make_podcast(host, entry) -> Screen:
    st = Store(host)

    def show_edit():
        s = st.load('show', {}) or {}
        text = '\n'.join((f"{k}: {s.get(k, '')}" for k in SHOW_KEYS))

        def save(t):
            d = {}
            for line in t.split('\n'):
                k, _, v = line.partition(':')
                if k.strip().lower() in SHOW_KEYS:
                    d[k.strip().lower()] = clean(v.strip(), 500)
            st.save('show', d)
        return ('push', Editor('Show details', text, on_save=save, hint='title / link / description / language / author'))

    def generate():
        try:
            xml, skipped = make_rss(st.load('show', {}) or {}, Data(host, EPISODES, 'episodes').items)
        except ValueError as e:
            return ('push', Message('Cannot build the feed', [str(e)]))
        host.put('feed.xml', xml)
        return ('push', TextView('feed.xml' + (f' ({skipped} episode(s) without audio_url left out)' if skipped else ''), xml.split('\n')))

    def parsed(text):
        f = parse_feed(text)
        lines = [f"{f['title'] or '(untitled)'}", f['link'], *wrap(f['description'], 74), f"{len(f['items'])} episode(s):", '']
        for i in f['items'][:100]:
            lines.append(f"  {i['date'][:16]:<16} {i['title'][:50]}" + ('  [audio]' if i['enclosure'] else ''))
        lines += ['', 'To follow it, add it under Subscriptions. Nothing is downloaded.']
        return ('replace', TextView('Parsed feed', lines))
    return Menu('Podcast Manager', [('Episodes', lambda: ('push', RecordList(Data(host, EPISODES, 'episodes')))), ('Subscriptions', lambda: ('push', RecordList(Data(host, SUBS, 'subs')))), ('Show details', show_edit), ('Generate RSS feed (feed.xml)', generate), ('Read a pasted feed', lambda: ('push', paste_editor('Paste an RSS or Atom feed', parsed)))], intro=['  Publish a podcast feed you author; keep a list of podcasts you follow.', '  Cannot download or play episodes.'])
