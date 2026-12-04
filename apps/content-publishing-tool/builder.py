from __future__ import annotations
import qnum
import html
import re
from docs import Library, md_html
from ui import Editor, ListNav, Message, Prompt, Screen, Store, TextInput, TextView, slug, wrap
SITE_CSS = 'body{font:16px/1.5 system-ui,sans-serif;max-width:46em;margin:2em auto;padding:0 1em;color:#222}nav a{margin-right:1em}nav{border-bottom:1px solid #ccc;padding-bottom:.5em;margin-bottom:1.5em}.card{border:1px solid #ccc;border-radius:8px;padding:.8em;margin:.6em 0}'

def parse_page(text: str) -> tuple[dict, str]:
    meta, lines = ({}, text.split('\n'))
    i = 0
    while i < len(lines) and re.match('^(title|nav|status|link|summary|date):', lines[i]):
        k, v = lines[i].split(':', 1)
        meta[k] = v.strip()
        i += 1
    return (meta, '\n'.join(lines[i:]).lstrip('\n'))

class SiteBuilder(Library):
    """Pages are Markdown with optional header lines (title:, nav:, status:,
    link:). Build writes a linked static site into the vault (site-*.html).
    kind: website | portal | intranet | cms"""

    def __init__(self, host, title: str, kind: str='website'):
        self.kind = kind
        tpl = {'website': 'title: New page\nnav: 10\n\n# New page\n\nWrite here.\n', 'portal': 'title: New page\nnav: 10\nlink: https://example.org\nsummary: What this is\n\n# New page\n', 'intranet': 'title: Announcement\nnav: 10\ndate: \n\n# Announcement\n\n', 'cms': 'title: Untitled\nstatus: draft\nnav: 10\ndate: \n\n# Untitled\n\n'}[kind]
        super().__init__(host, title, 'page' if kind != 'cms' else 'entry', self._open, tpl, 'page-')
        self.help += '  b build site'

    def _open(self, name, text, save):
        return Editor(name, text, save, hint='^B build site   ^P preview', extra_keys={'ctrl-b': lambda s: (save(s.area.text), self.build())[1], 'ctrl-p': lambda s: ('push', TextView('Preview', _lazy_docs_preview(parse_page(s.area.text)[1], 76)))})

    def build(self):
        pages = []
        for n in self.idx:
            meta, body = parse_page(self.load(n))
            if self.kind == 'cms' and meta.get('status', 'draft') != 'published':
                continue
            pages.append((int(meta.get('nav', '50') or 50) if (meta.get('nav', '50') or '50').lstrip('-').isdigit() else 50, meta.get('title') or n, n, meta, body))
        pages.sort()
        nav = '<nav>' + ''.join((f'<a href="site-{slug(n)}.html">{html.escape(t)}</a>' for _o, t, n, _m, _b in pages)) + '</nav>'
        count = 0
        for _o, t, n, meta, body in pages:
            extra = ''
            if meta.get('link'):
                extra = f'''<p><a href="{html.escape(meta['link'])}">{html.escape(meta['link'])}</a></p>'''
            doc = md_html(body, t).replace('<body>', f'<style>{SITE_CSS}</style><body>{nav}', 1).replace('</body>', extra + '</body>')
            self.host.put(f'site-{slug(n)}.html', doc)
            count += 1
        if pages:
            cards = ''.join((f"""<div class="card"><a href="site-{slug(n)}.html"><b>{html.escape(t)}</b></a><br>{html.escape(m.get('summary', ''))}</div>""" for _o, t, n, m, _b in pages))
            home = f'<!doctype html><meta charset=utf-8><title>{html.escape(self.title)}</title><style>{SITE_CSS}</style><body>{nav}<h1>{html.escape(self.title)}</h1>{cards}</body>'
            self.host.put('site-index.html', home)
        self.msg = f'built {count} page(s) -> site-index.html' if count else 'nothing to build (cms: only status: published is built)'
        return ('push', Message('Build', [self.msg]))

def _lazy_docs_preview(*a, **k):
    from docs import preview
    return preview(*a, **k)
