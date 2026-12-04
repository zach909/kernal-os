from __future__ import annotations
import qnum
import json
from docs import Library, DocEditor, md_html

def _docs(host, e):
    a = e.args
    lib = Library(host, e.title, a.get('noun', 'document'), lambda n, t, s: _doc_editor(host, e, n, t, s), a.get('template', '# Untitled\n\n'))
    return lib

def _doc_editor(host, e, n, t, s):
    a = e.args
    ed = DocEditor(host, n, t, s, assist=a.get('assist'))
    if a.get('layout'):

        def layout(ed_):
            html = md_html(ed_.area.text, n).replace('<body>', '<style>@page{size:A4;margin:18mm}body{columns:2;column-gap:8mm;font:11pt/1.4 Georgia,serif}h1,h2{column-span:all}p{text-align:justify;orphans:3;widows:3}</style><body>', 1)
            host.put(f"export-{n.lower().replace(' ', '-')}-layout.html", html)
            ed_.flash = 'wrote two-column print layout (HTML, A4) to the vault'
        ed.extra['ctrl-l'] = layout
        ed.hint += '  ^L print layout'
    return ed
