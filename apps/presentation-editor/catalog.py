from __future__ import annotations
import qnum
import json
from docs import Library, SLIDE_TEMPLATE, slide_editor, md_html

def _slides(host, e):
    return Library(host, e.title, 'deck', lambda n, t, s: slide_editor(host, n, t, s), e.args.get('template', SLIDE_TEMPLATE), 'deck-')
