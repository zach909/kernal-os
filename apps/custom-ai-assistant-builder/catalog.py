from __future__ import annotations
import qnum
import json
import extras
from docs import Library
from ui import Editor, Menu, Screen
from workbench import Chat, ModelSettings

def _persona(host, e):

    def chat(h):
        persona = h.get('persona') or 'You are a helpful assistant.'
        from search import Index

        def know(text, hits):
            ix = Index({n: h.get(v['key']) or '' for n, v in qnum.jloads(h.get('index') or '{}').items()})
            res = ix.search(text, 3)
            return 'From my knowledge:\n' + '\n'.join((f'[{n}] {s}' for n, _x, s in res)) if res else None
        return Chat(h, e.title, persona, extra_local=know)
    parts = [('Edit persona (system prompt)', lambda h: Editor('Persona', h.get('persona') or 'You are a friendly support assistant for Acme.\nAnswer briefly. If you do not know, say so.\n', on_save=lambda t: h.put('persona', t))), ('Knowledge (documents the assistant can search)', lambda h: Library(h, 'Knowledge', 'document', lambda n, t, s: Editor(n, t, s), '', 'doc-')), ('Talk to it', chat), ('Model settings', lambda h: ModelSettings(h))]
    return extras.Hub(host, e.title, parts, 'Define a persona and a knowledge base, then talk to the result.', prefixed=False)
