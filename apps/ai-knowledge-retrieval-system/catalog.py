from __future__ import annotations
import qnum
import json
import extras

def _search(host, e):
    return extras.SearchLibrary(host, e.title, e.args.get('noun', 'document'), ask=e.args.get('ask', False), hold=e.args.get('hold', False))
