from __future__ import annotations
import qnum
import json
from docs import Library
from sheet import Sheet, SheetEditor

def _sheet_opener(host):

    def op(name, text, save):
        try:
            cells = qnum.jloads(text) if text.strip().startswith('{') else {}
        except ValueError:
            cells = {}
        return SheetEditor(name, Sheet(cells), lambda sh: save(qnum.jdumps(sh.cells)), board=getattr(host, 'app', None))
    return op

def _sheets(host, e):
    return Library(host, e.title, 'spreadsheet', _sheet_opener(host), '{}', 'sheet-')
