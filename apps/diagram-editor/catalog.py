from __future__ import annotations
import qnum
import json
from diagram import SAMPLE as DIAGRAM_SAMPLE, diagram_editor
from docs import Library

def _diagram(host, e):
    return Library(host, e.title, 'diagram', lambda n, t, s: diagram_editor(host, n, t, s), DIAGRAM_SAMPLE, 'dia-')
