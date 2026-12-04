from __future__ import annotations
import qnum
import json
from workbench import TOOLS, Workbench

def _wb(host, e):
    return Workbench(host, e.title, e.args['tools'], e.args.get('intro', ''))
