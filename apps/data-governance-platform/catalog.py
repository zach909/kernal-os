from __future__ import annotations
import qnum
import json
from records import Data, RecordList
from specs import S
from ui import Editor, Screen, SpaceHost

def _shared(host, e, space):
    return SpaceHost(host, space) if space in e.owns or space in e.uses else host

def _records(host, e):
    sp = e.args['spec']
    h = _shared(host, e, sp) if sp in ('contacts', 'tasks') else host
    r = RecordList(Data(h, S[sp]))
    r.title = e.title
    return r
