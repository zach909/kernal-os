from __future__ import annotations
import qnum
import json
from calendar_ import CalendarView
from ui import Editor, Screen, SpaceHost

def _shared(host, e, space):
    return SpaceHost(host, space) if space in e.owns or space in e.uses else host
