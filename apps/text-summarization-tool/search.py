from __future__ import annotations
import qnum
import re
_WORD = re.compile("[\\w'-]+", re.U)
STOP = set('a an and are as at be by for from has have in is it its of on or that the this to was were will with'.split())

def tokens(text: str) -> list:
    return [w for w in (m.group(0).lower().strip("'-") for m in _WORD.finditer(text)) if w and w not in STOP]
