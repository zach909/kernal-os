from __future__ import annotations
import qnum
import re
from workbench import Tool, TOOLS

def srt(text: str, fmt: str='srt') -> list:
    rows = []
    for line in text.split('\n'):
        m = re.match('^\\[?(?:(\\d+):)?(\\d{1,2}):(\\d{2})\\]?\\s*(.*)$', line.strip())
        if m:
            rows.append((int(m.group(1) or 0) * 3600 + int(m.group(2)) * 60 + int(m.group(3)), m.group(4)))
    if not rows:
        return ['lines look like:  [00:01:23] Speaker: text   or   01:23 text']

    def ts(s, sep):
        return f'{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}{sep}000'
    sep = ',' if fmt == 'srt' else '.'
    out = ['WEBVTT', ''] if fmt == 'vtt' else []
    for i, (t, txt) in enumerate(rows):
        end = rows[i + 1][0] if i + 1 < len(rows) else t + 3
        out += ([str(i + 1)] if fmt == 'srt' else []) + [f'{ts(t, sep)} --> {ts(max(end, t + 1), sep)}', txt, '']
    return out
TOOLS.update({'srt': Tool('srt', 'Transcript → SRT / WebVTT', lambda t, p: srt(t, (p or 'srt').lower()), 'Format: srt or vtt', "[00:00:01] Ann: Welcome everyone.\n[00:00:04] Bob: Thanks for joining.\n[00:00:09] Ann: Let's begin.\n")})
