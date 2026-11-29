from __future__ import annotations
import qnum
from ui import Confirm, Editor, ListNav, Message, Prompt, Screen, Store, TextInput, TextView, bar, now_stamp, slug, table, wrap

def edl(items: list, fps: int=25) -> list:

    def tc(f):
        return f'{f // (3600 * fps):02d}:{f // (60 * fps) % 60:02d}:{f // fps % 60:02d}:{f % fps:02d}'

    def fr(s):
        try:
            h, m, sec, f = (int(x) for x in s.split(':'))
            return ((h * 60 + m) * 60 + sec) * fps + f
        except ValueError:
            return None
    out, rec, n = (['TITLE: KOS EDIT', 'FCM: NON-DROP FRAME', ''], 0, 0)
    for r in items:
        a, b = (fr(r.get('tc_in', '')), fr(r.get('tc_out', '')))
        if a is None or b is None or b <= a:
            out.append(f"* skipped '{r.get('clip', '?')}': bad in/out timecode")
            continue
        n += 1
        tr = {'V1': 'V', 'V2': 'V', 'A1': 'A', 'A2': 'A'}.get(r.get('track', 'V1'), 'V')
        out.append(f"{n:03d}  {slug(r.get('source') or 'AX')[:8].upper():<8} {tr:<4} {('D 030' if r.get('transition') == 'dissolve' else 'C')}        {tc(a)} {tc(b)} {tc(rec)} {tc(rec + b - a)}")
        out.append(f"* FROM CLIP NAME: {r.get('clip', '')}")
        rec += b - a
    return out + ['', f'* {n} events, running time {tc(rec)} at {fps} fps']
