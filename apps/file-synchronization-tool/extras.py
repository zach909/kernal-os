from __future__ import annotations
import qnum
import re
from workbench import Tool, TOOLS

def sync_plan(text: str) -> list:
    """Three sections separated by a line '---': LEFT, RIGHT, and optionally
    the BASE (state at last sync). Lines: path,size,mtime. -> actions."""
    parts = [p for p in re.split('(?m)^---\\s*$', text)]

    def load(s):
        d = {}
        for line in s.strip().split('\n'):
            f = [x.strip() for x in line.split(',')]
            if len(f) >= 3 and f[0]:
                d[f[0]] = (f[1], f[2])
        return d
    L, R = (load(parts[0]), load(parts[1] if len(parts) > 1 else ''))
    B = load(parts[2]) if len(parts) > 2 else None
    out = []
    for p in sorted(set(L) | set(R) | set(B or {})):
        l, r, b = (L.get(p), R.get(p), (B or {}).get(p))
        if l == r and l:
            out.append(f'  same       {p}')
        elif l and (not r):
            out.append(f'  delete ←   {p}   (deleted on right; left unchanged)' if b and b == l else f'  CONFLICT   {p}   (deleted on right but changed on left)' if b else f'  copy →     {p}')
        elif r and (not l):
            out.append(f'  delete →   {p}   (deleted on left; right unchanged)' if b and b == r else f'  CONFLICT   {p}   (deleted on left but changed on right)' if b else f'  copy ←     {p}')
        elif l and r:
            if b and l == b:
                out.append(f'  update ←   {p}   (only right changed)')
            elif b and r == b:
                out.append(f'  update →   {p}   (only left changed)')
            elif b:
                out.append(f'  CONFLICT   {p}   (both changed since last sync)')
            else:
                lt, rt = (qnum.Q(l[1]), qnum.Q(r[1]))
                out.append(f'  update →   {p}   (left newer)' if lt > rt else f'  update ←   {p}   (right newer)' if rt > lt else f'  CONFLICT   {p}   (same time, different size)')
    n = lambda w: sum((1 for x in out if x.strip().startswith(w)))
    return [f"{n('copy')} copy, {n('update')} update, {n('delete')} delete, {n('CONFLICT')} conflict, {n('same')} unchanged", ''] + out
TOOLS.update({'sync': Tool('sync', 'Plan a two-way sync from listings', lambda t, p: sync_plan(t), sample='a.txt,10,100\nb.txt,5,200\nnew.txt,1,50\n---\na.txt,10,100\nb.txt,5,150\nold.txt,2,10\n---\na.txt,10,100\nb.txt,5,150\nold.txt,2,10\n', help='LEFT --- RIGHT [--- LAST SYNC]; lines path,size,mtime')})
