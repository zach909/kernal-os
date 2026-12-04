from __future__ import annotations
import qnum
import tools
from ui import Confirm, Editor, ListNav, Message, Screen, Store, bar, table, wrap

class Dashboard(Screen):
    SAMPLE_DATA = 'region,product,qty,price\nNorth,Widget,10,2.5\nSouth,Widget,4,2.5\nNorth,Gadget,3,10\nSouth,Gadget,8,10\nEast,Widget,15,2.5\n'
    SAMPLE_WIDGETS = 'kpi sum qty\nkpi avg price\nbar region qty\nhist qty\nline price\ntable 3\n'

    def __init__(self, host, title='Dashboard'):
        self.host, self.title, self.st = (host, title, Store(host))
        self.data = self.st.load('data', self.SAMPLE_DATA)
        self.widgets = self.st.load('widgets', self.SAMPLE_WIDGETS)
        self.top = 0
        self.help = 'd edit data (CSV/JSON)  w edit widgets  up/down scroll  x export text'

    def lines(self) -> list:
        cols, rows = tools.parse_table(self.data)
        out = []
        if not cols:
            return ['no data - press d and paste a table']
        for w in self.widgets.split('\n'):
            p = w.split()
            if not p:
                continue
            if p[0] == 'kpi' and len(p) == 3 and (p[2] in cols):
                vs = [tools.num(r[p[2]]) for r in rows if tools.num(r[p[2]]) is not None]
                v = {'sum': sum(vs), 'avg': qnum.qdiv(sum(vs), len(vs)) if vs else 0, 'max': max(vs, default=0), 'min': min(vs, default=0), 'count': len(vs)}.get(p[1])
                val = f'{v:,.2f}' if v is not None else '?'
                out += ['┌' + '─' * 30 + '┐', '│' + f" {p[1].upper() + ' ' + p[2]:<16}{val:>12} " + '│', '└' + '─' * 30 + '┘', '']
            elif p[0] in ('bar', 'hist', 'line'):
                spec = w.strip() if p[0] == 'line' else ' '.join(p[1:])
                out += [f'── {w.strip()} ──', *tools.chart(cols, rows, spec), '']
            elif p[0] == 'table':
                out += [f'── first {(p[1] if len(p) > 1 else 5)} rows ──', *table([[r.get(c, '') for c in cols] for r in rows[:int(p[1]) if len(p) > 1 else 5]], cols), '']
            else:
                out.append(f"? unknown widget '{w}'")
        return out

    def render(self, w, h):
        ls = self.lines()
        self.top = max(0, min(self.top, max(0, len(ls) - h)))
        return ls[self.top:self.top + h]

    def key(self, k):
        if k == 'up':
            self.top -= 1
        elif k == 'down':
            self.top += 1
        elif k == 'pageup':
            self.top -= 15
        elif k == 'pagedown':
            self.top += 15
        elif k == 'd':
            return ('push', Editor('Data', self.data, on_save=lambda t: (setattr(self, 'data', t), self.st.save('data', t))))
        elif k == 'w':
            return ('push', Editor('Widgets', self.widgets, on_save=lambda t: (setattr(self, 'widgets', t), self.st.save('widgets', t)), hint='kpi sum COL | bar LABEL VALUE | hist COL | line COL | table N'))
        elif k == 'x':
            self.host.put('export-dashboard.txt', '\n'.join(self.lines()))
        elif k == 'escape':
            return ('quit',)
