from __future__ import annotations
import qnum
from records import Data, RecordList
from specs import R

def playtime(items):

    def num(v):
        try:
            return max(qnum.Q(0, 1), qnum.Q(v))
        except (TypeError, ValueError):
            return qnum.Q(0, 1)
    tot = sum((num(r.get('hours')) for r in items))
    out = [f'{len(items)} game(s), {tot:g} hours in total', '']
    for key, label in (('platform', 'By platform'), ('status', 'By status')):
        by = {}
        for r in items:
            by[r.get(key, '?')] = by.get(r.get(key, '?'), 0) + num(r.get('hours'))
        out += [label + ':'] + [f'  {k:<12} {v:>8g} h' for k, v in sorted(by.items(), key=lambda x: (-x[1], x[0]))] + ['']
    top = sorted(items, key=lambda r: -num(r.get('hours')))[:5]
    out += ['Most played:'] + [f"  {str(r.get('title', ''))[:30]:<30} {num(r.get('hours')):>7g} h" for r in top if num(r.get('hours'))]
    rated = [num(r.get('rating')) for r in items if 0 < num(r.get('rating')) <= 10]
    if rated:
        out += ['', f'Average rating {qnum.qdiv(sum(rated), len(rated)):.1f} of 10 over {len(rated)} rated game(s)']
    return out
LIBRARY = R('gamelib', 'Game Library', 'game', 'title*; platform: choice(PC|Console|Handheld|Mobile|Tabletop|Other)=PC; status: choice(wishlist|backlog|playing|completed|dropped)=backlog; hours: number; rating: number; notes: long', status='status', done=('completed', 'dropped'), amount='hours', group='platform', report=playtime, report_label='Play-time summary', list_cols=('title', 'platform', 'status', 'hours', 'rating'), scope='A register of your games with play-time totals. It cannot launch games or other apps.')

def library(host, entry=None):
    r = RecordList(Data(host, LIBRARY))
    r.title = 'Game Library'
    return r
