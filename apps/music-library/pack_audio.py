from __future__ import annotations
import qnum
import re
from records import Data, RecordList
from specs import R
from ui import SpaceHost, Confirm, Editor, ListNav, Message, Prompt, Screen, Store, TextView, table, wrap
MUSIC = R('music-library', 'Music Library', 'track', 'title*; artist*; album; year: number; genre; seconds: number; rating: choice(1|2|3|4|5); playlist; file', list_cols=('title', 'artist', 'album', 'rating'), amount='seconds', group='artist', blurb='A register of the music you own: tracks, albums, artists, ratings and playlists. It cannot play music.')

def mmss(sec) -> str:
    sec = int(sec)
    h, r = divmod(sec, 3600)
    return f'{h}:{r // 60:02d}:{r % 60:02d}' if h else f'{r // 60}:{r % 60:02d}'

def m3u(items: list, playlist: str='') -> str:

    def one(s):
        return re.sub('[\\r\\n]+', ' ', str(s))
    rows = [r for r in items if not playlist or r.get('playlist', '').lower() == playlist.lower()]
    out = ['#EXTM3U']
    for r in rows:
        out.append(f"#EXTINF:{int(qnum.Q(r.get('seconds') or 0))},{one(r.get('artist', ''))} - {one(r.get('title', ''))}")
        out.append(one(r.get('file') or r.get('title', '')))
    return '\n'.join(out) + '\n'

def music_report(items: list) -> list:
    secs = [qnum.Q(r.get('seconds') or 0) for r in items]
    rated = [int(r['rating']) for r in items if r.get('rating')]
    pls: dict = {}
    for r in items:
        if r.get('playlist'):
            pls.setdefault(r['playlist'], []).append(qnum.Q(r.get('seconds') or 0))
    out = [f'Tracks: {len(items)}', f"Artists: {len({r.get('artist', '').lower() for r in items if r.get('artist')})}", f"Albums: {len({(r.get('artist', '').lower(), r.get('album', '').lower()) for r in items if r.get('album')})}", f'Total time: {mmss(sum(secs))}', 'Average rating: ' + (f'{qnum.qdiv(sum(rated), len(rated)):.2f} ({len(rated)} rated)' if rated else '-'), '']
    out += ['Playlists:'] + [f'  {n}: {len(v)} track(s), {mmss(sum(v))}' for n, v in sorted(pls.items())] if pls else ['No playlists yet.']
    return out

class Library(RecordList):

    def __init__(self, host):
        super().__init__(Data(SpaceHost(host, 'music'), MUSIC))
        self.host = host
        self.spec.report, self.spec.report_label = (music_report, 'Library totals')
        self.help += '  m M3U playlist'

    def key(self, k):
        if k == 'm':
            return ('push', Prompt('M3U', 'Playlist name (empty = every track shown):', '', self._m3u))
        return super().key(k)

    def _m3u(self, name):
        text = m3u(self.data.items, name.strip())
        self.host.put('playlist.m3u', text)
        self.msg = "wrote vault key 'playlist.m3u'"
        return ('push', TextView('playlist.m3u', text.split('\n')))
