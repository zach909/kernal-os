from kos.sdk import App
from ui import AppHost, run
from pack_audio import Library

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Music Library', kind='pack', scope='partial', note='A register of tracks, albums, artists, ratings and playlists with totals and M3U export. It only lists your music: it cannot play it, scan files or fetch artwork (no audio device, no network).', name='music-library', network=False, graphical=False, owns=['music'], uses=[], services=[], system=False, args={})
    root = (lambda h, e: Library(h))(host, e)
    run(host, root)
