from kos.sdk import App
from ui import AppHost, run
from pack_audio import Reader

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='News Reader', kind='pack', scope='partial', note='Reads RSS and Atom text you paste (DOCTYPE/ENTITY refused, size capped): read/unread, stars, search, per-feed lists. It cannot fetch or refresh feeds: KOS has no network, so you paste each update.', name='news-reader', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda h, e: Reader(h))(host, e)
    run(host, root)
