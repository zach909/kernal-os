from kos.sdk import App
from ui import AppHost, run
from pack_audio import make_podcast

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Podcast Manager', kind='pack', scope='partial', note='Keeps episodes and a subscription register, writes a valid RSS 2.0 feed (all text escaped) and reads a feed you paste. It cannot download, play or host episodes or fetch feeds: KOS has no network or audio.', name='podcast-manager', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_podcast(host, e)
    run(host, root)
