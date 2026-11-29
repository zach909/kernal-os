from kos.sdk import App
from ui import AppHost, run
from extras import Channels

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Messaging Platform', kind='channels', scope='partial', note='Local channels with @mentions, search, pins. Messages stay on this device: no delivery to other people.', name='messaging-platform', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: Channels(h, e.title))(host, e)
    run(host, root)
