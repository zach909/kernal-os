from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Virtual Meeting Room System', kind='records', scope='partial', note='Room registry and booking list. No audio/video.', name='virtual-meeting-room-system', network=False, graphical=False, owns=[], uses=[], args={'spec': 'rooms'})
    root = _records(host, e)
    run(host, root)
