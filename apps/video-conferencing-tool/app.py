from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Video Conferencing Tool', kind='records', scope='partial', note='Control plane only: scheduling, roster, agenda, notes. KOS apps cannot carry audio or video, so there is no call.', name='video-conferencing-tool', network=False, graphical=False, owns=[], uses=[], args={'spec': 'meetings'})
    root = _records(host, e)
    run(host, root)
