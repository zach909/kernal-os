from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Video Editor', kind='records', scope='partial', note='Plans an edit as a timeline and exports an EDL for a real editor. It does not decode or render video.', name='video-editor', network=False, graphical=False, owns=[], uses=[], args={'spec': 'edl'})
    root = _records(host, e)
    run(host, root)
