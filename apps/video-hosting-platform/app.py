from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Video Hosting Platform', kind='records', scope='partial', note='A catalogue of videos (metadata, links, visibility, view counts). It does not store or stream video.', name='video-hosting-platform', network=False, graphical=False, owns=[], uses=[], args={'spec': 'videos'})
    root = _records(host, e)
    run(host, root)
