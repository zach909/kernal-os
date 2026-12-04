from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Webinar Platform', kind='records', scope='partial', note='Control plane only: sessions, registration counts, attendance and Q&A notes. No streaming.', name='webinar-platform', network=False, graphical=False, owns=[], uses=[], args={'spec': 'webinars'})
    root = _records(host, e)
    run(host, root)
