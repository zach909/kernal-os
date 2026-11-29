from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Meeting Recording Tool', kind='records', scope='partial', note='A register of meeting recordings (consent, transcript status, retention). It does not record audio.', name='meeting-recording-tool', network=False, graphical=False, owns=[], uses=[], args={'spec': 'recordings'})
    root = _records(host, e)
    run(host, root)
