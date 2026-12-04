from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Archiving System', kind='records', scope='partial', note='Register of archived datasets: location, checksum, retention, verification. It does not move or compress data.', name='data-archiving-system', network=False, graphical=False, owns=[], uses=[], args={'spec': 'archive'})
    root = _records(host, e)
    run(host, root)
