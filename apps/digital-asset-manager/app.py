from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Digital Asset Manager', kind='records', scope='partial', note='A catalogue of asset metadata and usage rights. It does not store the files.', name='digital-asset-manager', network=False, graphical=False, owns=[], uses=[], args={'spec': 'assets'})
    root = _records(host, e)
    run(host, root)
