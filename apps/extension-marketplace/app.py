from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Extension Marketplace', kind='records', scope='partial', note='A catalogue and installation register. It does not download, host or run extensions.', name='extension-marketplace', network=False, graphical=False, owns=[], uses=[], args={'spec': 'extensions'})
    root = _records(host, e)
    run(host, root)
