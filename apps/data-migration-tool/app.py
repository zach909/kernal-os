from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Migration Tool', kind='wb', scope='partial', note='Profile and transform a table (rename, convert, filter, dedupe) before loading elsewhere. No connectors.', name='data-migration-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['import', 'transform']})
    root = _wb(host, e)
    run(host, root)
