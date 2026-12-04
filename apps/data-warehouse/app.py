from kos.sdk import App
from ui import AppHost, run
from catalog import SqlConsole

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Warehouse', kind='sql', scope='partial', note='A SQL database with saved queries run as an ordered pipeline (.runall). In-memory SQLite persisted as a dump: fine for small data, not a warehouse engine.', name='data-warehouse', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: SqlConsole(h, e.title))(host, e)
    run(host, root)
