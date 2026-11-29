from kos.sdk import App
from ui import AppHost, run
from catalog import SqlConsole

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Relational Database', kind='sql', scope='partial', note='Real SQL on SQLite, persisted to the vault. Single user; ATTACH is disabled.', name='relational-database', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: SqlConsole(h, e.title))(host, e)
    run(host, root)
