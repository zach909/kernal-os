from kos.sdk import App
from ui import AppHost, run
from catalog import SqlConsole

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Database Manager', kind='sql', scope='full', note='', name='database-manager', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: SqlConsole(h, e.title))(host, e)
    run(host, root)
