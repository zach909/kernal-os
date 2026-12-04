from kos.sdk import App
from ui import AppHost, run
from catalog import _sheets

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Spreadsheet Editor', kind='sheets', scope='full', note='', name='spreadsheet-editor', network=False, graphical=False, owns=[], uses=[], args={})
    root = _sheets(host, e)
    run(host, root)
