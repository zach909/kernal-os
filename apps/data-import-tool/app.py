from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Import Tool', kind='wb', scope='full', note='', name='data-import-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['import']})
    root = _wb(host, e)
    run(host, root)
