from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Information Extraction Tool', kind='wb', scope='full', note='', name='information-extraction-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['extract']})
    root = _wb(host, e)
    run(host, root)
