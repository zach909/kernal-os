from kos.sdk import App
from ui import AppHost, run
from catalog import _search

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Knowledge Base', kind='search', scope='full', note='', name='knowledge-base', network=False, graphical=False, owns=[], uses=[], args={'noun': 'article'})
    root = _search(host, e)
    run(host, root)
