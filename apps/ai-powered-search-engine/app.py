from kos.sdk import App
from ui import AppHost, run
from catalog import _search

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI-Powered Search Engine', kind='search', scope='partial', note='BM25 over documents you add; model-written answers when connected.', name='ai-powered-search-engine', network=True, graphical=False, owns=[], uses=[], args={'ask': True})
    root = _search(host, e)
    run(host, root)
