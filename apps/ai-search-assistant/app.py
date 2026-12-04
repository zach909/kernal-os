from kos.sdk import App
from ui import AppHost, run
from catalog import _search

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Search Assistant', kind='search', scope='partial', note='Ranked (BM25) search over documents you add; answers need a connected model.', name='ai-search-assistant', network=True, graphical=False, owns=[], uses=[], args={'ask': True})
    root = _search(host, e)
    run(host, root)
