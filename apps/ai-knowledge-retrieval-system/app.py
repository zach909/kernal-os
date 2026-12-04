from kos.sdk import App
from ui import AppHost, run
from catalog import _search

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Knowledge Retrieval System', kind='search', scope='partial', note='BM25 retrieval over documents you add, with model-written answers when connected.', name='ai-knowledge-retrieval-system', network=True, graphical=False, owns=[], uses=[], args={'ask': True})
    root = _search(host, e)
    run(host, root)
