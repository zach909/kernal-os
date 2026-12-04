from kos.sdk import App
from ui import AppHost, run
from pack_org import make_graph

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Semantic Graph', kind='pack', scope='partial', note="A graph of this app's own notes, tasks and people: shared metadata, content stored once by SHA-256, a dependency DAG, queries, project/state matrix, critical path and a hash-chained history. Not a file system and sees no OS files; no encryption yet.", name='semantic-graph', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_graph(host, e)
    run(host, root)
