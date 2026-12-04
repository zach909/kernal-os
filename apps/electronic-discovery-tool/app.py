from kos.sdk import App
from ui import AppHost, run
from catalog import _search

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Electronic Discovery Tool', kind='search', scope='partial', note='Ranked search across documents you load, with legal-hold marking and a hold report. It does not collect from mailboxes or systems.', name='electronic-discovery-tool', network=False, graphical=False, owns=[], uses=[], args={'hold': True})
    root = _search(host, e)
    run(host, root)
