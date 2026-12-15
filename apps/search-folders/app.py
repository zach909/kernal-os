from kos.sdk import App
from ui import AppHost, run
from pack_system import make_search_folders

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Search Folders', kind='pack', scope='full', note='Choose which folders system search reads; the index stays on this computer, sealed. `kos searchfolders`.', name='search-folders', network=False, graphical=False, owns=[], uses=[], services=['search'], system=False, args={})
    root = make_search_folders(host, e)
    run(host, root)
