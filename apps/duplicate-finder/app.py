from kos.sdk import App
from ui import AppHost, run
from pack_system import make_duplicates

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Duplicate Finder', kind='pack', scope='partial', note='Files in a folder tree that are the same byte for byte, and the space the copies take. It shows where they are and deletes nothing: no KOS app may delete your files. `kos duplicates`.', name='duplicate-finder', network=False, graphical=False, owns=[], uses=[], services=['files'], system=False, args={})
    root = make_duplicates(host, e)
    run(host, root)
