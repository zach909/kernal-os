from kos.sdk import App
from ui import AppHost, run
from pack_system import make_scanner

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Scanner', kind='pack', scope='partial', note='Scans one file or zip for known-bad patterns. Replaces `kos scan file`. Watching a folder is still `kos scan watch`.', name='scanner', network=False, graphical=False, owns=[], uses=[], services=['scan'], system=False, args={})
    root = make_scanner(host, e)
    run(host, root)
