from kos.sdk import App
from ui import AppHost, run
from pack_os import make_activity

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Process and Resource Monitor', kind='pack', scope='partial', note='One feed of the apps KOS has open and the recent password decisions. Replaces `kos activity`. It sees only what KOS started, not other processes, and shows no CPU or memory figures.', name='activity', network=False, graphical=False, owns=[], uses=[], services=['activity'], system=False, args={})
    root = make_activity(host, e)
    run(host, root)
