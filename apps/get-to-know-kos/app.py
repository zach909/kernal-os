from kos.sdk import App
from ui import AppHost, run
from pack_tour import make

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Get to Know KOS', kind='pack', scope='full', note="A guide to KOS as it is today: ten short quiz games, one per part of the OS, each with a one-line explanation. It lists nothing that is not built, and says plainly where something (encryption, the OS's own connections) is not done yet.", name='get-to-know-kos', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make(host, e)
    run(host, root)
