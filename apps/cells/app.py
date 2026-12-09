from kos.sdk import App
from ui import AppHost, run
from pack_system import make_cells

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Kernel Cells', kind='pack', scope='full', note='List, start and stop cells: separate Linux kernels on their own cores. Needs KVM. Replaces `kos cell`.', name='cells', network=False, graphical=False, owns=[], uses=[], services=['cells'], system=False, args={})
    root = make_cells(host, e)
    run(host, root)
