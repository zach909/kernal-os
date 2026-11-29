from kos.sdk import App
from ui import AppHost, run
from pack_calc import Graph

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Graphing Calculator', kind='pack', scope='full', note='Plots up to four y=f(x) curves with roots and intersections; no parametric, polar or implicit plots.', name='graphing-calculator', network=False, graphical=True, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda h, e: Graph(h))(host, e)
    run(host, root)
