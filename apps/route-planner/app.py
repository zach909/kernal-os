from kos.sdk import App
from ui import AppHost, run
from pack_geo import make_route

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Route Planner', kind='pack', scope='partial', note='Straight-line (great-circle) legs, totals and ETA by editable walk/cycle/drive speeds, and a nearest-neighbour + 2-opt visiting order. It is not road routing: no roads, traffic, one-ways or turn-by-turn directions. Up to 40 stops; the order is a heuristic. Can add stops from your saved Places.', name='route-planner', network=False, graphical=False, owns=[], uses=['places'], services=[], system=False, args={})
    root = make_route(host, e)
    run(host, root)
