from kos.sdk import App
from ui import AppHost, run
from pack_more import FLIGHTS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Flight Planner', FLIGHTS, 'partial', 'Compares itineraries you type in (price, duration, stops). It does not search airlines or prices; that needs the network.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
