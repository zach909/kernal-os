from kos.sdk import App
from ui import AppHost, run
from pack_more import make_flight

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Flight Simulator', kind='pack', scope='partial', note='Take off, fly 60 km and land on the far runway: throttle, pitch, flaps, gear and brakes, one key per second of flight. A side view and instruments in whole numbers; no 3D view, no wind, nothing runs on a timer.', name='flight-simulator', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_flight(host, e)
    run(host, root)
