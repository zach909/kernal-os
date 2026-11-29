from kos.sdk import App
from ui import AppHost, run
from pack_more import NOTE_OFFLINE, TRIPS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Trip Planner', TRIPS, 'partial', 'Bookings, places and costs per trip with exact totals. ' + NOTE_OFFLINE + ' It books nothing.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
