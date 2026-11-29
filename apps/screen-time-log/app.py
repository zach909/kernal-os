from kos.sdk import App
from ui import AppHost, run
from pack_more import SCREENTIME, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Screen Time Log', SCREENTIME, 'partial', "Daily totals from minutes you log, against a fixed 120-minute line. It cannot measure other apps' usage: an app cannot see another app.")
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
