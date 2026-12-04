from kos.sdk import App
from ui import AppHost, run
from pack_more import RELEASES, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('App Release Tracker', RELEASES, 'partial', 'Versions, tracks and review status for your apps. It publishes nothing to any store.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
