from kos.sdk import App
from ui import AppHost, run
from pack_more import LOST, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Lost and Found Registry', LOST, 'partial', 'Records where you last saw an item. It cannot locate anything: it has no radio, no location and no network.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
