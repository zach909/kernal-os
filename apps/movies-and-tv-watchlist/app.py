from kos.sdk import App
from ui import AppHost, run
from pack_more import WATCH, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Movies and TV Watchlist', WATCH, 'partial', 'What to watch, what you watched and your ratings. It plays nothing and finds nothing online.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
