from kos.sdk import App
from ui import AppHost, run
from pack_more import SEARCHPERF, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Search Performance', SEARCHPERF, 'partial', "Queries, impressions, clicks and positions you import, with exact click-through rates. It reads no search engine's data.")
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
