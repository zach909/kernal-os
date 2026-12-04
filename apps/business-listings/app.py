from kos.sdk import App
from ui import AppHost, run
from pack_more import LISTINGS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Business Listings', LISTINGS, 'partial', 'Keeps your business details and flags missing fields. It does not publish to any directory or verify you with anyone.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
