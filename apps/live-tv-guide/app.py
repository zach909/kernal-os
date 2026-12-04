from kos.sdk import App
from ui import AppHost, run
from pack_more import GUIDE, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Live TV Guide', GUIDE, 'partial', 'A programme guide you fill in, with overlap checks for what you want to record. It streams and records nothing.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
