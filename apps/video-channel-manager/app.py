from kos.sdk import App
from ui import AppHost, run
from pack_more import CHANNEL, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Video Channel Manager', CHANNEL, 'partial', 'Plans videos from idea to published with view counts you type in. It uploads nothing and reads no channel.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
