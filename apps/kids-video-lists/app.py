from kos.sdk import App
from ui import AppHost, run
from pack_more import KIDS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Kids Video Lists', KIDS, 'partial', 'An approved list of videos by minimum age. It plays no video and filters nothing on any site.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
