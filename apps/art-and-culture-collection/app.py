from kos.sdk import App
from ui import AppHost, run
from pack_more import ART, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Art and Culture Collection', ART, 'partial', "A register of works, artists and museums you want to remember. It holds no images and does not browse any museum's collection.")
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
