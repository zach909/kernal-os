from kos.sdk import App
from ui import AppHost, run
from pack_more import GAMING, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r("Children's Gaming Log", GAMING, 'partial', 'Minutes per child and game you log. It cannot see what any console records.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
