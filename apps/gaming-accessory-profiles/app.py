from kos.sdk import App
from ui import AppHost, run
from pack_more import ACCESS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Gaming Accessory Profiles', ACCESS, 'partial', 'Notes of the key bindings you want per accessory and game. It cannot configure any device: apps get no device access.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
