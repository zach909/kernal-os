from kos.sdk import App
from ui import AppHost, run
from pack_more import REWARDS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Rewards Tracker', REWARDS, 'partial', 'Counts points you earned and redeemed. It earns or redeems nothing on any service.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
