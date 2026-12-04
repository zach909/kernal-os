from kos.sdk import App
from ui import AppHost, run
from pack_calc import Calc

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Calculator', kind='pack', scope='full', note='Scientific, exact-fraction and programmer (8/16/32/64-bit) modes with a safe parser.', name='calculator', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda h, e: Calc(h))(host, e)
    run(host, root)
