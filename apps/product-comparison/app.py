from kos.sdk import App
from ui import AppHost, run
from pack_more import COMPARE, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Product Comparison', COMPARE, 'partial', 'Compares offers you typed in and shows the best price per product. It does not look prices up online.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
