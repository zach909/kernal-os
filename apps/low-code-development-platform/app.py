from kos.sdk import App
from ui import AppHost, run
from catalog import AppBuilder

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Low-Code Development Platform', kind='builder', scope='full', note='Schema language with calculated fields using spreadsheet formulas (e.g. total = qty * price).', name='low-code-development-platform', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: AppBuilder(h, e.title, guided=e.args.get('guided', False)))(host, e)
    run(host, root)
