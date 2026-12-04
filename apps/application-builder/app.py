from kos.sdk import App
from ui import AppHost, run
from catalog import AppBuilder

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Application Builder', kind='builder', scope='full', note='Define tables in a small schema language and use them immediately as record apps.', name='application-builder', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: AppBuilder(h, e.title, guided=e.args.get('guided', False)))(host, e)
    run(host, root)
