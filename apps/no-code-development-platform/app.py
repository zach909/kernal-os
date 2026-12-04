from kos.sdk import App
from ui import AppHost, run
from catalog import AppBuilder

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='No-Code Development Platform', kind='builder', scope='full', note='Add fields one prompt at a time; no syntax to learn.', name='no-code-development-platform', network=False, graphical=False, owns=[], uses=[], args={'guided': True})
    root = (lambda h, e: AppBuilder(h, e.title, guided=e.args.get('guided', False)))(host, e)
    run(host, root)
