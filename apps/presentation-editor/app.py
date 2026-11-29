from kos.sdk import App
from ui import AppHost, run
from catalog import _slides

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Presentation Editor', kind='slides', scope='full', note='', name='presentation-editor', network=False, graphical=False, owns=[], uses=[], args={})
    root = _slides(host, e)
    run(host, root)
