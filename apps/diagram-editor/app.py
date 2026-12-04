from kos.sdk import App
from ui import AppHost, run
from catalog import _diagram

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Diagram Editor', kind='diagram', scope='full', note='Text-defined flow diagrams drawn as boxes and arrows; SVG export.', name='diagram-editor', network=False, graphical=False, owns=[], uses=[], args={})
    root = _diagram(host, e)
    run(host, root)
