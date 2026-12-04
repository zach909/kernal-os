from kos.sdk import App
from ui import AppHost, run
from catalog import Board

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Graphic Design Tool', kind='board', scope='partial', note='Shape and text layout on a snap grid with SVG export (graphical mode). No fonts, images or layers.', name='graphic-design-tool', network=False, graphical=True, owns=[], uses=[], args={'snap': 10})
    root = (lambda h, e: Board(h, e.title, e.args.get('snap', 1)))(host, e)
    run(host, root)
