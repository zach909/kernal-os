from kos.sdk import App
from ui import AppHost, run
from catalog import Board

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Collaborative Whiteboard', kind='board', scope='partial', note='Pen, line, rectangle, box, text, eraser, undo, SVG export (graphical mode, mouse). One person at a time: no live sharing.', name='collaborative-whiteboard', network=False, graphical=True, owns=[], uses=[], args={})
    root = (lambda h, e: Board(h, e.title, e.args.get('snap', 1)))(host, e)
    run(host, root)
