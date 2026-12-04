from kos.sdk import App
from ui import AppHost, run
from pack_time import Sticky

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Sticky Notes', kind='pack', scope='full', note='Short notes (140 characters) in a grid, with quick add, pin, edit and a colour label (shown as a word, the text screen has no real colours).', name='sticky-notes', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: Sticky(host, e))(host, e)
    run(host, root)
