from kos.sdk import App
from ui import AppHost, run
from pack_more import _mines

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Minesweeper Puzzles', kind='pack', scope='full', note='9x9 board with 10 mines, a safe first click, flags, and win/loss counts. Turn-based; no timer.', name='minesweeper-puzzles', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = _mines(host, e)
    run(host, root)
