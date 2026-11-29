from kos.sdk import App
from ui import AppHost, run
from pack_more import _sudoku

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Sudoku Puzzles', kind='pack', scope='full', note='Unique-solution puzzles at three levels, conflict marking and a solved counter. Turn-based; no timer.', name='sudoku-puzzles', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = _sudoku(host, e)
    run(host, root)
