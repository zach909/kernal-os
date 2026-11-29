from kos.sdk import App
from ui import AppHost, run
from pack_games import casual

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Casual Games', kind='pack', scope='full', note='2048, Minesweeper, Sudoku and Tic-Tac-Toe, turn-based with best scores saved. No timers, so no speed scores; Minesweeper keeps win/loss counts but does not resume a half-played board.', name='casual-games', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = casual(host, e)
    run(host, root)
