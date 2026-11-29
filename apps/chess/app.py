from kos.sdk import App
from ui import AppHost, run
from pack_games import ChessScreen

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Chess', kind='pack', scope='full', note='Full rules: castling, en passant, promotion, check, mate, stalemate, fifty-move, threefold repetition, FEN, undo. Text board, no graphics. The computer uses alpha-beta to depth 1-3 with a node cap: modest strength, no opening book, no clock.', name='chess', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: ChessScreen(host))(host, e)
    run(host, root)
