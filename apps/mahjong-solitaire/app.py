from kos.sdk import App
from ui import AppHost, run
from pack_more import MahjongScreen

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Mahjong Solitaire', kind='pack', scope='partial', note='Tile matching on a flat 4x9 board: a tile is free when a side is open, and every deal is solvable. No stacked layers and no tile artwork; letters stand for tiles.', name='mahjong-solitaire', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: MahjongScreen(host))(host, e)
    run(host, root)
