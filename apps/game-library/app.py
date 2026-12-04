from kos.sdk import App
from ui import AppHost, run
from pack_games import library

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Game Library', kind='pack', scope='partial', note="A register of games with play-time totals. It cannot launch games or other apps and does not read any game's own play-time.", name='game-library', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = library(host, e)
    run(host, root)
