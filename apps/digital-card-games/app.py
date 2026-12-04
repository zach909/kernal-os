from kos.sdk import App
from ui import AppHost, run
from pack_more import BlackjackScreen

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Digital Card Games', kind='pack', scope='partial', note='Blackjack against a dealer who stands on 17, with win/loss counts and no money. Solitaire and other card games are not built.', name='digital-card-games', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: BlackjackScreen(host))(host, e)
    run(host, root)
