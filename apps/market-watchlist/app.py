from kos.sdk import App
from ui import AppHost, run
from pack_personal import make_watch

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Market Watchlist', kind='pack', scope='partial', note='Prices are typed in by you; there is no live market data. Holdings, cost basis, P/L, % change, alert thresholds and allocation are computed from those prices.', name='market-watchlist', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_watch(host, e)
    run(host, root)
