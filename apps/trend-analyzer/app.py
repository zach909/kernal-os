from kos.sdk import App
from ui import AppHost, run
from pack_more import _trend

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Trend Analyzer', kind='pack', scope='partial', note='Analyses a series of numbers you paste: change, growth, index, moving average. It cannot fetch search or market data; that needs the network.', name='trend-analyzer', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = _trend(host, e)
    run(host, root)
