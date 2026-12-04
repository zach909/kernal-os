from kos.sdk import App
from ui import AppHost, run
from pack_biz1 import ADS, _single

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Advertising Campaign Manager', kind='pack', scope='partial', note='Campaign register with CTR, CPC, CPA, ROAS, over-budget flags and a channel ranking. You type the numbers in; it does not publish ads or fetch platform data.', name='advertising-campaign-manager', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = _single(ADS)(host, e)
    run(host, root)
