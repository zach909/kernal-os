from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Loss Prevention System', kind='wb', scope='partial', note='Finds and redacts card numbers (Luhn-checked), IBANs, SSNs, keys, tokens, private keys in text you paste. It does not watch other apps or networks.', name='data-loss-prevention-system', network=False, graphical=False, owns=[], uses=[], args={'tools': ['dlp']})
    root = _wb(host, e)
    run(host, root)
