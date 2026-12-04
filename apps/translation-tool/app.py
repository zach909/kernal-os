from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Translation Tool', kind='wb', scope='partial', note='Phrase-glossary substitution for en→es/fr/de on a small built-in glossary; it is not machine translation and says which words it did not know.', name='translation-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['translate']})
    root = _wb(host, e)
    run(host, root)
