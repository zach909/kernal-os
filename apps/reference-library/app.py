from kos.sdk import App
from ui import AppHost, run
from pack_learn import RefLibrary

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Reference Library', kind='pack', scope='partial', note='A personal reference library: you add or import entries (term | definition | tags). Ships NO dictionary data; no pronunciation, synonyms or online lookup. Prefix, fuzzy and BM25 search, random entry, export. Can add an entry to the shared decks folder as a flashcard (needs a write grant).', name='reference-library', network=False, graphical=False, owns=[], uses=['decks'], services=[], system=False, args={})
    root = (lambda host, e: RefLibrary(host))(host, e)
    run(host, root)
