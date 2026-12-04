from kos.sdk import App
from ui import AppHost, run
from pack_learn import Decks

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Flashcards', kind='pack', scope='full', note='Decks, SM-2 spaced repetition, due counts, CSV paste import (front,back), reverse cards and statistics. No images or audio on cards, no sync. Cards live in the shared decks folder.', name='flashcards', network=False, graphical=False, owns=['decks'], uses=[], services=[], system=False, args={})
    root = (lambda host, e: Decks(host))(host, e)
    run(host, root)
