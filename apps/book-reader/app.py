from kos.sdk import App
from ui import AppHost, run
from pack_learn import Library

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Book Reader', kind='pack', scope='partial', note='Reads plain text and Markdown books you type or paste into the vault (no EPUB, PDF or file import): paged reading, chapters from # headings, bookmarks, progress, find, highlights with notes. Books are cut at 150000 characters. Highlights can become flashcards in the shared decks folder (needs a write grant).', name='book-reader', network=False, graphical=False, owns=[], uses=['decks'], services=[], system=False, args={})
    root = (lambda host, e: Library(host))(host, e)
    run(host, root)
