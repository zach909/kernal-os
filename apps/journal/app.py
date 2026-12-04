from kos.sdk import App
from ui import AppHost, run
from pack_time import Journal

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Journal', kind='pack', scope='full', note='Dated entries (several per day, backdating allowed), mood tag, search, writing streak, entries from this date in earlier years, and export to one Markdown text (also saved to the vault as journal.md).', name='journal', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: Journal(host, e))(host, e)
    run(host, root)
