from kos.sdk import App
from ui import AppHost, run
from catalog import NoteBook

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Research Notebook', kind='notes', scope='full', note='', name='research-notebook', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: NoteBook(h, e.title, e.args.get('noun', 'note')))(host, e)
    run(host, root)
