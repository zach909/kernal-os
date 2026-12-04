from kos.sdk import App
from ui import AppHost, run
from catalog import NoteBook

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Knowledge Management System', kind='notes', scope='full', note='Notes with tags, [[links]] and backlinks, plus ranked search.', name='knowledge-management-system', network=False, graphical=False, owns=[], uses=[], args={'noun': 'article'})
    root = (lambda h, e: NoteBook(h, e.title, e.args.get('noun', 'note')))(host, e)
    run(host, root)
