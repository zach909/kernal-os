from kos.sdk import App
from ui import AppHost, run
from catalog import _docs

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Document Editor', kind='docs', scope='full', note='', name='document-editor', network=False, graphical=False, owns=[], uses=[], args={})
    root = _docs(host, e)
    run(host, root)
