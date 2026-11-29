from kos.sdk import App
from ui import AppHost, run
from catalog import _docs

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Cloud Storage', kind='docs', scope='partial', note='A local text-object store (create, edit, copy, search, export). There is no cloud: no remote storage, accounts or sync.', name='cloud-storage', network=False, graphical=False, owns=[], uses=[], args={'noun': 'object', 'template': ''})
    root = _docs(host, e)
    run(host, root)
