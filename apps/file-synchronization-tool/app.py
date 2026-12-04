import extras
from kos.sdk import App
from ui import AppHost, run
from catalog import _wb

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='File Synchronization Tool', kind='wb', scope='partial', note='Computes the sync plan (copy/update/delete/conflict, three-way with a base listing) from pasted file listings. It cannot read or move files itself.', name='file-synchronization-tool', network=False, graphical=False, owns=[], uses=[], args={'tools': ['sync']})
    root = _wb(host, e)
    run(host, root)
