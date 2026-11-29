from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Shared File Manager', kind='records', scope='partial', note='Tracks who a file is shared with and until when. It does not host or transfer files.', name='shared-file-manager', network=False, graphical=False, owns=[], uses=[], args={'spec': 'sharedfiles'})
    root = _records(host, e)
    run(host, root)
