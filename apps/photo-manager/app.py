from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Photo Manager', kind='records', scope='partial', note='A catalogue of photo metadata. It does not store or display pictures.', name='photo-manager', network=False, graphical=False, owns=[], uses=[], args={'spec': 'photos'})
    root = _records(host, e)
    run(host, root)
