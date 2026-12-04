from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Application Marketplace', kind='records', scope='partial', note='A catalogue and purchase register. It does not host or run applications.', name='application-marketplace', network=False, graphical=False, owns=[], uses=[], args={'spec': 'marketplace'})
    root = _records(host, e)
    run(host, root)
