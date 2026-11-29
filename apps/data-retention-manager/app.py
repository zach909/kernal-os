from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Retention Manager', kind='records', scope='partial', note='Computes expiry dates and what is due for disposal, with legal-hold exceptions. It does not delete anything.', name='data-retention-manager', network=False, graphical=False, owns=[], uses=[], args={'spec': 'retention'})
    root = _records(host, e)
    run(host, root)
