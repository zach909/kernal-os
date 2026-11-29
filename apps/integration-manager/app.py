from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Integration Manager', kind='records', scope='partial', note='A register of integrations (systems, status, owner, last sync). It does not run or monitor them.', name='integration-manager', network=False, graphical=False, owns=[], uses=[], args={'spec': 'integrations'})
    root = _records(host, e)
    run(host, root)
