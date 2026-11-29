from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Identity Management System', kind='records', scope='partial', note='An identity register (joiner/mover/leaver, reviews). It does not authenticate anyone: see the Authentication System.', name='identity-management-system', network=False, graphical=False, owns=[], uses=[], args={'spec': 'identities'})
    root = _records(host, e)
    run(host, root)
