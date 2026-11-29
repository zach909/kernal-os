from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Recovery System', kind='records', scope='partial', note='Tracks restore requests and their approval/verification. It does not restore data itself.', name='data-recovery-system', network=False, graphical=False, owns=[], uses=[], args={'spec': 'recovery'})
    root = _records(host, e)
    run(host, root)
