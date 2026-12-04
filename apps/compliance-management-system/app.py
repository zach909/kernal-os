from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Compliance Management System', kind='records', scope='partial', note='Control register with status, evidence links, review dates and coverage per framework. It does not collect evidence or audit systems.', name='compliance-management-system', network=False, graphical=False, owns=[], uses=[], args={'spec': 'compliance'})
    root = _records(host, e)
    run(host, root)
