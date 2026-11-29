from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Privacy Management System', kind='records', scope='partial', note='A register of processing activities, data-subject requests (deadline-flagged) and breaches. It does not discover personal data or contact anyone.', name='privacy-management-system', network=False, graphical=False, owns=[], uses=[], args={'spec': 'privacy'})
    root = _records(host, e)
    run(host, root)
