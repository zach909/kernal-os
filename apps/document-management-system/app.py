from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Document Management System', kind='records', scope='partial', note='A document register with versions, owners, approval status and review dates; documents themselves are not stored.', name='document-management-system', network=False, graphical=False, owns=[], uses=[], args={'spec': 'docmgmt'})
    root = _records(host, e)
    run(host, root)
