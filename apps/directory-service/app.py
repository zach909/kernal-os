from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Directory Service', kind='records', scope='partial', note='A directory of entries with parent/child DNs and search. No LDAP/network service.', name='directory-service', network=False, graphical=False, owns=[], uses=[], args={'spec': 'directory'})
    root = _records(host, e)
    run(host, root)
