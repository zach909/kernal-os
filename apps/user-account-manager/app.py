from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='User Account Manager', kind='records', scope='partial', note='Account register with status and password-expiry tracking; it does not create operating-system accounts.', name='user-account-manager', network=False, graphical=False, owns=[], uses=[], args={'spec': 'accounts'})
    root = _records(host, e)
    run(host, root)
