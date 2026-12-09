from kos.sdk import App
from ui import AppHost, run
from pack_os import make_credentials

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Credential Manager', kind='pack', scope='partial', note='Your saved logins and keys, sealed on disk under a key from your password. The list shows names only; showing, storing or deleting one asks your password each time. Apps cannot read them, and it does not fill logins in.', name='credential-manager', network=False, graphical=False, owns=[], uses=[], services=['credentials'], system=False, args={})
    root = make_credentials(host, e)
    run(host, root)
