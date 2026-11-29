from kos.sdk import App
from ui import AppHost, run
from catalog import AuthSystem

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Authentication System', kind='auth', scope='partial', note="Credential registry & login simulator: scrypt hashes, password policy, TOTP (RFC 6238), lockout. It does not protect any other app's login.", name='authentication-system', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: AuthSystem(h, e.title))(host, e)
    run(host, root)
