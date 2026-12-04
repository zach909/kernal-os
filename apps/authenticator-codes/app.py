from kos.sdk import App
from ui import AppHost, run
from pack_more import AuthScreen

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Authenticator Codes', kind='pack', scope='partial', note='Works out one-time codes (RFC 4226 / 6238: SHA-1, SHA-256, SHA-512, 6-10 digits) from a base32 secret you type. It never saves a secret, because the vault is not encrypted yet (rule 8), so you type it each time. No QR scanning and no sync.', name='authenticator-codes', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: AuthScreen(host))(host, e)
    run(host, root)
