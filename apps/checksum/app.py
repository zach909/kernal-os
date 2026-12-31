from kos.sdk import App
from ui import AppHost, run
from pack_system import make_checksum

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Checksum', kind='pack', scope='full', note='The SHA-256, SHA-512, SHA-1 and MD5 of a file, and whether it is the checksum you were given. `kos checksum`.', name='checksum', network=False, graphical=False, owns=[], uses=[], services=['files'], system=False, args={})
    root = make_checksum(host, e)
    run(host, root)
