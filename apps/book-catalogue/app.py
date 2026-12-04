from kos.sdk import App
from ui import AppHost, run
from pack_more import BOOKS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Book Catalogue', BOOKS, 'partial', 'Your books by shelf, with ISBN-10 and ISBN-13 check-digit validation. It does not search a library or bookshop.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
