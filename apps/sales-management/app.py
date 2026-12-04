from kos.sdk import App
from ui import AppHost, run
from pack_biz1 import _sales

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Sales Management', kind='pack', scope='partial', note='Quotes and orders with discount and tax, pipeline, win rate, average deal size, targets vs actual. No invoicing, payments, e-signature or sending.', name='sales-management', network=False, graphical=False, owns=[], uses=['deals', 'invoices'], services=[], system=False, args={})
    root = _sales(host, e)
    run(host, root)
