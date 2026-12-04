from kos.sdk import App
from ui import AppHost, run
from pack_biz2 import _first, make_invoicing

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Invoicing', kind='pack', scope='partial', note='Invoices with lines, discount and tax, sequential numbers, status, payments, balance due, ageing, text/HTML export. Single currency; no payment processing, no emailing or sending, no recurring invoices, no network.', name='invoicing', network=False, graphical=False, owns=['invoices'], uses=['contacts'], services=[], system=False, args={})
    root = _first(make_invoicing)(host, e)
    run(host, root)
