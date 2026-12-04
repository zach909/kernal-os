from kos.sdk import App
from ui import AppHost, run
from pack_biz2 import _first, make_procurement

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Procurement', kind='pack', scope='partial', note='Suppliers, requests, purchase orders (one item per order), receipts, supplier invoices, status lifecycle and a three-way match report, plus reorder suggestions from Inventory. No approvals workflow, no payments, no sending orders to suppliers.', name='procurement', network=False, graphical=False, owns=[], uses=['inventory', 'employees'], services=[], system=False, args={})
    root = _first(make_procurement)(host, e)
    run(host, root)
