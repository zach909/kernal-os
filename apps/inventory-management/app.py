from kos.sdk import App
from ui import AppHost, run
from pack_biz2 import _first, make_inventory

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Inventory Management', kind='pack', scope='partial', note='Items, an immutable movement ledger, computed on-hand, reorder points, low-stock report, weighted-average and FIFO valuation. Single location; no barcode scanning, no lots or serials, no automatic posting to Accounting.', name='inventory-management', network=False, graphical=False, owns=['inventory'], uses=[], services=[], system=False, args={})
    root = _first(make_inventory)(host, e)
    run(host, root)
