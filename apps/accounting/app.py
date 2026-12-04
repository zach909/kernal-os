from kos.sdk import App
from ui import AppHost, run
from pack_biz2 import _first, make_accounting

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Accounting', kind='pack', scope='partial', note='Double-entry journal (unbalanced entries refused; reversals, no deletes), chart, trial balance, income statement, balance sheet, account ledger, period filter. Single currency, no closing entries, no bank feeds, no tax filing, no multi-user approval.', name='accounting', network=False, graphical=False, owns=[], uses=['invoices'], services=[], system=False, args={})
    root = _first(make_accounting)(host, e)
    run(host, root)
