from kos.sdk import App
from ui import AppHost, run
from pack_biz2 import _first, make_erp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='ERP', kind='pack', scope='partial', note="A hub that opens the five apps with separate storage prefixes plus a read-only summary. Single user; the only cross-module posting is Accounting's confirmed 'post suggested entries' from invoices; no automatic postings for stock, purchasing or payroll.", name='erp', network=False, graphical=False, owns=['invoices', 'inventory', 'employees'], uses=['contacts'], services=[], system=False, args={})
    root = _first(make_erp)(host, e)
    run(host, root)
