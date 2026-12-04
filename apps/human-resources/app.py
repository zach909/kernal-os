from kos.sdk import App
from ui import AppHost, run
from pack_biz2 import _first, make_hr

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Human Resources', kind='pack', scope='partial', note='Employee records (no government ID or bank numbers collected), leave types with monthly accrual, requests with approval, org chart with cycle detection, headcount. No payroll, no holidays calendar (Mon-Fri days), no carry-over, no documents.', name='human-resources', network=False, graphical=False, owns=['employees'], uses=[], services=[], system=False, args={})
    root = _first(make_hr)(host, e)
    run(host, root)
