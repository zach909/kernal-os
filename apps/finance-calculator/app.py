from kos.sdk import App
from ui import AppHost, run
from pack_calc import finance

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Finance Calculator', kind='pack', scope='full', note='Loan amortization, compound interest, savings goal, NPV, IRR and PV/FV/payment solver; no taxes or fees.', name='finance-calculator', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda h, e: finance(h))(host, e)
    run(host, root)
