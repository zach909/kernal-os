from kos.sdk import App
from ui import AppHost, run
from pack_personal import make_budget

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Budget Tracker', kind='pack', scope='full', note='Monthly category budgets, income and expense transactions typed in by you, remaining per category, overspend flags, month summary with bar charts. Not linked to any bank.', name='budget-tracker', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_budget(host, e)
    run(host, root)
