from kos.sdk import App
from ui import AppHost, run
from catalog import FlowApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Spreadsheet Automation Tool', kind='flow', scope='full', note='Repeatable table clean-up pipelines (dedupe, computed columns, sort).', name='spreadsheet-automation-tool', network=False, graphical=False, owns=[], uses=[], args={'sample': 'flow Monthly cleanup\nenabled: yes\ngoal: drop empties, add a total, sort\nstep: input\nstep: pipeline dedupe | addcol total = qty*price | sort total desc\nstep: save cleaned\n', 'input': 'item,qty,price\na,2,3\nb,5,4\na,2,3\nc,1,9\n'})
    root = (lambda h, e: FlowApp(h, e.title, e.args.get('role', 'builder'), e.args.get('sample', ''), e.args.get('input', '')))(host, e)
    run(host, root)
