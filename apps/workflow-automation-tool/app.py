from kos.sdk import App
from ui import AppHost, run
from catalog import FlowApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Workflow Automation Tool', kind='flow', scope='full', note='Step pipelines over text and tables, run on demand.', name='workflow-automation-tool', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: FlowApp(h, e.title, e.args.get('role', 'builder'), e.args.get('sample', ''), e.args.get('input', '')))(host, e)
    run(host, root)
