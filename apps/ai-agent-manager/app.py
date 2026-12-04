from kos.sdk import App
from ui import AppHost, run
from catalog import FlowApp

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Agent Manager', kind='flow', scope='partial', note='Registry of agents: enable/disable, run, run-all-enabled, history. No background scheduling: KOS has no background services, by design.', name='ai-agent-manager', network=True, graphical=False, owns=[], uses=[], args={'role': 'manager'})
    root = (lambda h, e: FlowApp(h, e.title, e.args.get('role', 'builder'), e.args.get('sample', ''), e.args.get('input', '')))(host, e)
    run(host, root)
