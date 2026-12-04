from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Business Process Automation Tool', kind='records', scope='partial', note='Approval workflows with SLA tracking: move each request through its steps. No integrations that act in other systems.', name='business-process-automation-tool', network=False, graphical=False, owns=[], uses=[], args={'spec': 'processes'})
    root = _records(host, e)
    run(host, root)
