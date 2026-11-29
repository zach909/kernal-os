from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Shared Workspace Manager', kind='records', scope='partial', note='Register of workspaces with members, quota and usage. It does not provision or enforce anything.', name='shared-workspace-manager', network=False, graphical=False, owns=[], uses=[], args={'spec': 'sharedspaces'})
    root = _records(host, e)
    run(host, root)
