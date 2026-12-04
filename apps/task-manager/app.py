from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Task Manager', kind='records', scope='full', note='Creates the shared folder `tasks`; the collaboration and workspace apps can show and edit the same tasks once granted.', name='task-manager', network=False, graphical=False, owns=['tasks'], uses=[], args={'spec': 'tasks'})
    root = _records(host, e)
    run(host, root)
