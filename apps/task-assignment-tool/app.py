from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Task Assignment Tool', kind='records', scope='full', note='', name='task-assignment-tool', network=False, graphical=False, owns=[], uses=[], args={'spec': 'assignments'})
    root = _records(host, e)
    run(host, root)
