from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Workplace Planner', kind='records', scope='full', note='', name='workplace-planner', network=False, graphical=False, owns=[], uses=[], args={'spec': 'workplace'})
    root = _records(host, e)
    run(host, root)
