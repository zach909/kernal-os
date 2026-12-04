from kos.sdk import App
from ui import AppHost, run
from extras import Dashboard

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Dashboard Builder', kind='dashboard', scope='partial', note='KPI tiles, bar/histogram/line and table widgets over a pasted table, in text.', name='dashboard-builder', network=False, graphical=False, owns=[], uses=[], args={})
    root = (lambda h, e: Dashboard(h, e.title))(host, e)
    run(host, root)
