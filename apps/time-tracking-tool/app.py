from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Time Tracking Tool', kind='records', scope='full', note='Manual time entries with billable value; no running timer (KOS has no background clock).', name='time-tracking-tool', network=False, graphical=False, owns=[], uses=[], args={'spec': 'time'})
    root = _records(host, e)
    run(host, root)
