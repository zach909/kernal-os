from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Security Monitoring System', kind='hub', scope='partial', note='Log threat rules on pasted logs and an incident tracker. It does not collect logs.', name='security-monitoring-system', network=False, graphical=False, owns=[], uses=[], args={'parts': [('Analyse a log', 'wb', ['threats', 'dlp']), ('Incidents', 'records', 'incidents')]})
    root = _hub(host, e)
    run(host, root)
