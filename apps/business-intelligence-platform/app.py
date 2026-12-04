from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Business Intelligence Platform', kind='hub', scope='partial', note='SQL console, analysis, charts and dashboards over data you paste in. No live connections to external sources.', name='business-intelligence-platform', network=False, graphical=False, owns=[], uses=[], args={'parts': [('Dashboard', 'wb', ['analyze', 'chart']), ('SQL', 'sql', None), ('Import & transform', 'wb', ['import', 'transform'])]})
    root = _hub(host, e)
    run(host, root)
