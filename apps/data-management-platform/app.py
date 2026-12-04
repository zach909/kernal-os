from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Management Platform', kind='hub', scope='partial', note='Data-asset register plus SQL and import for small datasets. No connectors, lineage or scheduled jobs.', name='data-management-platform', network=False, graphical=False, owns=[], uses=[], args={'parts': [('Datasets & SQL', 'sql', None), ('Import', 'wb', ['import']), ('Data asset register', 'records', 'governance')], 'intro': 'Data inventory plus SQL and import. Small data only.'})
    root = _hub(host, e)
    run(host, root)
