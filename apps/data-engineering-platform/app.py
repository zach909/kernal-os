from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Engineering Platform', kind='hub', scope='partial', note='SQL with saved-query pipelines, table transforms, flows. Small data only; no scheduler or connectors.', name='data-engineering-platform', network=False, graphical=False, owns=[], uses=[], args={'parts': [('SQL pipelines', 'sql', None), ('Transform', 'wb', ['import', 'transform']), ('Flows', 'flow', None)]})
    root = _hub(host, e)
    run(host, root)
