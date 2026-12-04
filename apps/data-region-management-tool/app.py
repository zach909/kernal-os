from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Region Management Tool', kind='records', scope='partial', note='Flags datasets stored outside their allowed regions; it does not move data.', name='data-region-management-tool', network=False, graphical=False, owns=[], uses=[], args={'spec': 'regions'})
    root = _records(host, e)
    run(host, root)
