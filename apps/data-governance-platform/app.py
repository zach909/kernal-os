from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Data Governance Platform', kind='records', scope='partial', note='A register of data assets with owners, classification and quality scores. It does not scan systems or enforce policy.', name='data-governance-platform', network=False, graphical=False, owns=[], uses=[], args={'spec': 'governance'})
    root = _records(host, e)
    run(host, root)
