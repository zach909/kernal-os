from kos.sdk import App
from ui import AppHost, run
from catalog import _hub

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Cloud Application Platform', kind='hub', scope='partial', note='Build apps from schemas and test APIs. There is no cloud hosting.', name='cloud-application-platform', network=True, graphical=False, owns=[], uses=[], args={'parts': [('Application builder', 'builder', None), ('API requests', 'api', None)]})
    root = _hub(host, e)
    run(host, root)
