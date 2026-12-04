from kos.sdk import App
from ui import AppHost, run
from catalog import SiteBuilder

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Intranet Builder', kind='site', scope='full', note='', name='intranet-builder', network=False, graphical=False, owns=[], uses=[], args={'site': 'intranet'})
    root = (lambda h, e: SiteBuilder(h, e.title, e.args.get('site', 'website')))(host, e)
    run(host, root)
