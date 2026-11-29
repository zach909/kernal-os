from kos.sdk import App
from ui import AppHost, run
from catalog import SiteBuilder

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Website Builder', kind='site', scope='full', note='Markdown pages to a linked static site (HTML written to the vault). It does not host it.', name='website-builder', network=False, graphical=False, owns=[], uses=[], args={'site': 'website'})
    root = (lambda h, e: SiteBuilder(h, e.title, e.args.get('site', 'website')))(host, e)
    run(host, root)
