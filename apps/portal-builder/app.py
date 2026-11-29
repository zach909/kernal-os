from kos.sdk import App
from ui import AppHost, run
from catalog import SiteBuilder

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Portal Builder', kind='site', scope='full', note='A landing page of cards linking to resources, built as static HTML. No logins.', name='portal-builder', network=False, graphical=False, owns=[], uses=[], args={'site': 'portal'})
    root = (lambda h, e: SiteBuilder(h, e.title, e.args.get('site', 'website')))(host, e)
    run(host, root)
