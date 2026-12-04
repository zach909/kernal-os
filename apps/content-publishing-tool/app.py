from kos.sdk import App
from ui import AppHost, run
from catalog import SiteBuilder

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Content Publishing Tool', kind='site', scope='full', note='Entries with draft/published status; Build publishes only published ones as static HTML.', name='content-publishing-tool', network=False, graphical=False, owns=[], uses=[], args={'site': 'cms'})
    root = (lambda h, e: SiteBuilder(h, e.title, e.args.get('site', 'website')))(host, e)
    run(host, root)
