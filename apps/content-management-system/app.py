from kos.sdk import App
from ui import AppHost, run
from catalog import SiteBuilder

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Content Management System', kind='site', scope='full', note='Markdown entries with draft/published status; build writes only published ones as a linked static site.', name='content-management-system', network=False, graphical=False, owns=[], uses=[], args={'site': 'cms'})
    root = (lambda h, e: SiteBuilder(h, e.title, e.args.get('site', 'website')))(host, e)
    run(host, root)
