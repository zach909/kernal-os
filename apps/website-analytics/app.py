from kos.sdk import App
from ui import AppHost, run
from pack_devutil import WEB_TOOLS, _suite

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Website Analytics', kind='pack', scope='partial', note='Statistics from pasted access-log lines only; there is no tracking script, live feed or log collection. Can read saved logs.', name='website-analytics', network=False, graphical=False, owns=[], uses=['logs'], services=[], system=False, args={})
    root = _suite('Website Analytics', 'webstats', WEB_TOOLS, ['Reports from access-log lines you paste. No tracking, no live data.'], 'user')(host, e)
    run(host, root)
