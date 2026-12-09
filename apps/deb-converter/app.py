from kos.sdk import App
from ui import AppHost, run
from pack_system import make_converter

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Package Converter', kind='pack', scope='partial', note='Turns a .deb into an app (static programs only, no scripts run, no permissions). Replaces `kos convert`. The package is still read and parsed by the OS, not inside this app.', name='deb-converter', network=False, graphical=False, owns=[], uses=[], services=['packages'], system=False, args={})
    root = make_converter(host, e)
    run(host, root)
