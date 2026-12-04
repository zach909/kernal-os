from kos.sdk import App
from ui import AppHost, run
from pack_os import make_firewall

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Firewall Management', kind='pack', scope='partial', note="Rules that let one app make one kind of connection to one typed-out address and port; everything else is blocked by the KOS kernel. The OS's own connections and connections from outside the sandbox are not covered yet, and a change reaches an app the next time it is opened.", name='firewall', network=False, graphical=False, owns=[], uses=[], services=['firewall'], system=False, args={})
    root = make_firewall(host, e)
    run(host, root)
