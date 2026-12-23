from kos.sdk import App
from ui import AppHost, run
from pack_system import make_connections

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Connections', kind='pack', scope='partial', note='Networks, radios, USB, linked devices and open connections. Switches Wi-Fi and Bluetooth on or off, pauses or unlinks a device. Cannot join Wi-Fi or pair Bluetooth. `kos connections`.', name='connections', network=False, graphical=False, owns=[], uses=[], services=['connections', 'link'], system=False, args={})
    root = make_connections(host, e)
    run(host, root)
