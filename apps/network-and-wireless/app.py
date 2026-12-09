from kos.sdk import App
from ui import AppHost, run
from pack_os import make_network

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Network and Wireless', kind='pack', scope='partial', note='Which apps may use the network, how many firewall rules you typed, whether the kernel enforces them, and the AI endpoint. Read-only policy view: it does not manage Wi-Fi or interfaces and shows no addresses.', name='network-and-wireless', network=False, graphical=False, owns=[], uses=[], services=['system'], system=False, args={})
    root = make_network(host, e)
    run(host, root)
