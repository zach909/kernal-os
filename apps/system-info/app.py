from kos.sdk import App
from ui import AppHost, run
from pack_os import make_system

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='System Information and Diagnostics', kind='pack', scope='partial', note='Which kernel protections this machine has, whether this is the KOS kernel, firmware control and the firmware plan. Replaces `kos doctor` and `kos firmware`. It reports only what KOS checks; it is not a hardware inventory.', name='system-info', network=False, graphical=False, owns=[], uses=[], services=['system'], system=False, args={})
    root = make_system(host, e)
    run(host, root)
