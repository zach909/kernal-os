from kos.sdk import App
from ui import AppHost, run
from pack_os import make_battery

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Battery and Power', kind='pack', scope='partial', note='Charge, charging state and power supplies as the kernel reports them, and uptime. Read-only: it cannot change power settings, sleep or brightness; KOS has no power management yet.', name='battery-and-power', network=False, graphical=False, owns=[], uses=[], services=['system'], system=False, args={})
    root = make_battery(host, e)
    run(host, root)
