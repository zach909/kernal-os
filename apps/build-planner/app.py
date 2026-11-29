from kos.sdk import App
from ui import AppHost, run
from pack_devvc import _bp_app

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Build Planner', kind='pack', scope='full', note='Order, parallel waves, cycles, critical path and rebuild impact for Makefile-like rules. It plans; it never runs a build.', name='build-planner', network=False, graphical=False, owns=[], uses=['repos'], services=[], system=False, args={})
    root = (lambda host, e: _bp_app(host, e))(host, e)
    run(host, root)
