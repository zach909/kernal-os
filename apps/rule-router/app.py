from kos.sdk import App
from ui import AppHost, run
from pack_org import make_router

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Rule Router', kind='pack', scope='partial', note="Event-condition-action rules in a versioned declarative text. Actions only change the router's own state and log: it cannot mute alerts, commit code or switch views, and nothing fires events for you.", name='rule-router', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_router(host, e)
    run(host, root)
