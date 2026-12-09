from kos.sdk import App
from ui import AppHost, run
from pack_system import make_agent_bridge

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Agent Bridge', kind='pack', scope='partial', note="An outside AI agent hands over a plan of at most eight read-only steps as a JSON file; you open it here, see every step, and each one runs only after your password in the OS's own prompt. It cannot change anything, open apps, or send the answers back to the agent: they are shown only to you.", name='agent-bridge', network=False, graphical=False, owns=[], uses=[], services=['activity', 'audit', 'files', 'norestart', 'packages', 'security', 'system'], system=False, args={})
    root = make_agent_bridge(host, e)
    run(host, root)
