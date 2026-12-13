from kos.sdk import App
from ui import AppHost, run
from pack_system import make_ai_audit

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='AI Audit', kind='pack', scope='full', note='Everything the assistant did, why, and which permission allowed it; u undoes an action, U a whole run. Replaces nothing: new with `kos aiaudit`.', name='ai-audit', network=False, graphical=False, owns=[], uses=[], services=['aiaudit'], system=False, args={})
    root = make_ai_audit(host, e)
    run(host, root)
