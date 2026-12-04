from kos.sdk import App
from ui import AppHost, run
from pack_system import make_audit

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Audit Log', kind='pack', scope='full', note='Reads the authorization log and checks its hash chain for tampering. Replaces `kos audit`.', name='audit-log', network=False, graphical=False, owns=[], uses=[], services=['audit'], system=False, args={})
    root = make_audit(host, e)
    run(host, root)
