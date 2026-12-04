from kos.sdk import App
from ui import AppHost, run
from pack_system import make_security

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Security Check', kind='pack', scope='full', note='Everything KOS can verify about itself; changes nothing. Replaces `kos security`.', name='security-check', network=False, graphical=False, owns=[], uses=[], services=['security'], system=False, args={})
    root = make_security(host, e)
    run(host, root)
