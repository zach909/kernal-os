from kos.sdk import App
from ui import AppHost, run
from pack_system import make_permissions

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Shared Folders', kind='pack', scope='partial', note='Who may use which shared folder; grant and revoke. Replaces `kos grant` and `kos spaces`. Run permits are in Software Updates.', name='permissions', network=False, graphical=False, owns=[], uses=[], services=['permissions'], system=False, args={})
    root = make_permissions(host, e)
    run(host, root)
