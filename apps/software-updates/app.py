from kos.sdk import App
from ui import AppHost, run
from pack_os import make_packages

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Software Updates', kind='pack', scope='partial', note='Installed apps with their run permits: install, update, remove, permit and revoke. Each scans first, then asks your password. Replaces `kos install`, `update`, `remove`, `permit`, `list`. Apps only: there is no OS update, and `kos update all` is not here.', name='software-updates', network=False, graphical=False, owns=[], uses=[], services=['packages'], system=False, args={})
    root = make_packages(host, e)
    run(host, root)
