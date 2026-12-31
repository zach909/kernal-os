from kos.sdk import App
from ui import AppHost, run
from pack_system import make_disk_usage

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Disk Usage', kind='pack', scope='full', note='How full each disk is and which folders fill it, largest first; one password counts a whole folder tree. Deletes nothing. `kos disks`.', name='disk-usage', network=False, graphical=False, owns=[], uses=[], services=['disks'], system=False, args={})
    root = make_disk_usage(host, e)
    run(host, root)
