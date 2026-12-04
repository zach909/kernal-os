from kos.sdk import App
from ui import AppHost, run
from pack_os import make_disk

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Storage and Disk Management', kind='pack', scope='partial', note='Shows what earlier writes still owe and does it: the security scan, then the disk optimize (recompress apps, prune dead state, trim the audit log). Replaces `kos owed`, `settle`, `optimize`. It cannot see or partition disks; `kos usb list` still lists USB disks.', name='disk-care', network=False, graphical=False, owns=[], uses=[], services=['maintenance'], system=False, args={})
    root = make_disk(host, e)
    run(host, root)
