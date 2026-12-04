from kos.sdk import App
from ui import AppHost, run
from pack_devvc import VC

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Version Control', kind='pack', scope='partial', note='Local history of text files in the vault: commit, log, diff, branches, tags, revert, three-way merge. No remotes, no push/pull, no real files.', name='version-control', network=False, graphical=False, owns=['repos'], uses=[], services=[], system=False, args={})
    root = (lambda host, e: VC(host))(host, e)
    run(host, root)
