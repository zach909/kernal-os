from kos.sdk import App
from ui import AppHost, run
from catalog import _records

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Backup System', kind='records', scope='partial', note='A register of backup jobs, results and restore tests. Apps cannot read your files, so it does not copy any.', name='backup-system', network=False, graphical=False, owns=[], uses=[], args={'spec': 'backups'})
    root = _records(host, e)
    run(host, root)
