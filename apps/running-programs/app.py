from kos.sdk import App
from ui import AppHost, run
from pack_system import make_programs

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Running Programs', kind='pack', scope='partial', note='Every running program with its user, memory and processor use; sort, find, and stop one after your password. No history and no disk or network use per program. `kos programs`.', name='running-programs', network=False, graphical=False, owns=[], uses=[], services=['programs'], system=False, args={})
    root = make_programs(host, e)
    run(host, root)
