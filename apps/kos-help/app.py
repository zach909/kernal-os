from kos.sdk import App
from ui import AppHost, run
from pack_learn import kos_help

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='KOS Help', kind='pack', scope='full', note="Searchable user guide, step-by-step tutorials and a troubleshooting tree for KOS and the suite, written from this repository's real commands.", name='kos-help', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: kos_help(host, e))(host, e)
    run(host, root)
