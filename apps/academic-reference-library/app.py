from kos.sdk import App
from ui import AppHost, run
from pack_more import SCHOLAR, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Academic Reference Library', SCHOLAR, 'partial', 'Keeps references and formats a sorted author-year bibliography. It does not search papers; that needs the network.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
