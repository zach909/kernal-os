from kos.sdk import App
from ui import AppHost, run
from pack_more import TAGS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Tag Manager', TAGS, 'partial', 'A register of tracking tags with duplicate detection. It cannot inject or fire tags on any site.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
