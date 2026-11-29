from kos.sdk import App
from ui import AppHost, run
from pack_more import ADSITE, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Site Ad Revenue', ADSITE, 'partial', 'Impressions, clicks and revenue you copy in, with exact click-through rate and revenue per 1000. It reads no ad network.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
