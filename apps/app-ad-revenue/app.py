from kos.sdk import App
from ui import AppHost, run
from pack_more import ADAPP, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('App Ad Revenue', ADAPP, 'partial', 'Requests, impressions and revenue you copy in, with exact fill rate and eCPM. It reads no ad network.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
