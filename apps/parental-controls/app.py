from kos.sdk import App
from ui import AppHost, run
from pack_more import PARENTAL, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Parental Controls', PARENTAL, 'partial', 'Rules for each child written down. It enforces nothing on any device: only the OS can limit apps, and KOS apps cannot manage other devices.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
