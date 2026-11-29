from kos.sdk import App
from ui import AppHost, run
from pack_more import CLOUD, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Cloud Resource Inventory', CLOUD, 'partial', 'A register of cloud resources and their monthly cost you typed in. It reads no cloud account and manages nothing remotely.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
