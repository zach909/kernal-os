from kos.sdk import App
from ui import AppHost, run
from pack_more import FONTS, _r

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _r('Font Catalogue', FONTS, 'partial', 'A register of fonts with style and licence, flagging missing licences. It holds no font files and renders no specimen.')
    root = (lambda host, e: e.args['make'](host, e))(host, e)
    run(host, root)
