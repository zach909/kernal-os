from kos.sdk import App
from ui import AppHost, run
from pack_system import make_hex_viewer

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Hex Viewer', kind='pack', scope='partial', note='Any file of any size as raw bytes, in hex and as text: go to a byte, find text or bytes. Reads only: it cannot change a file. `kos hex`.', name='hex-viewer', network=False, graphical=False, owns=[], uses=[], services=['files'], system=False, args={})
    root = make_hex_viewer(host, e)
    run(host, root)
