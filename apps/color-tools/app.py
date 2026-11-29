from kos.sdk import App
from ui import AppHost, run
from pack_media import make_colors

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Color Tools', kind='pack', scope='partial', note='Computes with colours you type (hex, RGB, HSL, HSV, CMYK, CSS names, contrast, palettes, colour-blindness, gradients). It cannot measure or pick colours from the screen, as KOS apps have no screen access.', name='color-tools', network=False, graphical=False, owns=['palettes'], uses=[], services=[], system=False, args={})
    root = make_colors(host, e)
    run(host, root)
