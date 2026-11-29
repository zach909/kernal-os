from kos.sdk import App
from ui import AppHost, run
from catalog import ImageEditor

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Image Editor', kind='pixels', scope='partial', note='A 24x24 pixel-art editor: paint, fill, flip, rotate, invert, grayscale, undo, export PPM/SVG/PNG. Not a photo editor.', name='image-editor', network=False, graphical=True, owns=[], uses=[], args={})
    root = (lambda h, e: ImageEditor(h, e.title))(host, e)
    run(host, root)
