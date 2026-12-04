from kos.sdk import App
from ui import AppHost, run
from catalog import ImageGenerator

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Image Generator', kind='imagegen', scope='partial', note='Procedural images (gradients, plasma, Mandelbrot, spirals…) with seeds and palettes, exported as PPM/SVG/PNG. Not a text-to-image AI model.', name='image-generator', network=False, graphical=True, owns=[], uses=[], args={})
    root = (lambda h, e: ImageGenerator(h, e.title))(host, e)
    run(host, root)
