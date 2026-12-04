from kos.sdk import App
from ui import AppHost, run
from pack_more import make_handwriting

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Handwriting Input', kind='pack', scope='partial', note='Draw a letter or digit on a grid with the arrow keys and it is read by shape against 0-9 and A-Z; teach it your own shapes. No pen or touch device and no trained model: it reads 36 characters, and the text stays in this app.', name='handwriting-input', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_handwriting(host, e)
    run(host, root)
