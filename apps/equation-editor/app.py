from kos.sdk import App
from ui import AppHost, run
from pack_calc import Equation

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Equation Editor', kind='pack', scope='partial', note='Turns typed plain math into LaTeX, MathML and 2-D text; no WYSIWYG editing, matrices or multi-line layouts.', name='equation-editor', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda h, e: Equation(h))(host, e)
    run(host, root)
