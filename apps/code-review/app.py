from kos.sdk import App
from ui import AppHost, run
from pack_devvc import _review_app

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Code Review', kind='pack', scope='partial', note='Static review of pasted Python (ast only), plus light JS and shell regex checks. Never runs code; no type checking or data-flow analysis.', name='code-review', network=False, graphical=False, owns=[], uses=['repos'], services=[], system=False, args={})
    root = (lambda host, e: _review_app(host, e))(host, e)
    run(host, root)
