from kos.sdk import App
from ui import AppHost, run
from pack_more import KeyboardScreen

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Virtual Keyboard', kind='pack', scope='partial', note='An on-screen keyboard that composes text inside this app. It cannot type into other apps: an app may not send keys elsewhere.', name='virtual-keyboard', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = (lambda host, e: KeyboardScreen(host))(host, e)
    run(host, root)
