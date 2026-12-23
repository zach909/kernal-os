from kos.sdk import App
from ui import AppHost, run
from pack_system import make_shortcuts

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App(pages=True))
    e = _Entry(title='Shortcuts', kind='pack', scope='partial', note='See, find and change the keyboard shortcuts of the desktop, or use the keys of Windows, macOS, Debian or ChromeOS. A key moves the desktop, opens an app or runs a script.', name='shortcuts', network=False, graphical=False, owns=[], uses=[], services=['shortcuts'], system=False, args={})
    root = make_shortcuts(host, e)
    run(host, root)
