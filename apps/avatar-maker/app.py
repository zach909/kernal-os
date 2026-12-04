from kos.sdk import App
from ui import AppHost, run
from pack_media import Avatar

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Avatar Maker', kind='pack', scope='full', note='', name='avatar-maker', network=False, graphical=True, owns=[], uses=['palettes'], services=[], system=False, args={})
    root = (lambda h, e: Avatar(h))(host, e)
    run(host, root)
