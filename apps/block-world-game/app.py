from kos.sdk import App
from ui import AppHost, run
from pack_more import make_block_world

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Block World Game', kind='pack', scope='partial', note='A side-view world of blocks to walk, jump, dig and build in, with trees, ore, crafting and a saved world. Turn-based and 2D: no 3D view, no creatures, nothing moves on its own.', name='block-world-game', network=False, graphical=False, owns=[], uses=[], services=[], system=False, args={})
    root = make_block_world(host, e)
    run(host, root)
