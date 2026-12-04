from kos.sdk import App
from ui import AppHost, run
from pack_geo import make_places

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Places', kind='pack', scope='full', note='Saved places with coordinates, category and notes, a visit log with dates, nearest and within-radius queries and most-visited. KOS has no location sensor: it never tracks or shares your location; you enter every coordinate yourself.', name='places', network=False, graphical=False, owns=['places'], uses=[], services=[], system=False, args={})
    root = make_places(host, e)
    run(host, root)
