from kos.sdk import App
from ui import AppHost, run
from pack_geo import make_map

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Map Tools', kind='pack', scope='partial', note='Coordinate conversion, great-circle distance/bearing/midpoint/destination, bounding box, polygon area, GeoJSON check and a plain plot, all on coordinates you type. No map tiles, GPS, traffic, imagery, address search or directions; spherical Earth (~0.5% error).', name='map-tools', network=False, graphical=True, owns=[], uses=['places'], services=[], system=False, args={})
    root = make_map(host, e)
    run(host, root)
