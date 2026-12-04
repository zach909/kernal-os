from kos.sdk import App
from ui import AppHost, run
from pack_media import Animator

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Animation Maker', kind='pack', scope='partial', note='One shape per moment: keyframes of shape, position, size and colour give an animated SVG (SMIL) and a stepped preview. No layers, easing curves, sound or video export; the preview is frame by frame, not played. Can colour keyframes from saved palettes.', name='animation-maker', network=False, graphical=True, owns=[], uses=['palettes'], services=[], system=False, args={})
    root = (lambda h, e: Animator(h))(host, e)
    run(host, root)
