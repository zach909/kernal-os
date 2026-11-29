from kos.sdk import App
from ui import AppHost, run
from catalog import _slides

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='Interactive Presentation Builder', kind='slides', scope='full', note='Slides with live polls (votes counted on this device) and branching links.', name='interactive-presentation-builder', network=False, graphical=False, owns=[], uses=[], args={'template': '# Quick poll\n---\n## Which option?\n? Pick one | Option A | Option B | Option C\n[See the answer](#3)\n---\n# Thanks\n> poll votes are saved; press a/b/c while presenting\n'})
    root = _slides(host, e)
    run(host, root)
