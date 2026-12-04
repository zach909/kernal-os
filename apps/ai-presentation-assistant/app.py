import extras
from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Presentation Assistant', kind='assistant', scope='partial', note='Offline: turns an indented outline into slides. Writing content needs a connected model.', name='ai-presentation-assistant', network=True, graphical=False, owns=[], uses=[], args={'system': 'presentation', 'slides': True, 'tools': ['outline', 'summarize']})
    root = _assistant(host, e)
    run(host, root)
