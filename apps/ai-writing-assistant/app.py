from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Writing Assistant', kind='assistant', scope='partial', note='Offline: readability, passive voice, filler, long sentences, summaries. Rewrites need a connected model.', name='ai-writing-assistant', network=True, graphical=False, owns=[], uses=[], args={'system': 'writing', 'docs': 'writing', 'tools': ['writing', 'summarize', 'translate']})
    root = _assistant(host, e)
    run(host, root)
