from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Document Assistant', kind='assistant', scope='partial', note='Offline: ranked search and extractive summaries; question answering needs a connected model.', name='ai-document-assistant', network=True, graphical=False, owns=[], uses=[], args={'system': 'document', 'search': True, 'tools': ['summarize', 'extract', 'writing']})
    root = _assistant(host, e)
    run(host, root)
