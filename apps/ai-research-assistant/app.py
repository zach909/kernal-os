from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Research Assistant', kind='assistant', scope='partial', note='Notes with links and ranked search; summaries are extractive. Open-ended research needs a connected model (it cannot browse by itself).', name='ai-research-assistant', network=True, graphical=False, owns=[], uses=[], args={'system': 'research', 'notes': True, 'tools': ['summarize', 'extract', 'writing']})
    root = _assistant(host, e)
    run(host, root)
