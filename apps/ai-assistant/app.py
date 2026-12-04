from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Assistant', kind='assistant', scope='partial', note='Chat with local tools offline; a connected language model gives open-ended answers.', name='ai-assistant', network=True, graphical=False, owns=[], uses=[], args={'system': 'assistant', 'tools': ['summarize', 'extract', 'writing', 'analyze']})
    root = _assistant(host, e)
    run(host, root)
