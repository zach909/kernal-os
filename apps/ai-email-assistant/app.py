from kos.sdk import App
from ui import AppHost, run
from catalog import _assistant

class _Entry:

    def __init__(self, **kw):
        self.__dict__.update(kw)

def main():
    host = AppHost(App())
    e = _Entry(title='AI Email Assistant', kind='assistant', scope='partial', note='Offline: writing checks and summaries. Drafting replies needs a connected model.', name='ai-email-assistant', network=True, graphical=False, owns=[], uses=[], args={'system': 'email', 'tools': ['writing', 'summarize', 'extract']})
    root = _assistant(host, e)
    run(host, root)
